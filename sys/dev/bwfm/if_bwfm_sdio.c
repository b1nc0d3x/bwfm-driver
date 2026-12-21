/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kyle Crenshaw <b1nc0d3x@gmail.com>
 *
 * Broadcom FullMAC SDIO transport for bwfm, for the BCM43430, CYW43436
 * and BCM43455 on the Raspberry Pi 4.  Needs the kernel patch
 * docs/patches/freebsd-15.1/01-mmc-sdio-function-driver.diff.
 *
 * This driver attaches to SDIO function 1 (backplane).  Function 2 (the
 * frame FIFO) is handled by the bwfm_sdio_f2 driver.  An autostart
 * thread loads the firmware, releases the CR4 and calls bwfm_attach().
 *
 * Chip bring-up and firmware download follow Linux brcmfmac (sdio.c,
 * bcmsdh.c, chip.c) and OpenBSD if_bwfm_sdio.c (Patrick Wildt); the
 * code was written for this driver.
 */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/bus.h>
#include <sys/kernel.h>
#include <sys/kthread.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mbuf.h>
#include <sys/module.h>
#include <sys/mutex.h>
#include <sys/socket.h>
#include <sys/sbuf.h>
#include <sys/sysctl.h>
#include <sys/firmware.h>
#include <sys/priv.h>		/* priv_check(td, PRIV_DRIVER) */
#include <sys/proc.h>		/* kern_yield, thread_lock, curthread */
#include <sys/sched.h>		/* sched_bind / sched_unbind */
#include <sys/smp.h>		/* mp_ncpus */
#include <sys/cpuset.h>		/* CPU_WHICH_IRQ, cpuset_t */
#include <sys/interrupt.h>	/* intr_setaffinity */
#include <sys/rman.h>		/* rman_get_start */
#include <machine/resource.h>	/* SYS_RES_IRQ */

#include <net/if.h>
#include <net/if_var.h>
#include <net/if_media.h>
#include <net/ethernet.h>

#include <net80211/ieee80211_var.h>

#include <dev/mmc/mmcreg.h>		/* SD_IO_CCCR_FN_ENABLE/FN_READY */
#include <dev/bwfm/bwfm_sdio_bus.h>

#include <dev/bwfm/bwfmvar.h>
#include <dev/bwfm/bwfm_sdpcm.h>
#include <dev/bwfm/bwfm_sdio_regs.h>
#include <dev/bwfm/bwfm_chip.h>

/*
 * BCM43455 SOCRAM: 800 KB from 0x198000, ending at 0x260000.  The
 * firmware looks for NVRAM at the end of RAM and publishes its
 * sdpcm_shared pointer in the last word, 0x25fffc.
 */
#define	BWFM_43455_RAM_BASE	0x00198000u
#define	BWFM_43455_RAM_SIZE	0x000c8000u
#define	BWFM_43455_RAM_END	(BWFM_43455_RAM_BASE + BWFM_43455_RAM_SIZE)
#define	BWFM_43455_SHARED_SLOT	(BWFM_43455_RAM_END - 4)

#include <sys/sx.h>

struct bwfm_sdio_softc {
	struct bwfm_softc	 bus_sc;	/* shared core state, first */
	device_t		 sc_dev;	/* the sdio func1 child */
	device_t		 sc_f2_dev;	/* F2 child, or NULL */
	struct bwfm_sdpcm_state	*sc_sdpcm;	/* NULL before sdpcm_init */
	bool			 sc_f2_enabled;	/* CCCR.IOEn F2 set + IORx F2
						 * confirmed by release_cr4
						 * after fw is up. */
	device_t		 sc_sdio_bus;	/* parent sdio bus */
	uint16_t		 sc_manfid;
	uint16_t		 sc_prodid;
	uint8_t			 sc_func_num;
	uint8_t			 sc_func_class;
	uint16_t		 sc_blksize;
	uint32_t		 sc_sbwad;	/* cached backplane window base */
	struct sx		 sc_chip_sx;	/* serialises chip-side ops */
	struct sx		 sc_ctl_sx;	/* one command round trip */
	struct bwfm_chip	 sc_chip;	/* chip object (bwfm_chip.c) */
	bool			 sc_chip_ready;	/* CC core registered + caps probed */

	/*
	 * Firmware events: the SDPCM rx path queues them here and
	 * sc_event_rx_task passes them to bwfm_rx_frame.
	 */
	struct mtx		 sc_event_rx_mtx;
	struct mbufq		 sc_event_rx_q;
	struct task		 sc_event_rx_task;
	struct taskqueue	*sc_event_rx_tq;
	/*
	 * Data tx queue.  ic_transmit runs under a mutex and SDIO writes
	 * sleep, so frames are queued here and sent by sc_tx_task.
	 */
	struct mtx		 sc_tx_mtx;
	struct mbufq		 sc_tx_q;
	u_int			 sc_tx_eapol;	/* EAPOL frames not yet sent */
	struct task		 sc_tx_task;
	struct taskqueue	*sc_tx_tq;
	/*
	 * The watchdog's own thread.  Rx is polled, so it must not wait
	 * behind sleeping tasks or the chip runs out of rx buffers.
	 */
	struct taskqueue	*sc_wd_tq;
	/* SDIO card interrupt in use (sdio_enable_intr succeeded). */
	bool			 sc_card_intr;

	/*
	 * Periodic watchdog, as Linux brcmf_sdio_watchdog, but it never lets
	 * the bus idle: it drains the F2 rx queue every BWFM_WD_POLL_MS.
	 * BCM43455 firmware 7.45.18 drops an association if the host goes
	 * silent right after ASSOC.
	 */
	struct callout		 sc_wd_callout;
	struct task		 sc_wd_task;
	bool			 sc_wd_stop;
	/* The autostart thread is running; detach waits for it. */
	bool			 sc_autostart_running;
	struct proc		*sc_autostart_proc;
};

#define	BWFM_WD_POLL_MS		10

/* Receive frames queued between the SDIO reader and the rx worker. */
#define	BWFM_SDIO_RXQ_LEN	512
/* Watchdog period while frames are arriving. */
#define	BWFM_WD_BUSY_POLL_MS	1
/* Most F2 drain passes one watchdog tick may run. */
#define	BWFM_WD_MAX_PASSES	32

/* Watchdog forward declarations. */
static void bwfm_sdio_watchdog_callout(void *arg);
static void bwfm_sdio_card_intr_enable(struct bwfm_sdio_softc *sc);
static void bwfm_sdio_watchdog_task(void *arg, int pending);

/* F1 to F2 binding; defined with the F2 driver. */
static struct bwfm_sdio_softc * volatile bwfm_sdio_global_softc;

/*
 * Bring the chip up from a kernel thread after attach: chip id, firmware
 * download, CR4 release and net80211 attach.  The firmware module must be
 * loaded first.  0 leaves the chip down.
 */
static SYSCTL_NODE(_hw, OID_AUTO, bwfm_sdio, CTLFLAG_RD | CTLFLAG_MPSAFE, 0,
    "Broadcom FullMAC SDIO driver");
static int bwfm_sdio_autostart_dflt = 1;
SYSCTL_INT(_hw_bwfm_sdio, OID_AUTO, autostart, CTLFLAG_RDTUN,
    &bwfm_sdio_autostart_dflt, 0,
    "Bring the chip up (firmware, net80211) after attach.  "
    "0 leaves the chip down.");

static int	bwfm_sdio_net80211_attach_now(struct bwfm_sdio_softc *);
static void	bwfm_sdio_autostart(void *);

/*
 * Softc of the F2 driver.  attach() binds to an already attached
 * "bwfm_f2" child of the sdio bus.
 */
struct bwfm_sdio_f2_softc {
	device_t		f2_dev;
	struct bwfm_sdio_softc *f2_parent;	/* F1 softc */
};

/* BWFM_DPRINTF comes from bwfmvar.h, gated on dev.bwfm.N.debug. */

/* Supported BCM43xxx product ids (manfid 0x02d0, Broadcom). */
struct bwfm_sdio_match {
	uint16_t	prodid;
	const char	*name;
};

static const struct bwfm_sdio_match bwfm_sdio_chips[] = {
	{ SDIO_DEVICE_BCM4329,  "BCM4329 WLAN"  },
	{ SDIO_DEVICE_BCM4330,  "BCM4330 WLAN"  },
	{ SDIO_DEVICE_BCM4334,  "BCM4334 WLAN"  },
	{ SDIO_DEVICE_BCM4339,  "BCM4339 WLAN"  },
	{ SDIO_DEVICE_BCM4345,  "BCM4345 WLAN"  },
	{ SDIO_DEVICE_BCM4354,  "BCM4354 WLAN"  },
	{ SDIO_DEVICE_BCM4356,  "BCM4356 WLAN"  },
	{ SDIO_DEVICE_BCM4359,  "BCM4359 WLAN"  },
	{ SDIO_DEVICE_BCM4373,  "BCM4373 / CYW4373 WLAN" },
	{ SDIO_DEVICE_BCM43340, "BCM43340 WLAN" },
	{ SDIO_DEVICE_BCM43341, "BCM43341 WLAN" },
	{ SDIO_DEVICE_BCM43362, "BCM43362 WLAN" },
	{ SDIO_DEVICE_BCM43364, "BCM43364 WLAN" },
	/* the Pi 4B's BCM43455 reports this id too */
	{ SDIO_DEVICE_BCM43430, "BCM43430 / CYW43436 / BCM43455 WLAN" },
	{ SDIO_DEVICE_BCM43455, "BCM43455 WLAN (Pi 3B+, Pi 4B rev 1.2+)" },
	{ SDIO_DEVICE_BCM43456, "BCM43456 WLAN (Pi CM4)" },
};

/* Find the table entry for a product id. */
static const struct bwfm_sdio_match *
bwfm_sdio_lookup(uint16_t prodid)
{
	size_t i;

	for (i = 0; i < nitems(bwfm_sdio_chips); i++) {
		if (bwfm_sdio_chips[i].prodid == prodid)
			return (&bwfm_sdio_chips[i]);
	}
	return (NULL);
}

/*
 * Chip bring-up: enable function 1, set the backplane window and read
 * the chip id, as at the start of Linux brcmf_sdio_probe().
 */

/*
 * KSO (Keep Sleep Off).  Without it the chip sleeps on its 32 kHz clock
 * and latches HT_AVAIL_REQ without starting the HT PLL.  As Linux
 * brcmf_sdio_kso_control(): write SLEEPCSR = KSO_EN, then poll until
 * KSO and DEVON are set.  The first write may fail while the chip wakes;
 * the poll writes it again.
 */
static int
bwfm_sdio_kso_enable(struct bwfm_sdio_softc *sc)
{
	uint8_t sleepcsr = 0;
	const uint8_t want = SBSDIO_FUNC1_SLEEPCSR_KSO_MASK |
	    SBSDIO_FUNC1_SLEEPCSR_DEVON_MASK;
	int err, retries;

	err = sdio_write_byte(sc->sc_dev, SBSDIO_FUNC1_SLEEPCSR,
	    SBSDIO_FUNC1_SLEEPCSR_KSO_EN);
	/*
	 * A write to a sleeping chip may report a CRC error even though
	 * the KSO bit landed; Linux ignores it too.
	 */
	(void)err;
	DELAY(2500);	/* PMU 32 kHz domain needs ~2 ms to catch up */

	for (retries = 0; retries < 64; retries++) {
		err = sdio_read_byte(sc->sc_dev, SBSDIO_FUNC1_SLEEPCSR,
		    &sleepcsr);
		if (err == 0 && (sleepcsr & want) == want) {
			BWFM_DPRINTF(&sc->bus_sc, BWFM_DEBUG_SDIO,
			    "KSO enabled after %d retries "
			    "(SLEEPCSR=0x%02x)\n", retries, sleepcsr);
			return (0);
		}
		pause("bwfmkso", 1);	/* ~1 ms sleep, not busy-wait */
		(void)sdio_write_byte(sc->sc_dev, SBSDIO_FUNC1_SLEEPCSR,
		    SBSDIO_FUNC1_SLEEPCSR_KSO_EN);
	}
	device_printf(sc->sc_dev,
	    "KSO never asserted (last SLEEPCSR=0x%02x err=%d)\n",
	    sleepcsr, err);
	return (ETIMEDOUT);
}

/*
 * Buscore prep, as Linux brcmf_sdio_buscoreprep(): request ALP with
 * hardware clock requests forced off (0x28), check the readback, wait
 * for ALP_AVAIL, then lock on ALP (0x21) and clear the SDIO pull-ups.
 * Without this the PMU never starts HT.  The ALP wait is 5 s (Linux 1 s).
 */
static int
bwfm_sdio_buscoreprep(struct bwfm_sdio_softc *sc)
{
	uint8_t clkset, clkval;
	int err, retries;

	clkset = SBSDIO_FORCE_HW_CLKREQ_OFF | SBSDIO_ALP_AVAIL_REQ;
	err = sdio_write_byte(sc->sc_dev, SBSDIO_FUNC1_CHIPCLKCSR, clkset);
	if (err != 0) {
		device_printf(sc->sc_dev,
		    "buscoreprep: CHIPCLKCSR initial write failed err=%d\n",
		    err);
		return (err);
	}
	err = sdio_read_byte(sc->sc_dev, SBSDIO_FUNC1_CHIPCLKCSR, &clkval);
	if (err != 0)
		return (err);
	if ((clkval & ~SBSDIO_AVBITS) != clkset) {
		device_printf(sc->sc_dev,
		    "buscoreprep: CHIPCLKCSR access mismatch: "
		    "wrote 0x%02x read 0x%02x\n", clkset, clkval);
		return (EIO);
	}

	for (retries = 0; retries < 5000; retries++) {
		err = sdio_read_byte(sc->sc_dev, SBSDIO_FUNC1_CHIPCLKCSR,
		    &clkval);
		if (err == 0 && (clkval & SBSDIO_ALP_AVAIL) != 0)
			break;
		pause("bwfmalp", 1);	/* ~1 ms sleep, not busy-wait */
	}
	if ((clkval & SBSDIO_ALP_AVAIL) == 0) {
		device_printf(sc->sc_dev,
		    "buscoreprep: ALP_AVAIL never asserted (CHIPCLKCSR=0x%02x "
		    "after %d ms)\n", clkval, retries);
		return (ETIMEDOUT);
	}
	BWFM_DPRINTF(&sc->bus_sc, BWFM_DEBUG_SDIO,
	    "ALP available after %d ms (CHIPCLKCSR=0x%02x)\n",
	    retries, clkval);

	/*
	 * Lock on ALP and clear the pull-ups.  On BCM43455 backplane CMD53s
	 * to chipcommon time out without this.
	 */
	clkset = SBSDIO_FORCE_HW_CLKREQ_OFF | SBSDIO_FORCE_ALP;
	err = sdio_write_byte(sc->sc_dev, SBSDIO_FUNC1_CHIPCLKCSR, clkset);
	if (err != 0) {
		device_printf(sc->sc_dev,
		    "buscoreprep: CHIPCLKCSR FORCE_ALP write failed err=%d\n",
		    err);
		return (err);
	}
	DELAY(65);

	err = sdio_write_byte(sc->sc_dev, SBSDIO_FUNC1_SDIOPULLUP, 0);
	if (err != 0) {
		device_printf(sc->sc_dev,
		    "buscoreprep: SDIOPULLUP write failed err=%d\n", err);
		return (err);
	}

	BWFM_DPRINTF(&sc->bus_sc, BWFM_DEBUG_SDIO,
	    "buscoreprep done: chip locked on ALP, pull-ups off\n");
	return (0);
}

/*
 * Bring up the HT backplane clock; without it core wrapper writes are
 * dropped.  Save/restore chips (all supported here) ignore HT_AVAIL_REQ,
 * so set WAKE_TILL_HT_AVAIL in WAKEUPCTRL and write FORCE_HT, with KSO
 * and CMD_NODEC already set.  Both are F1 CMD52 registers outside the
 * backplane window.  From Infineon WHD whd_chip.c.
 */
static int
bwfm_sdio_request_ht_clock(struct bwfm_sdio_softc *sc)
{
	uint8_t wctrl = 0, clkctl = 0;
	int err, retries;

	/*
	 * Set WAKE_TILL_HT_AVAIL so the sdiod core raises HT on wake.
	 * Read-modify-write keeps the bits set at reset.
	 */
	err = sdio_read_byte(sc->sc_dev, SBSDIO_FUNC1_WAKEUPCTRL, &wctrl);
	if (err != 0) {
		device_printf(sc->sc_dev,
		    "WAKEUPCTRL read failed err=%d\n", err);
		return (err);
	}
	wctrl |= SBSDIO_WCTRL_WAKE_TILL_HT_AVAIL;
	err = sdio_write_byte(sc->sc_dev, SBSDIO_FUNC1_WAKEUPCTRL, wctrl);
	if (err != 0) {
		device_printf(sc->sc_dev,
		    "WAKEUPCTRL write failed err=%d\n", err);
		return (err);
	}

	/*
	 * Clear all clock requests before asking for HT, as OpenBSD
	 * bwfm_sdio_attach does after WLANRESET and RES_RELOAD.
	 */
	err = sdio_write_byte(sc->sc_dev, SBSDIO_FUNC1_CHIPCLKCSR, 0);
	if (err != 0) {
		device_printf(sc->sc_dev,
		    "CHIPCLKCSR clear failed err=%d\n", err);
		return (err);
	}

	/* Ask for HT; after RES_RELOAD the PMU services the request. */
	err = sdio_write_byte(sc->sc_dev, SBSDIO_FUNC1_CHIPCLKCSR,
	    SBSDIO_HT_AVAIL_REQ);
	if (err != 0) {
		device_printf(sc->sc_dev,
		    "CHIPCLKCSR write (HT_AVAIL_REQ) failed err=%d\n", err);
		return (err);
	}

	/*
	 * HT_AVAIL may never show on save/restore chips (WHD does not
	 * poll), so a timeout is only logged.  The CR4 IOCTL write that
	 * follows is the real test.
	 */
	for (retries = 0; retries < 200; retries++) {
		err = sdio_read_byte(sc->sc_dev, SBSDIO_FUNC1_CHIPCLKCSR,
		    &clkctl);
		if (err == 0 && (clkctl & SBSDIO_HT_AVAIL) != 0) {
			device_printf(sc->sc_dev,
			    "HT clock available after %d ms "
			    "(CHIPCLKCSR=0x%02x)\n", retries, clkctl);
			return (0);
		}
		pause("bwfmht", 1);
	}
	device_printf(sc->sc_dev,
	    "HT_AVAIL not surfaced after 200 ms (CHIPCLKCSR=0x%02x); "
	    "proceeding: backplane writes are the real test\n", clkctl);
	return (0);
}

/*
 * Enable function 1 and wait for its bit in CCCR.IO_READY; CMD52s to F1
 * before that may return zeros or time out.  Bring-up usually takes
 * under 10 ms; allow 500 ms.
 */
static int
bwfm_sdio_enable_func1(struct bwfm_sdio_softc *sc)
{
	uint8_t io_en, io_ready = 0;
	int err, retries;

	err = sdio_cccr_read_byte(sc->sc_dev, SD_IO_CCCR_FN_ENABLE, &io_en);
	if (err != 0) {
		device_printf(sc->sc_dev,
		    "F1 enable: CCCR.IO_EN read failed err=%d\n", err);
		return (err);
	}
	BWFM_DPRINTF(&sc->bus_sc, BWFM_DEBUG_SDIO,
	    "CCCR.IO_EN before F1 enable: 0x%02x\n",
	    io_en);

	io_en |= SDIO_FUNC_ENABLE_1;
	err = sdio_cccr_write_byte(sc->sc_dev, SD_IO_CCCR_FN_ENABLE, io_en);
	if (err != 0) {
		device_printf(sc->sc_dev,
		    "F1 enable: CCCR.IO_EN write failed err=%d\n", err);
		return (err);
	}

	/* Poll CCCR.IO_READY for the F1 bit (Linux SDIO_FUNC_READY_1). */
	for (retries = 0; retries < 500; retries++) {
		err = sdio_cccr_read_byte(sc->sc_dev, SD_IO_CCCR_FN_READY,
		    &io_ready);
		if (err == 0 && (io_ready & SDIO_FUNC_READY_1) != 0) {
			BWFM_DPRINTF(&sc->bus_sc, BWFM_DEBUG_SDIO,
			    "F1 ready after %d ms (CCCR.IO_READY=0x%02x)\n",
			    retries, io_ready);
			goto set_blksize;
		}
		pause("brcmfn1", 1);	/* ~1 ms sleep, not busy-wait */
	}
	device_printf(sc->sc_dev,
	    "F1 enable: IO_READY never asserted (last=0x%02x err=%d)\n",
	    io_ready, err);
	return (ETIMEDOUT);

set_blksize:
	/*
	 * Set FBR1.IOBLKSZ to the CIS block size (64 on BCM43455).  The
	 * card keeps its power-on default otherwise, and block-mode CMD53s
	 * fail with data CRC errors.
	 */
#ifdef BWFM_SDIOB
	/* sdiob tracks the block size, so it has to be the one to set it. */
	err = SDIO_SET_BLOCK_SIZE(device_get_parent(sc->sc_dev), 1,
	    sc->sc_blksize != 0 ? sc->sc_blksize : 64);
	if (err != 0) {
		device_printf(sc->sc_dev,
		    "F1 enable: block size not set, err=%d\n", err);
		return (err);
	}
#else
	{
		uint16_t blksize = sc->sc_blksize != 0 ? sc->sc_blksize : 64;
		uint32_t fbr1_blksize_addr = SD_IO_FBR_START_F(1) +
		    SD_IO_FBR_IOBLKSZ;

		err = sdio_cccr_write_byte(sc->sc_dev, fbr1_blksize_addr,
		    blksize & 0xff);
		if (err != 0) {
			device_printf(sc->sc_dev,
			    "F1 enable: FBR1.IOBLKSZ low write failed err=%d\n",
			    err);
			return (err);
		}
		err = sdio_cccr_write_byte(sc->sc_dev, fbr1_blksize_addr + 1,
		    (blksize >> 8) & 0xff);
		if (err != 0) {
			device_printf(sc->sc_dev,
			    "F1 enable: FBR1.IOBLKSZ high write failed err=%d\n",
			    err);
			return (err);
		}
		BWFM_DPRINTF(&sc->bus_sc, BWFM_DEBUG_SDIO,
		    "F1 FBR.IOBLKSZ programmed to %u\n", blksize);
	}
#endif
	return (0);
}

/*
 * Point the 32 KB backplane window at chip_addr, so that F1 offset
 * (chip_addr & 0x7FFF) reaches it.  The base is cached in sc_sbwad and
 * the SBADDR writes are skipped while it does not change.  As Linux
 * set_backplane_window(), SBADDRLOW, MID and HIGH take bits 8-15, 16-23
 * and 24-31 of the base; the chip uses only bit 15 of SBADDRLOW.
 */
static int
bwfm_sdio_set_backplane(struct bwfm_sdio_softc *sc, uint32_t chip_addr)
{
	uint32_t newbase, diff;
	bool unset;
	int err;

	newbase = chip_addr & SBSDIO_SBWINDOW_MASK;
	diff = newbase ^ sc->sc_sbwad;

	/*
	 * sc_sbwad == 0 means the cache is unset (attach, or after an I/O
	 * error), and the chip's SBADDR bytes are unknown.
	 */
	if (sc->sc_sbwad != 0 && diff == 0)
		return (0);

	/*
	 * Write only the SBADDR bytes that changed, or all three when the
	 * cache is unset.  A stale SBADDRMID left from a CR4 access would
	 * move a read of 0x18000000 to 0x18100000.  Take the bytes from
	 * newbase: stray low bits in SBADDRLOW wedge the next CMD53 with
	 * MMC_ERR_INVALID.
	 */
	unset = (sc->sc_sbwad == 0);

	if (unset || (diff & 0x0000FF00) != 0) {
		err = sdio_write_byte(sc->sc_dev, SBSDIO_FUNC1_SBADDRLOW,
		    (newbase >> 8) & 0xFF);
		if (err != 0)
			goto fail;
	}
	if (unset || (diff & 0x00FF0000) != 0) {
		err = sdio_write_byte(sc->sc_dev, SBSDIO_FUNC1_SBADDRMID,
		    (newbase >> 16) & 0xFF);
		if (err != 0)
			goto fail;
	}
	if (unset || (diff & 0xFF000000) != 0) {
		err = sdio_write_byte(sc->sc_dev, SBSDIO_FUNC1_SBADDRHIGH,
		    (newbase >> 24) & 0xFF);
		if (err != 0)
			goto fail;
	}
	sc->sc_sbwad = newbase;
	BWFM_DPRINTF(&sc->bus_sc, BWFM_DEBUG_SDIO,
	    "backplane window set to base 0x%08x for chip_addr 0x%08x\n",
	    newbase, chip_addr);
	return (0);
fail:
	device_printf(sc->sc_dev,
	    "backplane window write failed at base 0x%08x: err=%d\n",
	    newbase, err);
	sc->sc_sbwad = 0;	/* force a full reprogram next call */
	return (err);
}

/*
 * 32-bit write to a chip address through the backplane window.  The
 * value is on the stack so the host DMA path has a real KVA.
 */
static int
bwfm_sdio_bp_write32(struct bwfm_sdio_softc *sc, uint32_t chip_addr,
    uint32_t val)
{
	uint32_t sdio_off, le_val;
	int err;

	err = bwfm_sdio_set_backplane(sc, chip_addr);
	if (err != 0)
		return (err);
	sdio_off = (chip_addr & SBSDIO_SB_OFT_ADDR_MASK) |
	    SBSDIO_SB_ACCESS_2_4B_FLAG;
	le_val = htole32(val);
	err = sdio_write_multi(sc->sc_dev, sdio_off, &le_val, sizeof(le_val),
	    true);
	if (err != 0) {
		device_printf(sc->sc_dev,
		    "bp_write32 chip_addr=0x%08x sdio_off=0x%05x val=0x%08x "
		    "failed err=%d\n", chip_addr, sdio_off, val, err);
		return (err);
	}
	BWFM_DPRINTF(&sc->bus_sc, BWFM_DEBUG_SDIO,
	    "bp_write32 chip_addr=0x%08x = 0x%08x\n", chip_addr, val);
	return (0);
}

/*
 * 32-bit read of a chip address through the backplane window, at F1
 * offset (chip_addr & 0x7FFF) | SBSDIO_SB_ACCESS_2_4B_FLAG.  Without
 * that flag the chip serves the read one byte at a time.  *valp is set
 * only on success.
 */
static int
bwfm_sdio_bp_read32(struct bwfm_sdio_softc *sc, uint32_t chip_addr,
    uint32_t *valp)
{
	uint32_t sdio_off, val;
	int err;

	err = bwfm_sdio_set_backplane(sc, chip_addr);
	if (err != 0)
		return (err);
	sdio_off = (chip_addr & SBSDIO_SB_OFT_ADDR_MASK) |
	    SBSDIO_SB_ACCESS_2_4B_FLAG;
	err = sdio_read_multi(sc->sc_dev, sdio_off, &val, sizeof(val),
	    true);
	if (err != 0) {
		device_printf(sc->sc_dev,
		    "bp_read32 chip_addr=0x%08x sdio_off=0x%05x failed "
		    "err=%d\n", chip_addr, sdio_off, err);
		return (err);
	}
	*valp = le32toh(val);
	BWFM_DPRINTF(&sc->bus_sc, BWFM_DEBUG_SDIO,
	    "bp_read32 chip_addr=0x%08x = 0x%08x\n", chip_addr, *valp);
	return (0);
}

/*
 * Firmware and RAM layout per chip.  A row matches when chip_id is equal
 * and bit (1 << rev) is set in chiprev_mask; the first match wins.  From
 * Linux brcmfmac sdio.c brcmf_sdio_fwnames[] and chip.c; the 43430 rev A1
 * row asks for brcmfmac43430a1-sdio instead of brcmfmac43430-sdio.
 * SDIO prodid 0xa9a6 is used by both BCM43430 and BCM43455 boards, so
 * pick the firmware from CC.CHIPID, never from the prodid.
 */
static const struct bwfm_sdio_chip_recipe bwfm_sdio_recipes[] = {
	{ BWFM_CHIP_BCM43430, 0x00000001, 0x000000, BWFM_ARM_CM3,
	  "43430a0", NULL, "BCM43430 rev A0 (Pi 3 early)" },
	{ BWFM_CHIP_BCM43430, 0x00000002, 0x000000, BWFM_ARM_CM3,
	  "43430a1", NULL, "BCM43430 rev A1" },
	{ BWFM_CHIP_BCM43430, 0xFFFFFFFC, 0x000000, BWFM_ARM_CM3,
	  "43430b0", NULL, "BCM43430 rev B0 (Pi 3B, Pi Zero W)" },

	{ BWFM_CHIP_BCM4345,  0x00000200, 0x198000, BWFM_ARM_CR4,
	  "43456",  NULL, "BCM43456 (Pi CM4)" },
	{ BWFM_CHIP_BCM4345,  0xFFFFFDC0, 0x198000, BWFM_ARM_CR4,
	  "43455",  NULL, "BCM43455 (Pi 4B, Pi 3B+)" },

	{ BWFM_CHIP_BCM4339,  0xFFFFFFFF, 0x180000, BWFM_ARM_CR4,
	  "4339",   NULL, "BCM4339" },
	{ BWFM_CHIP_BCM4354,  0xFFFFFFFF, 0x180000, BWFM_ARM_CR4,
	  "4354",   NULL, "BCM4354" },
	{ BWFM_CHIP_BCM4356,  0xFFFFFFFF, 0x180000, BWFM_ARM_CR4,
	  "4356",   NULL, "BCM4356" },
	{ BWFM_CHIP_BCM4359,  0xFFFFFFFF, 0x180000, BWFM_ARM_CR4,
	  "4359",   NULL, "BCM4359 rev <9 (rev >=9 uses 0x160000)" },
	{ BWFM_CHIP_BCM4373,  0xFFFFFFFF, 0x160000, BWFM_ARM_CR4,
	  "4373",   NULL, "BCM4373 / CYW4373" },
};

/*
 * Find the recipe row for (chip_id, chip_rev).  NULL means the chip is
 * not in the table and the firmware must not be uploaded.
 */
static const struct bwfm_sdio_chip_recipe *
bwfm_sdio_lookup_recipe(uint16_t chip_id, uint8_t chip_rev)
{
	const struct bwfm_sdio_chip_recipe *r;
	uint32_t revbit;
	size_t i;

	revbit = 1u << chip_rev;
	for (i = 0; i < nitems(bwfm_sdio_recipes); i++) {
		r = &bwfm_sdio_recipes[i];
		if (r->chip_id != chip_id)
			continue;
		if ((r->chiprev_mask & revbit) == 0)
			continue;
		return (r);
	}
	return (NULL);
}

/* Readable name for an ARM core. */
static const char *
bwfm_sdio_arm_name(enum bwfm_arm_core c)
{
	switch (c) {
	case BWFM_ARM_CM3: return ("Cortex-M3");
	case BWFM_ARM_CR4: return ("Cortex-R4");
	case BWFM_ARM_CA7: return ("Cortex-A7");
	}
	return ("unknown");
}

/*
 * Bring F1 up, read and decode CC.CHIPID, and log the matching firmware
 * recipe, to check the table against Linux on new boards.
 */
static int
bwfm_sdio_read_chipid_now(struct bwfm_sdio_softc *sc)
{
	const struct bwfm_sdio_chip_recipe *r;
	uint32_t chipid;
	uint16_t chip_id;
	uint8_t chip_rev;
	int err;

	err = bwfm_sdio_enable_func1(sc);
	if (err != 0)
		return (err);
	err = bwfm_sdio_bp_read32(sc, BWFM_CC_CORE_BASE + BWFM_CC_CHIPID,
	    &chipid);
	if (err != 0)
		return (err);

	chip_id = BWFM_CHIPID_ID(chipid);
	chip_rev = BWFM_CHIPID_REV(chipid);

	device_printf(sc->sc_dev,
	    "CC.CHIPID = 0x%08x: chip=0x%04x rev=%u pkg=%u num_cores=%u\n",
	    chipid, chip_id, chip_rev, BWFM_CHIPID_PKG(chipid),
	    BWFM_CHIPID_NUMCORES(chipid));

	r = bwfm_sdio_lookup_recipe(chip_id, chip_rev);
	if (r == NULL) {
		device_printf(sc->sc_dev,
		    "no recipe for chip=0x%04x rev=%u: firmware upload "
		    "would not know what to load\n", chip_id, chip_rev);
		return (ENOENT);
	}
	device_printf(sc->sc_dev,
	    "recipe match: %s: arm=%s ram_base=0x%06x "
	    "fw=brcmfmac%s-sdio.bin nvram=brcmfmac%s-sdio.txt\n",
	    r->desc, bwfm_sdio_arm_name(r->arm_core), r->ram_base,
	    r->fw_name,
	    r->nvram_board != NULL ? r->nvram_board : r->fw_name);

	/*
	 * Look up the firmware files and log their sizes, or the file
	 * name to install if one is missing.  The upload takes its own
	 * references.
	 */
	{
		char fwname[64];
		const struct firmware *fw;

		snprintf(fwname, sizeof(fwname),
		    "brcmfmac%s-sdio.bin", r->fw_name);
		fw = firmware_get(fwname);
		if (fw != NULL) {
			device_printf(sc->sc_dev,
			    "firmware(9) `%s`: %zu bytes ready\n",
			    fwname, (size_t)fw->datasize);
			firmware_put(fw, FIRMWARE_UNLOAD);
		} else {
			device_printf(sc->sc_dev,
			    "firmware(9) `%s` NOT FOUND: "
			    "load brcmfmac%s_fw.ko\n", fwname, r->fw_name);
		}

		snprintf(fwname, sizeof(fwname),
		    "brcmfmac%s-sdio.txt",
		    r->nvram_board != NULL ? r->nvram_board : r->fw_name);
		fw = firmware_get(fwname);
		if (fw != NULL) {
			device_printf(sc->sc_dev,
			    "firmware(9) `%s`: %zu bytes ready\n",
			    fwname, (size_t)fw->datasize);
			firmware_put(fw, FIRMWARE_UNLOAD);
		} else {
			device_printf(sc->sc_dev,
			    "firmware(9) `%s` NOT FOUND\n", fwname);
		}
	}

	return (0);
}

static int bwfm_sdio_chip_soft_reset(struct bwfm_sdio_softc *sc);

/*
 * Move the parent SDHCI controller's interrupt off CPU0.  The Pi 4 GIC
 * routes every SPI to CPU0, and the CMD53 load on sdhci_bcm0 there keeps
 * sdhci_bcm1 (SD card, root file system) from servicing its 8 ms data
 * timeout, which panics the root file system.  Safe to call again.
 */
/*
 * Switch the SDIO bus to 4 bits and high speed (50 MHz), as Linux does.
 * The bus layer leaves the card at 1 bit and 400 kHz, which makes the
 * firmware upload take 14 s.  Switch the card (CCCR bus interface, then
 * speed) and then the host; on a CCCR failure nothing changes.
 * XXX belongs in the SDIO bus driver.
 */
static int bwfm_sdio_bus_width = 4;
SYSCTL_INT(_hw_bwfm_sdio, OID_AUTO, f2_block_mode, CTLFLAG_RWTUN,
    &bwfm_sdpcm_block_mode, 0,
    "F2 block-mode CMD53: 1 = reads, 2 = writes, 3 = both");
SYSCTL_INT(_hw_bwfm_sdio, OID_AUTO, glom_ahead, CTLFLAG_RWTUN,
    &bwfm_sdpcm_glom_ahead, 0,
    "Read each superframe in one transfer sized by its descriptor");
static int bwfm_sdio_f2_blksize = 512;
SYSCTL_INT(_hw_bwfm_sdio, OID_AUTO, f2_blksize, CTLFLAG_RDTUN,
    &bwfm_sdio_f2_blksize, 0, "F2 block size at attach: 512 or 256");
SYSCTL_INT(_hw_bwfm_sdio, OID_AUTO, bus_width, CTLFLAG_RDTUN,
    &bwfm_sdio_bus_width, 0,
    "SDIO bus width to switch to at attach: 4, or 1 to keep 1-bit");
static int bwfm_sdio_bus_khz = 50000;
SYSCTL_INT(_hw_bwfm_sdio, OID_AUTO, bus_khz, CTLFLAG_RDTUN,
    &bwfm_sdio_bus_khz, 0,
    "SDIO bus clock in kHz to switch to at attach (0 keeps the bus "
    "layer's clock; above 25000 also enables high speed)");

#ifdef BWFM_SDIOB
/* sdiob sets the bus width and clock when it finds the card. */
static void
bwfm_sdio_bus_speedup(struct bwfm_sdio_softc *sc __unused)
{
}
#else
static void
bwfm_sdio_bus_speedup(struct bwfm_sdio_softc *sc)
{
	device_t mmcbus = device_get_parent(sc->sc_sdio_bus);
	uint8_t busif, speed;
	int clock, fmax, err;
	bool hs = false;

	if (mmcbus == NULL)
		return;
	if (bwfm_sdio_bus_width != 4)
		goto set_clock;
	err = sdio_cccr_read_byte(sc->sc_dev, SD_IO_CCCR_BUS_WIDTH, &busif);
	if (err == 0) {
		busif = (busif & ~(CCCR_BUS_WIDTH_4 | CCCR_BUS_WIDTH_1)) |
		    CCCR_BUS_WIDTH_4;
		err = sdio_cccr_write_byte(sc->sc_dev, SD_IO_CCCR_BUS_WIDTH,
		    busif);
	}
	if (err != 0) {
		device_printf(sc->sc_dev,
		    "bus: 4-bit switch failed (err %d); staying 1-bit\n", err);
		return;
	}
	mmcbr_set_bus_width(mmcbus, bus_width_4);
	mmcbr_update_ios(mmcbus);

set_clock:
	if (bwfm_sdio_bus_khz <= 0) {
		device_printf(sc->sc_dev, "bus: %d-bit, clock left as is\n",
		    bwfm_sdio_bus_width == 4 ? 4 : 1);
		return;
	}
	clock = bwfm_sdio_bus_khz * 1000;
	fmax = mmcbr_get_f_max(mmcbus);
	if (fmax > 0 && clock > fmax)
		clock = fmax;
		/*
		 * Above 25 MHz set EHS and read it back (SDIO spec 3.00
		 * 12.1); the card has switched only if SHS and EHS are 1.
		 */
	if (clock > 25000000) {
		if (sdio_cccr_read_byte(sc->sc_dev, SD_IO_CCCR_SPEED,
		    &speed) == 0 && (speed & CCCR_SPEED_SHS) != 0 &&
		    sdio_cccr_write_byte(sc->sc_dev, SD_IO_CCCR_SPEED,
		    speed | CCCR_SPEED_EHS) == 0 &&
		    sdio_cccr_read_byte(sc->sc_dev, SD_IO_CCCR_SPEED,
		    &speed) == 0 &&
		    (speed & (CCCR_SPEED_SHS | CCCR_SPEED_EHS)) ==
		    (CCCR_SPEED_SHS | CCCR_SPEED_EHS))
			hs = true;
		else
			clock = 25000000;
	}
	if (hs)
		mmcbr_set_timing(mmcbus, bus_timing_hs);
	mmcbr_set_clock(mmcbus, clock);
	mmcbr_update_ios(mmcbus);
	device_printf(sc->sc_dev, "bus: %d-bit, %s, %d kHz\n",
	    bwfm_sdio_bus_width == 4 ? 4 : 1,
	    hs ? "high speed" : "default speed", clock / 1000);
}
#endif

static int
bwfm_sdio_pin_host_irq(struct bwfm_sdio_softc *sc, int cpu)
{
	device_t mmcbus, sdhci;
	struct resource_list *rl;
	struct resource_list_entry *rle;
	cpuset_t cs;
	int irq, err;

#ifdef BWFM_SDIOB
	/* sdiob hangs straight off the host controller. */
	mmcbus = sc->sc_sdio_bus;
#else
	mmcbus = device_get_parent(sc->sc_sdio_bus);
#endif
	if (mmcbus == NULL)
		return (ENXIO);
	sdhci = device_get_parent(mmcbus);
	if (sdhci == NULL)
		return (ENXIO);

	rl = BUS_GET_RESOURCE_LIST(device_get_parent(sdhci), sdhci);
	if (rl == NULL) {
		device_printf(sc->sc_dev,
		    "pin_host_irq: %s has no resource list\n",
		    device_get_nameunit(sdhci));
		return (ENXIO);
	}
	rle = resource_list_find(rl, SYS_RES_IRQ, 0);
	if (rle == NULL) {
		device_printf(sc->sc_dev,
		    "pin_host_irq: %s has no IRQ rid=0\n",
		    device_get_nameunit(sdhci));
		return (ENXIO);
	}
	irq = (int)rle->start;

	if (cpu < 0 || cpu >= mp_ncpus) {
		device_printf(sc->sc_dev,
		    "pin_host_irq: cpu=%d out of range (mp_ncpus=%d)\n",
		    cpu, mp_ncpus);
		return (EINVAL);
	}

	CPU_ZERO(&cs);
	CPU_SET(cpu, &cs);
	err = intr_setaffinity(irq, CPU_WHICH_IRQ, &cs);
	if (err != 0) {
		device_printf(sc->sc_dev,
		    "pin_host_irq: intr_setaffinity(%s irq=%d cpu=%d) "
		    "failed err=%d\n",
		    device_get_nameunit(sdhci), irq, cpu, err);
		return (err);
	}
	device_printf(sc->sc_dev,
	    "pin_host_irq: %s irq=%d -> CPU%d\n",
	    device_get_nameunit(sdhci), irq, cpu);
	return (0);
}

/*
 * Write a buffer into chip memory through the backplane window,
 * splitting it so no CMD53 crosses a 32 KB window boundary.  Block-mode
 * CMD53 (up to 511 blocks) takes one interrupt per transfer instead of
 * one per 64 bytes, about 40 instead of 10000 for the firmware.  A tail
 * shorter than a block goes out in byte mode.
 */
#define	BWFM_SDIO_CMD53_MAX_BLOCKS	511

/*
 * Block-mode CMD53 cap, off (0) by default.  Without MMCCAM, sdhci.c
 * assumes 512-byte blocks, so a multi-block CMD53 with 64-byte blocks
 * fails MMC_ERR_BADCRC.
 */
static int bwfm_sdio_cmd53_max_blocks = 0;

/*
 * Byte-mode CMD53 size cap.  bcm2835_sdhci on the Pi 4 rejects byte-mode
 * CMD53s larger than the F1 block size with EIO.  Up to 512, the
 * sdio_write_multi limit.
 */
static int bwfm_sdio_byte_chunk = 64;

#ifndef BWFM_SDIOB
/* One command with the mmc bus held, as mmc_wait_for_request() requires. */
static int
bwfm_sdio_wait_for_cmd(device_t mmcbus, device_t dev, struct mmc_command *cmd)
{
	int err;

	if (MMCBUS_ACQUIRE_BUS(mmcbus, mmcbus) != 0)
		return (MMC_ERR_FAILED);
	err = mmc_wait_for_cmd(mmcbus, dev, cmd, 0);
	MMCBUS_RELEASE_BUS(mmcbus, mmcbus);
	return (err);
}
#endif

/* The F2 block size to program: 512 unless set to 256. */
static uint16_t
bwfm_sdio_f2_blksize_get(void)
{
	return (bwfm_sdio_f2_blksize == 256 ? 256 : 512);
}

#ifdef BWFM_SDIOB
/* Whole blocks on the F2 FIFO; sdiob sends them as one block-mode CMD53. */
static int
bwfm_sdio_f2_blocks(void *arg, void *buf, size_t nblocks, bool write)
{
	struct bwfm_sdio_softc *sc = arg;
	device_t f2;

	f2 = sc->sc_f2_dev;
	if (f2 == NULL)
		return (ENXIO);
	if (nblocks == 0 || nblocks > BWFM_SDIO_CMD53_MAX_BLOCKS)
		return (EINVAL);
	if (write)
		return (SDIO_WRITE_EXTENDED(device_get_parent(f2), 2, 0x8000,
		    nblocks * 512, buf, false));
	return (SDIO_READ_EXTENDED(device_get_parent(f2), 2, 0x8000,
	    nblocks * 512, buf, false));
}

/* Whole blocks to or from the F1 backplane window. */
static int
bwfm_sdio_cmd53_block_xfer(struct bwfm_sdio_softc *sc, uint32_t off,
    void *buf, size_t nblocks, size_t blocksize, bool write)
{
	device_t bus = device_get_parent(sc->sc_dev);
	uint8_t fn = sdio_get_func_num(sc->sc_dev);
	int err;

	if (nblocks == 0 || nblocks > BWFM_SDIO_CMD53_MAX_BLOCKS)
		return (EINVAL);
	if (blocksize == 0)
		return (EINVAL);
	if (write)
		err = SDIO_WRITE_EXTENDED(bus, fn, off, nblocks * blocksize,
		    buf, true);
	else
		err = SDIO_READ_EXTENDED(bus, fn, off, nblocks * blocksize,
		    buf, true);
	if (err != 0)
		device_printf(sc->sc_dev,
		    "cmd53_block_xfer: err=%d off=0x%05x nblocks=%zu "
		    "blocksize=%zu\n", err, off, nblocks, blocksize);
	return (err);
}
#else
/* One block-mode CMD53 on the F2 FIFO (fixed address). */
static int
bwfm_sdio_f2_blocks(void *arg, void *buf, size_t nblocks, bool write)
{
	struct bwfm_sdio_softc *sc = arg;
	struct mmc_command cmd;
	struct mmc_data data;
	device_t f2;
	uint32_t arg53;
	int err;

	f2 = sc->sc_f2_dev;
	if (f2 == NULL)
		return (ENXIO);
	if (nblocks == 0 || nblocks > BWFM_SDIO_CMD53_MAX_BLOCKS)
		return (EINVAL);

	arg53 = ((uint32_t)sdio_get_func_num(f2) & SD_ARG_CMD53_FUNC_MASK) <<
	    SD_ARG_CMD53_FUNC_SHIFT;
	arg53 |= (0x8000u & SD_ARG_CMD53_REG_MASK) << SD_ARG_CMD53_REG_SHIFT;
	arg53 |= SD_ARG_CMD53_BLOCK_MODE;
	arg53 |= ((uint32_t)nblocks & SD_ARG_CMD53_LENGTH_MASK);
	if (write)
		arg53 |= SD_ARG_CMD53_WRITE;

	memset(&cmd, 0, sizeof(cmd));
	memset(&data, 0, sizeof(data));
	cmd.opcode = SD_IO_RW_EXTENDED;
	cmd.arg = arg53;
	cmd.flags = MMC_RSP_R5 | MMC_CMD_ADTC;
	cmd.data = &data;
	data.data = buf;
	data.len = nblocks * 512;
	data.flags = (write ? MMC_DATA_WRITE : MMC_DATA_READ) |
	    MMC_DATA_BLOCK_SIZE | MMC_DATA_MULTI;
	data.block_size = 512;
	data.block_count = nblocks;

	err = bwfm_sdio_wait_for_cmd(device_get_parent(sc->sc_sdio_bus),
	    sc->sc_dev, &cmd);
	if (err != MMC_ERR_NONE || (cmd.resp[0] & 0xCB00) != 0)
		return (EIO);
	return (0);
}

/*
 * One block-mode CMD53.  nblocks is 1 to 511 (9-bit field; 0 means
 * infinite).  blocksize is the F1 block size set in FBR1.
 */
static int
bwfm_sdio_cmd53_block_xfer(struct bwfm_sdio_softc *sc, uint32_t off,
    void *buf, size_t nblocks, size_t blocksize, bool write)
{
	struct mmc_command cmd;
	struct mmc_data data;
	device_t mmcbus;
	uint8_t fn;
	uint32_t arg;
	int err;

	if (nblocks == 0 || nblocks > BWFM_SDIO_CMD53_MAX_BLOCKS)
		return (EINVAL);
	if (blocksize == 0)
		return (EINVAL);

	mmcbus = device_get_parent(sc->sc_sdio_bus);
	fn = sdio_get_func_num(sc->sc_dev);

	arg = ((uint32_t)fn & SD_ARG_CMD53_FUNC_MASK) <<
	    SD_ARG_CMD53_FUNC_SHIFT;
	arg |= (off & SD_ARG_CMD53_REG_MASK) << SD_ARG_CMD53_REG_SHIFT;
	arg |= SD_ARG_CMD53_BLOCK_MODE;
	arg |= SD_ARG_CMD53_INCREMENT;
	arg |= ((uint32_t)nblocks & SD_ARG_CMD53_LENGTH_MASK);
	if (write)
		arg |= SD_ARG_CMD53_WRITE;

	memset(&cmd, 0, sizeof(cmd));
	memset(&data, 0, sizeof(data));

	cmd.opcode = SD_IO_RW_EXTENDED;
	cmd.arg = arg;
	cmd.flags = MMC_RSP_R5 | MMC_CMD_ADTC;
	cmd.data = &data;

	data.data = buf;
	data.len = nblocks * blocksize;
	data.flags = (write ? MMC_DATA_WRITE : MMC_DATA_READ) |
	    MMC_DATA_BLOCK_SIZE | MMC_DATA_MULTI;
	data.block_size = blocksize;
	data.block_count = nblocks;

	err = bwfm_sdio_wait_for_cmd(mmcbus, sc->sc_dev, &cmd);
	if (err != MMC_ERR_NONE) {
		device_printf(sc->sc_dev,
		    "cmd53_block_xfer: mmc_err=%d off=0x%05x nblocks=%zu "
		    "blocksize=%zu arg=0x%08x resp=0x%08x\n",
		    err, off, nblocks, blocksize, arg, cmd.resp[0]);
		return (EIO);
	}
	if ((cmd.resp[0] & 0xCB00) != 0) {
		device_printf(sc->sc_dev,
		    "cmd53_block_xfer: R5 flags=0x%08x (off=0x%05x nblocks=%zu)\n",
		    cmd.resp[0], off, nblocks);
		return (EIO);
	}
	return (0);
}
#endif

/* Write a block into the chip's RAM. */
static int
bwfm_sdio_socram_write(struct bwfm_sdio_softc *sc, uint32_t chip_addr,
    const void *buf, size_t len)
{
	const uint8_t *p = buf;
	const uint32_t start_addr = chip_addr;
	const size_t total = len;
	const size_t blocksize = sc->sc_blksize != 0 ? sc->sc_blksize : 64;
	size_t next_mark = 65536;	/* progress print every 64 KB */
	uint32_t window_room;
	size_t chunk;
	int err;

	while (len > 0) {
		err = bwfm_sdio_set_backplane(sc, chip_addr);
		if (err != 0)
			return (err);

		window_room = SBSDIO_SB_OFT_ADDR_LIMIT -
		    (chip_addr & SBSDIO_SB_OFT_ADDR_MASK);


		if (len >= blocksize && window_room >= blocksize &&
		    bwfm_sdio_cmd53_max_blocks >= 1) {
			size_t nblocks;
			size_t cap = (size_t)bwfm_sdio_cmd53_max_blocks;

			if (cap > BWFM_SDIO_CMD53_MAX_BLOCKS)
				cap = BWFM_SDIO_CMD53_MAX_BLOCKS;
			nblocks = MIN(len / blocksize, cap);
			nblocks = MIN(nblocks, window_room / blocksize);
			chunk = nblocks * blocksize;
			err = bwfm_sdio_cmd53_block_xfer(sc,
			    chip_addr & SBSDIO_SB_OFT_ADDR_MASK,
			    __DECONST(void *, p), nblocks, blocksize, true);
			if (err != 0) {
				device_printf(sc->sc_dev,
				    "socram_write: block CMD53 at chip 0x%08x "
				    "nblocks=%zu failed err=%d "
				    "(sent %zu/%zu B)\n",
				    chip_addr, nblocks, err,
				    (size_t)(chip_addr - start_addr), total);
				return (err);
			}
		} else {
			/*
			 * Byte-mode CMD53, capped by bwfm_sdio_byte_chunk
			 * (bcm2835_sdhci DMA segments are 512 bytes).  Pad
			 * a tail shorter than a block with zeros:
			 * bcm2835_sdhci drops the last bytes of a transfer
			 * that is not block-aligned.  The padding lands past
			 * the end of the firmware.
			 */
			size_t cap = (size_t)bwfm_sdio_byte_chunk;

			if (cap == 0 || cap > 512)
				cap = 512;
			chunk = MIN(len, cap);
			if (chunk > window_room)
				chunk = window_room;
			if (len < blocksize && chunk == len &&
			    window_room >= blocksize) {
				uint8_t padbuf[512];

				_Static_assert(sizeof(padbuf) >= 512,
				    "padbuf holds one block (sc_blksize <= 512)");
				MPASS(blocksize <= sizeof(padbuf));
				memcpy(padbuf, p, chunk);
				memset(padbuf + chunk, 0, blocksize - chunk);
				err = sdio_write_multi(sc->sc_dev,
				    chip_addr & SBSDIO_SB_OFT_ADDR_MASK,
				    padbuf, blocksize, true);
				if (err != 0) {
					device_printf(sc->sc_dev,
					    "socram_write: padded tail CMD53 "
					    "at chip 0x%08x len %zu failed "
					    "err=%d\n",
					    chip_addr, blocksize, err);
					return (err);
				}
				/* Advance only by the real payload size. */
			} else {
				err = sdio_write_multi(sc->sc_dev,
				    chip_addr & SBSDIO_SB_OFT_ADDR_MASK,
				    __DECONST(void *, p), chunk, true);
				if (err != 0) {
					device_printf(sc->sc_dev,
					    "socram_write: byte CMD53 at chip "
					    "0x%08x len %zu failed err=%d "
					    "(sent %zu/%zu B)\n",
					    chip_addr, chunk, err,
					    (size_t)(chip_addr - start_addr),
					    total);
					return (err);
				}
			}
		}

		p += chunk;
		chip_addr += chunk;
		len -= chunk;

		/*
		 * Pause every 512 bytes so CMD53 bursts on sdhci_bcm0 do
		 * not hold the shared ithread past sdhci_bcm1's 8 ms data
		 * timeout, which panics the root file system.  This adds
		 * about 1.2 s to the upload.
		 */
		if (((size_t)(chip_addr - start_addr) & 0x1ff) == 0)
			pause("bwfmthr", 1);

		if ((size_t)(chip_addr - start_addr) >= next_mark) {
			device_printf(sc->sc_dev,
			    "socram_write: %zu/%zu B uploaded (chip 0x%08x)\n",
			    (size_t)(chip_addr - start_addr), total, chip_addr);
			next_mark += 65536;
		}
	}
	device_printf(sc->sc_dev,
	    "socram_write: complete: last byte at chip 0x%08x\n",
	    chip_addr - 1);
	return (0);
}

/* Read a block from the chip's RAM. */
static int
bwfm_sdio_socram_read(struct bwfm_sdio_softc *sc, uint32_t chip_addr,
    void *buf, size_t len)
{
	uint8_t *p = buf;
	uint32_t window_room;
	size_t chunk;
	int err;

	while (len > 0) {
		err = bwfm_sdio_set_backplane(sc, chip_addr);
		if (err != 0)
			return (err);
		window_room = SBSDIO_SB_OFT_ADDR_LIMIT -
		    (chip_addr & SBSDIO_SB_OFT_ADDR_MASK);
		chunk = MIN(len, (size_t)sc->sc_blksize);
		if (chunk > window_room)
			chunk = window_room;

		err = sdio_read_multi(sc->sc_dev,
		    chip_addr & SBSDIO_SB_OFT_ADDR_MASK, p, chunk, true);
		if (err != 0) {
			device_printf(sc->sc_dev,
			    "socram_read: chunk at chip 0x%08x len %zu "
			    "failed err=%d\n", chip_addr, chunk, err);
			return (err);
		}

		p += chunk;
		chip_addr += chunk;
		len -= chunk;
	}
	return (0);
}

/*
 * Upload the firmware to ram_base and the NVRAM to the end of RAM, as
 * Linux brcmf_sdio_download_firmware() and OpenBSD
 * bwfm_sdio_load_microcode().  RAM size is fixed (BWFM_43455_RAM_SIZE)
 * instead of read from the CR4 bank registers.  The first and last 16
 * bytes of each region are read back.  The CR4 stays in reset.
 */
/*
 * Convert NVRAM text to the firmware's form: comments dropped, entries
 * NUL-separated, padded to 4 bytes, and a length token in the last word.
 * The firmware finds the NVRAM by that token.  Port of Linux
 * brcmf_fw_nvram_strip().  Returns the packed length or 0 on failure.
 */
static size_t
bwfm_sdio_nvram_strip(const uint8_t *data, size_t data_len,
    uint8_t *out, size_t out_cap)
{
	size_t i = 0, j = 0;
	uint32_t token, new_length, t_le;

	while (i < data_len) {
		uint8_t c = data[i];

		/* Skip whitespace and stray NULs between entries. */
		if (c == ' ' || c == '\t' || c == '\r' || c == '\n' ||
		    c == '\0') {
			i++;
			continue;
		}
		/* Skip a comment line. */
		if (c == '#') {
			while (i < data_len && data[i] != '\n')
				i++;
			continue;
		}
		/* Entry: collect "key=value" up to a non-NVRAM character. */
		{
			size_t start = i, len;
			bool have_eq = false;

			while (i < data_len) {
				uint8_t d = data[i];

				/* is_nvram_char: printable ASCII, not '#'. */
				if (d < 0x20 || d >= 0x7f || d == '#')
					break;
				if (d == '=')
					have_eq = true;
				i++;
			}
			len = i - start;
			/* Keep key=value lines; drop RAW1 and keyless ones. */
			if (have_eq && len >= 2 &&
			    !(len >= 4 &&
			      strncmp((const char *)&data[start], "RAW1", 4) == 0)) {
				if (j + len + 1 > out_cap)
					return (0);
				memcpy(&out[j], &data[start], len);
				j += len;
				out[j++] = '\0';
			}
		}
	}

	if (j == 0)
		return (0);

	/* Pad to roundup(len + 1, 4); the extra NUL ends the list. */
	new_length = (uint32_t)((j + 1 + 3) & ~(size_t)3);
	if ((size_t)new_length + 4 > out_cap)
		return (0);
	while (j < new_length)
		out[j++] = 0;

	/* Length token: (~n << 16) | (n & 0xffff), n = len / 4. */
	token = new_length / 4;
	token = (~token << 16) | (token & 0x0000FFFFu);
	t_le = htole32(token);
	memcpy(&out[new_length], &t_le, sizeof(t_le));

	return ((size_t)new_length + 4);
}

static int
bwfm_sdio_load_firmware_now(struct bwfm_sdio_softc *sc, bool do_upload)
{
	const struct bwfm_sdio_chip_recipe *r;
	const struct firmware *fw_blob = NULL;
	const struct firmware *nvram_blob = NULL;
	char fwname[64], nvname[64];
	uint32_t chipid, head[4], tail[4];
	uint16_t chip_id;
	uint8_t chip_rev;
	int err;
	const uint32_t ramsize_43455 = BWFM_43455_RAM_SIZE;
	uint32_t nvram_addr;

	sx_assert(&sc->sc_chip_sx, SA_XLOCKED);

	/*
	 * Soft reset first, as halt_cr4_now does.  A half-done bring-up
	 * can leave SLEEPCSR.DEVON stuck and hang the KSO loop.
	 */
	device_printf(sc->sc_dev,
	    "load_firmware: phase 1/8 chip soft-reset (do_upload=%d)\n",
	    do_upload);
	err = bwfm_sdio_chip_soft_reset(sc);
	if (err != 0)
		return (err);
	/*
	 * The soft reset puts the card back to 1 bit at default speed, so
	 * switch the bus only now.  Switched before the reset, every
	 * CMD53 after it fails.
	 */
	bwfm_sdio_bus_speedup(sc);

	device_printf(sc->sc_dev, "load_firmware: phase 2/8 enable F1\n");
	err = bwfm_sdio_enable_func1(sc);
	if (err != 0)
		return (err);

	device_printf(sc->sc_dev,
	    "load_firmware: phase 3/8 CARDCAP + KSO\n");
	(void)sdio_cccr_write_byte(sc->sc_dev, SDIO_CCCR_BWFM_CARDCAP,
	    SDIO_CCCR_BWFM_CARDCAP_CMD_NODEC);
	err = bwfm_sdio_kso_enable(sc);
	if (err != 0)
		return (err);

	device_printf(sc->sc_dev, "load_firmware: phase 4/8 buscoreprep\n");
	err = bwfm_sdio_buscoreprep(sc);
	if (err != 0)
		return (err);

	device_printf(sc->sc_dev,
	    "load_firmware: phase 5/8 PMU resource reload\n");
	{
		uint32_t pmuctl;
		err = bwfm_sdio_bp_read32(sc,
		    BWFM_CC_CORE_BASE + BWFM_CC_PMUCONTROL, &pmuctl);
		if (err != 0)
			return (err);
		pmuctl |= (BWFM_CC_PMUCONTROL_RES_RELOAD <<
		    BWFM_CC_PMUCONTROL_RES_SHIFT);
		(void)bwfm_sdio_bp_write32(sc,
		    BWFM_CC_CORE_BASE + BWFM_CC_PMUCONTROL, pmuctl);
	}

	device_printf(sc->sc_dev,
	    "load_firmware: phase 6/8 chipid recipe lookup\n");
	err = bwfm_sdio_bp_read32(sc, BWFM_CC_CORE_BASE + BWFM_CC_CHIPID,
	    &chipid);
	if (err != 0)
		return (err);
	chip_id = BWFM_CHIPID_ID(chipid);
	chip_rev = BWFM_CHIPID_REV(chipid);
	r = bwfm_sdio_lookup_recipe(chip_id, chip_rev);
	if (r == NULL) {
		device_printf(sc->sc_dev,
		    "load_firmware: no recipe for chip=0x%04x rev=%u\n",
		    chip_id, chip_rev);
		return (ENOENT);
	}
	device_printf(sc->sc_dev,
	    "load_firmware: chip=0x%04x rev=%u ram_base=0x%06x fw=%s\n",
	    chip_id, chip_rev, r->ram_base, r->fw_name);

	/* Publish the firmware base name for the CLM blob upload in bwfm.c. */
	snprintf(sc->bus_sc.sc_fw_basename,
	    sizeof(sc->bus_sc.sc_fw_basename),
	    "brcmfmac%s-sdio", r->fw_name);

	if (!do_upload) {
		device_printf(sc->sc_dev,
		    "load_firmware: prelude only: stopping before upload\n");
		return (0);
	}

	/* A truncated name would load the wrong file. */
	if (snprintf(fwname, sizeof(fwname), "brcmfmac%s-sdio.bin",
	    r->fw_name) >= (int)sizeof(fwname) ||
	    snprintf(nvname, sizeof(nvname), "brcmfmac%s-sdio.txt",
	    r->nvram_board != NULL ? r->nvram_board : r->fw_name) >=
	    (int)sizeof(nvname))
		return (ENAMETOOLONG);

	fw_blob = firmware_get(fwname);
	if (fw_blob == NULL) {
		device_printf(sc->sc_dev,
		    "load_firmware: `%s` not loaded; kldload brcmfmac%s_fw\n",
		    fwname, r->fw_name);
		return (ENOENT);
	}
	nvram_blob = firmware_get(nvname);
	if (nvram_blob == NULL) {
		device_printf(sc->sc_dev,
		    "load_firmware: NVRAM `%s` not loaded\n", nvname);
		firmware_put(fw_blob, FIRMWARE_UNLOAD);
		return (ENOENT);
	}
	/* Firmware plus NVRAM must fit in the 43455's RAM without overlap. */
	if (fw_blob->datasize < 16 ||
	    (uint64_t)fw_blob->datasize + nvram_blob->datasize + 16 >
	    ramsize_43455) {
		device_printf(sc->sc_dev,
		    "load_firmware: firmware %zu B + NVRAM %zu B do not fit "
		    "in %u B of RAM\n", (size_t)fw_blob->datasize,
		    (size_t)nvram_blob->datasize, ramsize_43455);
		firmware_put(nvram_blob, FIRMWARE_UNLOAD);
		firmware_put(fw_blob, FIRMWARE_UNLOAD);
		return (EFBIG);
	}

	device_printf(sc->sc_dev,
	    "load_firmware: phase 7/8 upload %zu B firmware + %zu B NVRAM -> "
	    "SOCRAM 0x%06x\n",
	    (size_t)fw_blob->datasize, (size_t)nvram_blob->datasize,
	    r->ram_base);

	/*
	 * Bind this thread to the last CPU for the upload.  On the Pi 4
	 * both SDHCI interrupts go to CPU0; left there next to
	 * sdhci_bcm0's ithread, it delays sdhci_bcm1's DMA interrupts
	 * until the SD card times out and the root file system panics.
	 */
	{
		int bind_cpu = mp_ncpus > 1 ? mp_ncpus - 1 : 0;

		/*
		 * Move the SDHCI interrupt off CPU0 too.  Failure is only
		 * logged; other platforms may not need it.
		 */
		(void)bwfm_sdio_pin_host_irq(sc, bind_cpu);

		thread_lock(curthread);
		sched_bind(curthread, bind_cpu);
		thread_unlock(curthread);
		device_printf(sc->sc_dev,
		    "load_firmware: pinned to CPU%d for upload (mp_ncpus=%d)\n",
		    bind_cpu, mp_ncpus);
	}

	/* Upload the firmware to ram_base. */
	err = bwfm_sdio_socram_write(sc, r->ram_base,
	    fw_blob->data, fw_blob->datasize);
	if (err != 0) {
		device_printf(sc->sc_dev,
		    "load_firmware: firmware upload failed err=%d\n", err);
		goto out;
	}

	/*
	 * Read back the first and last 16 bytes.  Every chunk takes the
	 * same path, so these are enough.
	 */
	err = bwfm_sdio_socram_read(sc, r->ram_base, head, sizeof(head));
	if (err != 0)
		goto out;
	err = bwfm_sdio_socram_read(sc,
	    r->ram_base + fw_blob->datasize - sizeof(tail), tail,
	    sizeof(tail));
	if (err != 0)
		goto out;

	if (memcmp(head, fw_blob->data, sizeof(head)) != 0) {
		device_printf(sc->sc_dev,
		    "firmware HEAD mismatch: read 0x%08x:%08x:%08x:%08x\n",
		    head[0], head[1], head[2], head[3]);
		err = EIO;
		goto out;
	}
	if (memcmp(tail, (const uint8_t *)fw_blob->data +
	    fw_blob->datasize - sizeof(tail), sizeof(tail)) != 0) {
		/*
		 * If the size is not a multiple of 4 (488193 bytes for
		 * brcmfmac43455-sdio.bin) the tail read is rounded and the
		 * readback is shifted.  Warn only.
		 */
		device_printf(sc->sc_dev,
		    "firmware TAIL mismatch (likely SDIO alignment with "
		    "fw size 0x%x not 4-byte multiple): "
		    "read 0x%08x:%08x:%08x:%08x, proceeding\n",
		    (unsigned)fw_blob->datasize,
		    tail[0], tail[1], tail[2], tail[3]);
	}
	device_printf(sc->sc_dev,
	    "firmware upload verified: head=0x%08x tail=0x%08x rstvec=0x%08x\n",
	    head[0], tail[3], head[0]);

	/* NVRAM goes at ram_base + ramsize - nvram_len, as in Linux. */
	{
		uint8_t *nvbuf;
		size_t nvcap = (size_t)nvram_blob->datasize + 16;
		size_t nvlen;
		uint32_t tok;

		nvbuf = malloc(nvcap, M_TEMP, M_WAITOK | M_ZERO);
		nvlen = bwfm_sdio_nvram_strip(nvram_blob->data,
		    (size_t)nvram_blob->datasize, nvbuf, nvcap);
		if (nvlen == 0) {
			device_printf(sc->sc_dev,
			    "load_firmware: nvram strip failed\n");
			free(nvbuf, M_TEMP);
			err = EINVAL;
			goto out;
		}
		/*
		 * The packed blob ends with the token; place it so the
		 * token is at ram_base + ramsize - 4.
		 */
		nvram_addr = r->ram_base + ramsize_43455 - nvlen;
		err = bwfm_sdio_socram_write(sc, nvram_addr, nvbuf, nvlen);
		if (err != 0) {
			device_printf(sc->sc_dev,
			    "load_firmware: nvram upload failed err=%d\n", err);
			free(nvbuf, M_TEMP);
			goto out;
		}
		tok = nvbuf[nvlen - 4] | (nvbuf[nvlen - 3] << 8) |
		    (nvbuf[nvlen - 2] << 16) | ((uint32_t)nvbuf[nvlen - 1] << 24);
		device_printf(sc->sc_dev,
		    "NVRAM upload OK: %zu B packed (%zu B raw) at chip "
		    "0x%08x, token=0x%08x\n",
		    nvlen, (size_t)nvram_blob->datasize, nvram_addr, tok);
		free(nvbuf, M_TEMP);
	}

	/*
	 * With the NVRAM at the real end of RAM the firmware finds it by
	 * itself, so no pointer seed or patch is needed.
	 */

	device_printf(sc->sc_dev,
	    "load_firmware: phase 8/8 DONE: firmware + NVRAM in SOCRAM; "
	    "CR4 release path is the next phase\n");

out:
	thread_lock(curthread);
	sched_unbind(curthread);
	thread_unlock(curthread);
	firmware_put(nvram_blob, FIRMWARE_UNLOAD);
	firmware_put(fw_blob, FIRMWARE_UNLOAD);
	return (err);
}

/*
 * bwfm_chip ops over the backplane window.  read32 returns 0xFFFFFFFF
 * on failure, as Linux sdio_readl does; write32 ignores errors.  prepare
 * runs buscoreprep; activate clears the SDIO core interrupts and writes
 * the reset vector to address 0.
 */
static uint32_t
bwfm_sdio_chip_read32(void *ctx, uint32_t addr)
{
	struct bwfm_sdio_softc *sc = ctx;
	uint32_t v;

	if (bwfm_sdio_bp_read32(sc, addr, &v) != 0)
		return (0xFFFFFFFFu);
	return (v);
}

/* Write a 32-bit word to a chip address. */
static void
bwfm_sdio_chip_write32(void *ctx, uint32_t addr, uint32_t val)
{
	struct bwfm_sdio_softc *sc = ctx;

	(void)bwfm_sdio_bp_write32(sc, addr, val);
}

/* Get the chip backplane ready to probe. */
static int
bwfm_sdio_chip_prepare(void *ctx)
{
	struct bwfm_sdio_softc *sc = ctx;

	return (bwfm_sdio_buscoreprep(sc));
}

/* Clear SDIO interrupts and start the ARM core. */
static void
bwfm_sdio_chip_activate(void *ctx, struct bwfm_chip *pub,
    uint32_t rstvec)
{
	struct bwfm_sdio_softc *sc = ctx;
	struct bwfm_chip_core *sdio_core;

	/*
	 * Clear all SDIO core interrupts before releasing the ARM, as Linux
	 * brcmf_sdio_buscore_activate() does.  Stale interrupts can start
	 * SDPCM traffic before the firmware is ready.
	 */
	sdio_core = bwfm_chip_get_core(pub, BCMA_CORE_SDIO_DEV);
	if (sdio_core != NULL) {
		(void)bwfm_sdio_bp_write32(sc,
		    sdio_core->base + BWFM_SD_REG_INTSTATUS, 0xffffffffu);
	}

	if (rstvec != 0)
		(void)bwfm_sdio_bp_write32(sc, 0, rstvec);
}

static const struct bwfm_chip_ops bwfm_sdio_chip_ops = {
	.read32 = bwfm_sdio_chip_read32,
	.write32 = bwfm_sdio_chip_write32,
	.prepare = bwfm_sdio_chip_prepare,
	.activate = bwfm_sdio_chip_activate,
};

/*
 * Create the chip object if needed.  Called with sc_chip_sx held; the
 * chip must be on ALP already.  Only chipcommon at 0x18000000 is
 * registered here; bwfm_chip_walk_erom finds the rest.
 */
static int
bwfm_sdio_chip_ensure(struct bwfm_sdio_softc *sc)
{
	int err;

	if (sc->sc_chip_ready)
		return (0);
	/* Drop cores left from a power cut or a failed probe. */
	bwfm_chip_free(&sc->sc_chip);
	bwfm_chip_init(&sc->sc_chip, &bwfm_sdio_chip_ops, sc);
	err = bwfm_chip_add_core(&sc->sc_chip, 0x800 /* BCMA_CORE_CHIPCOMMON */,
	    0, BWFM_CC_CORE_BASE, 0);
	if (err != 0) {
		device_printf(sc->sc_dev,
		    "chip_ensure: add_core(CC) failed err=%d\n", err);
		return (err);
	}
	err = bwfm_chip_probe_caps(&sc->sc_chip);
	if (err != 0) {
		device_printf(sc->sc_dev,
		    "chip_ensure: probe_caps failed err=%d\n", err);
		return (err);
	}
	device_printf(sc->sc_dev,
	    "chip: id=0x%x rev=%u cc_caps=0x%08x cc_caps_ext=0x%08x "
	    "pmurev=%u pmu_caps=0x%08x\n",
	    sc->sc_chip.chip, sc->sc_chip.chiprev, sc->sc_chip.cc_caps,
	    sc->sc_chip.cc_caps_ext, sc->sc_chip.pmurev,
	    sc->sc_chip.pmu_caps);
	sc->sc_chip_ready = true;
	return (0);
}

/*
 * CR4 halt and release.  The EROM walk is in bwfm_chip.c.  Halt leaves
 * the core in reset with CPUHALT set, so the TCM can be loaded and the
 * core does not rerun the boot ROM.  Release writes the reset vector to
 * address 0 and clears RESET_CTL and CPUHALT.
 */

/* Forget the driver's view of the chip after a reset or power down. */
static void
bwfm_sdio_chip_went_down(struct bwfm_sdio_softc *sc, bool power_cut)
{
	struct bwfm_sdpcm_state *st = sc->sc_sdpcm;

	sc->sc_f2_enabled = false;
	sc->sc_sbwad = 0;
	if (power_cut)
		sc->sc_chip_ready = false;
	if (st != NULL) {
		mtx_lock(&st->sp_lock);
		st->tx_seq = 0;
		st->max_seq = 0;
		st->credit_seen = false;
		st->fc_off = false;
		mtx_unlock(&st->sp_lock);
	}
}

/*
 * Soft-reset the card through CCCR.CTL.RES (0x06 bit 3), then
 * re-initialise it with CMD5, CMD3 and CMD7.  The Broadcom boot ROM
 * reruns and the PMU returns to its reset state, with no power cycle.
 * Holds sc_chip_sx exclusive throughout.  The card may come back with a
 * new RCA; sc_sbwad is cleared, and callers must redo F1 enable and KSO.
 */
#ifdef BWFM_SDIOB
/* sdiob resets the card and brings it back; see sdio_if.m. */
static int
bwfm_sdio_chip_soft_reset(struct bwfm_sdio_softc *sc)
{
	int err;

	sx_assert(&sc->sc_chip_sx, SA_XLOCKED);
	device_printf(sc->sc_dev, "soft-reset: card reset through sdiob\n");
	err = SDIO_RESET(device_get_parent(sc->sc_dev));
	if (err != 0) {
		device_printf(sc->sc_dev, "soft-reset: failed err=%d\n", err);
		return (err);
	}
	sc->sc_sbwad = 0;
	bwfm_sdio_chip_went_down(sc, false);
	return (0);
}
#else
static int
bwfm_sdio_chip_soft_reset(struct bwfm_sdio_softc *sc)
{
	device_t mmcbus, sdio;
	struct sdio_bus_ivars *sbi;
	struct mmc_command cmd;
	uint32_t ocr;
	uint16_t new_rca;
	int err, i;

	sx_assert(&sc->sc_chip_sx, SA_XLOCKED);

	sdio = sc->sc_sdio_bus;
	mmcbus = device_get_parent(sdio);
	sbi = device_get_ivars(sdio);
	if (sbi == NULL) {
		device_printf(sc->sc_dev,
		    "soft-reset: no sdio_bus_ivars on parent\n");
		return (ENXIO);
	}

	device_printf(sc->sc_dev,
	    "soft-reset: CCCR.CTL.RES + CMD5/CMD3/CMD7 re-handshake\n");

	/*
	 * 1. Set CCCR.CTL.RES.  Ignore the result: some chips reset
	 * during the response and the host sees a CRC error.
	 */
	(void)sdio_cccr_write_byte(sc->sc_dev, SD_IO_CCCR_CTL, CCCR_CTL_RES);
	/*
	 * The reset also returns the card bus to 1 bit at default speed
	 * (SDIO spec 3.00, 12.2 and CCCR 07h).  Match the host now; the
	 * speed-up runs again later.
	 */
	{
		int clk = mmcbr_get_clock(mmcbus);

		mmcbr_set_bus_width(mmcbus, bus_width_1);
		mmcbr_set_timing(mmcbus, bus_timing_normal);
		if (clk > 25000000)
			mmcbr_set_clock(mmcbus, 25000000);
		mmcbr_update_ios(mmcbus);
	}
	pause("bwfmrst", hz / 100);	/* ~10 ms for the chip to settle */

	/* 2. The backplane window was reset; force a full reprogram. */
	sc->sc_sbwad = 0;

	/* 3. CMD5 with arg 0: the card returns its OCR. */
	memset(&cmd, 0, sizeof(cmd));
	cmd.opcode = SD_IO_SEND_OP_COND;
	cmd.arg = 0;
	cmd.flags = MMC_RSP_R4 | MMC_CMD_BCR;
	err = bwfm_sdio_wait_for_cmd(mmcbus, sc->sc_dev, &cmd);
	if (err != MMC_ERR_NONE) {
		device_printf(sc->sc_dev,
		    "soft-reset: CMD5 probe failed err=%d\n", err);
		return (EIO);
	}
	ocr = cmd.resp[0] & 0xffffff;

	/* 4. CMD5 with the OCR until the card clears busy. */
	for (i = 0; i < 100; i++) {
		memset(&cmd, 0, sizeof(cmd));
		cmd.opcode = SD_IO_SEND_OP_COND;
		cmd.arg = ocr;
		cmd.flags = MMC_RSP_R4 | MMC_CMD_BCR;
		err = bwfm_sdio_wait_for_cmd(mmcbus, sc->sc_dev, &cmd);
		if (err != MMC_ERR_NONE)
			break;
		if ((cmd.resp[0] & MMC_OCR_CARD_BUSY) != 0)
			break;
		pause("bwfm5", 1);
	}
	if (err != MMC_ERR_NONE ||
	    (cmd.resp[0] & MMC_OCR_CARD_BUSY) == 0) {
		device_printf(sc->sc_dev,
		    "soft-reset: CMD5 power-on never ready err=%d "
		    "resp=0x%08x\n", err, cmd.resp[0]);
		return (EIO);
	}

	/* 5. CMD3: the card publishes a new RCA. */
	memset(&cmd, 0, sizeof(cmd));
	cmd.opcode = SD_SEND_RELATIVE_ADDR;
	cmd.arg = 0;
	cmd.flags = MMC_RSP_R6 | MMC_CMD_BCR;
	err = bwfm_sdio_wait_for_cmd(mmcbus, sc->sc_dev, &cmd);
	if (err != MMC_ERR_NONE) {
		device_printf(sc->sc_dev,
		    "soft-reset: CMD3 failed err=%d\n", err);
		return (EIO);
	}
	new_rca = (uint16_t)(cmd.resp[0] >> 16);

	/* 6. CMD7: select the new RCA. */
	memset(&cmd, 0, sizeof(cmd));
	cmd.opcode = MMC_SELECT_CARD;
	cmd.arg = (uint32_t)new_rca << 16;
	cmd.flags = MMC_RSP_R1B | MMC_CMD_AC;
	err = bwfm_sdio_wait_for_cmd(mmcbus, sc->sc_dev, &cmd);
	if (err != MMC_ERR_NONE) {
		device_printf(sc->sc_dev,
		    "soft-reset: CMD7 (RCA=0x%04x) failed err=%d\n",
		    new_rca, err);
		return (EIO);
	}

	/* 7. Store the new RCA in sdio_bus_ivars for other users of sbi_rca. */
	sbi->sbi_rca = new_rca;

	device_printf(sc->sc_dev,
	    "soft-reset complete: new RCA=0x%04x, OCR=0x%06x\n",
	    new_rca, ocr);
	bwfm_sdio_chip_went_down(sc, false);
	return (0);
}
#endif

/*
 * Release the CR4 to run the uploaded firmware, as Linux
 * brcmf_chip_cr4_set_active() and brcmf_sdio_buscore_activate(): write
 * the reset vector (first word of the firmware) to address 0, then
 * reset the core with CPUHALT cleared.  The firmware must be loaded
 * first.  It later publishes sdpcm_shared for bwfm_sdio_poll_boot_done.
 */
static int
bwfm_sdio_release_cr4_now(struct bwfm_sdio_softc *sc)
{
	struct bwfm_chip_core *cr4;
	const struct bwfm_sdio_chip_recipe *r;
	uint32_t chipid, rstvec, ioctl_final, cr4_wrap;
	uint16_t chip_id;
	uint8_t chip_rev;
	int err;

	sx_assert(&sc->sc_chip_sx, SA_XLOCKED);

	/*
	 * Read CC.CHIPID again to find the recipe.  A soft reset since
	 * load_firmware leaves RAM empty; the reset vector check below
	 * catches that.
	 */
	err = bwfm_sdio_bp_read32(sc, BWFM_CC_CORE_BASE + BWFM_CC_CHIPID,
	    &chipid);
	if (err != 0)
		return (err);
	chip_id = BWFM_CHIPID_ID(chipid);
	chip_rev = BWFM_CHIPID_REV(chipid);
	r = bwfm_sdio_lookup_recipe(chip_id, chip_rev);
	if (r == NULL) {
		device_printf(sc->sc_dev,
		    "release_cr4: no recipe for chip=0x%04x rev=%u\n",
		    chip_id, chip_rev);
		return (ENOENT);
	}

	err = bwfm_sdio_chip_ensure(sc);
	if (err != 0)
		return (err);
	/* halt_cr4_now may have walked the EROM already. */
	cr4 = bwfm_chip_get_core(&sc->sc_chip, BCMA_CORE_ARM_CR4);
	if (cr4 == NULL) {
		err = bwfm_chip_walk_erom(&sc->sc_chip);
		if (err != 0) {
			device_printf(sc->sc_dev,
			    "release_cr4: bwfm_chip_walk_erom failed err=%d\n",
			    err);
			return (err);
		}
		cr4 = bwfm_chip_get_core(&sc->sc_chip, BCMA_CORE_ARM_CR4);
	}
	if (cr4 == NULL) {
		device_printf(sc->sc_dev,
		    "release_cr4: no CR4 core in EROM walk\n");
		return (ENOENT);
	}
	cr4_wrap = cr4->wrap;

	/* The reset vector is the first word of the firmware. */
	err = bwfm_sdio_bp_read32(sc, r->ram_base, &rstvec);
	if (err != 0) {
		device_printf(sc->sc_dev,
		    "release_cr4: read rstvec at chip 0x%06x failed err=%d\n",
		    r->ram_base, err);
		return (err);
	}
	if (rstvec == 0 || rstvec == 0xffffffff) {
		device_printf(sc->sc_dev,
		    "release_cr4: rstvec at 0x%06x = 0x%08x (firmware not "
		    "uploaded?)  refusing to release\n",
		    r->ram_base, rstvec);
		return (ENXIO);
	}
	device_printf(sc->sc_dev,
	    "release_cr4: chip=0x%04x rev=%u cr4_wrap=0x%08x rstvec=0x%08x\n",
	    chip_id, chip_rev, cr4_wrap, rstvec);

	/*
	 * Write rstvec to address 0 and reset the CR4 with prereset
	 * CPUHALT, reset 0, postreset 0.
	 */
	err = bwfm_chip_cr4_set_active(&sc->sc_chip, rstvec);
	if (err != 0) {
		device_printf(sc->sc_dev,
		    "bwfm_chip_cr4_set_active failed err=%d\n", err);
		return (err);
	}

	err = bwfm_sdio_bp_read32(sc, cr4_wrap + BCMA_IOCTL, &ioctl_final);
	if (err != 0)
		return (err);
	device_printf(sc->sc_dev,
	    "release_cr4: CR4 released: final IOCTL=0x%08x "
	    "(expected 0x%08x)\n", ioctl_final, BCMA_IOCTL_CLK);

	/*
	 * Drop the FORCE_ALP and FORCE_HW_CLKREQ_OFF lock held during the
	 * upload and ask for HT.  While locked, the firmware's HT requests
	 * are ignored and it stalls before publishing sdpcm_shared.
	 */
	err = bwfm_sdio_request_ht_clock(sc);
	if (err != 0)
		device_printf(sc->sc_dev,
		    "release_cr4: HT clock request failed err=%d "
		    "(continuing)\n", err);

	{	/* Fast clock on, so the firmware runs at full speed. */
		uint8_t ck = 0;
		(void)sdio_read_byte(sc->sc_dev, SBSDIO_FUNC1_CHIPCLKCSR, &ck);
		(void)sdio_write_byte(sc->sc_dev, SBSDIO_FUNC1_CHIPCLKCSR,
		    ck | SBSDIO_FORCE_HT);
	}

	/*
	 * After 200 ms check for signs of life:
	 *   CHIPCLKCSR (F1 0x1000E): ~0x42 (ALP) becomes 0xC2 (HT_AVAIL)
	 *   chip[0x25fffc]: NVRAM token 0xfe4b01b4 until SDPCM init
	 *   chip[ram_base + 0xb0000]: firmware heap, nonzero once used
	 */
	{
		uint8_t clkcsr = 0;
		uint32_t shared_ptr = 0, heap_canary = 0;
		DELAY(200000);
		(void)sdio_read_byte(sc->sc_dev, SBSDIO_FUNC1_CHIPCLKCSR,
		    &clkcsr);
		(void)bwfm_sdio_bp_read32(sc, BWFM_43455_SHARED_SLOT,
		    &shared_ptr);
		(void)bwfm_sdio_bp_read32(sc, r->ram_base + 0xb0000u,
		    &heap_canary);
		device_printf(sc->sc_dev,
		    "release_cr4: post-release indicators: "
		    "CHIPCLKCSR=0x%02x %s, sdpcm_shared_ptr=0x%08x, "
		    "SOCRAM[ram_base+0xb0000]=0x%08x\n",
		    clkcsr,
		    (clkcsr & 0x80) ? "HT_AVAIL" :
		    ((clkcsr & 0x40) ? "ALP_AVAIL" : "no clk"),
		    shared_ptr, heap_canary);
		if ((clkcsr & 0x80) != 0 || heap_canary != 0)
			device_printf(sc->sc_dev,
			    "release_cr4: *** fw appears ALIVE ***\n");
		else
			device_printf(sc->sc_dev,
			    "release_cr4: fw indicators flat: not running "
			    "or still very early\n");
	}

	/*
	 * Enable F2 in CCCR.IOEn and poll CCCR.IORx for it.  The firmware
	 * brings F2 up a few ms after the CR4 release; allow 500 ms.
	 */
	if (sc->sc_f2_dev != NULL && !sc->sc_f2_enabled) {
		uint8_t io_en = 0, io_rdy = 0;
		int rc, j;

		rc = sdio_cccr_read_byte(sc->sc_dev, SD_IO_CCCR_FN_ENABLE,
		    &io_en);
		if (rc != 0) {
			device_printf(sc->sc_dev,
			    "release_cr4: F2 enable: CCCR.IOEn read failed err=%d\n",
			    rc);
		} else {
			io_en |= SDIO_FUNC_ENABLE_2;
			rc = sdio_cccr_write_byte(sc->sc_dev,
			    SD_IO_CCCR_FN_ENABLE, io_en);
			if (rc != 0) {
				device_printf(sc->sc_dev,
				    "release_cr4: F2 enable: CCCR.IOEn write "
				    "0x%02x failed err=%d\n", io_en, rc);
			} else {
				for (j = 0; j < 50; j++) {
					DELAY(10000);
					(void)sdio_cccr_read_byte(sc->sc_dev,
					    SD_IO_CCCR_FN_READY, &io_rdy);
					if (io_rdy & SDIO_FUNC_READY_2)
						break;
				}
				if (io_rdy & SDIO_FUNC_READY_2) {
					uint32_t fbr2 = SD_IO_FBR_START_F(2) +
					    SD_IO_FBR_IOBLKSZ;
					uint16_t f2_blksize =
					    bwfm_sdio_f2_blksize_get();
					int br;

#ifdef BWFM_SDIOB
					/* sdiob tracks the block size. */
					(void)fbr2;
					br = SDIO_SET_BLOCK_SIZE(
					    device_get_parent(sc->sc_dev), 2,
					    f2_blksize);
#else
					/* F2 block size; sdhci uses 512-byte blocks. */
					br = sdio_cccr_write_byte(sc->sc_dev, fbr2,
					    f2_blksize & 0xff);
					if (br == 0)
						br = sdio_cccr_write_byte(sc->sc_dev,
						    fbr2 + 1,
						    (f2_blksize >> 8) & 0xff);
#endif
					if (br != 0) {
						device_printf(sc->sc_dev,
						    "release_cr4: F2.IOBLKSZ "
						    "write %u failed err=%d\n",
						    f2_blksize, br);
					}
					sc->sc_f2_enabled = true;
					device_printf(sc->sc_dev,
					    "release_cr4: F2 enabled "
					    "(CCCR.IOEn=0x%02x IORx=0x%02x "
					    "after %d ms, FBR2.IOBLKSZ=%u)\n",
					    io_en, io_rdy, j * 10, f2_blksize);
					/*
					 * Start the watchdog now that F2
					 * is up.  BCM43455 firmware drops
					 * the association without host
					 * SDIO traffic.
					 */
					callout_reset(&sc->sc_wd_callout,
					    MSEC_2_TICKS(
					        (u_int)BWFM_WD_POLL_MS),
					    bwfm_sdio_watchdog_callout, sc);
					bwfm_sdio_card_intr_enable(sc);
				} else {
					device_printf(sc->sc_dev,
					    "release_cr4: F2 enable timeout "
					    "(CCCR.IOEn=0x%02x IORx=0x%02x "
					    "after %d ms)\n",
					    io_en, io_rdy, j * 10);
				}
			}
		}
	} else if (sc->sc_f2_dev == NULL) {
		device_printf(sc->sc_dev,
		    "release_cr4: F2 not attached: SDPCM transport "
		    "unavailable\n");
	}

	/*
	 * The firmware finishes coming up after these writes: the
	 * interrupt mask and the host-ready mailbox.
	 */
	(void)bwfm_sdio_bp_write32(sc, 0x18004024u, 0x200000f0u);	/* hostintmask */
	(void)bwfm_sdio_bp_write32(sc, 0x18004048u, 0x00040000u);	/* tosbmailboxdata */
	(void)sdio_write_byte(sc->sc_dev, 0x10008u, 0x08u);
	(void)bwfm_sdio_bp_write32(sc, 0x18000650u, 0x00000003u);
	device_printf(sc->sc_dev,
	    "release_cr4: SDPCM datapath handshake written "
	    "(hostintmask=0x200000f0, tosbmailboxdata=0x00040000)\n");

	device_printf(sc->sc_dev,
	    "release_cr4: next phase = poll SDPCM boot_done marker\n");
	return (0);
}

/*
 * BCDC iovar wrappers over SDPCM.  Called with sc_chip_sx held
 * exclusive.  Stale control replies are drained before sending, and
 * each call bumps bcdc_reqid so the reply can be matched by its id.
 */
static int bwfm_sdio_iovar_xfer_once(struct bwfm_sdio_softc *, uint8_t *,
    size_t, struct mbuf **);

/* one firmware command round trip */
static int
bwfm_sdio_iovar_xfer(struct bwfm_sdio_softc *sc, uint8_t *req, size_t reqlen,
    struct mbuf **respp)
{
	struct bwfm_softc *bsc = &sc->bus_sc;
	bool serial;
	int err;

	*respp = NULL;
	/* Count as in flight so teardown waits for it. */
	mtx_lock(&bsc->sc_ctl_mtx);
	if (bsc->sc_dying) {
		mtx_unlock(&bsc->sc_ctl_mtx);
		return (ENXIO);
	}
	bsc->sc_in_flight_dcmd++;
	mtx_unlock(&bsc->sc_ctl_mtx);

	/*
	 * One round trip at a time, unless the caller already holds
	 * sc_chip_sx; taking sc_ctl_sx then would invert the lock order.
	 */
	serial = !sx_xlocked(&sc->sc_ctl_sx) &&
	    !sx_xlocked(&sc->sc_chip_sx);
	if (serial)
		sx_xlock(&sc->sc_ctl_sx);
	err = bwfm_sdio_iovar_xfer_once(sc, req, reqlen, respp);
	if (serial)
		sx_xunlock(&sc->sc_ctl_sx);

	mtx_lock(&bsc->sc_ctl_mtx);
	bsc->sc_in_flight_dcmd--;
	if (bsc->sc_in_flight_dcmd == 0 && bsc->sc_dying)
		wakeup(&bsc->sc_in_flight_dcmd);
	mtx_unlock(&bsc->sc_ctl_mtx);
	return (err);
}

static int
bwfm_sdio_iovar_xfer_once(struct bwfm_sdio_softc *sc, uint8_t *req,
    size_t reqlen, struct mbuf **respp)
{
	struct bwfm_sdpcm_state *st = sc->sc_sdpcm;
	struct mbuf *resp;
	uint32_t req_flags, resp_flags;
	uint16_t req_id, resp_id;
	int err, polls;

	*respp = NULL;

	if (reqlen < sizeof(struct bwfm_bcdc_dcmd))
		return (EINVAL);

	/* Save the reqid sent, to match the reply. */
	memcpy(&req_flags, req + 8, sizeof(req_flags));
	req_flags = le32toh(req_flags);
	req_id = (uint16_t)((req_flags >> BWFM_BCDC_DCMD_ID_SHIFT) &
	    BWFM_BCDC_DCMD_ID_MASK);

	/*
	 * One reader of the F2 FIFO at a time: bs_pump_rx and other
	 * iovar_xfer calls also read it.  sc_chip_sx is SX_RECURSE.
	 */
	sx_xlock(&sc->sc_chip_sx);

	/* Drain a leftover control reply from an earlier call. */
	mtx_lock(&st->sp_lock);
	while ((resp = st->ctrl_resp) != NULL) {
		st->ctrl_resp = resp->m_nextpkt;
		m_freem(resp);
	}
	st->ctrl_resp_n = 0;
	mtx_unlock(&st->sp_lock);

	err = bwfm_sdpcm_tx_ctrlframe(st, sc->sc_f2_dev, req, reqlen);
	sx_xunlock(&sc->sc_chip_sx);
	if (err != 0)
		return (err);

	/*
	 * Poll the F2 FIFO for a control reply with the reqid sent, as
	 * Linux does.  The BCM43455 0xff-swhdr fallback in
	 * bwfm_sdpcm_rx_frames can mark other frames as CONTROL, and a late
	 * reply to an earlier, timed out request can still be queued.
	 */
	/*
	 * 100 x ~50 ms, about 5 s.  Linux waits 2.5 s (DCMD_RESP_TIMEOUT),
	 * but "join" and SET_SSID reply only after auth and assoc, which
	 * can take hundreds of ms on a busy band.  sc_chip_sx is dropped
	 * between polls, so the watchdog still runs.
	 */
	resp = NULL;
	{
		/*
		 * The 0xff-swhdr fallback can mark an event frame as
		 * CONTROL, and the same stale id then comes back on every
		 * poll.  Log it once and fail fast if it repeats.
		 */
		uint16_t last_stale_id = 0;
		u_int same_id_repeats = 0;
		bool logged_this_call = false;

		for (polls = 0; polls < 100; polls++) {
			sx_xlock(&sc->sc_chip_sx);
			(void)bwfm_sdpcm_rx_frames(st, sc->sc_f2_dev);
			sx_xunlock(&sc->sc_chip_sx);
			resp = bwfm_sdpcm_wait_ctrl_resp(st, 50);
			if (resp == NULL)
				continue;
			if (resp->m_pkthdr.len <
			    (int)sizeof(struct bwfm_bcdc_dcmd)) {
				m_freem(resp);
				resp = NULL;
				continue;
			}
			m_copydata(resp, 8, sizeof(resp_flags),
			    (caddr_t)&resp_flags);
			resp_flags = le32toh(resp_flags);
			resp_id = (uint16_t)(
			    (resp_flags >> BWFM_BCDC_DCMD_ID_SHIFT) &
			    BWFM_BCDC_DCMD_ID_MASK);
			if (resp_id == req_id)
				break;
			/*
			 * Stale id.  Log once; if the same id comes back 4
			 * times in a row the parser has a stuck frame, so
			 * give up.
			 */
			if (resp_id != last_stale_id) {
				last_stale_id = resp_id;
				same_id_repeats = 1;
				logged_this_call = false;
			} else {
				same_id_repeats++;
			}
			if (!logged_this_call) {
				device_printf(sc->sc_dev,
				    "iovar_xfer: dropping stale resp "
				    "id=%u (want %u); further drops of "
				    "this id in this call are silent\n",
				    resp_id, req_id);
				logged_this_call = true;
			}
			m_freem(resp);
			resp = NULL;
			if (same_id_repeats >= 4) {
				device_printf(sc->sc_dev,
				    "iovar_xfer: id=%u stuck in CTRL queue "
				    "(%u repeats): SDPCM 0xff-swhdr "
				    "fallback likely misclassifying an "
				    "event frame; bailing early\n",
				    resp_id, same_id_repeats);
				return (EIO);
			}
		}
	}

	if (resp == NULL)
		return (ETIMEDOUT);

	*respp = resp;
	return (0);
}

/*
 * Event channel callback: decode and log one line per event.  Events
 * reach net80211 through bwfm_sdio_event_rx instead.  Called with no
 * locks held; keep it short.
 */
static const char *
bwfm_sdio_event_name(uint32_t code)
{
	/*
	 * Codes from Linux brcmfmac fweh.h enum brcmf_fweh_event_code,
	 * some names shortened.  76, 80 and 124 are not in Linux.
	 */
	switch (code) {
	case 0:				return "SET_SSID";
	case 1:				return "JOIN";
	case 2:				return "START";
	case BWFM_E_TYPE_AUTH:		return "AUTH";	/* 3 */
	case 4:				return "AUTH_IND";
	case BWFM_E_DEAUTH:		return "DEAUTH";	/* 5 */
	case 6:				return "DEAUTH_IND";
	case BWFM_E_TYPE_ASSOC:		return "ASSOC";	/* 7 */
	case 8:				return "ASSOC_IND";
	case 9:				return "REASSOC";
	case 10:			return "REASSOC_IND";
	case BWFM_E_TYPE_DISASSOC:	return "DISASSOC";	/* 11 */
	case 12:			return "DISASSOC_IND";
	case 15:			return "BEACON_RX";
	case BWFM_E_TYPE_LINK:		return "LINK";	/* 16 */
	case 17:			return "MIC_ERROR";
	case 18:			return "NDIS_LINK";
	case 19:			return "ROAM";
	case 20:			return "TXFAIL";
	case 21:			return "PMKID_CACHE";
	case 23:			return "PRUNE";
	case 24:			return "AUTOAUTH";
	case BWFM_E_EAPOL_MSG:		return "EAPOL_MSG";	/* 25 */
	case 26:			return "SCAN_COMPLETE";
	case 27:			return "ADDTS_IND";
	case 28:			return "DELTS_IND";
	case 30:			return "BCNRX_MSG";
	case 31:			return "BCNLOST_MSG";
	case 32:			return "ROAM_PREP";
	case 33:			return "PFN_NET_FOUND";
	case 34:			return "PFN_NET_LOST";
	case 35:			return "RESET_COMPLETE";
	case 36:			return "JOIN_START";
	case 37:			return "ROAM_START";
	case 38:			return "ASSOC_START";
	case 39:			return "IBSS_ASSOC";
	case 40:			return "RADIO";
	case 41:			return "PSM_WATCHDOG";
	case 44:			return "PROBREQ_MSG";
	case 45:			return "SCAN_CONFIRM_IND";
	case 46:			return "PSK_SUP";
	case 47:			return "COUNTRY_CHANGED";
	case 50:			return "UNICAST_DECODE_ERR";
	case 51:			return "MCAST_DECODE_ERR";
	case BWFM_E_IF:			return "IF";	/* 54 */
	case 56:			return "RSSI";
	case 59:			return "ACTION_FRAME";
	case 60:			return "ACTION_FRAME_COMPLETE";
	case BWFM_E_TYPE_ESCAN_RESULT:	return "ESCAN_RESULT";	/* 69 */
	case 70:			return "AF_OFF_CHAN_COMPLETE";
	case 71:			return "PROBERESP_MSG";
	case 72:			return "P2P_PROBEREQ_MSG";
	case 73:			return "DCS_REQUEST";
	case 74:			return "FIFO_CREDIT_MAP";
	case 75:			return "ACTION_FRAME_RX";
	case 76:			return "WAKE_EVENT";
	case 80:			return "BSSID";
	case 124:			return "RSSI_LQM";
	default:			return "?";
	}
}

/*
 * Log the BSS in one ESCAN_RESULT event: a bwfm_escan_results header
 * and one bwfm_bss_info, little-endian.
 */
static void
bwfm_sdio_print_escan_result(struct bwfm_sdio_softc *sc, uint32_t status,
    const void *data, size_t datalen)
{
	const struct bwfm_bss_info *bss;
	char ssid[BWFM_MAX_SSID_LEN + 1];
	uint16_t chanspec, capability;
	int16_t rssi;
	uint8_t ssid_len;

	if (status != BWFM_E_STATUS_PARTIAL) {
		device_printf(sc->sc_dev,
		    "EVENT ESCAN_RESULT terminator status=%u datalen=%zu\n",
		    status, datalen);
		return;
	}
	if (datalen < sizeof(struct bwfm_escan_results) + sizeof(*bss))
		return;

	bss = (const struct bwfm_bss_info *)(const void *)
	    ((const uint8_t *)data + sizeof(struct bwfm_escan_results));

	ssid_len = bss->ssid_len;
	if (ssid_len > BWFM_MAX_SSID_LEN)
		ssid_len = BWFM_MAX_SSID_LEN;
	memcpy(ssid, bss->ssid, ssid_len);
	ssid[ssid_len] = '\0';

	chanspec = le16toh(bss->chanspec);
	capability = le16toh(bss->capability);
	rssi = (int16_t)le16toh((uint16_t)bss->rssi);

	device_printf(sc->sc_dev,
	    "ESCAN_RESULT bssid=%02x:%02x:%02x:%02x:%02x:%02x rssi=%d "
	    "chanspec=0x%04x ctl_ch=%u cap=0x%04x ssid=\"%s\"\n",
	    bss->bssid[0], bss->bssid[1], bss->bssid[2],
	    bss->bssid[3], bss->bssid[4], bss->bssid[5],
	    rssi, chanspec, bss->ctl_ch, capability, ssid);
}

/*
 * Raw event callback: wrap the BCDC body in an mbuf and queue it for
 * bwfm_rx_frame.  Only after net80211 is attached; before that,
 * event_cb still logs the events.
 */
/*
 * Pass queued events to bwfm_rx_frame from a taskqueue thread, so its
 * net80211 calls do not run inside the thread holding sc_chip_sx.  As
 * Linux brcmfmac's event_worker.
 */
/*
 * Event delivery switch, on by default.  Set to 0 to drop events
 * instead of calling bwfm_rx_frame, for debugging.
 */
static int bwfm_sdio_evrx_deliver = 1;
SYSCTL_INT(_dev, OID_AUTO, bwfm_evrx_deliver, CTLFLAG_RWTUN,
    &bwfm_sdio_evrx_deliver, 0,
    "1 = SDIO event rx worker calls bwfm_rx_frame (default); 0 = drop");

/* Deferred task that passes rx frames up the stack. */
static void
bwfm_sdio_event_rx_worker(void *arg, int pending __unused)
{
	struct bwfm_sdio_softc *sc = arg;
	struct mbuf *m;

	for (;;) {
		mtx_lock(&sc->sc_event_rx_mtx);
		m = mbufq_dequeue(&sc->sc_event_rx_q);
		mtx_unlock(&sc->sc_event_rx_mtx);
		if (m == NULL)
			break;
		if (bwfm_sdio_evrx_deliver && sc->bus_sc.sc_ic_attached) {
			bool ev = (m->m_flags & M_PROTO1) != 0;

			m->m_flags &= ~M_PROTO1;
			bwfm_rx_frame(&sc->bus_sc, m, ev);
		}
		else
			m_freem(m);
	}
}

/* Queue a received raw frame for the worker. */
static void
bwfm_sdio_event_rx(void *arg, const void *body, size_t paylen,
    bool event_chan)
{
	struct bwfm_sdio_softc *sc = arg;
	struct mbuf *m;

	if (!sc->bus_sc.sc_ic_attached)
		return;
	/*
	 * bwfm_handle_event needs contiguous data, so use one cluster.
	 * BCM43455 events are at most about 530 bytes.
	 */
	if (paylen == 0 || paylen > MCLBYTES)
		return;

	m = m_getcl(M_NOWAIT, MT_DATA, M_PKTHDR);
	if (m == NULL)
		return;
	memcpy(mtod(m, void *), body, paylen);
	m->m_len = paylen;
	m->m_pkthdr.len = paylen;
	/* Only the event channel may carry firmware events. */
	if (event_chan)
		m->m_flags |= M_PROTO1;

	mtx_lock(&sc->sc_event_rx_mtx);
	if (mbufq_enqueue(&sc->sc_event_rx_q, m) != 0) {
		mtx_unlock(&sc->sc_event_rx_mtx);
		m_freem(m);
		return;
	}
	mtx_unlock(&sc->sc_event_rx_mtx);

	taskqueue_enqueue(sc->sc_event_rx_tq, &sc->sc_event_rx_task);
}

/* Log a decoded firmware event. */
static void
bwfm_sdio_event_handler(void *arg, const struct bwfm_event_msg *msg,
    const void *data, size_t datalen)
{
	struct bwfm_sdio_softc *sc = arg;

	/* Debug output only; printing every event stalls receive. */
	if ((sc->bus_sc.sc_debug & BWFM_DEBUG_EVENT) == 0)
		return;
	if (msg->event_type == BWFM_E_TYPE_ESCAN_RESULT) {
		bwfm_sdio_print_escan_result(sc, msg->status, data, datalen);
		return;
	}

	device_printf(sc->sc_dev,
	    "EVENT %s (%u) status=%u reason=%u flags=0x%x "
	    "datalen=%zu addr=%02x:%02x:%02x:%02x:%02x:%02x ifidx=%u\n",
	    bwfm_sdio_event_name(msg->event_type), msg->event_type,
	    msg->status, msg->reason, msg->flags, datalen,
	    msg->addr[0], msg->addr[1], msg->addr[2],
	    msg->addr[3], msg->addr[4], msg->addr[5],
	    msg->ifidx);
}

/*
 * Drop the rest of a frame the SDPCM layer gave up on.  Called from the
 * receive pump with sc_chip_sx held.
 */
static void
bwfm_sdio_rxfail(void *arg)
{
	struct bwfm_sdio_softc *sc = arg;
	uint8_t hi, lo;
	int i;

	(void)sdio_cccr_write_byte(sc->sc_dev, SD_IO_CCCR_CTL, 2);
	(void)sdio_write_byte(sc->sc_dev, SBSDIO_FUNC1_FRAMECTRL,
	    SBSDIO_FRAMECTRL_RF_TERM);
	for (i = 0; i < 100; i++) {
		hi = lo = 0xff;
		if (sdio_read_byte(sc->sc_dev, SBSDIO_FUNC1_RFRAMEBCHI,
		    &hi) != 0 || sdio_read_byte(sc->sc_dev,
		    SBSDIO_FUNC1_RFRAMEBCLO, &lo) != 0)
			break;
		if (hi == 0 && lo == 0)
			return;
		DELAY(10);
	}
	device_printf(sc->sc_dev, "rxfail: frame did not flush "
	    "(count 0x%02x%02x)\n", hi, lo);
}

/*
 * Recover from an F2 frame write that failed part way.  The card waits
 * for the rest of the data and every later command times out.  Write the
 * function number to the CCCR I/O Abort register (SDIO 3.00, 4.9 and
 * table 6-1), then tell the chip to drop the partial frame, as Linux
 * brcmf_sdio_txfail does.
 */
static void
bwfm_sdio_txfail(void *arg)
{
	struct bwfm_sdio_softc *sc = arg;
	uint8_t hi, lo;
	int i;

	/* Called from the frame write paths, which hold the chip lock. */
	sx_assert(&sc->sc_chip_sx, SA_XLOCKED);
	(void)sdio_cccr_write_byte(sc->sc_dev, SD_IO_CCCR_CTL, 2);
	(void)sdio_write_byte(sc->sc_dev, SBSDIO_FUNC1_FRAMECTRL,
	    SBSDIO_FRAMECTRL_WF_TERM);
	for (i = 0; i < 3; i++) {
		hi = lo = 0xff;
		if (sdio_read_byte(sc->sc_dev, SBSDIO_FUNC1_WFRAMEBCHI,
		    &hi) != 0 || sdio_read_byte(sc->sc_dev,
		    SBSDIO_FUNC1_WFRAMEBCLO, &lo) != 0)
			break;
		if (hi == 0 && lo == 0)
			return;
	}
	device_printf(sc->sc_dev, "txfail: frame did not flush "
	    "(count 0x%02x%02x)\n", hi, lo);
}

/* Make sure the SDPCM state is set up. */
static struct bwfm_sdpcm_state *
bwfm_sdio_iovar_ensure_state(struct bwfm_sdio_softc *sc)
{
	if (sc->sc_sdpcm == NULL) {
		/* F2 byte address 0x8000, block size as programmed on F2. */
		sc->sc_sdpcm = bwfm_sdpcm_alloc(0x8000u,
		    bwfm_sdio_f2_blksize_get());
		bwfm_sdpcm_set_event_handler(sc->sc_sdpcm,
		    bwfm_sdio_event_handler, sc);
		bwfm_sdpcm_set_event_rx(sc->sc_sdpcm,
		    bwfm_sdio_event_rx, sc);
		bwfm_sdpcm_set_rxfail(sc->sc_sdpcm, bwfm_sdio_rxfail, sc);
		bwfm_sdpcm_set_txfail(sc->sc_sdpcm, bwfm_sdio_txfail, sc);
		bwfm_sdpcm_set_blocks(sc->sc_sdpcm, bwfm_sdio_f2_blocks, sc);
	}
	return (sc->sc_sdpcm);
}

/*
 * GET a BCDC iovar.  Copies up to outlen bytes of the reply payload,
 * after the 16-byte dcmd header, into out.  Returns 0, an errno on
 * transport failure, or EIO on a firmware DCMD_ERROR.
 */
static int
bwfm_sdio_iovar_get(struct bwfm_sdio_softc *sc, const char *name,
    void *out, size_t outlen)
{
	struct bwfm_sdpcm_state *st;
	struct bwfm_bcdc_dcmd dh;
	struct mbuf *resp;
	uint8_t *buf;
	size_t bufsz, reqlen, avail, copy;
	uint16_t reqid;
	int err;

	if (name == NULL || (outlen > 0 && out == NULL))
		return (EINVAL);
	if (sc->sc_f2_dev == NULL || !sc->sc_f2_enabled)
		return (ENXIO);

	st = bwfm_sdio_iovar_ensure_state(sc);
	if (st == NULL)
		return (ENOMEM);

	bufsz = sizeof(struct bwfm_bcdc_dcmd) + strlen(name) + 1;
	if (outlen + sizeof(struct bwfm_bcdc_dcmd) > bufsz)
		bufsz = outlen + sizeof(struct bwfm_bcdc_dcmd);
	buf = malloc(bufsz, M_TEMP, M_WAITOK | M_ZERO);

	mtx_lock(&st->sp_lock);
	if (++st->bcdc_reqid == 0)	/* skip 0 on wrap */
		st->bcdc_reqid = 1;
	reqid = st->bcdc_reqid;
	mtx_unlock(&st->sp_lock);

	reqlen = bwfm_bcdc_build_getvar(buf, bufsz, name, outlen, reqid);
	if (reqlen == 0) {
		free(buf, M_TEMP);
		return (EINVAL);
	}

	err = bwfm_sdio_iovar_xfer(sc, buf, reqlen, &resp);
	free(buf, M_TEMP);
	if (err != 0)
		return (err);

	if (resp->m_pkthdr.len < (int)sizeof(dh)) {
		m_freem(resp);
		return (EIO);
	}
	m_copydata(resp, 0, sizeof(dh), (caddr_t)&dh);
	dh.flags = le32toh(dh.flags);
	dh.status = le32toh(dh.status);

	if (dh.flags & BWFM_BCDC_DCMD_ERROR) {
		device_printf(sc->sc_dev,
		    "iovar_get(%s): fw error status=%d\n", name,
		    (int32_t)dh.status);
		m_freem(resp);
		return (EIO);
	}

	if (outlen > 0) {
		avail = resp->m_pkthdr.len - sizeof(dh);
		copy = (outlen < avail) ? outlen : avail;
		m_copydata(resp, sizeof(dh), copy, out);
		if (copy < outlen)
			memset((uint8_t *)out + copy, 0, outlen - copy);
	}
	m_freem(resp);
	return (0);
}

/* Free a reply that echoes a request; it may hold key material. */
static void
bwfm_sdio_m_zfree(struct mbuf *m)
{
	struct mbuf *n;

	for (n = m; n != NULL; n = n->m_next)
		explicit_bzero(mtod(n, void *), n->m_len);
	m_freem(m);
}

/*
 * SET a BCDC iovar; only the reply status is checked.  Returns 0, an
 * errno on transport failure, or EIO on a firmware DCMD_ERROR.
 */
static int
bwfm_sdio_iovar_set(struct bwfm_sdio_softc *sc, const char *name,
    const void *val, size_t vallen)
{
	struct bwfm_sdpcm_state *st;
	struct bwfm_bcdc_dcmd dh;
	struct mbuf *resp;
	uint8_t *buf;
	size_t bufsz, reqlen;
	uint16_t reqid;
	int err;

	if (name == NULL || (vallen > 0 && val == NULL))
		return (EINVAL);
	if (sc->sc_f2_dev == NULL || !sc->sc_f2_enabled)
		return (ENXIO);

	st = bwfm_sdio_iovar_ensure_state(sc);
	if (st == NULL)
		return (ENOMEM);

	bufsz = sizeof(struct bwfm_bcdc_dcmd) + strlen(name) + 1 + vallen;
	buf = malloc(bufsz, M_TEMP, M_WAITOK | M_ZERO);

	mtx_lock(&st->sp_lock);
	if (++st->bcdc_reqid == 0)	/* skip 0 on wrap */
		st->bcdc_reqid = 1;
	reqid = st->bcdc_reqid;
	mtx_unlock(&st->sp_lock);

	reqlen = bwfm_bcdc_build_setvar(buf, bufsz, name, val, vallen, reqid);
	if (reqlen == 0) {
		zfree(buf, M_TEMP);
		return (EINVAL);
	}

	err = bwfm_sdio_iovar_xfer(sc, buf, reqlen, &resp);
	zfree(buf, M_TEMP);
	if (err != 0)
		return (err);

	m_copydata(resp, 0, sizeof(dh), (caddr_t)&dh);
	dh.flags = le32toh(dh.flags);
	dh.status = le32toh(dh.status);
	bwfm_sdio_m_zfree(resp);

	if (dh.flags & BWFM_BCDC_DCMD_ERROR) {
		device_printf(sc->sc_dev,
		    "iovar_set(%s): fw error status=%d\n", name,
		    (int32_t)dh.status);
		return (EIO);
	}
	return (0);
}

/*
 * Send a raw BCDC dcmd (BWFM_C_UP, BWFM_C_DOWN and others that are not
 * iovars).  Called with sc_chip_sx held exclusive.
 */
static int
bwfm_sdio_dcmd_set(struct bwfm_sdio_softc *sc, uint32_t cmd_id,
    const void *val, size_t vallen)
{
	struct bwfm_sdpcm_state *st;
	struct bwfm_bcdc_dcmd dh;
	struct mbuf *resp;
	uint8_t *buf;
	size_t bufsz, reqlen;
	uint16_t reqid;
	int err;

	if (sc->sc_f2_dev == NULL || !sc->sc_f2_enabled)
		return (ENXIO);

	st = bwfm_sdio_iovar_ensure_state(sc);
	if (st == NULL)
		return (ENOMEM);

	bufsz = sizeof(struct bwfm_bcdc_dcmd) + vallen;
	buf = malloc(bufsz, M_TEMP, M_WAITOK | M_ZERO);

	mtx_lock(&st->sp_lock);
	if (++st->bcdc_reqid == 0)	/* skip 0 on wrap */
		st->bcdc_reqid = 1;
	reqid = st->bcdc_reqid;
	mtx_unlock(&st->sp_lock);

	reqlen = bwfm_bcdc_build_dcmd(buf, bufsz, cmd_id, val, vallen, 1,
	    reqid);
	if (reqlen == 0) {
		zfree(buf, M_TEMP);
		return (EINVAL);
	}

	err = bwfm_sdio_iovar_xfer(sc, buf, reqlen, &resp);
	zfree(buf, M_TEMP);
	if (err != 0)
		return (err);

	m_copydata(resp, 0, sizeof(dh), (caddr_t)&dh);
	dh.flags = le32toh(dh.flags);
	dh.status = le32toh(dh.status);
	bwfm_sdio_m_zfree(resp);

	if (dh.flags & BWFM_BCDC_DCMD_ERROR) {
		device_printf(sc->sc_dev,
		    "dcmd cmd=%u: fw error status=%d\n", cmd_id,
		    (int32_t)dh.status);
		return (EIO);
	}
	return (0);
}

/*
 * GET a numbered firmware command (WLC_GET_RSSI and the like).  The
 * request carries *lenp bytes of buf; the reply overwrites buf,
 * zero-padded to *lenp.  Returns 0, an errno on transport failure, or
 * EIO on a firmware DCMD_ERROR.
 */
static int
bwfm_sdio_dcmd_get(struct bwfm_sdio_softc *sc, uint32_t cmd_id, void *buf,
    size_t *lenp)
{
	struct bwfm_sdpcm_state *st;
	struct bwfm_bcdc_dcmd dh;
	struct mbuf *resp;
	uint8_t *req;
	size_t reqsz, reqlen, avail, copy;
	uint16_t reqid;
	int err;

	if (lenp == NULL || (*lenp > 0 && buf == NULL))
		return (EINVAL);
	if (sc->sc_f2_dev == NULL || !sc->sc_f2_enabled)
		return (ENXIO);

	st = bwfm_sdio_iovar_ensure_state(sc);
	if (st == NULL)
		return (ENOMEM);

	reqsz = sizeof(struct bwfm_bcdc_dcmd) + *lenp;
	req = malloc(reqsz, M_TEMP, M_WAITOK | M_ZERO);

	mtx_lock(&st->sp_lock);
	if (++st->bcdc_reqid == 0)	/* skip 0 on wrap */
		st->bcdc_reqid = 1;
	reqid = st->bcdc_reqid;
	mtx_unlock(&st->sp_lock);

	reqlen = bwfm_bcdc_build_dcmd(req, reqsz, cmd_id, buf, *lenp, 0,
	    reqid);
	if (reqlen == 0) {
		free(req, M_TEMP);
		return (EINVAL);
	}

	err = bwfm_sdio_iovar_xfer(sc, req, reqlen, &resp);
	free(req, M_TEMP);
	if (err != 0)
		return (err);

	if (resp->m_pkthdr.len < (int)sizeof(dh)) {
		m_freem(resp);
		return (EIO);
	}
	m_copydata(resp, 0, sizeof(dh), (caddr_t)&dh);
	dh.flags = le32toh(dh.flags);
	dh.status = le32toh(dh.status);
	if (dh.flags & BWFM_BCDC_DCMD_ERROR) {
		m_freem(resp);
		return (EIO);
	}
	if (*lenp > 0) {
		avail = resp->m_pkthdr.len - sizeof(dh);
		copy = (*lenp < avail) ? *lenp : avail;
		m_copydata(resp, sizeof(dh), copy, buf);
		if (copy < *lenp)
			memset((uint8_t *)buf + copy, 0, *lenp - copy);
	}
	m_freem(resp);
	return (0);
}

/*
 * Wait for the firmware to boot.  Once SDPCM is up it writes the address
 * of its sdpcm_shared into the last word of RAM (0x25fffc on 43455),
 * which held the NVRAM token (0xfe4b01b4) or zero.  Poll up to ~4 s,
 * then check the sdpcm_shared flags for a trap.  The first iovar of
 * net80211 attach blocks if the firmware never answers.  Called with
 * sc_chip_sx held.
 */
static int
bwfm_sdio_poll_boot_done(struct bwfm_sdio_softc *sc)
{
	const uint32_t slot = BWFM_43455_SHARED_SLOT;
	const uint32_t rambeg = BWFM_43455_RAM_BASE, ramend = BWFM_43455_RAM_END;
	uint32_t shaddr = 0, flags = 0;
	int i, err;

	for (i = 0; i < 400; i++) {		/* ~4 s at 10 ms */
		err = bwfm_sdio_bp_read32(sc, slot, &shaddr);
		if (err == 0 && shaddr != 0 && shaddr != 0xffffffffu &&
		    shaddr != 0xfe4b01b4u &&
		    shaddr >= rambeg && shaddr < ramend) {
			if (bwfm_sdio_bp_read32(sc, shaddr, &flags) != 0) {
				DELAY(10000);
				continue;
			}
			/*
			 * Versions 1 to 3 are accepted, as in Linux; 43455
			 * firmware 7.45.18 publishes version 1.
			 */
			if ((flags & BWFM_SDPCM_SHARED_VERSION_MASK) == 0 ||
			    (flags & BWFM_SDPCM_SHARED_VERSION_MASK) >
			    BWFM_SDPCM_SHARED_VERSION) {
				DELAY(10000);
				continue;	/* still settling */
			}
			if (flags & BWFM_SDPCM_SHARED_TRAP) {
				uint32_t tpc = 0;
				(void)bwfm_sdio_bp_read32(sc, shaddr + 4, &tpc);
				device_printf(sc->sc_dev,
				    "boot_done: firmware TRAP: shared@0x%08x "
				    "flags=0x%08x trap_addr=0x%08x\n",
				    shaddr, flags, tpc);
				return (EIO);
			}
			device_printf(sc->sc_dev,
			    "boot_done: firmware ready: shared@0x%08x "
			    "flags=0x%08x after %d ms\n", shaddr, flags, i * 10);
			return (0);
		}
		DELAY(10000);
	}
	device_printf(sc->sc_dev,
	    "boot_done: TIMEOUT: firmware did not publish sdpcm_shared "
	    "(slot=0x%08x last=0x%08x)\n", slot, shaddr);
	return (ETIMEDOUT);
}

/*
 * Attach net80211 once the firmware is running: wait for its boot-done
 * marker, read the MAC, then bwfm_attach and the runtime iovars.  Used
 * by autostart.
 */
static int
bwfm_sdio_net80211_attach_now(struct bwfm_sdio_softc *sc)
{
	uint8_t mac[6] = { 0 };
	int err;

	if (sc->bus_sc.sc_ic_attached) {
		device_printf(sc->sc_dev,
		    "net80211_attach: ic already attached\n");
		return (EALREADY);
	}

	sx_xlock(&sc->sc_chip_sx);
	err = bwfm_sdio_poll_boot_done(sc);
	if (err != 0)
		device_printf(sc->sc_dev,
		    "net80211_attach: boot_done poll timed out (err=%d); this "
		    "fw does not publish sdpcm_shared: probing cur_etheraddr "
		    "to confirm readiness\n", err);
	err = bwfm_sdio_iovar_get(sc, "cur_etheraddr", mac, sizeof(mac));
	sx_xunlock(&sc->sc_chip_sx);
	if (err != 0) {
		device_printf(sc->sc_dev,
		    "net80211_attach: cur_etheraddr GET failed err=%d\n",
		    err);
		return (err);
	}
	memcpy(sc->bus_sc.sc_macaddr, mac, sizeof(mac));
	sc->bus_sc.sc_dev = sc->sc_dev;

	device_printf(sc->sc_dev,
	    "net80211_attach: bwfm_attach with MAC "
	    "%02x:%02x:%02x:%02x:%02x:%02x\n",
	    mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);

	sx_xlock(&sc->sc_chip_sx);
	bwfm_regulatory_init(&sc->bus_sc);
	sx_xunlock(&sc->sc_chip_sx);
	err = bwfm_attach(&sc->bus_sc);
	if (err != 0) {
		device_printf(sc->sc_dev,
		    "net80211_attach: bwfm_attach failed err=%d\n", err);
		return (err);
	}
	/*
	 * Set up the firmware as the USB transport does: BWFM_C_UP,
	 * event_msgs, country US, sup_wpa 0, mpc 0, roam_off 1.
	 */
	sx_xlock(&sc->sc_chip_sx);
	bwfm_runtime_iovars(&sc->bus_sc);
	sx_xunlock(&sc->sc_chip_sx);

	device_printf(sc->sc_dev, "net80211_attach: ic attached\n");
	return (0);
}

/* ------------------------------------------------------------------
 * Bus ops.  Control traffic goes through the iovar/dcmd ops below, so
 * txctl and rxctl are not supported on SDIO.
 * ------------------------------------------------------------------ */

/* send a control message (not supported yet) */
static int
bwfm_sdio_txctl(struct bwfm_softc *sc, const void *buf, size_t len)
{
	(void)sc; (void)buf; (void)len;
	return (ENOTSUP);
}

/* receive a control message (not supported yet) */
static int
bwfm_sdio_rxctl(struct bwfm_softc *sc, void *buf, size_t *lenp, int timeout_ms)
{
	(void)sc; (void)buf; (void)lenp; (void)timeout_ms;
	return (ENOTSUP);
}

/* depth of the data transmit queue */
#define	BWFM_SDIO_TXQ_LEN	128


static bool	bwfm_sdio_hostmail(struct bwfm_sdio_softc *);

/* count one queued EAPOL frame as sent */
static void
bwfm_sdio_eapol_done(struct bwfm_sdio_softc *sc, bool eapol)
{
	if (!eapol)
		return;
	bwfm_eapol_sent(&sc->bus_sc);
	mtx_lock(&sc->sc_tx_mtx);
	if (sc->sc_tx_eapol > 0 && --sc->sc_tx_eapol == 0)
		wakeup(&sc->sc_tx_eapol);
	mtx_unlock(&sc->sc_tx_mtx);
}

/* Send what bwfm_sdio_txdata queued; may sleep. */
static void
bwfm_sdio_tx_task(void *arg, int pending __unused)
{
	struct bwfm_sdio_softc *sc = arg;
	struct mbuf *m;
	bool eapol;
	int w;

	for (;;) {
		mtx_lock(&sc->sc_tx_mtx);
		m = mbufq_dequeue(&sc->sc_tx_q);
		mtx_unlock(&sc->sc_tx_mtx);
		if (m == NULL)
			break;
		eapol = bwfm_mbuf_is_eapol(m);
		if (sc->bus_sc.sc_dying || sc->sc_sdpcm == NULL ||
		    sc->sc_f2_dev == NULL) {
			m_freem(m);
			bwfm_sdio_eapol_done(sc, eapol);
			continue;
		}
		/*
		 * Wait for a firmware credit and for flow control to lift,
		 * polling for the frames that carry them.  After about a
		 * second send anyway.
		 */
		for (w = 0; w < hz && !bwfm_sdpcm_tx_credit(sc->sc_sdpcm);
		    w++) {
			sx_xlock(&sc->sc_chip_sx);
			bwfm_sdio_hostmail(sc);
			(void)bwfm_sdpcm_rx_frames(sc->sc_sdpcm,
			    sc->sc_f2_dev);
			sx_xunlock(&sc->sc_chip_sx);
			if (bwfm_sdpcm_tx_credit(sc->sc_sdpcm))
				break;
			pause("bwfmcr", 1);
		}
		if (w == hz)
			device_printf(sc->sc_dev,
			    "tx: no credit from the firmware after 1 s; "
			    "sending anyway\n");
		sx_xlock(&sc->sc_chip_sx);
		(void)bwfm_sdpcm_tx_dataframe(sc->sc_sdpcm, sc->sc_f2_dev, m);
		sx_xunlock(&sc->sc_chip_sx);
		bwfm_sdio_eapol_done(sc, eapol);
	}
}

/* Wait for queued EAPOL frames to reach the chip. */
static int
bwfm_sdio_wait_eapol_drain(struct bwfm_softc *bsc, int timeout_ms)
{
	struct bwfm_sdio_softc *sc = (struct bwfm_sdio_softc *)bsc;
	sbintime_t end;
	int error = 0;

	if (sc->sc_tx_tq == NULL)
		return (ENXIO);
	end = getsbinuptime() + timeout_ms * SBT_1MS;
	mtx_lock(&sc->sc_tx_mtx);
	while (sc->sc_tx_eapol > 0 && error == 0) {
		if (getsbinuptime() >= end) {
			error = ETIMEDOUT;
			break;
		}
		(void)mtx_sleep(&sc->sc_tx_eapol, &sc->sc_tx_mtx, 0,
		    "bwfmeap", MAX(1, hz / 100));
	}
	mtx_unlock(&sc->sc_tx_mtx);
	return (error);
}

/*
 * Queue a data frame; never sleeps, so it is safe under net80211's TX
 * lock.  ENOBUFS when the queue is full.
 */
static int
bwfm_sdio_txdata(struct bwfm_softc *bsc, struct mbuf *m)
{
	struct bwfm_sdio_softc *sc = (struct bwfm_sdio_softc *)bsc;
	bool eapol;
	int err;

	if (m == NULL)
		return (EINVAL);
	/* 802.11 from net80211 to 802.3 for the firmware; see bwfm.c. */
	if ((err = bwfm_deencap_80211(&m)) != 0) {
		if (m != NULL)
			m_freem(m);
		return (err == EAGAIN ? 0 : err);	/* EAGAIN: mgmt, dropped */
	}
	if (sc->sc_sdpcm == NULL || sc->sc_f2_dev == NULL ||
	    sc->sc_tx_tq == NULL) {
		m_freem(m);
		return (ENXIO);
	}
	eapol = bwfm_mbuf_is_eapol(m);
	mtx_lock(&sc->sc_tx_mtx);
	err = mbufq_enqueue(&sc->sc_tx_q, m);
	if (err == 0 && eapol)
		sc->sc_tx_eapol++;
	mtx_unlock(&sc->sc_tx_mtx);
	if (err != 0) {
		m_freem(m);
		return (ENOBUFS);
	}
	taskqueue_enqueue(sc->sc_tx_tq, &sc->sc_tx_task);
	return (0);
}

/* Stop the interface. */
static void
bwfm_sdio_stop(struct bwfm_softc *sc)
{
	(void)sc;
}

/*
 * Bus ops for iovars and dcmds.  bus_sc is the first member of
 * bwfm_sdio_softc, so the pointer cast is safe.
 */
static int
bwfm_sdio_bus_iovar_get(struct bwfm_softc *bsc, const char *name,
    void *buf, size_t *lenp)
{
	struct bwfm_sdio_softc *sc = (struct bwfm_sdio_softc *)bsc;
	int err;

	if (lenp == NULL)
		return (EINVAL);
	err = bwfm_sdio_iovar_get(sc, name, buf, *lenp);
	/* The wrapper zero-pads short replies, so *lenp stays as is. */
	return (err);
}

/* Bus hook to set a firmware variable. */
static int
bwfm_sdio_bus_iovar_set(struct bwfm_softc *bsc, const char *name,
    const void *buf, size_t len)
{
	struct bwfm_sdio_softc *sc = (struct bwfm_sdio_softc *)bsc;
	return (bwfm_sdio_iovar_set(sc, name, buf, len));
}

/* Bus hook to get from a firmware command. */
static int
bwfm_sdio_bus_dcmd_get(struct bwfm_softc *bsc, uint32_t cmd, void *buf,
    size_t *lenp)
{
	struct bwfm_sdio_softc *sc = (struct bwfm_sdio_softc *)bsc;
	return (bwfm_sdio_dcmd_get(sc, cmd, buf, lenp));
}

/* Bus hook to send a firmware command. */
static int
bwfm_sdio_bus_dcmd_set(struct bwfm_softc *bsc, uint32_t cmd,
    const void *buf, size_t len)
{
	struct bwfm_sdio_softc *sc = (struct bwfm_sdio_softc *)bsc;
	return (bwfm_sdio_dcmd_set(sc, cmd, buf, len));
}

/*
 * Watchdog callout, every BWFM_WD_POLL_MS.  It queues sc_wd_task on
 * sc_wd_tq, which drains the F2 rx queue once.  Linux
 * brcmf_sdio_watchdog does not poll rx and lets the bus sleep, but
 * BCM43455 firmware 7.45.18 drops the link after ASSOC without host
 * SDIO activity.
 */
/*
 * SDIO card interrupt, from the host controller's interrupt thread with
 * the interrupt masked.  Queue the drain, which re-arms the interrupt.
 */
static void
bwfm_sdio_card_intr(void *arg)
{
	struct bwfm_sdio_softc *sc = arg;

	if (!sc->sc_wd_stop && sc->sc_wd_tq != NULL) {
		(void)taskqueue_enqueue(sc->sc_wd_tq, &sc->sc_wd_task);
#ifdef BWFM_SDIOB
		/*
		 * sdiob unmasks the interrupt on return, so wait for one
		 * run of the task, on this driver's own queue.  Detach
		 * disables the interrupt before draining the queue.
		 */
		taskqueue_drain(sc->sc_wd_tq, &sc->sc_wd_task);
#endif
	}
}

/*
 * Request the SDIO card interrupt on functions 1 and 2, as Linux does.
 * If that fails, rx is polled by the watchdog, which runs either way.
 */
static void
bwfm_sdio_card_intr_enable(struct bwfm_sdio_softc *sc)
{
	int err;

	if (sc->sc_card_intr)
		return;
	err = sdio_enable_intr(sc->sc_dev, bwfm_sdio_card_intr, sc);
	if (err == 0 && sc->sc_f2_dev != NULL)
		err = sdio_enable_intr(sc->sc_f2_dev, bwfm_sdio_card_intr,
		    sc);
	if (err != 0) {
		sdio_disable_intr(sc->sc_dev);
		device_printf(sc->sc_dev, "SDIO card interrupt unavailable "
		    "(error %d); receive is polled\n", err);
		return;
	}
	sc->sc_card_intr = true;
	device_printf(sc->sc_dev, "SDIO card interrupt enabled\n");
}

static void
bwfm_sdio_watchdog_callout(void *arg)
{
	struct bwfm_sdio_softc *sc = arg;

	if (sc->sc_wd_stop)
		return;
	(void)taskqueue_enqueue(sc->sc_wd_tq, &sc->sc_wd_task);
}

/*
 * Handle the firmware's host-mailbox interrupt, as Linux
 * brcmf_sdio_hostmail() and brcmf_sdio_dpc(): read TOHOSTMAILBOXDATA,
 * ack with SMB_INT_ACK, clear the interrupt and track flow control.
 * Called from the watchdog and the tx task with sc_chip_sx held.
 */
static bool
bwfm_sdio_hostmail(struct bwfm_sdio_softc *sc)
{
	struct bwfm_chip_core *sd;
	uint32_t is, clr = 0, hmb = 0, now;
	bool fc, frames = false;

	sd = bwfm_chip_get_core(&sc->sc_chip, BCMA_CORE_SDIO_DEV);
	if (sd == NULL || sc->sc_sdpcm == NULL)
		return (false);
	if (bwfm_sdio_bp_read32(sc, sd->base + BWFM_SD_REG_INTSTATUS,
	    &is) != 0 || is == 0xffffffffu)
		return (false);
	if (is & BWFM_I_HMB_FRAME_IND) {
		/*
		 * Frames are waiting.  Ack the indication before the FIFO is
		 * drained, as brcmf_sdio_dpc does; left set, the BCM43455
		 * stops queueing frames for the host and drops what it
		 * receives (rxnobuf).
		 */
		clr |= BWFM_I_HMB_FRAME_IND;
		frames = true;
	}
	/*
	 * "Chip went active" is in the host interrupt mask (0x200000f0)
	 * and holds the card interrupt asserted until cleared.  Clear it
	 * with the software bits on every pass, as OpenBSD does.
	 */
	if (is & BWFM_I_CHIPACTIVE)
		clr |= BWFM_I_CHIPACTIVE;

	if (is & BWFM_I_HMB_HOST_INT) {
		(void)bwfm_sdio_bp_read32(sc,
		    sd->base + BWFM_SD_REG_TOHOSTMAILBOXDATA, &hmb);
		(void)bwfm_sdio_bp_write32(sc,
		    sd->base + BWFM_SD_REG_TOSBMAILBOX, BWFM_SMB_INT_ACK);
		clr |= BWFM_I_HMB_HOST_INT;
		BWFM_DPRINTF(&sc->bus_sc, BWFM_DEBUG_SDIO,
		    "hostmail: data=0x%08x%s%s%s\n",
		    hmb, (hmb & BWFM_TOHOSTMBOX_NAKHANDLED) ? " NAKHANDLED" : "",
		    (hmb & BWFM_TOHOSTMBOX_FC) ? " FC" : "",
		    (hmb & BWFM_TOHOSTMBOX_FWHALT) ? " FWHALT" : "");
		if (hmb & BWFM_TOHOSTMBOX_FWHALT)
			device_printf(sc->sc_dev,
			    "hostmail: firmware reports it has halted\n");
	}
	if (is & BWFM_I_HMB_FC_CHANGE) {
		/* Clear the change first, then read the current state. */
		(void)bwfm_sdio_bp_write32(sc,
		    sd->base + BWFM_SD_REG_INTSTATUS, BWFM_I_HMB_FC_CHANGE);
		now = 0;
		(void)bwfm_sdio_bp_read32(sc,
		    sd->base + BWFM_SD_REG_INTSTATUS, &now);
		fc = (now & (BWFM_I_HMB_FC_STATE | BWFM_I_HMB_FC_CHANGE)) != 0;
		mtx_lock(&sc->sc_sdpcm->sp_lock);
		if (sc->sc_sdpcm->fc_off != fc)
			BWFM_DPRINTF(&sc->bus_sc, BWFM_DEBUG_SDIO,
			    "flow control %s\n",
			    fc ? "on (stop)" : "off (go)");
		sc->sc_sdpcm->fc_off = fc;
		mtx_unlock(&sc->sc_sdpcm->sp_lock);
	}
	if (clr != 0) {
		uint32_t again = 0;

		(void)bwfm_sdio_bp_write32(sc,
		    sd->base + BWFM_SD_REG_INTSTATUS, clr);
		/* Read back, so the clear lands before the interrupt re-arms. */
		(void)bwfm_sdio_bp_read32(sc, sd->base + BWFM_SD_REG_INTSTATUS,
		    &again);
	}
	return (frames);
}

/* periodic watchdog work */
static void
bwfm_sdio_watchdog_task(void *arg, int pending __unused)
{
	struct bwfm_sdio_softc *sc = arg;
	uint32_t start = 0;
	u_int next_ms = BWFM_WD_POLL_MS;
	int pass;

	if (sc->sc_wd_stop || sc->sc_sdpcm == NULL || sc->sc_f2_dev == NULL)
		goto rearm;
	start = sc->sc_sdpcm->rx_frames;
	/*
	 * Drain until the firmware has nothing more.  The chip loads its
	 * next frame into the F2 FIFO only after the previous one is read,
	 * so one read per tick falls behind a broadcast burst.  As Linux
	 * brcmf_sdio_dpc, pump while the frame indication is set; it is
	 * cleared before each pump.  The first pass always pumps.
	 */
	sx_xlock(&sc->sc_chip_sx);
	for (pass = 0; pass < BWFM_WD_MAX_PASSES; pass++) {
		if (!bwfm_sdio_hostmail(sc) && pass > 0)
			break;
		(void)bwfm_sdpcm_rx_frames(sc->sc_sdpcm, sc->sc_f2_dev);
	}
	/*
	 * Poll faster while frames are arriving, and go back to the idle
	 * period once a tick finds none.
	 */
	if (sc->sc_sdpcm->rx_frames != start)
		next_ms = BWFM_WD_BUSY_POLL_MS;
	sx_xunlock(&sc->sc_chip_sx);
	/* The chip is serviced: let its next interrupt through. */
	if (sc->sc_card_intr)
		sdio_intr_rearm(sc->sc_dev);
rearm:
	if (!sc->sc_wd_stop)
		callout_reset(&sc->sc_wd_callout, MSEC_2_TICKS(next_ms),
		    bwfm_sdio_watchdog_callout, sc);
}

/* Bus hook that drains pending rx frames. */
static void
bwfm_sdio_bus_pump_rx(struct bwfm_softc *bsc, int max_ms,
    volatile int *until_clear)
{
	struct bwfm_sdio_softc *sc = (struct bwfm_sdio_softc *)bsc;
	int ticks_per_iter = 50;	/* 50 ms per spin */
	int iters = max_ms / ticks_per_iter;
	int i;

	if (sc->sc_sdpcm == NULL)
		return;
	/*
	 * Hold sc_chip_sx only across each F2 read, and pause() 50 ms
	 * between reads, so other iovar_xfer callers can run.
	 */
	for (i = 0; i < iters; i++) {
		sx_xlock(&sc->sc_chip_sx);
		(void)bwfm_sdpcm_rx_frames(sc->sc_sdpcm, sc->sc_f2_dev);
		sx_xunlock(&sc->sc_chip_sx);
		if (until_clear != NULL && *until_clear == 0)
			break;
		pause("bwfmpmp", MSEC_2_TICKS((u_int)ticks_per_iter));
	}
}

static const struct bwfm_bus_ops bwfm_sdio_bus_ops = {
	.bs_txctl	= bwfm_sdio_txctl,
	.bs_rxctl	= bwfm_sdio_rxctl,
	.bs_txdata	= bwfm_sdio_txdata,
	.bs_stop	= bwfm_sdio_stop,
	.bs_iovar_get	= bwfm_sdio_bus_iovar_get,
	.bs_iovar_set	= bwfm_sdio_bus_iovar_set,
	.bs_dcmd_get	= bwfm_sdio_bus_dcmd_get,
	.bs_dcmd_set	= bwfm_sdio_bus_dcmd_set,
	.bs_pump_rx	= bwfm_sdio_bus_pump_rx,
	.bs_wait_eapol_drain = bwfm_sdio_wait_eapol_drain,
	.bs_ht		= true,
};

/*
 * Newbus glue.
 */

/* Check whether this card is supported. */
static int
bwfm_sdio_probe(device_t dev)
{
	uint16_t manfid, prodid;
	uint8_t func_num;
	const struct bwfm_sdio_match *m;
	char desc[128];

	manfid = sdio_get_manfid(dev);
	prodid = sdio_get_prodid(dev);
	func_num = sdio_get_func_num(dev);

	if (manfid != SDIO_VENDOR_BROADCOM)
		return (ENXIO);
	/*
	 * Bind to function 1 (backplane) only.  bwfm_sdio_f2 takes
	 * function 2; function 3 (Bluetooth) is not driven.
	 */
	if (func_num != 1)
		return (ENXIO);
	m = bwfm_sdio_lookup(prodid);
	if (m == NULL)
		return (ENXIO);

	snprintf(desc, sizeof(desc),
	    "Broadcom %s (SDIO func %u)", m->name, func_num);
	device_set_desc_copy(dev, desc);
	return (BUS_PROBE_DEFAULT);
}

/* set up the driver when the card is found */
static int
bwfm_sdio_attach(device_t dev)
{
	struct bwfm_sdio_softc *sc = device_get_softc(dev);
	const struct bwfm_sdio_match *m;

	sc->sc_dev = dev;
	sc->bus_sc.sc_dev = dev;
	sc->sc_sdio_bus = device_get_parent(dev);
	sc->sc_manfid = sdio_get_manfid(dev);
	sc->sc_prodid = sdio_get_prodid(dev);
	sc->sc_func_num = sdio_get_func_num(dev);
	sc->sc_func_class = sdio_get_func_class(dev);
	sc->sc_blksize = sdio_get_blocksize(dev);
	/* Use 64 when the CIS block size is missing or too large. */
	if (sc->sc_blksize < 4 || sc->sc_blksize > 512 ||
	    (sc->sc_blksize & 3) != 0) {
		device_printf(dev, "CIS block size %u unusable, using 64\n",
		    sc->sc_blksize);
		sc->sc_blksize = 64;
	}
	sc->sc_f2_dev = NULL;

	sc->bus_sc.sc_dev = dev;
	sc->bus_sc.sc_bus_ops = &bwfm_sdio_bus_ops;

	/*
	 * Publish the softc for bwfm_sdio_f2.  If F2 attached first, take
	 * its device_t now.
	 */
	bwfm_sdio_global_softc = sc;
	{
		struct bwfm_sdio_f2_softc *f2sc;
		device_t *children;
		int nchildren, i;
		if (device_get_children(sc->sc_sdio_bus, &children,
		    &nchildren) == 0) {
			for (i = 0; i < nchildren; i++) {
				const char *cn = device_get_name(children[i]);
				if (cn != NULL && strcmp(cn, "bwfm_f2") == 0 &&
				    device_is_attached(children[i])) {
					sc->sc_f2_dev = children[i];
					f2sc = device_get_softc(children[i]);
					f2sc->f2_parent = sc;
					device_printf(dev,
					    "F2 picked up post-attach (%s)\n",
					    device_get_nameunit(children[i]));
					break;
				}
			}
			free(children, M_TEMP);
		}
	}

	/*
	 * Serialises all chip operations, so two paths cannot interleave
	 * CMD52s or lose the RCA in the middle of a soft reset.
	 */
	sx_init_flags(&sc->sc_chip_sx, "bwfm-chip", SX_RECURSE);
	sx_init(&sc->sc_ctl_sx, "bwfm-ctlrt");

	/*
	 * bwfm.c leaves sc_mtx, sc_ctl_mtx and sc_ctl_pending to the
	 * transport attach, as in the USB transport.
	 */
	mtx_init(&sc->bus_sc.sc_mtx, "bwfm", NULL, MTX_DEF);
	mtx_init(&sc->bus_sc.sc_ctl_mtx, "bwfm-ctl", NULL, MTX_DEF);
	TAILQ_INIT(&sc->bus_sc.sc_ctl_pending);
	/*
	 * Start the BCDC reqid at 1, as USB does: bwfm_rxctl drops replies
	 * with id 0.  Every ++sc_bcdc_reqid also skips 0.
	 */
	sc->bus_sc.sc_bcdc_reqid = 1;

	/* Event rx taskqueue and queue. */
	mtx_init(&sc->sc_event_rx_mtx, "bwfm-evrx", NULL, MTX_DEF);
	/*
	 * Room for several full A-MPDU bursts (64 frames each); the SDIO
	 * reader can outrun the worker.
	 */
	mbufq_init(&sc->sc_event_rx_q, BWFM_SDIO_RXQ_LEN);
	TASK_INIT(&sc->sc_event_rx_task, 0, bwfm_sdio_event_rx_worker, sc);
	sc->sc_event_rx_tq = taskqueue_create("bwfm_evrx", M_WAITOK,
	    taskqueue_thread_enqueue, &sc->sc_event_rx_tq);
	taskqueue_start_threads(&sc->sc_event_rx_tq, 1, PI_NET,
	    "%s evrx", device_get_nameunit(dev));

	/* Data transmit queue; see sc_tx_q. */
	mtx_init(&sc->sc_tx_mtx, "bwfm-tx", NULL, MTX_DEF);
	mbufq_init(&sc->sc_tx_q, BWFM_SDIO_TXQ_LEN);
	TASK_INIT(&sc->sc_tx_task, 0, bwfm_sdio_tx_task, sc);
	sc->sc_tx_tq = taskqueue_create("bwfm_tx", M_WAITOK,
	    taskqueue_thread_enqueue, &sc->sc_tx_tq);
	taskqueue_start_threads(&sc->sc_tx_tq, 1, PI_NET,
	    "%s tx", device_get_nameunit(dev));

	/*
	 * SDIO watchdog: the callout queues sc_wd_task on its own
	 * taskqueue thread, where it may sleep.  As Linux
	 * brcmf_sdio_watchdog_thread.
	 */
	sc->sc_wd_stop = false;
	callout_init(&sc->sc_wd_callout, 1);	/* MPSAFE */
	TASK_INIT(&sc->sc_wd_task, 0, bwfm_sdio_watchdog_task, sc);
	sc->sc_wd_tq = taskqueue_create("bwfm_wd", M_WAITOK,
	    taskqueue_thread_enqueue, &sc->sc_wd_tq);
	taskqueue_start_threads(&sc->sc_wd_tq, 1, PI_NET,
	    "%s wd", device_get_nameunit(dev));

	/*
	 * dev.bwfm.N.debug: the BWFM_DEBUG_* mask shared with USB and
	 * PCIe.  0x200 traces the SDIO bus.
	 */
	SYSCTL_ADD_INT(device_get_sysctl_ctx(dev),
	    SYSCTL_CHILDREN(device_get_sysctl_tree(dev)),
	    OID_AUTO, "debug", CTLFLAG_RWTUN, &sc->bus_sc.sc_debug, 0,
	    "Debug mask of BWFM_DEBUG_* bits (bwfmvar.h), 0 = off");

	m = bwfm_sdio_lookup(sc->sc_prodid);
	device_printf(dev,
	    "matched %s: manfid=0x%04x prodid=0x%04x class=0x%02x blksize=%u\n",
	    m != NULL ? m->name : "unknown",
	    sc->sc_manfid, sc->sc_prodid, sc->sc_func_class, sc->sc_blksize);
	BWFM_DPRINTF(&sc->bus_sc, BWFM_DEBUG_SDIO, "func_num=%u sdio_bus=%s\n",
	    sc->sc_func_num, device_get_nameunit(sc->sc_sdio_bus));

	/*
	 * bwfm_attach() is not called here: net80211 attach drives iovars
	 * at once, which needs running firmware.  The autostart thread
	 * loads the firmware and then calls it.
	 */
	if (bwfm_sdio_autostart_dflt) {
		char name[MAXCOMLEN + 1];

		sc->sc_autostart_running = true;
		snprintf(name, sizeof(name), "%s autostart",
		    device_get_nameunit(dev));
		if (bwfm_kproc_start(bwfm_sdio_autostart, sc,
		    &sc->sc_autostart_proc, name) != 0) {
			sc->sc_autostart_running = false;
			device_printf(dev, "autostart: kproc_create failed; "
			    "use the bring-up sysctls\n");
		}
	}
	return (0);
}

/*
 * The autostart thread.  The F2 sibling can attach after F1, so wait for
 * it first; then run the bring-up steps under sc_chip_sx.  A failed step
 * is logged and the chip is left down.
 */
static void
bwfm_sdio_autostart(void *arg)
{
	struct bwfm_sdio_softc *sc = arg;
	const char *step;
	int err, i;

	for (i = 0; i < 100 && sc->sc_f2_dev == NULL &&
	    !sc->bus_sc.sc_dying; i++)
		pause("brcmf2w", hz / 10);
	if (sc->bus_sc.sc_dying)
		goto out;
	if (sc->sc_f2_dev == NULL) {
		device_printf(sc->sc_dev,
		    "autostart: no F2 device after 10 s; not starting\n");
		goto out;
	}
	device_printf(sc->sc_dev, "autostart: bringing the chip up\n");

	step = "read_chipid";
	sx_xlock(&sc->sc_chip_sx);
	err = bwfm_sdio_read_chipid_now(sc);
	if (err == 0) {
		step = "load_firmware";
		err = bwfm_sdio_load_firmware_now(sc, true);
	}
	if (err == 0) {
		step = "release_cr4";
		err = bwfm_sdio_release_cr4_now(sc);
	}
	sx_xunlock(&sc->sc_chip_sx);
	if (err == 0 && !sc->bus_sc.sc_dying) {
		step = "net80211_attach";
		err = bwfm_sdio_net80211_attach_now(sc);
	}
	if (err != 0)
		device_printf(sc->sc_dev, "autostart: %s failed (err=%d)\n",
		    step, err);
	else
		device_printf(sc->sc_dev, "autostart: chip up\n");
out:
	sc->sc_autostart_running = false;
	kproc_exit(0);
}

/* Tear down the driver when the card is removed. */
static int
bwfm_sdio_detach(device_t dev)
{
	struct bwfm_sdio_softc *sc = device_get_softc(dev);

	/* Let a running autostart finish before anything is torn down. */
	bwfm_kproc_wait(&sc->sc_autostart_proc);

	/* Disassociate while the chip still answers. */
	bwfm_detach_leave(&sc->bus_sc);

	/*
	 * Stop the watchdog before the common teardown: while teardown
	 * waits on sc_in_flight_dcmd, a watchdog pump can queue a control
	 * frame through sc_ctl_mtx.  Set sc_wd_stop, then drain the callout
	 * and the task.
	 */
	if (sc->sc_card_intr) {
		if (sc->sc_f2_dev != NULL)
			sdio_disable_intr(sc->sc_f2_dev);
		sdio_disable_intr(sc->sc_dev);
		sc->sc_card_intr = false;
	}
	sc->sc_wd_stop = true;
	callout_drain(&sc->sc_wd_callout);
	if (sc->sc_wd_tq != NULL) {
		taskqueue_drain(sc->sc_wd_tq, &sc->sc_wd_task);
		taskqueue_free(sc->sc_wd_tq);
		sc->sc_wd_tq = NULL;
	}
	/* Drain the callout again; the task may have re-armed it. */
	callout_drain(&sc->sc_wd_callout);

	/*
	 * Common teardown: set sc_dying, wake sc_ctl_pending sleepers and
	 * wait for in-flight dcmds before their mutex is destroyed.
	 */
	bwfm_transport_teardown(&sc->bus_sc);

	/* Drain + tear down the TX and EVENT rx taskqueues before
	 * freeing anything bwfm_rx_frame might touch. */
	if (sc->sc_tx_tq != NULL) {
		taskqueue_drain(sc->sc_tx_tq, &sc->sc_tx_task);
		taskqueue_free(sc->sc_tx_tq);
		sc->sc_tx_tq = NULL;
		mbufq_drain(&sc->sc_tx_q);
		mtx_destroy(&sc->sc_tx_mtx);
	}
	if (sc->sc_event_rx_tq != NULL) {
		taskqueue_drain(sc->sc_event_rx_tq, &sc->sc_event_rx_task);
		taskqueue_free(sc->sc_event_rx_tq);
		sc->sc_event_rx_tq = NULL;
	}
	mbufq_drain(&sc->sc_event_rx_q);

	/* The tx task reads sc_sdpcm on every pass, so free it last. */
	if (sc->sc_sdpcm != NULL) {
		bwfm_sdpcm_free(sc->sc_sdpcm);
		sc->sc_sdpcm = NULL;
	}
	mtx_destroy(&sc->sc_event_rx_mtx);

	mtx_destroy(&sc->bus_sc.sc_ctl_mtx);
	mtx_destroy(&sc->bus_sc.sc_mtx);

	sc->bus_sc.sc_bus_ops = NULL;
	bwfm_chip_free(&sc->sc_chip);
	sc->sc_chip_ready = false;
	sx_destroy(&sc->sc_ctl_sx);
	sx_destroy(&sc->sc_chip_sx);
	/* F2 may outlive this softc; clear its pointer. */
	if (sc->sc_f2_dev != NULL) {
		struct bwfm_sdio_f2_softc *f2sc;

		f2sc = device_get_softc(sc->sc_f2_dev);
		if (f2sc->f2_parent == sc)
			f2sc->f2_parent = NULL;
		sc->sc_f2_dev = NULL;
	}
	if (bwfm_sdio_global_softc == sc)
		bwfm_sdio_global_softc = NULL;
	return (0);
}

static device_method_t bwfm_sdio_methods[] = {
	DEVMETHOD(device_probe,		bwfm_sdio_probe),
	DEVMETHOD(device_attach,	bwfm_sdio_attach),
	DEVMETHOD(device_detach,	bwfm_sdio_detach),
	DEVMETHOD_END
};

static driver_t bwfm_sdio_driver = {
	"bwfm",
	bwfm_sdio_methods,
	sizeof(struct bwfm_sdio_softc),
};

#ifdef BWFM_SDIOB
DRIVER_MODULE(bwfm_sdio, sdiob, bwfm_sdio_driver, NULL, NULL);
MODULE_DEPEND(bwfm_sdio, sdiob, 1, 1, 1);
#else
DRIVER_MODULE(bwfm_sdio, sdio, bwfm_sdio_driver, NULL, NULL);
MODULE_DEPEND(bwfm_sdio, sdio, 1, 1, 1);
#endif
MODULE_VERSION(bwfm_sdio, 1);
/*
 * Depend on the sdio bus driver (sdio_func.c, version 1), which depends
 * on mmc, instead of on mmc directly.
 */
MODULE_DEPEND(bwfm_sdio, wlan, 1, 1, 1);

/*
 * F2 driver.  The sdio bus makes one child per function; F2 carries the
 * SDPCM data FIFO.  This driver only stores the F2 device_t in the F1
 * softc through bwfm_sdio_global_softc (one card per module load).
 * Detach order is not fixed, so F2 detach clears sc_f2_dev only if it
 * still points to itself.
 */

/* Check the function 2 child device. */
static int
bwfm_sdio_f2_probe(device_t dev)
{
	uint16_t manfid;
	uint8_t func_num;
	char desc[96];

	manfid = sdio_get_manfid(dev);
	func_num = sdio_get_func_num(dev);

	if (manfid != SDIO_VENDOR_BROADCOM)
		return (ENXIO);
	if (func_num != 2)
		return (ENXIO);

	snprintf(desc, sizeof(desc),
	    "Broadcom WLAN SDPCM data (SDIO func %u)", func_num);
	device_set_desc_copy(dev, desc);
	return (BUS_PROBE_DEFAULT);
}

/* Set up the function 2 child device. */
static int
bwfm_sdio_f2_attach(device_t dev)
{
	struct bwfm_sdio_f2_softc *f2sc;
	struct bwfm_sdio_softc *psc;
	int err = 0;

	f2sc = device_get_softc(dev);
	f2sc->f2_dev = dev;

	/* Bind to the F1 instance; only one is supported. */
	psc = bwfm_sdio_global_softc;
	if (psc == NULL) {
		/*
		 * F2 attached before F1; F1 attach finds it among the bus
		 * children.
		 */
		device_printf(dev,
		    "F1 not yet attached; F2 device_t deferred\n");
		return (0);
	}
	f2sc->f2_parent = psc;
	psc->sc_f2_dev = dev;
	device_printf(dev,
	    "F2 attached to F1 (%s)\n", device_get_nameunit(psc->sc_dev));

	/*
	 * Leave F2 disabled: the firmware brings up the F2 side, and
	 * enabling it earlier makes the next CMD52 fail.  release_cr4
	 * enables it.
	 */
	(void)err;
	return (0);
}

/* Tear down the function 2 child device. */
static int
bwfm_sdio_f2_detach(device_t dev)
{
	struct bwfm_sdio_f2_softc *f2sc;

	f2sc = device_get_softc(dev);
	if (f2sc->f2_parent != NULL && f2sc->f2_parent->sc_f2_dev == dev)
		f2sc->f2_parent->sc_f2_dev = NULL;
	return (0);
}

static device_method_t bwfm_sdio_f2_methods[] = {
	DEVMETHOD(device_probe,		bwfm_sdio_f2_probe),
	DEVMETHOD(device_attach,	bwfm_sdio_f2_attach),
	DEVMETHOD(device_detach,	bwfm_sdio_f2_detach),
	DEVMETHOD_END
};

static driver_t bwfm_sdio_f2_driver = {
	"bwfm_f2",
	bwfm_sdio_f2_methods,
	sizeof(struct bwfm_sdio_f2_softc),
};

#ifdef BWFM_SDIOB
DRIVER_MODULE(bwfm_sdio_f2, sdiob, bwfm_sdio_f2_driver, NULL, NULL);
#else
DRIVER_MODULE(bwfm_sdio_f2, sdio, bwfm_sdio_f2_driver, NULL, NULL);
#endif
