/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kyle Crenshaw <b1nc0d3x@gmail.com>
 *
 * Broadcom FullMAC PCIe transport glue for bwfm.
 *
 * Maps BAR0 (registers) and BAR2 (chip RAM), walks the backplane cores,
 * loads the firmware and starts the ARM, then hands the shared-memory
 * handshake and MSGBUF rings to bwfm_pci_msgbuf.c.  Only the BCM43602
 * has the full bring-up; the other IDs attach for probing only.
 */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/kernel.h>
#include <sys/kthread.h>
#include <sys/kdb.h>
#include <sys/bus.h>
#include <sys/endian.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mbuf.h>
#include <sys/module.h>
#include <sys/mutex.h>
#include <sys/priv.h>
#include <sys/rman.h>
#include <sys/sbuf.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <sys/taskqueue.h>
#include <sys/firmware.h>

#include <machine/bus.h>
#if defined(__amd64__) || defined(__i386__)
#include <machine/cpufunc.h>	/* inb / outb */
#endif
#include <machine/resource.h>

#include <net/if.h>
#include <net/if_var.h>
#include <net/if_media.h>
#include <net/ethernet.h>

#include <net80211/ieee80211_var.h>
#include <net80211/ieee80211_input.h>

#include <dev/pci/pcireg.h>
#include <dev/pci/pcivar.h>

#include <contrib/dev/acpica/include/acpi.h>
#include <dev/acpica/acpivar.h>

#include "bwfmvar.h"
#include "bwfmreg.h"
#include "bwfm_pci_msgbuf.h"
#include <net80211/ieee80211_fullmac.h>

#define	BWFM_PCI_DESC	"Broadcom FullMAC PCIe"

/* Forward declarations. */
static int bwfm_pci_sysctl_net80211_detach(SYSCTL_HANDLER_ARGS);
static void bwfm_pci_preinit_dcmds(struct bwfm_pci_softc *sc);

/* Loader tunables.  Attach-time steps that can wedge the host go here. */
static int bwfm_pci_attach_appu_warm_dflt = 1;
SYSCTL_NODE(_hw, OID_AUTO, bwfm_pci, CTLFLAG_RD, 0, "bwfm_pci driver tunables");
SYSCTL_INT(_hw_bwfm_pci, OID_AUTO, attach_appu_warm, CTLFLAG_RDTUN,
    &bwfm_pci_attach_appu_warm_dflt, 0,
    "Run APPU warm sequence at attach.  Default 1 (safe, proven).  "
    "Set to 0 in loader.conf to disable if it ever regresses.");

/*
 * Bring the chip all the way up after attach (firmware, msgbuf, WLC_UP,
 * net80211).  0 leaves it down; set hw.bwfm_pci.autostart=0 at the loader
 * if bring-up hangs at boot.
 */
static int bwfm_pci_autostart_dflt = 1;
SYSCTL_INT(_hw_bwfm_pci, OID_AUTO, autostart, CTLFLAG_RDTUN,
    &bwfm_pci_autostart_dflt, 0,
    "Bring the chip up (firmware, msgbuf, net80211) after attach.  "
    "0 leaves the chip down.");
/*
 * Bring-up always runs in the autostart thread, never in attach, so a hang
 * cannot block every boot.
 */

/* Vendor IDs. */
#define	BWFM_PCI_VENDOR_BROADCOM	0x14e4

/*
 * Device IDs.  Some IDs cover several silicon revisions; the chipid
 * register tells them apart.  Linux uses 0x43ec for BCM4356, 0x43e9 for
 * BCM4358 and calls 0x4415 BCM43596.
 */
#define	BWFM_PCI_DEVICE_BCM4350	0x43a3	/* BCM4350 */
#define	BWFM_PCI_DEVICE_BCM43602	0x43ba	/* BCM43602 */
#define	BWFM_PCI_DEVICE_BCM4366C	0x4415	/* Linux: BCM43596 */
#define	BWFM_PCI_DEVICE_BCM4366B	0x43c3	/* BCM4366b */
#define	BWFM_PCI_DEVICE_BCM4365	0x43ca	/* BCM4365 */
#define	BWFM_PCI_DEVICE_BCM4364	0x4464	/* BCM4364 */

struct bwfm_pci_devmatch {
	uint16_t	devid;
	const char	*desc;
};

static const struct bwfm_pci_devmatch bwfm_pci_devs[] = {
	{ BWFM_PCI_DEVICE_BCM4350,   "Broadcom BCM4350 802.11ac"   },
	{ BWFM_PCI_DEVICE_BCM43602,  "Broadcom BCM43602 802.11ac"  },
	{ BWFM_PCI_DEVICE_BCM4366C,  "Broadcom BCM4366c 802.11ac"  },
	{ BWFM_PCI_DEVICE_BCM4366B,  "Broadcom BCM4366b 802.11ac"  },
	{ BWFM_PCI_DEVICE_BCM4365,   "Broadcom BCM4365 802.11ac"   },
	{ BWFM_PCI_DEVICE_BCM4364,   "Broadcom BCM4364 802.11ac"   },
};

/*
 * Per-chip parameters.  bringup_supported is true only where the full
 * bring-up sequence has been tested; other chips are probed only.
 * mem_core is the memory core powered up for download: SOCRAM (0x80e) on
 * the 43602.  0x81a is called BUF_MEM here, but Linux bcma.h names it
 * USB20_DEV, so it is unverified.
 */
struct bwfm_pci_chip_info {
	uint16_t	devid;
	uint32_t	rambase;	/* TCM base for fw upload */
	uint16_t	mem_core;	/* SOCRAM / BUF_MEM ID */
	const char     *fw_name;	/* firmware_get() name */
	bool		bringup_supported;
	const char     *notes;
};

static const struct bwfm_pci_chip_info bwfm_pci_chip_table[] = {
	/* BCM43602: Apple A1398, MacBookPro11,3-11,5 and 12,1.  Tested. */
	{ .devid		= BWFM_PCI_DEVICE_BCM43602,
	  .rambase		= 0x180000,
	  .mem_core		= 0x80e,	/* BWFM_CORE_SOCRAM */
	  .fw_name		= "brcmfmac43602_pcie",
	  .bringup_supported	= true,
	  .notes		= "43602 - fully supported"
	},

	/*
	 * Probe only.  Bring-up needs the right rambase, firmware and
	 * memory core, then bringup_supported set.
	 */
	{ BWFM_PCI_DEVICE_BCM4350,   0x0, 0x81a, "brcmfmac4350_pcie", false,
	  "4350 - probe only" },
	{ BWFM_PCI_DEVICE_BCM4366C,  0x0, 0x81a, "brcmfmac4366c_pcie", false,
	  "4366c - probe only" },
	{ BWFM_PCI_DEVICE_BCM4366B,  0x0, 0x81a, "brcmfmac4366b_pcie", false,
	  "4366b - probe only" },
	{ BWFM_PCI_DEVICE_BCM4365,   0x0, 0x81a, "brcmfmac4365_pcie", false,
	  "4365 - probe only" },
	{ BWFM_PCI_DEVICE_BCM4364,   0x0, 0x81a, "brcmfmac4364_pcie", false,
	  "4364 - probe only" },
};

/* Look up the chip table by device ID.  NULL means a stale sc_devid. */
static const struct bwfm_pci_chip_info *
bwfm_pci_chip_lookup(uint16_t devid)
{
	int i;
	for (i = 0; i < (int)nitems(bwfm_pci_chip_table); i++) {
		if (bwfm_pci_chip_table[i].devid == devid)
			return (&bwfm_pci_chip_table[i]);
	}
	return (NULL);
}

/* BAR0 is the register window, BAR2 is chip RAM. */
#define	BWFM_PCI_BAR0_RID	PCIR_BAR(0)
#define	BWFM_PCI_BAR2_RID	PCIR_BAR(2)

/*
 * BAR0 is a 4 KB window onto the backplane.  The window base is set at
 * PCI config offset 0x80 (not a BAR0 offset); the low 12 bits of the
 * target address are then used as the BAR0 offset.
 */
#define	BWFM_PCI_BAR0_WINDOW		0x80
#define	BWFM_PCI_BAR0_WINDOW_MASK	0xfffff000	/* top 20 bits */
#define	BWFM_PCI_BAR0_WINDOW_OFF_MASK	0x00000fff	/* low 12 bits */

/* Endpoint config-space registers (Linux pcie.c LINK_STATUS_CTRL). */
#define	BWFM_PCI_PCIE2_LINK_STATUS_CTRL	0xbc
#define	BWFM_PCI_PCIE2_LINK_UP		0x00000001

/* Backplane core base addresses (AI-style chips). */
#define	BWFM_BACKPLANE_CHIPCOMMON	0x18000000

/* ChipCommon register layout (offsets within the core). */
#define	BWFM_CC_REG_CHIPID		0x00
#define	BWFM_CC_REG_EROMPTR		0xfc
#define	BWFM_CC_CHIPID_ID_MASK		0x0000ffff
#define	BWFM_CC_CHIPID_REV_SHIFT	16
#define	BWFM_CC_CHIPID_REV_MASK		0x000f0000
#define	BWFM_CC_CHIPID_PKG_SHIFT	20
#define	BWFM_CC_CHIPID_PKG_MASK		0x00f00000
#define	BWFM_CC_CHIPID_NCORES_SHIFT	24
#define	BWFM_CC_CHIPID_NCORES_MASK	0x0f000000
#define	BWFM_CC_CHIPID_TYPE_SHIFT	28
#define	BWFM_CC_CHIPID_TYPE_MASK	0xf0000000

/*
 * EROM descriptors.  The EROM lists every backplane core; its address
 * is in ChipCommon[0xfc].  The low 4 bits of each word give the type.
 * COMPONENT descriptors come in pairs, ADDRESS gives a core base.
 */
#define	BWFM_EROM_DESC_TYPE_MSK		0x0000000fU
#define	BWFM_EROM_DESC_VALID		0x00000001U
#define	BWFM_EROM_DESC_COMPONENT	0x00000001U
#define	BWFM_EROM_DESC_MASTER_PORT	0x00000003U
#define	BWFM_EROM_DESC_ADDRESS		0x00000005U
#define	BWFM_EROM_DESC_ADDRSIZE_GT32	0x00000008U
#define	BWFM_EROM_DESC_EOT		0x0000000fU
#define	BWFM_EROM_COMP_PARTNUM		0x000fff00U
#define	BWFM_EROM_COMP_PARTNUM_S	8
#define	BWFM_EROM_COMP_REVISION		0xff000000U
#define	BWFM_EROM_COMP_REVISION_S	24
#define	BWFM_EROM_SLAVE_ADDR_BASE	0xfffff000U
#define	BWFM_EROM_SLAVE_SIZE_TYPE	0x00000030U
#define	BWFM_EROM_SLAVE_SIZE_DESC	3
#define	BWFM_EROM_SLAVE_TYPE_MASK	0x000000c0U
#define	BWFM_EROM_SLAVE_TYPE_SHIFT	6
#define	BWFM_EROM_SLAVE_TYPE_SLAVE	0
#define	BWFM_EROM_SLAVE_TYPE_BRIDGE	1
#define	BWFM_EROM_SLAVE_TYPE_SWRAP	2
#define	BWFM_EROM_SLAVE_TYPE_MWRAP	3

/* BCMA core IDs on BCM43602. */
#define	BWFM_CORE_CHIPCOMMON		0x800
#define	BWFM_CORE_SOCRAM		0x80e
#define	BWFM_CORE_D11			0x812
#define	BWFM_CORE_PMU			0x827
#define	BWFM_CORE_ARM_CM3		0x82a
#define	BWFM_CORE_PHY_AC		0x83b
#define	BWFM_CORE_PCIE2			0x83c
#define	BWFM_CORE_ARM_CR4		0x83e
#define	BWFM_CORE_GCI			0x840

/* Cores found by bwfm_pci_walk_cores().  BCM43602 has about 6. */
#define	BWFM_PCI_MAX_CORES	32

struct bwfm_pci_core {
	uint16_t	id;
	uint8_t		rev;
	uint32_t	base;
	uint32_t	wrap;
};

/*
 * ChipCommon chip IDs.  Five-digit parts store the decimal number
 * (BCM43602 is 0xaa52), four-digit parts the hex digits (0x4366).
 */
#define	BWFM_CHIP_BCM43602		0xaa52
#define	BWFM_CHIP_BCM4350		0x4350
#define	BWFM_CHIP_BCM4356		0x4356
#define	BWFM_CHIP_BCM4358		0x4358
#define	BWFM_CHIP_BCM4365		0x4365
#define	BWFM_CHIP_BCM4366		0x4366

/*
 * Start of the fixed PCIe2-core region in BAR0 (0x80-0x2ff on BCM43602).
 * 0x0-0x7f follows the window.
 */
#define	BWFM_PCI_SNAP_BASE	0x80

struct bwfm_pci_softc {
	struct bwfm_softc	 bus_sc;	/* shared core state, first */
	device_t		 sc_dev;

	struct resource		*sc_bar0;
	bus_space_tag_t		 sc_bar0_t;
	bus_space_handle_t	 sc_bar0_h;

	struct resource		*sc_bar2;
	bus_space_tag_t		 sc_bar2_t;
	bus_space_handle_t	 sc_bar2_h;

	int			 sc_msix_count;
	bool			 sc_msi;	/* MSI; INTx if no vectors */
	struct resource		*sc_irq;
	int			 sc_irq_rid;
	void			*sc_irq_handle;

	uint16_t		 sc_devid;
	uint8_t			 sc_revid;
	const struct bwfm_pci_chip_info *sc_chip;	/* per-chip params */

	/*
	 * attach() does not touch BAR0: on Apple machines the BCM43602 is
	 * gated until EC.APWC is set, and a BAR0 read then master-aborts.
	 */
	bool			 sc_chip_alive;
	/*
	 * Set once bring-up reaches wait_fw_ready, cleared by cold_reattach.
	 * Uploading over running firmware can hang the host.
	 */
	bool			 sc_fw_running;
	/* The autostart thread is running; detach waits for it. */
	bool			 sc_autostart_running;
	struct proc		*sc_autostart_proc;
	/* Firmware image, held from the first upload until detach. */
	const struct firmware	*sc_fw;
	/* Firmware shared RAM address from TCM[ramsize - 4]. */
	uint32_t		 sc_fw_sharedram;
	/*
	 * RAM size, saved before firmware load.  Querying it after the
	 * firmware boots halts the CR4.
	 */
	uint32_t		 sc_fw_ramsize;

	struct bwfm_pci_core	 sc_cores[BWFM_PCI_MAX_CORES];
	int			 sc_ncores;

	struct bwfm_pci_msgbuf	 sc_msgbuf;

	/*
	 * Transmit flow ring queues.  net80211 calls transmit holding its
	 * TX lock and making a ring sleeps, so frames wait here until
	 * sc_flow_task makes the ring.  Index 0 is data, 1 is EAPOL.
	 */
#define	BWFM_PCI_FLOWQ_LEN	64
	struct mtx		 sc_flowq_mtx;
	struct mbufq		 sc_flowq[2];
	bool			 sc_flowq_busy[2];
	/* A ring or the pktid table filled; TX_STATUS kicks the flow task. */
	volatile u_int		 sc_tx_blocked;
	/* Stations that left the access point, for the flow task. */
#define	BWFM_PCI_PEER_GONE_MAX	16
	uint8_t			 sc_peer_gone[BWFM_PCI_PEER_GONE_MAX][6];
	int			 sc_peer_gone_n;
	struct task		 sc_flow_task;
	/*
	 * Msgbuf gate, under sc_flowq_mtx.  cold_reattach closes it and
	 * waits for sc_gate_busy to drain before freeing the rings.  While
	 * closed, frames are dropped and commands fail with ENXIO except on
	 * sc_gate_owner.
	 */
	bool			 sc_gate_closed;
	u_int			 sc_gate_busy;
	struct thread		*sc_gate_owner;
	bool			 sc_reattaching;

	/*
	 * Firmware crash recovery after sc_crash_recover_threshold DCMD
	 * timeouts in a row (0 disables).  Runs on its own taskqueue since
	 * cold_reattach drains taskqueue_thread.
	 */
	struct taskqueue	*sc_recover_tq;
	struct task		 sc_crash_recover_task;
	uint32_t		 sc_crash_recover_threshold;
	uint32_t		 sc_crash_recover_events;
	u_int			 sc_crash_recover_pending;
};

#define	SC_TO_PCI(sc)	__containerof((sc), struct bwfm_pci_softc, bus_sc)

/* PCIe trace, shown when BWFM_DEBUG_PCI is set.  Takes the PCIe softc. */
#define	BWFM_PCI_DPRINTF(pci_sc, ...)	\
	BWFM_DPRINTF(&(pci_sc)->bus_sc, BWFM_DEBUG_PCI, __VA_ARGS__)

/*
 * Apple platform unlock.  On MacBook Pros with the BCM43602 the PCIe
 * link is gated at boot and BAR0 reads return 0xffffffff even in D0.
 * The DSDT APPU method on the parent bridge clears LDIS, sets EC.APWC
 * and polls until the link trains.
 */

/*
 * Apple EC access through the ACPI EC ports 0x62 (data) and 0x66
 * (command/status).  The chip's memory decoder stays gated until EC RAM
 * byte 0x03 bit 0 (APWC) is set.  The AML paths that set it also touch
 * the chip and master-abort, so write the EC directly.
 */
#define	BWFM_EC_DATA	0x62
#define	BWFM_EC_CMD	0x66
#define	BWFM_EC_S_OBF	0x01		/* status: output buffer full */
#define	BWFM_EC_S_IBF	0x02		/* status: input buffer full */
#define	BWFM_EC_C_RD	0x80		/* command: read EC byte */
#define	BWFM_EC_C_WR	0x81		/* command: write EC byte */

#define	BWFM_EC_APWC_OFFSET	0x03	/* AirPort power control */
#define	BWFM_EC_APWC_BIT	0x01

#if defined(__amd64__) || defined(__i386__)
static int
bwfm_pci_ec_wait_ibf(void)
{
	int t;

	for (t = 0; t < 10000; t++) {	/* up to 100 ms */
		if ((inb(BWFM_EC_CMD) & BWFM_EC_S_IBF) == 0)
			return (0);
		DELAY(10);
	}
	return (ETIMEDOUT);
}

static int
bwfm_pci_ec_wait_obf(void)
{
	int t;

	for (t = 0; t < 10000; t++) {	/* up to 100 ms */
		if ((inb(BWFM_EC_CMD) & BWFM_EC_S_OBF) != 0)
			return (0);
		DELAY(10);
	}
	return (ETIMEDOUT);
}

static int
bwfm_pci_ec_read_byte(uint8_t off, uint8_t *out)
{
	int error;

	if ((error = bwfm_pci_ec_wait_ibf()) != 0)
		return (error);
	outb(BWFM_EC_CMD, BWFM_EC_C_RD);
	if ((error = bwfm_pci_ec_wait_ibf()) != 0)
		return (error);
	outb(BWFM_EC_DATA, off);
	if ((error = bwfm_pci_ec_wait_obf()) != 0)
		return (error);
	*out = inb(BWFM_EC_DATA);
	return (0);
}

static int
bwfm_pci_ec_write_byte(uint8_t off, uint8_t val)
{
	int error;

	if ((error = bwfm_pci_ec_wait_ibf()) != 0)
		return (error);
	outb(BWFM_EC_CMD, BWFM_EC_C_WR);
	if ((error = bwfm_pci_ec_wait_ibf()) != 0)
		return (error);
	outb(BWFM_EC_DATA, off);
	if ((error = bwfm_pci_ec_wait_ibf()) != 0)
		return (error);
	outb(BWFM_EC_DATA, val);
	return (bwfm_pci_ec_wait_ibf());
}
#else
static int bwfm_pci_ec_read_byte(uint8_t off __unused,
    uint8_t *out __unused) { return (ENOTSUP); }
static int bwfm_pci_ec_write_byte(uint8_t off __unused,
    uint8_t val __unused) { return (ENOTSUP); }
#endif

/*
 * The DSDT APPU method in C:
 *   1. Set EC.APWC = 1.
 *   2. Wait 250 ms.
 *   3. Poll up to 10 s for link active on the parent bridge and the
 *      chip vendor ID in config space.
 *   4. On failure set APWC = 0, wait 263 ms, retry (5 attempts).
 * Evaluating APPU through ACPICA holds the interpreter lock for the
 * whole poll and panics with a spin lock held too long.
 */
#define BWFM_APPU_PERST_SLEEP_US   250000
#define BWFM_APPU_POLL_INTERVAL_US 10000
#define BWFM_APPU_POLL_ITERS       1000
#define BWFM_APPU_OFF_SLEEP_US     263000
#define BWFM_APPU_MAX_ATTEMPTS     5

static int
bwfm_pci_apple_appu_warm(struct bwfm_pci_softc *sc)
{
	device_t dev = sc->sc_dev;
	uint8_t b;
	uint16_t vid;
	int attempt, iter, error;
	bool link_up;

	for (attempt = 0; attempt < BWFM_APPU_MAX_ATTEMPTS; attempt++) {
		device_printf(dev, "APPU: attempt %d/%d - writing APWC=1\n",
		    attempt + 1, BWFM_APPU_MAX_ATTEMPTS);

		error = bwfm_pci_ec_read_byte(BWFM_EC_APWC_OFFSET, &b);
		if (error != 0) {
			device_printf(dev, "APPU: EC read failed rc=%d\n", error);
			return (error);
		}
		error = bwfm_pci_ec_write_byte(BWFM_EC_APWC_OFFSET,
		    b | BWFM_EC_APWC_BIT);
		if (error != 0) {
			device_printf(dev, "APPU: EC write APWC=1 failed rc=%d\n",
			    error);
			return (error);
		}

		/* Step 2. */
		DELAY(BWFM_APPU_PERST_SLEEP_US);

		/*
		 * Step 3.  Config space answers 0xffff until the chip
		 * finishes ROM boot, and reads of it cannot wedge.
		 */
		link_up = false;
		for (iter = 0; iter < BWFM_APPU_POLL_ITERS; iter++) {
			vid = pci_read_config(dev, PCIR_VENDOR, 2);
			if (vid != 0xffff && vid != 0x0000) {
				link_up = true;
				break;
			}
			DELAY(BWFM_APPU_POLL_INTERVAL_US);
		}

		if (link_up) {
			device_printf(dev,
			    "APPU: link up after %d ms - chip vendor=0x%04x, "
			    "chip is WARM\n",
			    (iter + 1) * (BWFM_APPU_POLL_INTERVAL_US / 1000),
			    vid);
			return (0);
		}

		device_printf(dev,
		    "APPU: attempt %d timed out after 10s - APWC=0 and retry\n",
		    attempt + 1);

		/* Step 4. */
		error = bwfm_pci_ec_read_byte(BWFM_EC_APWC_OFFSET, &b);
		if (error == 0) {
			(void)bwfm_pci_ec_write_byte(BWFM_EC_APWC_OFFSET,
			    b & ~BWFM_EC_APWC_BIT);
		}
		DELAY(BWFM_APPU_OFF_SLEEP_US);
	}

	device_printf(dev,
	    "APPU: chip failed to come up after %d attempts - stays cold\n",
	    BWFM_APPU_MAX_ATTEMPTS);
	return (ETIMEDOUT);
}

/*
 * BAR0 window helpers.  No lock guards the window; the interrupt path
 * uses only the fixed PCIe2 offsets at 0x90 and up.
 */

static void
bwfm_pci_set_window(struct bwfm_pci_softc *sc, uint32_t addr)
{
	uint32_t want = addr & BWFM_PCI_BAR0_WINDOW_MASK;

		/* The DSDT WAPS method moves the window the same way. */
	pci_write_config(sc->sc_dev, BWFM_PCI_BAR0_WINDOW, want, 4);
	(void)pci_read_config(sc->sc_dev, BWFM_PCI_BAR0_WINDOW, 4);
}

static uint32_t
bwfm_pci_read_core32(struct bwfm_pci_softc *sc, uint32_t backplane_addr)
{
	bwfm_pci_set_window(sc, backplane_addr);
	return (bus_space_read_4(sc->sc_bar0_t, sc->sc_bar0_h,
	    backplane_addr & BWFM_PCI_BAR0_WINDOW_OFF_MASK));
}

/*
 * Config-space-only chip-alive test.  It cannot wedge even with a cold
 * backplane, since config space is served by the root complex, but it
 * does not prove BAR0 MMIO is safe.
 */
static bool
bwfm_pci_chip_alive_cfg(struct bwfm_pci_softc *sc)
{
	device_t dev = sc->sc_dev;
	uint16_t vid;
	uint32_t win_readback;

	vid = pci_read_config(dev, PCIR_VENDOR, 2);
	if (vid == 0xffff) {
		device_printf(dev,
		    "chip_alive_cfg: cfg VID=0xffff: PCIe link down or "
		    "device absent.  Refusing.\n");
		return (false);
	}

	pci_write_config(dev, BWFM_PCI_BAR0_WINDOW,
	    BWFM_BACKPLANE_CHIPCOMMON, 4);
	win_readback = pci_read_config(dev, BWFM_PCI_BAR0_WINDOW, 4);
	if (win_readback == 0xffffffffU) {
		device_printf(dev,
		    "chip_alive_cfg: cfg BAR0_WIN readback=0xffffffff: "
		    "RC completion timeout, backplane unreachable.  "
		    "Refusing.\n");
		return (false);
	}
	if (win_readback != BWFM_BACKPLANE_CHIPCOMMON) {
		device_printf(dev,
		    "chip_alive_cfg: cfg BAR0_WIN readback=0x%08x: expected "
		    "0x%x.  cfg-space write not retained; PCIe fabric "
		    "unhealthy.  Refusing.\n",
		    win_readback, BWFM_BACKPLANE_CHIPCOMMON);
		return (false);
	}

	/* Backplane data read through the config-space window at 0x1e8. */
	{
		uint32_t bp_data;

		bp_data = pci_read_config(dev, 0x1e8, 4);
		if (bp_data == 0xffffffffU) {
			device_printf(dev,
			    "chip_alive_cfg: cfg 0x1e8 backplane read = "
			    "0xffffffff: backplane clock is OFF.  cfg VID "
			    "was 0x%04x, BAR0_WIN was 0x%08x, but chip "
			    "backplane isn't responding to config-space "
			    "read-through.  Refusing to protect from CPU "
			    "wedge.\n",
			    vid, win_readback);
			return (false);
		}

		device_printf(dev,
		    "chip_alive_cfg: cfg VID=0x%04x, BAR0_WIN=0x%08x, "
		    "backplane data (ChipID via cfg 0x1e8) = 0x%08x: "
		    "backplane clock is ON.\n",
		    vid, win_readback, bp_data);
	}
	return (true);
}

/*
 * EROM walk.  Each COMPONENT pair is followed by optional MASTER_PORT
 * and then ADDRESS descriptors.  Record id, revision, register base and
 * wrapper base for each core in sc_cores[].
 */

static const char *
bwfm_pci_core_name(uint16_t id)
{
	switch (id) {
	case BWFM_CORE_CHIPCOMMON:	return "ChipCommon";
	case BWFM_CORE_SOCRAM:		return "SOCRAM";
	case BWFM_CORE_D11:		return "D11/80211";
	case BWFM_CORE_PMU:		return "PMU";
	case BWFM_CORE_ARM_CM3:		return "ARM-CM3";
	case BWFM_CORE_PHY_AC:		return "PHY-AC";
	case BWFM_CORE_PCIE2:		return "PCIe2";
	case BWFM_CORE_ARM_CR4:		return "ARM-CR4";
	case BWFM_CORE_GCI:		return "GCI";
	default:			return "?";
	}
}

static uint32_t
bwfm_pci_erom_next(struct bwfm_pci_softc *sc, uint32_t *paddr)
{
	uint32_t v;

	v = bwfm_pci_read_core32(sc, *paddr);
	*paddr += 4;
	return (v);
}

static int
bwfm_pci_walk_cores(struct bwfm_pci_softc *sc)
{
	uint32_t eromptr, addr;
	uint32_t v1, v2, vd;
	uint16_t id;
	uint8_t rev, type, sztype;
	uint32_t base;
	int i, guard;
	bool found_addr;

	if (!sc->sc_chip_alive) {
		device_printf(sc->sc_dev,
		    "core_walk: refusing: sc_chip_alive is false\n");
		return (ENXIO);
	}

	eromptr = bwfm_pci_read_core32(sc,
	    BWFM_BACKPLANE_CHIPCOMMON + BWFM_CC_REG_EROMPTR);
	BWFM_PCI_DPRINTF(sc,
	    "core_walk: ChipCommon[0xfc] EROM pointer = 0x%08x\n", eromptr);
	if (eromptr == 0 || eromptr == 0xffffffffU) {
		device_printf(sc->sc_dev,
		    "core_walk: EROM pointer looks invalid; aborting\n");
		return (EIO);
	}

	addr = eromptr;
	sc->sc_ncores = 0;
	guard = 0;
	while (guard++ < 256) {
		v1 = bwfm_pci_erom_next(sc, &addr);
		type = v1 & BWFM_EROM_DESC_TYPE_MSK;
		if (type == BWFM_EROM_DESC_EOT) {
			BWFM_PCI_DPRINTF(sc,
			    "core_walk: EOT at EROM offset 0x%x\n",
			    addr - 4 - eromptr);
			break;
		}
		if ((v1 & BWFM_EROM_DESC_VALID) == 0)
			continue;
		if (type != BWFM_EROM_DESC_COMPONENT)
			continue;

		id = (v1 & BWFM_EROM_COMP_PARTNUM) >>
		    BWFM_EROM_COMP_PARTNUM_S;

		/* Second COMPONENT word: required. */
		v2 = bwfm_pci_erom_next(sc, &addr);
		if ((v2 & BWFM_EROM_DESC_TYPE_MSK) !=
		    BWFM_EROM_DESC_COMPONENT) {
			device_printf(sc->sc_dev,
			    "core_walk: malformed component pair "
			    "(id=0x%03x), second word 0x%08x not "
			    "COMPONENT: stopping walk\n", id, v2);
			break;
		}
		rev = (v2 & BWFM_EROM_COMP_REVISION) >>
		    BWFM_EROM_COMP_REVISION_S;

		/*
		 * ADDRESS descriptors.  Bits 6-7 give the type: take the first
		 * SLAVE as the register base and the first SWRAP as the
		 * wrapper used for reset and clock control.
		 */
		base = 0;
		uint32_t wrap = 0;
		(void)found_addr;
		for (i = 0; i < 32; i++) {
			uint32_t v;
			uint8_t t, stype;

			v = bwfm_pci_erom_next(sc, &addr);
			t = v & BWFM_EROM_DESC_TYPE_MSK;

			if (t == BWFM_EROM_DESC_EOT) {
				addr -= 4;
				goto eot;
			}
			if (t == BWFM_EROM_DESC_COMPONENT) {
				addr -= 4;
				break;
			}
			if (t == BWFM_EROM_DESC_MASTER_PORT)
				continue;
			if ((t & ~BWFM_EROM_DESC_ADDRSIZE_GT32) ==
			    BWFM_EROM_DESC_ADDRESS) {
				stype = (v & BWFM_EROM_SLAVE_TYPE_MASK) >>
				    BWFM_EROM_SLAVE_TYPE_SHIFT;

				if (stype == BWFM_EROM_SLAVE_TYPE_SLAVE &&
				    base == 0)
					base = v & BWFM_EROM_SLAVE_ADDR_BASE;
				else if (stype == BWFM_EROM_SLAVE_TYPE_SWRAP &&
				    wrap == 0)
					wrap = v & BWFM_EROM_SLAVE_ADDR_BASE;
				else if (stype == BWFM_EROM_SLAVE_TYPE_MWRAP &&
				    wrap == 0)
					wrap = v & BWFM_EROM_SLAVE_ADDR_BASE;

				if (t & BWFM_EROM_DESC_ADDRSIZE_GT32)
					(void)bwfm_pci_erom_next(sc, &addr);
				sztype = (v & BWFM_EROM_SLAVE_SIZE_TYPE) >> 4;
				if (sztype == BWFM_EROM_SLAVE_SIZE_DESC) {
					vd = bwfm_pci_erom_next(sc, &addr);
					if (vd & BWFM_EROM_DESC_ADDRSIZE_GT32)
						(void)bwfm_pci_erom_next(sc,
						    &addr);
				}
				continue;
			}
			addr -= 4;
			break;
		}

		if (sc->sc_ncores >= BWFM_PCI_MAX_CORES) {
			device_printf(sc->sc_dev,
			    "core_walk: hit BWFM_PCI_MAX_CORES (%d); "
			    "dropping further entries\n",
			    BWFM_PCI_MAX_CORES);
			continue;
		}
		sc->sc_cores[sc->sc_ncores].id   = id;
		sc->sc_cores[sc->sc_ncores].rev  = rev;
		sc->sc_cores[sc->sc_ncores].base = base;
		sc->sc_cores[sc->sc_ncores].wrap = wrap;
		sc->sc_ncores++;

		BWFM_PCI_DPRINTF(sc, "core_walk: %2d. %-12s id=0x%03x rev=%u "
		    "base=0x%08x wrap=0x%08x\n",
		    sc->sc_ncores, bwfm_pci_core_name(id), id, rev,
		    base, wrap);
	}
eot:
	BWFM_PCI_DPRINTF(sc, "core_walk: %d core(s) recorded\n", sc->sc_ncores);
	return (0);
}

/*
 * Firmware upload.  The raw ARM-CR4 image goes into chip RAM through
 * BAR2 at the per-chip rambase (0x180000 on BCM43602).  The version
 * strings at the tail of the image are logged.
 */

#define	BWFM_PCI_FW_43602	"brcmfmac43602_pcie"
#define	BWFM_PCI_RAMBASE_43602	0x180000
#define	BWFM_PCI_FW_VERSTRING_MAX	256

/*
 * Minimal NVRAM for the BCM43602 on Apple A1398: just enough for the
 * firmware to boot.  Radio calibration is left out, so the chip uses
 * its fuse defaults.
 */
static const char bwfm_pci_minimal_nvram[] =
	"manfid=0x14e4\0"
	"prodid=0xaa52\0"
	"devid=0x43ba\0"
	"boardvendor=0x106b\0"
	"boardtype=0x0152\0"
	"boardrev=0x1319\0"
	"sromrev=12\0"
	"boardflags=0x82482001\0"
	"boardflags2=0x40000000\0"
	"boardflags3=0x44004404\0"
	"macaddr=00:90:4c:c5:43:60\0"
	"ccode=ALL\0"
	"regrev=0\0"
	"aa2g=3\0"
	"aa5g=3\0"
	"agbg0=2\0"
	"agbg1=2\0"
	"aga0=2\0"
	"aga1=2\0"
	"antswitch=0\0"
	"\0\0";

/* ARM-CR4 core register offsets used during enter_download_state. */
#define	BWFM_ARMCR4_BANKIDX	0x40
#define	BWFM_ARMCR4_BANKPDA	0x4c

/*
 * PCIe2 core internal config access (BAR0 with the window on the PCIe2
 * core).  BAR2RESIZE must be set before BAR2 can reach chip RAM; a BAR2
 * write before that target-aborts the host.
 */
#define	BWFM_PCIE2_CONFIGADDR	0x120
#define	BWFM_PCIE2_CONFIGDATA	0x124
#define	BWFM_PCIE2_CFG_BAR2RESIZE	0x4e0

/* ChipCommon clock control and status. */
#define	BWFM_CC_CLK_CTL_ST		0x1e0
#define	BWFM_CC_CLK_HAVEHT		0x00020000

/* ChipCommon PMU register block, relative to the ChipCommon base. */
#define	BWFM_CC_PMU_CTRL		0x600
#define	BWFM_CC_PMU_CAP			0x604
#define	BWFM_CC_PMU_STATUS		0x608
#define	BWFM_CC_PMU_RES_STATE		0x60c
#define	BWFM_CC_PMU_RES_PENDING		0x610
#define	BWFM_CC_PMU_TIMER		0x614
#define	BWFM_CC_PMU_MIN_RES_MASK	0x618
#define	BWFM_CC_PMU_MAX_RES_MASK	0x61c
#define	BWFM_CC_PMU_RES_TABLE_SEL	0x620
#define	BWFM_CC_PMU_RES_DEP_MASK	0x624
#define	BWFM_CC_PMU_RES_UPDN_TIMER	0x628
#define	BWFM_CC_PMU_RES_TIMER		0x62c
#define	BWFM_CC_PMU_CHIPCONTROL_ADDR	0x650
#define	BWFM_CC_PMU_CHIPCONTROL_DATA	0x654
#define	BWFM_CC_PMU_REGCONTROL_ADDR	0x658
#define	BWFM_CC_PMU_REGCONTROL_DATA	0x65c
#define	BWFM_CC_PMU_PLLCONTROL_ADDR	0x660
#define	BWFM_CC_PMU_PLLCONTROL_DATA	0x664

/*
 * BCMA core wrapper registers at core->wrap.  They stay reachable while
 * the core itself is off.
 */
#define	BWFM_BCMA_IOCTL		0x408
#define	BWFM_BCMA_IOCTL_CLK	0x1
#define	BWFM_BCMA_IOCTL_FGC	0x2
#define	BWFM_BCMA_RESET_CTL	0x800
#define	BWFM_BCMA_RESET_CTL_RESET	0x1
#define	BWFM_ARMCR4_IOCTL_CPUHALT	0x20

/*
 * D11 IOCTL bits.  D11 is held with PHY clock on and PHY reset asserted
 * during download, or the CR4 firmware may not finish early init.
 */
#define	BWFM_D11_IOCTL_PHYCLOCKEN	0x4
#define	BWFM_D11_IOCTL_PHYRESET		0x8

/* ARM-CR4 core registers (offsets within core->base). */
#define	BWFM_ARMCR4_CAP		0x04
#define	BWFM_ARMCR4_BANKINFO	0x44
#define	BWFM_ARMCR4_TCBANB_MASK	0x0000000fU
#define	BWFM_ARMCR4_TCBBNB_MASK	0x000000f0U
#define	BWFM_ARMCR4_TCBBNB_SHIFT	4
#define	BWFM_ARMCR4_BSZ_MASK	0x0000007fU
#define	BWFM_ARMCR4_BLK_1K_MASK	0x00000200U
#define	BWFM_ARMCR4_BSZ_MULT	8192

/*
 * Take a core out of reset with its clock on.  The backplane must be
 * up so the wrapper registers are readable.
 */
static int
bwfm_pci_core_enable(struct bwfm_pci_softc *sc, uint16_t coreid,
    uint32_t postreset)
{
	uint32_t wrap = 0;
	uint32_t v;
	int i, count;

	for (i = 0; i < sc->sc_ncores; i++) {
		if (sc->sc_cores[i].id == coreid) {
			wrap = sc->sc_cores[i].wrap;
			break;
		}
	}
	if (wrap == 0) {
		device_printf(sc->sc_dev,
		    "core_enable: %s (0x%03x) has no wrap base\n",
		    bwfm_pci_core_name(coreid), coreid);
		return (ENOENT);
	}

	bwfm_pci_set_window(sc, wrap);

	/* Clear reset, up to about 2.5 ms. */
	count = 0;
	while (((v = bus_space_read_4(sc->sc_bar0_t, sc->sc_bar0_h,
	    BWFM_BCMA_RESET_CTL & BWFM_PCI_BAR0_WINDOW_OFF_MASK)) &
	    BWFM_BCMA_RESET_CTL_RESET) != 0) {
		bus_space_write_4(sc->sc_bar0_t, sc->sc_bar0_h,
		    BWFM_BCMA_RESET_CTL & BWFM_PCI_BAR0_WINDOW_OFF_MASK, 0);
		count++;
		if (count > 50)
			break;
		DELAY(50);
	}
	BWFM_PCI_DPRINTF(sc,
	    "core_enable: %s RESET_CTL = 0x%08x after %d poll(s)\n",
	    bwfm_pci_core_name(coreid), v, count);

	bus_space_write_4(sc->sc_bar0_t, sc->sc_bar0_h,
	    BWFM_BCMA_IOCTL & BWFM_PCI_BAR0_WINDOW_OFF_MASK,
	    postreset | BWFM_BCMA_IOCTL_CLK);
	v = bus_space_read_4(sc->sc_bar0_t, sc->sc_bar0_h,
	    BWFM_BCMA_IOCTL & BWFM_PCI_BAR0_WINDOW_OFF_MASK);
	BWFM_PCI_DPRINTF(sc, "core_enable: %s IOCTL after write = 0x%08x\n",
	    bwfm_pci_core_name(coreid), v);

	return (0);
}

/*
 * Release the ARM-CR4 from reset to boot the firmware.  The firmware
 * then writes its shared structure address to BAR2[rambase + ramsize -
 * 4], which the caller polls.
 */
static int
bwfm_pci_armcr4_release(struct bwfm_pci_softc *sc)
{
	uint32_t wrap = 0;
	uint32_t rstvec, ioctl, reset;
	int i, count;

	for (i = 0; i < sc->sc_ncores; i++) {
		if (sc->sc_cores[i].id == BWFM_CORE_ARM_CR4) {
			wrap = sc->sc_cores[i].wrap;
			break;
		}
	}
	if (wrap == 0) {
		device_printf(sc->sc_dev,
		    "armcr4_release: ARM-CR4 wrap base unknown\n");
		return (ENOENT);
	}
	if (sc->sc_bar2 == NULL) {
		device_printf(sc->sc_dev,
		    "armcr4_release: BAR2 not allocated\n");
		return (ENXIO);
	}

	/* The reset vector is the first word of the image. */
	{
	uint32_t rambase = sc->sc_chip ? sc->sc_chip->rambase :
	    BWFM_PCI_RAMBASE_43602;
	rstvec = bus_space_read_4(sc->sc_bar2_t, sc->sc_bar2_h, rambase);
	BWFM_PCI_DPRINTF(sc,
	    "armcr4_release: firmware[0] (rstvec value) = 0x%08x "
	    "(rambase=0x%x)\n", rstvec, rambase);
	}
	if (rstvec == 0 || rstvec == 0xffffffffU) {
		device_printf(sc->sc_dev,
		    "armcr4_release: reset vector looks invalid; "
		    "skip (run load_fw first)\n");
		return (ENXIO);
	}

	/*
	 * The CR4 fetches its first instruction at chip address 0, not at
	 * rambase.  Linux brcmf_pcie_buscore_activate does the same.
	 */
	bus_space_write_4(sc->sc_bar2_t, sc->sc_bar2_h, 0, rstvec);
	(void)bus_space_read_4(sc->sc_bar2_t, sc->sc_bar2_h, 0);

	bwfm_pci_set_window(sc, wrap);

	/*
	 * Full core reset.  Clearing CPUHALT alone lets the CR4 resume
	 * where it was instead of starting the new image.
	 */

	/* Halt the CPU. */
	bus_space_write_4(sc->sc_bar0_t, sc->sc_bar0_h,
	    BWFM_BCMA_IOCTL & BWFM_PCI_BAR0_WINDOW_OFF_MASK,
	    BWFM_ARMCR4_IOCTL_CPUHALT | BWFM_BCMA_IOCTL_FGC |
	    BWFM_BCMA_IOCTL_CLK);
	(void)bus_space_read_4(sc->sc_bar0_t, sc->sc_bar0_h,
	    BWFM_BCMA_IOCTL & BWFM_PCI_BAR0_WINDOW_OFF_MASK);

	/* Assert reset. */
	bus_space_write_4(sc->sc_bar0_t, sc->sc_bar0_h,
	    BWFM_BCMA_RESET_CTL & BWFM_PCI_BAR0_WINDOW_OFF_MASK,
	    BWFM_BCMA_RESET_CTL_RESET);
	(void)bus_space_read_4(sc->sc_bar0_t, sc->sc_bar0_h,
	    BWFM_BCMA_RESET_CTL & BWFM_PCI_BAR0_WINDOW_OFF_MASK);
	DELAY(20);

	/* Drop CPUHALT while in reset. */
	bus_space_write_4(sc->sc_bar0_t, sc->sc_bar0_h,
	    BWFM_BCMA_IOCTL & BWFM_PCI_BAR0_WINDOW_OFF_MASK,
	    BWFM_BCMA_IOCTL_FGC | BWFM_BCMA_IOCTL_CLK);
	(void)bus_space_read_4(sc->sc_bar0_t, sc->sc_bar0_h,
	    BWFM_BCMA_IOCTL & BWFM_PCI_BAR0_WINDOW_OFF_MASK);

	/* Deassert reset; the CR4 starts. */
	bus_space_write_4(sc->sc_bar0_t, sc->sc_bar0_h,
	    BWFM_BCMA_RESET_CTL & BWFM_PCI_BAR0_WINDOW_OFF_MASK, 0);
	(void)bus_space_read_4(sc->sc_bar0_t, sc->sc_bar0_h,
	    BWFM_BCMA_RESET_CTL & BWFM_PCI_BAR0_WINDOW_OFF_MASK);
	DELAY(2);

	/* Clock only. */
	bus_space_write_4(sc->sc_bar0_t, sc->sc_bar0_h,
	    BWFM_BCMA_IOCTL & BWFM_PCI_BAR0_WINDOW_OFF_MASK,
	    BWFM_BCMA_IOCTL_CLK);
	(void)bus_space_read_4(sc->sc_bar0_t, sc->sc_bar0_h,
	    BWFM_BCMA_IOCTL & BWFM_PCI_BAR0_WINDOW_OFF_MASK);
	(void)count;

	ioctl = bus_space_read_4(sc->sc_bar0_t, sc->sc_bar0_h,
	    BWFM_BCMA_IOCTL & BWFM_PCI_BAR0_WINDOW_OFF_MASK);
	reset = bus_space_read_4(sc->sc_bar0_t, sc->sc_bar0_h,
	    BWFM_BCMA_RESET_CTL & BWFM_PCI_BAR0_WINDOW_OFF_MASK);
	BWFM_PCI_DPRINTF(sc,
	    "armcr4_release: ARM-CR4 running.  IOCTL=0x%08x RESET_CTL=0x%08x "
	    "rstvec=0x%08x\n", ioctl, reset, rstvec);
	return (0);
}

/* Total chip RAM size from the ARM-CR4 CAP and BANKINFO registers. */
static int
bwfm_pci_ramsize_query(struct bwfm_pci_softc *sc, uint32_t *ramsize_p)
{
	uint32_t cr4_base = 0;
	uint32_t cap, info, blksize;
	uint32_t totb, nab, nbb;
	uint32_t memsize = 0, idx;
	int i, rc;

	for (i = 0; i < sc->sc_ncores; i++) {
		if (sc->sc_cores[i].id == BWFM_CORE_ARM_CR4) {
			cr4_base = sc->sc_cores[i].base;
			break;
		}
	}
	if (cr4_base == 0)
		return (ENOENT);

	/* The CR4 clock must be on to read CAP and BANKINFO. */
	rc = bwfm_pci_core_enable(sc, BWFM_CORE_ARM_CR4,
	    BWFM_ARMCR4_IOCTL_CPUHALT);
	if (rc != 0)
		return (rc);

	bwfm_pci_set_window(sc, cr4_base);
	cap = bus_space_read_4(sc->sc_bar0_t, sc->sc_bar0_h,
	    BWFM_ARMCR4_CAP & BWFM_PCI_BAR0_WINDOW_OFF_MASK);
	nab = cap & BWFM_ARMCR4_TCBANB_MASK;
	nbb = (cap & BWFM_ARMCR4_TCBBNB_MASK) >> BWFM_ARMCR4_TCBBNB_SHIFT;
	totb = nab + nbb;
	BWFM_PCI_DPRINTF(sc,
	    "ramsize_query: ARM-CR4 CAP=0x%08x A-banks=%u B-banks=%u total=%u\n",
	    cap, nab, nbb, totb);

	for (idx = 0; idx < totb; idx++) {
		bus_space_write_4(sc->sc_bar0_t, sc->sc_bar0_h,
		    BWFM_ARMCR4_BANKIDX & BWFM_PCI_BAR0_WINDOW_OFF_MASK,
		    idx);
		info = bus_space_read_4(sc->sc_bar0_t, sc->sc_bar0_h,
		    BWFM_ARMCR4_BANKINFO & BWFM_PCI_BAR0_WINDOW_OFF_MASK);
		blksize = (info & BWFM_ARMCR4_BLK_1K_MASK) ?
		    1024 : BWFM_ARMCR4_BSZ_MULT;
		memsize += ((info & BWFM_ARMCR4_BSZ_MASK) + 1) * blksize;
		BWFM_PCI_DPRINTF(sc,
		    "ramsize_query:   bank %u INFO=0x%08x blk=%u "
		    "size=%u running total=%u\n",
		    idx, info, blksize,
		    ((info & BWFM_ARMCR4_BSZ_MASK) + 1) * blksize, memsize);
	}
	/* All of RAM must lie inside the BAR2 window. */
	if (memsize == 0 || sc->sc_bar2 == NULL ||
	    (uint64_t)bwfm_pci_msgbuf_rambase(sc) + memsize >
	    rman_get_size(sc->sc_bar2)) {
		device_printf(sc->sc_dev,
		    "ramsize_query: RAM size 0x%x does not fit BAR2\n",
		    memsize);
		return (EIO);
	}
	*ramsize_p = memsize;
	BWFM_PCI_DPRINTF(sc, "ramsize_query: total RAM = %u bytes (0x%x)\n",
	    memsize, memsize);
	return (0);
}

/*
 * Random-seed area as Linux brcmfmac writes it: 256 random bytes and a
 * {length, magic} footer below the NVRAM.  Off by default: with it on
 * the BCM43602 firmware never reports ready.
 */
#define	BWFM_PCI_RANDOM_SEED_LENGTH	0x100u
#define	BWFM_PCI_RANDOM_SEED_MAGIC	0xfeedc0deu

static int bwfm_pci_nvram_seed_enable = 0;
SYSCTL_INT(_dev, OID_AUTO, bwfm_pci_nvram_seed_enable, CTLFLAG_RWTUN,
    &bwfm_pci_nvram_seed_enable, 0,
    "Emit random-seed prelude in nvram_inject (0=off, 1=on).");

/*
 * Write the NVRAM to the top of chip RAM with a length trailer in the
 * last word.  The firmware later replaces the trailer with its shared
 * structure address.  Run after the firmware upload, before ARM release.
 */
static int
bwfm_pci_nvram_inject(struct bwfm_pci_softc *sc)
{
	device_t dev = sc->sc_dev;
	uint32_t ramsize, off, trailer;
	uint32_t nvram_len, nvram_len_padded;
	uint32_t seed_footer_off, seed_bytes_off;
	uint8_t randbuf[BWFM_PCI_RANDOM_SEED_LENGTH];
	size_t i;
	int error;
	bool use_seed = (bwfm_pci_nvram_seed_enable != 0);

	error = bwfm_pci_ramsize_query(sc, &ramsize);
	if (error != 0)
		return (error);

	/* Drop the trailing NUL sizeof counts; the blob ends in "\0\0". */
	nvram_len = (uint32_t)(sizeof(bwfm_pci_minimal_nvram) - 1);
	nvram_len_padded = (nvram_len + 3) & ~3U;

	{
		uint32_t need = nvram_len_padded + 4;
		if (use_seed)
			need += 8 + BWFM_PCI_RANDOM_SEED_LENGTH;
		if (need > ramsize) {
			device_printf(dev,
			    "nvram_inject: needed %u > ramsize %u\n",
			    need, ramsize);
			return (EFBIG);
		}
	}

	{
	uint32_t rambase = sc->sc_chip ? sc->sc_chip->rambase :
	    BWFM_PCI_RAMBASE_43602;
	off = rambase + ramsize - nvram_len_padded - 4;
	seed_footer_off = off - 8;
	seed_bytes_off = seed_footer_off - BWFM_PCI_RANDOM_SEED_LENGTH;

	if (use_seed) {
		BWFM_PCI_DPRINTF(sc,
		    "nvram_inject: nvram=%u@BAR2+0x%x trailer@BAR2+0x%x "
		    "seed_footer@BAR2+0x%x seed_bytes(256)@BAR2+0x%x\n",
		    nvram_len, off, rambase + ramsize - 4,
		    seed_footer_off, seed_bytes_off);
	} else {
		BWFM_PCI_DPRINTF(sc,
		    "nvram_inject: writing %u bytes (padded %u) at BAR2+0x%x; "
		    "trailer at BAR2+0x%x\n",
		    nvram_len, nvram_len_padded, off,
		    rambase + ramsize - 4);
	}
	}

	for (i = 0; i < nvram_len; i++) {
		bus_space_write_1(sc->sc_bar2_t, sc->sc_bar2_h, off + i,
		    (uint8_t)bwfm_pci_minimal_nvram[i]);
	}
	/* Pad to 4 bytes. */
	for (i = nvram_len; i < nvram_len_padded; i++) {
		bus_space_write_1(sc->sc_bar2_t, sc->sc_bar2_h, off + i, 0);
	}

	if (use_seed) {
		/*
		 * Layout, low to high: 256 random bytes, {0x100, 0xfeedc0de}
		 * footer, NVRAM, trailer at ramsize - 4.
		 */
		arc4random_buf(randbuf, sizeof(randbuf));
		for (i = 0; i < sizeof(randbuf); i++) {
			bus_space_write_1(sc->sc_bar2_t, sc->sc_bar2_h,
			    seed_bytes_off + i, randbuf[i]);
		}
		bus_space_write_4(sc->sc_bar2_t, sc->sc_bar2_h,
		    seed_footer_off + 0,
		    htole32(BWFM_PCI_RANDOM_SEED_LENGTH));
		bus_space_write_4(sc->sc_bar2_t, sc->sc_bar2_h,
		    seed_footer_off + 4,
		    htole32(BWFM_PCI_RANDOM_SEED_MAGIC));
	}

	/* Trailer: low 16 bits dword count, high 16 bits its complement. */
	{
		uint16_t dwords = (uint16_t)(nvram_len_padded / 4);
		uint16_t inv = (uint16_t)~dwords;

		uint32_t rambase = sc->sc_chip ? sc->sc_chip->rambase :
		    BWFM_PCI_RAMBASE_43602;
		trailer = ((uint32_t)inv << 16) | dwords;
		bus_space_write_4(sc->sc_bar2_t, sc->sc_bar2_h,
		    rambase + ramsize - 4, trailer);
	}
	return (0);
}

/*
 * Reset the BCM43602 SOCRAM core, as brcmf_chip_resetcore(SOCRAM).
 * Without it the CR4 fetches garbage on its first instruction.  This
 * runs before the upload (bring-up step 5); Linux runs it after.
 */
static int
bwfm_pci_exit_download_state(struct bwfm_pci_softc *sc)
{
	uint32_t wrap = 0;
	uint32_t v;
	int i, count;

	if (!sc->sc_chip_alive)
		return (ENXIO);

	for (i = 0; i < sc->sc_ncores; i++) {
		if (sc->sc_cores[i].id == BWFM_CORE_SOCRAM) {
			wrap = sc->sc_cores[i].wrap;
			break;
		}
	}
	if (wrap == 0) {
		device_printf(sc->sc_dev,
		    "exit_download_state: no SOCRAM core wrap; skipping\n");
		return (ENOENT);
	}

	bwfm_pci_set_window(sc, wrap);

	/* Pre-reset: FGC | CLK. */
	bus_space_write_4(sc->sc_bar0_t, sc->sc_bar0_h,
	    BWFM_BCMA_IOCTL & BWFM_PCI_BAR0_WINDOW_OFF_MASK,
	    BWFM_BCMA_IOCTL_FGC | BWFM_BCMA_IOCTL_CLK);
	(void)bus_space_read_4(sc->sc_bar0_t, sc->sc_bar0_h,
	    BWFM_BCMA_IOCTL & BWFM_PCI_BAR0_WINDOW_OFF_MASK);

	/* Assert reset. */
	bus_space_write_4(sc->sc_bar0_t, sc->sc_bar0_h,
	    BWFM_BCMA_RESET_CTL & BWFM_PCI_BAR0_WINDOW_OFF_MASK,
	    BWFM_BCMA_RESET_CTL_RESET);
	DELAY(20);

	/* Wait for reset to read back as 1. */
	count = 0;
	while ((bus_space_read_4(sc->sc_bar0_t, sc->sc_bar0_h,
	    BWFM_BCMA_RESET_CTL & BWFM_PCI_BAR0_WINDOW_OFF_MASK) &
	    BWFM_BCMA_RESET_CTL_RESET) == 0) {
		if (++count > 300)
			break;
		DELAY(10);
	}

	/* In-reset config. */
	bus_space_write_4(sc->sc_bar0_t, sc->sc_bar0_h,
	    BWFM_BCMA_IOCTL & BWFM_PCI_BAR0_WINDOW_OFF_MASK,
	    BWFM_BCMA_IOCTL_FGC | BWFM_BCMA_IOCTL_CLK);
	(void)bus_space_read_4(sc->sc_bar0_t, sc->sc_bar0_h,
	    BWFM_BCMA_IOCTL & BWFM_PCI_BAR0_WINDOW_OFF_MASK);

	/* Release reset. */
	count = 0;
	while ((bus_space_read_4(sc->sc_bar0_t, sc->sc_bar0_h,
	    BWFM_BCMA_RESET_CTL & BWFM_PCI_BAR0_WINDOW_OFF_MASK) &
	    BWFM_BCMA_RESET_CTL_RESET) != 0) {
		bus_space_write_4(sc->sc_bar0_t, sc->sc_bar0_h,
		    BWFM_BCMA_RESET_CTL & BWFM_PCI_BAR0_WINDOW_OFF_MASK, 0);
		if (++count > 50)
			break;
		DELAY(50);
	}

	/* Clock only. */
	bus_space_write_4(sc->sc_bar0_t, sc->sc_bar0_h,
	    BWFM_BCMA_IOCTL & BWFM_PCI_BAR0_WINDOW_OFF_MASK,
	    BWFM_BCMA_IOCTL_CLK);
	v = bus_space_read_4(sc->sc_bar0_t, sc->sc_bar0_h,
	    BWFM_BCMA_IOCTL & BWFM_PCI_BAR0_WINDOW_OFF_MASK);

	BWFM_PCI_DPRINTF(sc,
	    "exit_download_state: SOCRAM resetcore complete (IOCTL=0x%08x)\n",
	    v);
	return (0);
}

/*
 * BCM43602 PMU tables from Broadcom hndpmu.c (ISC licence), stored as
 * little-endian bytes and walked backwards as si_pmu_res_init does.
 *
 *   res_updown (8 B):   resnum, value for RES_UPDN_TIMER (0x628)
 *   res_depend, res_pciewar (24 B): res_mask, action, dep_mask, pad
 *
 * For each bit in res_mask: write the index to RES_TABLE_SEL (0x620)
 * and update RES_DEP_MASK (0x624) per the action.
 */

static const uint8_t bcm43602_res_updown[32] = {
	0x0d, 0x00, 0x00, 0x00, 0x19, 0x00, 0x19, 0x00,
	0x0a, 0x00, 0x00, 0x00, 0x02, 0x00, 0x28, 0x00,
	0x15, 0x00, 0x00, 0x00, 0x05, 0x00, 0x43, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
};

static const uint8_t bcm43602_res_depend[96] = {
	0x00, 0xf2, 0xef, 0x01, 0x01, 0x00, 0x00, 0x00,
	0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x80, 0x73, 0x02, 0x00, 0x01, 0x00, 0x00, 0x00,
	0x10, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x08, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
	0x80, 0x33, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0xe8, 0x01, 0xff, 0x00, 0x00, 0x00,
	0x00, 0x80, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
};

static const uint8_t bcm43602_res_pciewar[192] = {
	0x00, 0x08, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
	0x16, 0x04, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x02, 0x00, 0x01, 0x00, 0x00, 0x00,
	0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x80, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
	0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00,
	0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x08, 0x00, 0x01, 0x00, 0x00, 0x00,
	0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x40, 0x00, 0x01, 0x00, 0x00, 0x00,
	0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00,
	0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x01, 0x01, 0x00, 0x00, 0x00,
	0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
};

static inline uint32_t
bwfm_pci_pmu_read(struct bwfm_pci_softc *sc, uint32_t off)
{
	return (bus_space_read_4(sc->sc_bar0_t, sc->sc_bar0_h,
	    off & BWFM_PCI_BAR0_WINDOW_OFF_MASK));
}

static inline void
bwfm_pci_pmu_write(struct bwfm_pci_softc *sc, uint32_t off, uint32_t val)
{
	bus_space_write_4(sc->sc_bar0_t, sc->sc_bar0_h,
	    off & BWFM_PCI_BAR0_WINDOW_OFF_MASK, val);
}

/*
 * Apply one dependency entry.  Actions as si_pmu_resdeptbl_upd:
 * 0 sets, 1 adds, 0xff removes.  Only the first nres resources exist.
 */
static void
bwfm_pci_pmu_dep_apply(struct bwfm_pci_softc *sc, const char *tag,
    int idx, uint32_t res_mask, uint32_t action, uint32_t dep_mask,
    int nres)
{
	uint32_t cur, new;
	int bit;

	if (res_mask == 0)
		return;
	BWFM_PCI_DPRINTF(sc,
	    "pmu_init: %s[%d] res_mask=0x%08x action=%u dep_mask=0x%08x\n",
	    tag, idx, res_mask, action, dep_mask);
	for (bit = 0; bit < nres && bit < 32; bit++) {
		if ((res_mask & (1u << bit)) == 0)
			continue;
		bwfm_pci_pmu_write(sc, BWFM_CC_PMU_RES_TABLE_SEL, bit);
		cur = bwfm_pci_pmu_read(sc, BWFM_CC_PMU_RES_DEP_MASK);
		switch (action & 0xff) {
		case 0x00: new = dep_mask; break;
		case 0x01: new = cur | dep_mask; break;
		case 0xff: new = cur & ~dep_mask; break;
		default:   new = cur; break;
		}
		bwfm_pci_pmu_write(sc, BWFM_CC_PMU_RES_DEP_MASK, new);
		BWFM_PCI_DPRINTF(sc,
		    "pmu_init: %s[%d] res %2d: DEP 0x%08x -> 0x%08x\n",
		    tag, idx, bit, cur, new);
	}
}

/*
 * BCM43602 PMU init, after si_pmu_res_init in hndpmu.c.  Must run
 * before the firmware upload on cold silicon.
 */
static int
bwfm_pci_pmu_init_43602(struct bwfm_pci_softc *sc)
{
	uint32_t cc_base = 0;
	uint32_t reg, val, res_mask, action, dep_mask, updn;
	uint8_t resnum;
	const uint8_t *e;
	int i, nres;

	for (i = 0; i < sc->sc_ncores; i++) {
		if (sc->sc_cores[i].id == BWFM_CORE_CHIPCOMMON) {
			cc_base = sc->sc_cores[i].base;
			break;
		}
	}
	if (cc_base == 0) {
		device_printf(sc->sc_dev,
		    "pmu_init: ChipCommon base unknown; run core_walk first\n");
		return (ENOENT);
	}
	if (!sc->sc_chip_alive)
		return (ENXIO);

	bwfm_pci_set_window(sc, cc_base);

	reg = bwfm_pci_pmu_read(sc, BWFM_CC_PMU_CAP);
	nres = (reg >> 8) & 0x1f;
	BWFM_PCI_DPRINTF(sc, "pmu_init: pmucap=0x%08x pmurev=%u num_res=%d\n",
	    reg, reg & 0xff, nres);
	reg = bwfm_pci_pmu_read(sc, BWFM_CC_PMU_MIN_RES_MASK);
	val = bwfm_pci_pmu_read(sc, BWFM_CC_PMU_MAX_RES_MASK);
	BWFM_PCI_DPRINTF(sc,
	    "pmu_init: min_res_mask=0x%08x max_res_mask=0x%08x (before)\n",
	    reg, val);

	/* res_updown: 3 entries and a sentinel; skip resnum 0. */
	for (i = 0; i < 3; i++) {
		e = bcm43602_res_updown + i * 8;
		resnum = e[0];
		updn = e[4] | (e[5] << 8) | (e[6] << 16) | (e[7] << 24);
		if (resnum == 0)
			continue;
		BWFM_PCI_DPRINTF(sc,
		    "pmu_init: updown[%d] res %u updn=0x%08x\n",
		    i, resnum, updn);
		bwfm_pci_pmu_write(sc, BWFM_CC_PMU_RES_TABLE_SEL, resnum);
		bwfm_pci_pmu_write(sc, BWFM_CC_PMU_RES_UPDN_TIMER, updn);
	}

	/* res_depend: 4 entries, last first. */
	for (i = 3; i >= 0; i--) {
		e = bcm43602_res_depend + i * 24;
		res_mask = e[0] | (e[1] << 8) | (e[2] << 16) | (e[3] << 24);
		action   = e[4] | (e[5] << 8) | (e[6] << 16) | (e[7] << 24);
		dep_mask = e[8] | (e[9] << 8) | (e[10] << 16) | (e[11] << 24);
		bwfm_pci_pmu_dep_apply(sc, "depend", i, res_mask, action,
		    dep_mask, nres);
	}

	/* res_pciewar: 8 entries. */
	for (i = 7; i >= 0; i--) {
		e = bcm43602_res_pciewar + i * 24;
		res_mask = e[0] | (e[1] << 8) | (e[2] << 16) | (e[3] << 24);
		action   = e[4] | (e[5] << 8) | (e[6] << 16) | (e[7] << 24);
		dep_mask = e[8] | (e[9] << 8) | (e[10] << 16) | (e[11] << 24);
		bwfm_pci_pmu_dep_apply(sc, "pciewar", i, res_mask, action,
		    dep_mask, nres);
	}

	DELAY(1000);

	reg = bwfm_pci_pmu_read(sc, BWFM_CC_PMU_MIN_RES_MASK);
	val = bwfm_pci_pmu_read(sc, BWFM_CC_PMU_MAX_RES_MASK);
	BWFM_PCI_DPRINTF(sc,
	    "pmu_init: min_res_mask=0x%08x max_res_mask=0x%08x (after)\n",
	    reg, val);
	reg = bwfm_pci_pmu_read(sc, BWFM_CC_PMU_RES_STATE);
	BWFM_PCI_DPRINTF(sc, "pmu_init: res_state=0x%08x (after)\n", reg);

	return (0);
}

/*
 * BCM43602 PLL setup, as hndpmu.c si_set_bb_vcofreq_frac(960, 98, 40):
 * a 960 MHz VCO from the 40 MHz crystal.  Runs before firmware upload.
 * PLLCONTROL_ADDR (cc+0x660) takes the index, PLLCONTROL_DATA (cc+0x664)
 * the value; a read of ADDR orders the index write.
 */
static int
bwfm_pci_pll_init_43602(struct bwfm_pci_softc *sc)
{
	static const struct { uint32_t idx; uint32_t val; } pll_writes[] = {
		{ 2, 0x00000c31 },   /* PLL_CNTRL_ADDR2 */
		{ 3, 0x0000100e },   /* PLL_CNTRL_ADDR3 (Fractional) */
	};
	uint32_t cc_base = 0, readback;
	int i;

	for (i = 0; i < sc->sc_ncores; i++) {
		if (sc->sc_cores[i].id == BWFM_CORE_CHIPCOMMON) {
			cc_base = sc->sc_cores[i].base;
			break;
		}
	}
	if (cc_base == 0) {
		device_printf(sc->sc_dev,
		    "pll_init: ChipCommon base unknown\n");
		return (ENOENT);
	}
	if (!sc->sc_chip_alive)
		return (ENXIO);

	bwfm_pci_set_window(sc, cc_base);

	/* Broadcom leaves the PLL alone once the HT clock is up. */
	if (bwfm_pci_pmu_read(sc, BWFM_CC_CLK_CTL_ST) & BWFM_CC_CLK_HAVEHT) {
		BWFM_PCI_DPRINTF(sc, "pll_init: HT clock up, PLL left as is\n");
		return (0);
	}

	for (i = 0; i < (int)nitems(pll_writes); i++) {
		bwfm_pci_pmu_write(sc, BWFM_CC_PMU_PLLCONTROL_ADDR,
		    pll_writes[i].idx);
		(void)bwfm_pci_pmu_read(sc, BWFM_CC_PMU_PLLCONTROL_ADDR);
		bwfm_pci_pmu_write(sc, BWFM_CC_PMU_PLLCONTROL_DATA,
		    pll_writes[i].val);
		/* Read back for the log. */
		bwfm_pci_pmu_write(sc, BWFM_CC_PMU_PLLCONTROL_ADDR,
		    pll_writes[i].idx);
		(void)bwfm_pci_pmu_read(sc, BWFM_CC_PMU_PLLCONTROL_ADDR);
		readback = bwfm_pci_pmu_read(sc, BWFM_CC_PMU_PLLCONTROL_DATA);
		BWFM_PCI_DPRINTF(sc,
		    "pll_init: PLLCONTROL[%u] wrote 0x%08x, readback 0x%08x\n",
		    pll_writes[i].idx, pll_writes[i].val, readback);
	}

	/*
	 * Set PCTL_PLL_PLLCTL_UPD (0x400), as si_pmu_pllupd, so the running
	 * PLL takes the new values.
	 */
	{
		uint32_t pmu_ctl = bwfm_pci_pmu_read(sc, BWFM_CC_PMU_CTRL);
		BWFM_PCI_DPRINTF(sc,
		    "pll_init: PMU_CTL before = 0x%08x\n", pmu_ctl);
		bwfm_pci_pmu_write(sc, BWFM_CC_PMU_CTRL, pmu_ctl | 0x400);
		(void)bwfm_pci_pmu_read(sc, BWFM_CC_PMU_CTRL);
		DELAY(100);
		readback = bwfm_pci_pmu_read(sc, BWFM_CC_PMU_CTRL);
		BWFM_PCI_DPRINTF(sc,
		    "pll_init: PMU_CTL after |= 0x400 = 0x%08x (self-clears)\n",
		    readback);
	}
	return (0);
}

/* Defined later, called from bwfm_pci_bringup_sequence(). */
static int bwfm_pci_enter_download_state(struct bwfm_pci_softc *sc);
static int bwfm_pci_enter_download_state_generic(struct bwfm_pci_softc *sc);
static int bwfm_pci_load_firmware(struct bwfm_pci_softc *sc);

/*
 * Poll TCM[ramsize - 4] until the firmware writes its shared RAM
 * address there.  Saves it in sc_fw_sharedram; ETIMEDOUT otherwise.
 */
static int
bwfm_pci_wait_fw_ready(struct bwfm_pci_softc *sc, uint32_t ramsize,
    int timeout_ms)
{
	uint32_t sharedram_addr;
	uint32_t rambase = sc->sc_chip ? sc->sc_chip->rambase :
	    BWFM_PCI_RAMBASE_43602;
	int i, iters = timeout_ms / 50;

	for (i = 0; i < iters; i++) {
		DELAY(50000);
		sharedram_addr = bus_space_read_4(sc->sc_bar2_t, sc->sc_bar2_h,
		    rambase + ramsize - 4);
		/*
		 * The NVRAM trailer is there until the firmware replaces
		 * it, so require an address inside chip RAM.
		 */
		if (sharedram_addr >= rambase &&
		    sharedram_addr < rambase + ramsize) {
			BWFM_PCI_DPRINTF(sc,
			    "wait_fw_ready: FW alive after %d ms, "
			    "sharedram_addr=0x%08x\n",
			    (i + 1) * 50, sharedram_addr);
			sc->sc_fw_sharedram = sharedram_addr;
			return (0);
		}
	}
	device_printf(sc->sc_dev,
	    "wait_fw_ready: FW failed to initialize (sentinel still 0 "
	    "after %d ms)\n",
	    timeout_ms);
	return (ETIMEDOUT);
}

/*
 * Chip bring-up, run by the autostart thread.
 *
 * With debug output on, each step logs "STARTING" and "DONE", so if a
 * step wedges the machine the last STARTING line names it.
 *
 *   2. core_walk
 *   4. PMU and PLL init, ramsize_query
 *   5. enter_download_state; SOCRAM reset on the 43602
 *   6. load_firmware
 *   7. exit_download_state (skipped)
 *   8. nvram_inject
 *   9. armcr4_release
 *  10. wait_fw_ready
 */
static int
bwfm_pci_bringup_sequence(struct bwfm_pci_softc *sc)
{
	device_t dev = sc->sc_dev;
	uint32_t ramsize = 0;
	int rc;

	/*
	 * Only the BCM43602 is supported.  Its PMU, PLL and SOCRAM steps
	 * wedge the backplane on other chips.
	 */
	if (sc->sc_chip == NULL || !sc->sc_chip->bringup_supported) {
		device_printf(dev,
		    "bringup: refusing - chip devid 0x%04x %s.  "
		    "See bwfm_pci_chip_table in if_bwfm_pci.c for what to "
		    "implement to enable this chip.\n",
		    sc->sc_devid,
		    sc->sc_chip ? sc->sc_chip->notes : "unknown");
		return (EOPNOTSUPP);
	}

/* One bring-up step, with a 250 ms settle before and after. */
#define BRINGUP_STEP(n, name, expr) do {                                  \
	BWFM_PCI_DPRINTF(sc,                                              \
	    "bringup: step %d " name " STARTING\n", (n));                 \
	pause("bringup", hz / 4);                                         \
	rc = (expr);                                                      \
	if (rc != 0) {                                                    \
		device_printf(dev,                                        \
		    "bringup: step %d " name " FAILED rc=%d\n", (n), rc); \
		goto fail;                                                \
	}                                                                 \
	BWFM_PCI_DPRINTF(sc,                                              \
	    "bringup: step %d " name " DONE\n", (n));                     \
	pause("bringup", hz / 4);                                         \
} while (0)

	/* A BAR0 check wedges on a cold backplane; use config space. */
	if (!bwfm_pci_chip_alive_cfg(sc)) {
		device_printf(dev,
		    "bringup: refusing - PCIe cfg-space says chip is absent "
		    "or link is down.\n");
		return (ENXIO);
	}

	/*
	 * Mark the chip alive for the bring-up; a failure clears it
	 * so later steps do not touch BAR0.
	 */
	sc->sc_chip_alive = true;

	/*
	 * No chip reset: the chip is warm once the config check passes,
	 * and a watchdog reset wedged the bus on real hardware.
	 */
	BRINGUP_STEP(2, "core_walk (EROM)", bwfm_pci_walk_cores(sc));

	if (sc->sc_devid == BWFM_PCI_DEVICE_BCM43602) {
		/* Must run before the firmware upload. */
		BRINGUP_STEP(4, "pmu_init_43602 (PMU tables)",
		    bwfm_pci_pmu_init_43602(sc));
		BRINGUP_STEP(4, "pll_init_43602 (PLL setup)",
		    bwfm_pci_pll_init_43602(sc));
	} else {
		/* Other chips: rely on chip defaults. */
		BWFM_PCI_DPRINTF(sc,
		    "bringup: step 4 pmu_init + pll_init SKIPPED "
		    "(no chip-specific tables ported)\n");
	}

	BRINGUP_STEP(4, "ramsize_query", bwfm_pci_ramsize_query(sc, &ramsize));
	sc->sc_fw_ramsize = ramsize;
	BWFM_PCI_DPRINTF(sc, "bringup: TCM ramsize=0x%x (cached)\n", ramsize);

	if (sc->sc_devid == BWFM_PCI_DEVICE_BCM43602) {
		BRINGUP_STEP(5, "enter_download_state (BANKIDX 5,7 zero)",
		    bwfm_pci_enter_download_state(sc));
		/*
		 * SOCRAM reset before the upload.  Linux does it after,
		 * which wipes TCM here (see step 7).
		 */
		BRINGUP_STEP(5, "sysmem_reset_pre (SOCRAM resetcore)",
		    bwfm_pci_exit_download_state(sc));
	} else {
		/* Enable the memory core and halt the CR4; no bank power-up. */
		BRINGUP_STEP(5, "enter_download_state_generic",
		    bwfm_pci_enter_download_state_generic(sc));
	}

	BRINGUP_STEP(6, "load_firmware", bwfm_pci_load_firmware(sc));
	/*
	 * Skip step 7: a SOCRAM reset after the upload can wipe TCM on some
	 * 43602 revisions, and the ARM then faults in zeroed memory.  Step 5
	 * already did the reset.
	 */
	BWFM_PCI_DPRINTF(sc, "bringup: step 7 exit_download_state SKIPPED "
	    "(post-fw SOCRAM reset destroys TCM contents)\n");
	BRINGUP_STEP(8, "nvram_inject", bwfm_pci_nvram_inject(sc));
	/* cold_reattach turns bus mastering off; the firmware needs it. */
	pci_enable_busmaster(dev);
	BRINGUP_STEP(9, "armcr4_release (CPUHALT off)",
	    bwfm_pci_armcr4_release(sc));
	BRINGUP_STEP(10, "wait_fw_ready (poll TCM[ramsize-4])",
	    bwfm_pci_wait_fw_ready(sc, ramsize, 5000));

#undef BRINGUP_STEP

	atomic_store_bool(&sc->sc_fw_running, true);
	BWFM_PCI_DPRINTF(sc, "bringup: SUCCESS - chip warm, FW alive\n");
	return (0);

fail:
	device_printf(dev,
	    "bringup: FAILED rc=%d.  Chip may be in partial state; "
	    "set dev.bwfm_pci.%d.debug=0x400 and reload to see each step.\n",
	    rc, device_get_unit(dev));
	sc->sc_chip_alive = false;
	return (rc);
}

/* Store an int knob atomically; it is read without a lock. */
static int
bwfm_pci_sysctl_int_atomic(SYSCTL_HANDLER_ARGS)
{
	volatile u_int *p = arg1;
	int error, v;

	v = (int)atomic_load_int(p);
	error = sysctl_handle_int(oidp, &v, 0, req);
	if (error != 0 || req->newptr == NULL)
		return (error);
	atomic_store_int(p, (u_int)v);
	return (0);
}

/*
 * BCM43602 download state.  Clear the PDA bit on SOCRAM banks 5 and 7
 * so they are powered; a BAR2 write to an unpowered bank target-aborts
 * and hangs the bus.
 */
static int
bwfm_pci_enter_download_state(struct bwfm_pci_softc *sc)
{
	uint32_t cr4_base = 0;
	int i, rc;

	for (i = 0; i < sc->sc_ncores; i++) {
		if (sc->sc_cores[i].id == BWFM_CORE_ARM_CR4) {
			cr4_base = sc->sc_cores[i].base;
			break;
		}
	}
	if (cr4_base == 0) {
		device_printf(sc->sc_dev,
		    "enter_download: ARM-CR4 core base unknown; "
		    "run core_walk first\n");
		return (ENOENT);
	}

	/*
	 * Clock on SOCRAM for the TCM writes, and on the halted CR4 so
	 * BANKIDX and BANKPDA respond.
	 */
	rc = bwfm_pci_core_enable(sc, BWFM_CORE_SOCRAM, 0);
	if (rc != 0) {
		device_printf(sc->sc_dev,
		    "enter_download: SOCRAM core_enable failed rc=%d\n", rc);
		return (rc);
	}
	rc = bwfm_pci_core_enable(sc, BWFM_CORE_ARM_CR4,
	    BWFM_ARMCR4_IOCTL_CPUHALT);
	if (rc != 0) {
		device_printf(sc->sc_dev,
		    "enter_download: ARM-CR4 core_enable(halted) failed rc=%d\n",
		    rc);
		return (rc);
	}

	/* Bank 5. */
	bwfm_pci_set_window(sc, cr4_base);
	bus_space_write_4(sc->sc_bar0_t, sc->sc_bar0_h,
	    BWFM_ARMCR4_BANKIDX & BWFM_PCI_BAR0_WINDOW_OFF_MASK, 5);
	bus_space_write_4(sc->sc_bar0_t, sc->sc_bar0_h,
	    BWFM_ARMCR4_BANKPDA & BWFM_PCI_BAR0_WINDOW_OFF_MASK, 0);

	/* Bank 7. */
	bus_space_write_4(sc->sc_bar0_t, sc->sc_bar0_h,
	    BWFM_ARMCR4_BANKIDX & BWFM_PCI_BAR0_WINDOW_OFF_MASK, 7);
	bus_space_write_4(sc->sc_bar0_t, sc->sc_bar0_h,
	    BWFM_ARMCR4_BANKPDA & BWFM_PCI_BAR0_WINDOW_OFF_MASK, 0);

	BWFM_PCI_DPRINTF(sc,
	    "enter_download: SOCRAM+ARM-CR4 clocks on; banks 5,7 powered up "
	    "(BANKIDX/BANKPDA via ARM-CR4 @0x%08x)\n", cr4_base);
	return (0);
}

/*
 * Download state for chips with a single memory core (sc_chip->mem_core):
 * enable it and halt the CPU.
 */
static int
bwfm_pci_enter_download_state_generic(struct bwfm_pci_softc *sc)
{
	int rc;

	if (sc->sc_chip == NULL) {
		device_printf(sc->sc_dev,
		    "enter_download_generic: sc_chip NULL\n");
		return (ENXIO);
	}

	rc = bwfm_pci_core_enable(sc, sc->sc_chip->mem_core, 0);
	if (rc != 0) {
		device_printf(sc->sc_dev,
		    "enter_download_generic: mem_core 0x%03x enable "
		    "failed rc=%d\n", sc->sc_chip->mem_core, rc);
		return (rc);
	}
	rc = bwfm_pci_core_enable(sc, BWFM_CORE_ARM_CR4,
	    BWFM_ARMCR4_IOCTL_CPUHALT);
	if (rc != 0) {
		device_printf(sc->sc_dev,
		    "enter_download_generic: ARM-CR4 halted enable "
		    "failed rc=%d\n", rc);
		return (rc);
	}
	BWFM_PCI_DPRINTF(sc,
	    "enter_download_generic: mem_core 0x%03x + ARM-CR4 halted OK\n",
	    sc->sc_chip->mem_core);
	return (0);
}

static int
bwfm_pci_load_firmware(struct bwfm_pci_softc *sc)
{
	const struct firmware *fw;
	const uint32_t *src;
	size_t nwords, i;
	uint32_t verify, resetintr;
	int mismatches;
	uint32_t dst_off;
	bus_size_t bar2_size;
	char verstr[BWFM_PCI_FW_VERSTRING_MAX];
	const uint8_t *p;
	size_t vs_off, vs_len;

	if (sc->sc_bar2 == NULL) {
		device_printf(sc->sc_dev,
		    "load_fw: BAR2 not allocated; cannot upload\n");
		return (ENXIO);
	}
	if (!sc->sc_chip_alive) {
		device_printf(sc->sc_dev,
		    "load_fw: refusing: sc_chip_alive is false\n");
		return (ENXIO);
	}

	{
		const char *fwname = (sc->sc_chip && sc->sc_chip->fw_name) ?
		    sc->sc_chip->fw_name : BWFM_PCI_FW_43602;
		/* Keep the image until detach so re-uploads skip firmware(9). */
		if (sc->sc_fw == NULL)
			sc->sc_fw = firmware_get(fwname);
		fw = sc->sc_fw;
		if (fw == NULL) {
			device_printf(sc->sc_dev,
			    "load_fw: firmware_get(\"%s\") failed; "
			    "kldload the corresponding bwfm_pci_fw_* module\n",
			    fwname);
			return (ENOENT);
		}
	}
	/*
	 * The image need not be a multiple of 4 bytes; the last word is
	 * zero-padded and the upload is done in words.
	 */

	bar2_size = rman_get_size(sc->sc_bar2);
	dst_off = sc->sc_chip ? sc->sc_chip->rambase : BWFM_PCI_RAMBASE_43602;
	BWFM_PCI_DPRINTF(sc,
	    "load_fw: BAR2=%ju bytes, rambase=0x%x, fw datasize=%zu\n",
	    (uintmax_t)bar2_size, dst_off, fw->datasize);
	if (dst_off + fw->datasize > bar2_size) {
		device_printf(sc->sc_dev,
		    "load_fw: dst 0x%x + size %zu > BAR2 size %ju\n",
		    dst_off, fw->datasize, (uintmax_t)bar2_size);
		return (EFBIG);
	}

	/*
	 * Power the chip RAM before writing, or BAR2 writes target-abort.
	 * Step 5 did this already; repeating it is harmless.
	 */
	{
		int (*enter_fn)(struct bwfm_pci_softc *) =
		    (sc->sc_devid == BWFM_PCI_DEVICE_BCM43602) ?
		    bwfm_pci_enter_download_state :
		    bwfm_pci_enter_download_state_generic;
		if (enter_fn(sc) != 0)
			return (EIO);
	}

	/* Log the reset vector and the version string. */
	resetintr = le32toh(((const uint32_t *)fw->data)[0]);
	memset(verstr, 0, sizeof(verstr));
	vs_off = fw->datasize > sizeof(verstr) ?
	    fw->datasize - sizeof(verstr) : 0;
	vs_len = fw->datasize - vs_off;
	p = (const uint8_t *)fw->data + vs_off;
	for (i = 0; i < vs_len && i < sizeof(verstr) - 1; i++) {
		uint8_t c = p[i];
		verstr[i] = (c >= 0x20 && c < 0x7f) ? c : '.';
	}
	BWFM_PCI_DPRINTF(sc,
	    "load_fw: blob %zu bytes, reset vector 0x%08x, dst BAR2+0x%x\n",
	    fw->datasize, resetintr, dst_off);
	BWFM_PCI_DPRINTF(sc, "load_fw: tail strings: %s\n", verstr);

	src = (const uint32_t *)fw->data;
	nwords = fw->datasize / 4;
	for (i = 0; i < nwords; i++) {
		bus_space_write_4(sc->sc_bar2_t, sc->sc_bar2_h,
		    dst_off + i * 4, le32toh(src[i]));
	}
	/* Last partial word, zero-padded. */
	if (fw->datasize & 3) {
		uint32_t tail = 0;
		const uint8_t *tail_src = (const uint8_t *)fw->data +
		    nwords * 4;

		memcpy(&tail, tail_src, fw->datasize & 3);
		bus_space_write_4(sc->sc_bar2_t, sc->sc_bar2_h,
		    dst_off + nwords * 4, le32toh(tail));
		nwords++;
	}

	/* Flush the host's posted writes before the chip reads the image. */
	bus_space_barrier(sc->sc_bar2_t, sc->sc_bar2_h,
	    dst_off, nwords * 4, BUS_SPACE_BARRIER_WRITE);

	/* Check the first, middle and last words. */
	mismatches = 0;
	{
		size_t probes[3];

		probes[0] = 0;
		probes[1] = nwords / 2;
		probes[2] = nwords - 1;
		for (i = 0; i < 3; i++) {
			verify = bus_space_read_4(sc->sc_bar2_t,
			    sc->sc_bar2_h, dst_off + probes[i] * 4);
			if (verify != le32toh(src[probes[i]])) {
				device_printf(sc->sc_dev,
				    "load_fw: mismatch at word %zu: "
				    "wrote 0x%08x read 0x%08x\n",
				    probes[i], le32toh(src[probes[i]]),
				    verify);
				mismatches++;
			}
		}
	}

	BWFM_PCI_DPRINTF(sc, "load_fw: %s (%d spot-check mismatch(es))\n",
	    mismatches == 0 ? "upload verified" : "upload FAILED",
	    mismatches);

	return (mismatches == 0 ? 0 : EIO);
}

/*
 * Recovery paths.  On Apple machines a BAR0 read before the platform
 * unlock causes a machine check, so each step checks for a live chip first.
 */

/*
 * PCIe D0 -> D3hot -> D0 cycle.  Hangs on a cold BCM43602: the link
 * never retrains.  Use only on a warm chip; it does not warm one.
 */
static int
bwfm_pci_apple_dstate_cycle(struct bwfm_pci_softc *sc)
{
	int pm_cap;
	uint16_t pmcsr;

	if (pci_find_cap(sc->sc_dev, PCIY_PMG, &pm_cap) != 0) {
		device_printf(sc->sc_dev,
		    "dstate_cycle: no PMG capability\n");
		return (ENOENT);
	}

	pmcsr = pci_read_config(sc->sc_dev, pm_cap + PCIR_POWER_STATUS, 2);
	device_printf(sc->sc_dev,
	    "dstate_cycle: PMCSR before = 0x%04x (state=D%d)\n",
	    pmcsr, pmcsr & PCIM_PSTAT_DMASK);

	/* D3hot. */
	pci_write_config(sc->sc_dev, pm_cap + PCIR_POWER_STATUS,
	    (pmcsr & ~PCIM_PSTAT_DMASK) | 0x3, 2);
	DELAY(100000);
	pmcsr = pci_read_config(sc->sc_dev, pm_cap + PCIR_POWER_STATUS, 2);
	device_printf(sc->sc_dev,
	    "dstate_cycle: PMCSR in D3 = 0x%04x (state=D%d)\n",
	    pmcsr, pmcsr & PCIM_PSTAT_DMASK);

	/* D0. */
	pci_write_config(sc->sc_dev, pm_cap + PCIR_POWER_STATUS,
	    pmcsr & ~PCIM_PSTAT_DMASK, 2);
	DELAY(10000);
	pmcsr = pci_read_config(sc->sc_dev, pm_cap + PCIR_POWER_STATUS, 2);
	device_printf(sc->sc_dev,
	    "dstate_cycle: PMCSR after = 0x%04x (state=D%d)\n",
	    pmcsr, pmcsr & PCIM_PSTAT_DMASK);
	return (0);
}

/*
 * Rebuild after the firmware is lost (S3, crash): tear down msgbuf,
 * run the APPU sequence, cycle D-states, check the chip, then redo
 * bring-up, msgbuf_attach, WLC_UP and the preinit commands.  net80211
 * stays attached, so wlan0 and wpa_supplicant survive.
 */
static int	bwfm_pci_cold_rebuild(struct bwfm_pci_softc *);
static void	bwfm_pci_gate_close(struct bwfm_pci_softc *);
static void	bwfm_pci_gate_open(struct bwfm_pci_softc *);

static int
bwfm_pci_cold_reattach(struct bwfm_pci_softc *sc)
{
	device_t dev = sc->sc_dev;
	int rc;

	mtx_lock(&sc->sc_flowq_mtx);
	if (sc->sc_reattaching || BWFM_DYING(&sc->bus_sc) ||
	    atomic_load_bool(&sc->sc_autostart_running)) {
		mtx_unlock(&sc->sc_flowq_mtx);
		return (EBUSY);
	}
	sc->sc_reattaching = true;
	mtx_unlock(&sc->sc_flowq_mtx);

	device_printf(dev, "cold_reattach: starting full chip rebuild\n");

	/* The gate stays closed if the rebuild fails. */
	bwfm_pci_gate_close(sc);
	rc = bwfm_pci_cold_rebuild(sc);
	if (rc == 0)
		bwfm_pci_gate_open(sc);

	mtx_lock(&sc->sc_flowq_mtx);
	sc->sc_reattaching = false;
	mtx_unlock(&sc->sc_flowq_mtx);
	return (rc);
}

static int
bwfm_pci_cold_rebuild(struct bwfm_pci_softc *sc)
{
	device_t dev = sc->sc_dev;
	int rc;

	/*
	 * The firmware may still run: a hung command does not mean a dead
	 * ARM, and D3hot does not reset this chip (No_Soft_Reset).  Stop
	 * bus mastering before freeing its rings.  Bring-up turns it back on.
	 */
	pci_disable_busmaster(dev);
	bwfm_pci_msgbuf_detach(sc);
	atomic_store_bool(&sc->bus_sc.sc_wlc_up, false);
	sc->sc_chip_alive = false;
	atomic_store_bool(&sc->sc_fw_running, false);

	rc = bwfm_pci_apple_appu_warm(sc);
	if (rc != 0) {
		device_printf(dev,
		    "cold_reattach: APPU warm failed rc=%d\n", rc);
		return (rc);
	}

	(void)bwfm_pci_apple_dstate_cycle(sc);

	if (!bwfm_pci_chip_alive_cfg(sc)) {
		device_printf(dev,
		    "cold_reattach: chip still absent from cfg-space "
		    "after APPU + dstate_cycle\n");
		return (ENXIO);
	}
	sc->sc_chip_alive = true;

	pci_write_config(dev, BWFM_PCI_BAR0_WINDOW, 0x18000000, 4);
	(void)pci_read_config(dev, BWFM_PCI_BAR0_WINDOW, 4);

	rc = bwfm_pci_bringup_sequence(sc);
	if (rc != 0) {
		device_printf(dev,
		    "cold_reattach: bringup_sequence rc=%d\n", rc);
		return (rc);
	}

	rc = bwfm_pci_msgbuf_attach(sc);
	if (rc != 0) {
		device_printf(dev,
		    "cold_reattach: msgbuf_attach rc=%d\n", rc);
		return (rc);
	}

	rc = bwfm_pci_msgbuf_dcmd_set_int(sc, BWFM_C_UP, 0);
	if (rc != 0) {
		device_printf(dev,
		    "cold_reattach: WLC_UP rc=%d\n", rc);
		return (rc);
	}
	atomic_store_bool(&sc->bus_sc.sc_wlc_up, true);

	bwfm_pci_preinit_dcmds(sc);

	/* Put each vap in INIT so the next scan or association starts clean. */
	if (BWFM_IC_UP(&sc->bus_sc)) {
		struct ieee80211vap *vap;
		TAILQ_FOREACH(vap, &sc->bus_sc.sc_ic.ic_vaps, iv_next)
			(void)ieee80211_new_state(vap, IEEE80211_S_INIT, -1);
	}

	device_printf(dev, "cold_reattach: SUCCESS\n");
	return (0);
}

/*
 * Queue crash recovery.  Detach sets sc_dying and drops the queue under
 * sc_flowq_mtx.
 */
static void
bwfm_pci_queue_recover(struct bwfm_pci_softc *sc)
{
	if (!mtx_initialized(&sc->sc_flowq_mtx))
		return;
	mtx_lock(&sc->sc_flowq_mtx);
	if (sc->sc_recover_tq != NULL && !BWFM_DYING(&sc->bus_sc))
		taskqueue_enqueue(sc->sc_recover_tq,
		    &sc->sc_crash_recover_task);
	mtx_unlock(&sc->sc_flowq_mtx);
}

/*
 * Called from msgbuf.c on each DCMD timeout.  Queue recovery once the
 * threshold is reached; the task clears the pending flag when done.
 */
void
bwfm_pci_maybe_queue_crash_recover(struct bwfm_pci_softc *sc)
{
	uint32_t thresh = sc->sc_crash_recover_threshold;
	uint32_t consec = sc->sc_msgbuf.stat_dcmd_timeout_consec;

	if (thresh == 0 || consec < thresh ||
	    !atomic_cmpset_int(&sc->sc_crash_recover_pending, 0, 1))
		return;
	atomic_add_32(&sc->sc_crash_recover_events, 1);
	device_printf(sc->sc_dev,
	    "fw crash detected (dcmd timeout consec=%u >= %u); "
	    "queueing cold_reattach (event #%u)\n",
	    consec, thresh, sc->sc_crash_recover_events);
	bwfm_pci_queue_recover(sc);
}

/* Crash recovery task: same as the cold_reattach sysctl. */
static void
bwfm_pci_crash_recover_task(void *ctx, int pending __unused)
{
	struct bwfm_pci_softc *sc = ctx;
	int rc;

	device_printf(sc->sc_dev,
	    "crash_recover_task: running cold_reattach (event #%u)\n",
	    sc->sc_crash_recover_events);
	rc = bwfm_pci_cold_reattach(sc);
	device_printf(sc->sc_dev,
	    "crash_recover_task: cold_reattach rc=%d\n", rc);
	atomic_store_rel_int(&sc->sc_crash_recover_pending, 0);
}

static void
bwfm_pci_attach_sysctls(struct bwfm_pci_softc *sc)
{
	struct sysctl_ctx_list *ctx = device_get_sysctl_ctx(sc->sc_dev);
	struct sysctl_oid *tree = device_get_sysctl_tree(sc->sc_dev);
	struct sysctl_oid_list *list = SYSCTL_CHILDREN(tree);

	SYSCTL_ADD_PROC(ctx, list, OID_AUTO, "debug",
	    CTLTYPE_INT | CTLFLAG_RWTUN | CTLFLAG_MPSAFE, &sc->bus_sc.sc_debug, 0,
	    bwfm_pci_sysctl_int_atomic, "I",
	    "Debug mask of BWFM_DEBUG_* bits (bwfmvar.h), 0 = off");
	SYSCTL_ADD_PROC(ctx, list, OID_AUTO, "net80211_detach",
	    CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_MPSAFE, sc, 0,
	    bwfm_pci_sysctl_net80211_detach, "I",
	    "Write 1 to detach the ieee80211com (undo net80211_attach).");
	SYSCTL_ADD_PROC(ctx, list, OID_AUTO, "crash_recover_threshold",
	    CTLTYPE_UINT | CTLFLAG_RW | CTLFLAG_MPSAFE,
	    &sc->sc_crash_recover_threshold, 0,
	    bwfm_pci_sysctl_int_atomic, "IU",
	    "Consecutive DCMD-timeout count that triggers automatic "
	    "cold_reattach.  Default 0 (off): a timeout does not prove "
	    "the firmware crashed, and rebuilding a running chip can "
	    "hang the host.");
}

/* Newbus glue. */

static const struct bwfm_pci_devmatch *
bwfm_pci_lookup(device_t dev)
{
	const struct bwfm_pci_devmatch *m;
	uint16_t vendor, devid;

	vendor = pci_get_vendor(dev);
	if (vendor != BWFM_PCI_VENDOR_BROADCOM)
		return (NULL);
	devid = pci_get_device(dev);
	for (m = bwfm_pci_devs; m->desc != NULL; m++)
		if (m->devid == devid)
			return (m);
	return (NULL);
}

static int
bwfm_pci_probe(device_t dev)
{
	const struct bwfm_pci_devmatch *m;

	m = bwfm_pci_lookup(dev);
	if (m == NULL)
		return (ENXIO);
	device_set_desc(dev, m->desc);
	return (BUS_PROBE_DEFAULT);
}

static int
bwfm_pci_alloc_bars(struct bwfm_pci_softc *sc)
{
	int rid;

	rid = BWFM_PCI_BAR0_RID;
	sc->sc_bar0 = bus_alloc_resource_any(sc->sc_dev, SYS_RES_MEMORY,
	    &rid, RF_ACTIVE);
	if (sc->sc_bar0 == NULL) {
		device_printf(sc->sc_dev, "BAR0 alloc failed\n");
		return (ENXIO);
	}
	sc->sc_bar0_t = rman_get_bustag(sc->sc_bar0);
	sc->sc_bar0_h = rman_get_bushandle(sc->sc_bar0);

	rid = BWFM_PCI_BAR2_RID;
	sc->sc_bar2 = bus_alloc_resource_any(sc->sc_dev, SYS_RES_MEMORY,
	    &rid, RF_ACTIVE);
	if (sc->sc_bar2 == NULL) {
		device_printf(sc->sc_dev,
		    "BAR2 alloc failed (chip-RAM window); firmware "
		    "download will be unavailable until this is wired\n");
		/* Not fatal here; bring-up checks for BAR2 itself. */
	} else {
		sc->sc_bar2_t = rman_get_bustag(sc->sc_bar2);
		sc->sc_bar2_h = rman_get_bushandle(sc->sc_bar2);
	}
	return (0);
}

static void
bwfm_pci_free_bars(struct bwfm_pci_softc *sc)
{
	if (sc->sc_bar2 != NULL) {
		bus_release_resource(sc->sc_dev, SYS_RES_MEMORY,
		    BWFM_PCI_BAR2_RID, sc->sc_bar2);
		sc->sc_bar2 = NULL;
	}
	if (sc->sc_bar0 != NULL) {
		bus_release_resource(sc->sc_dev, SYS_RES_MEMORY,
		    BWFM_PCI_BAR0_RID, sc->sc_bar0);
		sc->sc_bar0 = NULL;
	}
}

static int
bwfm_pci_alloc_irq(struct bwfm_pci_softc *sc)
{
	int count;

	count = 1;
	if (pci_alloc_msix(sc->sc_dev, &count) == 0 && count >= 1) {
		sc->sc_msix_count = count;
		sc->sc_msi = false;
		sc->sc_irq_rid = 1;
	} else if (pci_alloc_msi(sc->sc_dev, &count) == 0 && count >= 1) {
		sc->sc_msix_count = 0;
		sc->sc_msi = true;
		sc->sc_irq_rid = 1;
	} else {
		/* INTx. */
		sc->sc_msix_count = 0;
		sc->sc_msi = false;
		sc->sc_irq_rid = 0;
	}
	sc->sc_irq = bus_alloc_resource_any(sc->sc_dev, SYS_RES_IRQ,
	    &sc->sc_irq_rid, RF_ACTIVE | RF_SHAREABLE);
	if (sc->sc_irq == NULL) {
		device_printf(sc->sc_dev, "IRQ alloc failed\n");
		return (ENXIO);
	}
	return (0);
}

static void
bwfm_pci_free_irq(struct bwfm_pci_softc *sc)
{
	if (sc->sc_irq_handle != NULL) {
		bus_teardown_intr(sc->sc_dev, sc->sc_irq, sc->sc_irq_handle);
		sc->sc_irq_handle = NULL;
	}
	if (sc->sc_irq != NULL) {
		bus_release_resource(sc->sc_dev, SYS_RES_IRQ,
		    sc->sc_irq_rid, sc->sc_irq);
		sc->sc_irq = NULL;
	}
	if (sc->sc_msix_count > 0 || sc->sc_msi)
		pci_release_msi(sc->sc_dev);
	sc->sc_msix_count = 0;
	sc->sc_msi = false;
}

/*
 * Bus ops for bwfm.c.  PCIe uses msgbuf commands, not BCDC, so txctl
 * and rxctl return ENXIO.
 */
static int
bwfm_pci_bs_txctl(struct bwfm_softc *bsc __unused, const void *buf __unused,
    size_t len __unused)
{
	return (ENXIO);
}

static int
bwfm_pci_bs_rxctl(struct bwfm_softc *bsc __unused, void *buf __unused,
    size_t *lenp __unused, int timeout_ms __unused)
{
	return (ENXIO);
}

/*
 * Pick the flow ring for a frame: peer address and priority.
 *
 * A station keys every ring on its AP; with the broadcast address as
 * peer the chip finds no SCB, sends in the clear, and the AP deauths
 * (reason 6).  An AP keys unicast on the station and sends broadcast on
 * one ring at priority 0.  EAPOL gets its own ring at priority 7, which
 * the firmware appears to send in the clear once the PTK is installed.
 */
static void
bwfm_pci_tx_key(struct bwfm_softc *bsc, const uint8_t *eh, uint8_t key[6],
    uint8_t *prio)
{
	struct ieee80211vap *vap;
	uint16_t etype = ((uint16_t)eh[12] << 8) | eh[13];

	memcpy(key, eh, 6);
	*prio = etype == 0x888e ? 7 : 0;
	vap = BWFM_IC_UP(bsc) ? TAILQ_FIRST(&bsc->sc_ic.ic_vaps) : NULL;
	if (vap == NULL)
		return;
	if (vap->iv_opmode == IEEE80211_M_HOSTAP) {
		if ((key[0] & 0x01) != 0) {
			memset(key, 0xff, 6);
			*prio = 0;
		}
	} else if (vap->iv_bss != NULL)
		memcpy(key, vap->iv_bss->ni_bssid, 6);
}

/* Enter and leave the msgbuf gate.  On failure drop the frame or command. */
bool
bwfm_pci_gate_enter(struct bwfm_pci_softc *sc)
{
	bool ok;

	mtx_lock(&sc->sc_flowq_mtx);
	ok = !sc->sc_gate_closed || sc->sc_gate_owner == curthread;
	if (ok)
		sc->sc_gate_busy++;
	mtx_unlock(&sc->sc_flowq_mtx);
	return (ok);
}

void
bwfm_pci_gate_exit(struct bwfm_pci_softc *sc)
{

	mtx_lock(&sc->sc_flowq_mtx);
	if (--sc->sc_gate_busy == 0 && sc->sc_gate_closed)
		wakeup(&sc->sc_gate_busy);
	mtx_unlock(&sc->sc_flowq_mtx);
}

/*
 * Close the gate, wait until it is empty, and drop frames queued for the
 * flow task.  The calling thread still passes the gate.  Must not run on
 * taskqueue_thread, since it drains sc_flow_task there.
 */
static void
bwfm_pci_gate_close(struct bwfm_pci_softc *sc)
{

	mtx_lock(&sc->sc_flowq_mtx);
	sc->sc_gate_closed = true;
	sc->sc_gate_owner = curthread;
	while (sc->sc_gate_busy != 0)
		(void)mtx_sleep(&sc->sc_gate_busy, &sc->sc_flowq_mtx, 0,
		    "bwfmgate", 0);
	mtx_unlock(&sc->sc_flowq_mtx);

	/* A flow task queued before the close finds it shut and returns. */
	taskqueue_drain(taskqueue_thread, &sc->sc_flow_task);

	mtx_lock(&sc->sc_flowq_mtx);
	mbufq_drain(&sc->sc_flowq[0]);
	mbufq_drain(&sc->sc_flowq[1]);
	sc->sc_flowq_busy[0] = sc->sc_flowq_busy[1] = false;
	sc->sc_peer_gone_n = 0;
	atomic_store_rel_int(&sc->sc_tx_blocked, 0);
	mtx_unlock(&sc->sc_flowq_mtx);
}

static void
bwfm_pci_gate_open(struct bwfm_pci_softc *sc)
{

	mtx_lock(&sc->sc_flowq_mtx);
	sc->sc_gate_closed = false;
	sc->sc_gate_owner = NULL;
	mtx_unlock(&sc->sc_flowq_mtx);
}

/*
 * Delete rings of stations that left, then make the rings queued frames
 * wait for and send them.  Runs on taskqueue_thread.  A frame whose ring
 * cannot be made is dropped.
 */
static void
bwfm_pci_flow_task(void *arg, int pending __unused)
{
	struct bwfm_pci_softc *sc = arg;
	uint8_t key[6], gone[BWFM_PCI_PEER_GONE_MAX][6];
	uint16_t flowid;
	struct mbuf *m;
	uint8_t prio;
	int q, n, i, error;

	if (!bwfm_pci_gate_enter(sc))
		return;

	mtx_lock(&sc->sc_flowq_mtx);
	n = sc->sc_peer_gone_n;
	memcpy(gone, sc->sc_peer_gone, sizeof(gone));
	sc->sc_peer_gone_n = 0;
	mtx_unlock(&sc->sc_flowq_mtx);
	for (i = 0; i < n; i++)
		bwfm_pci_msgbuf_flowring_delete_peer(sc, gone[i]);

	for (q = 0; q < 2; q++) {
		for (;;) {
			mtx_lock(&sc->sc_flowq_mtx);
			if ((m = mbufq_dequeue(&sc->sc_flowq[q])) == NULL) {
				sc->sc_flowq_busy[q] = false;
				mtx_unlock(&sc->sc_flowq_mtx);
				break;
			}
			mtx_unlock(&sc->sc_flowq_mtx);

			bwfm_pci_tx_key(&sc->bus_sc, mtod(m, const uint8_t *),
			    key, &prio);
			error = 0;
			flowid = bwfm_pci_msgbuf_flowring_lookup(sc, key, prio);
			if (flowid == (uint16_t)-1) {
				error = bwfm_pci_msgbuf_flowring_create(sc,
				    mtod(m, const uint8_t *) + 6, key, prio, 0,
				    &flowid);
				if (error != 0)
					device_printf(sc->sc_dev, "flow ring "
					    "for %6D prio %u: %d; dropping the "
					    "frame\n", key, ":", prio, error);
			}
			if (error != 0) {
				m_freem(m);
				continue;
			}
			error = bwfm_pci_msgbuf_txmbuf(sc, flowid, &m, 0);
			if (error == ENOSPC) {
				/* Wait at the head, busy, for a TX_STATUS. */
				mtx_lock(&sc->sc_flowq_mtx);
				mbufq_prepend(&sc->sc_flowq[q], m);
				atomic_store_rel_int(&sc->sc_tx_blocked, 1);
				mtx_unlock(&sc->sc_flowq_mtx);
				break;
			}
		}
	}
	bwfm_pci_gate_exit(sc);
}

void
bwfm_pci_tx_resume(struct bwfm_pci_softc *sc)
{

	if (atomic_load_acq_int(&sc->sc_tx_blocked) == 0)
		return;
	if (atomic_cmpset_int(&sc->sc_tx_blocked, 1, 0))
		taskqueue_enqueue(taskqueue_thread, &sc->sc_flow_task);
}

/*
 * A station left the access point.  Event context cannot sleep, so queue
 * the address for the flow task.
 */
static void
bwfm_pci_bs_peer_gone(struct bwfm_softc *bsc, const uint8_t mac[6])
{
	struct bwfm_pci_softc *sc = SC_TO_PCI(bsc);

	mtx_lock(&sc->sc_flowq_mtx);
	if (sc->sc_peer_gone_n < BWFM_PCI_PEER_GONE_MAX)
		memcpy(sc->sc_peer_gone[sc->sc_peer_gone_n++], mac, 6);
	mtx_unlock(&sc->sc_flowq_mtx);
	taskqueue_enqueue(taskqueue_thread, &sc->sc_flow_task);
}

static int
bwfm_pci_bs_txdata(struct bwfm_softc *bsc, struct mbuf *m)
{
	struct bwfm_pci_softc *sc = SC_TO_PCI(bsc);
	uint8_t da[6];
	uint16_t flowid;
	uint8_t prio, ifidx;
	int error, q;

	if (m == NULL)
		return (EINVAL);

	/* Convert net80211's 802.11-encapsulated frame back to 802.3. */
	{
		int dr = bwfm_deencap_80211(&m);
		if (dr != 0) {
			if (m != NULL)
				m_freem(m);
			/* EAGAIN: host management frame, drop it. */
			return (dr == EAGAIN ? 0 : dr);
		}
	}
	if (m->m_pkthdr.len < ETHER_HDR_LEN) {
		m_freem(m);
		return (EINVAL);
	}
	if (m->m_len < ETHER_HDR_LEN) {
		m = m_pullup(m, ETHER_HDR_LEN);
		if (m == NULL)
			return (ENOMEM);
	}
	bwfm_pci_tx_key(bsc, mtod(m, const uint8_t *), da, &prio);
	ifidx = 0;
	q = prio == 7 ? 1 : 0;

	{
		bool kick = false;

		/*
		 * While the queue is busy every frame of this priority joins
		 * it to keep order; the task sends each to its own ring.
		 */
		mtx_lock(&sc->sc_flowq_mtx);
		if (sc->sc_gate_closed) {
			mtx_unlock(&sc->sc_flowq_mtx);
			m_freem(m);
			return (ENETDOWN);
		}
		flowid = sc->sc_flowq_busy[q] ? (uint16_t)-1 :
		    bwfm_pci_msgbuf_flowring_lookup(sc, da, prio);
		if (flowid == (uint16_t)-1) {
			if (mbufq_enqueue(&sc->sc_flowq[q], m) != 0) {
				mtx_unlock(&sc->sc_flowq_mtx);
				m_freem(m);
				return (ENOBUFS);
			}
			if (!sc->sc_flowq_busy[q]) {
				sc->sc_flowq_busy[q] = true;
				kick = true;
			}
			mtx_unlock(&sc->sc_flowq_mtx);
			if (kick)
				taskqueue_enqueue(taskqueue_thread,
				    &sc->sc_flow_task);
			return (0);
		}
		sc->sc_gate_busy++;
		mtx_unlock(&sc->sc_flowq_mtx);
	}
	error = bwfm_pci_msgbuf_txmbuf(sc, flowid, &m, ifidx);
	if (error == ENOSPC) {
		/* Ring full: queue behind it until a TX_STATUS frees a slot. */
		mtx_lock(&sc->sc_flowq_mtx);
		if (mbufq_enqueue(&sc->sc_flowq[q], m) != 0) {
			m_freem(m);
			error = ENOBUFS;
		} else {
			sc->sc_flowq_busy[q] = true;
			atomic_store_rel_int(&sc->sc_tx_blocked, 1);
			error = 0;
		}
		mtx_unlock(&sc->sc_flowq_mtx);
	}
	bwfm_pci_gate_exit(sc);
	return (error);
}

static void
bwfm_pci_bs_stop(struct bwfm_softc *bsc __unused)
{
}

static int
bwfm_pci_bs_dcmd_get(struct bwfm_softc *bsc, uint32_t cmd, void *buf,
    size_t *lenp)
{
	struct bwfm_pci_softc *sc = SC_TO_PCI(bsc);
	int32_t fwerr = 0;
	int error;

	error = bwfm_pci_msgbuf_dcmd(sc, cmd, false, buf, *lenp,
	    buf, lenp, &fwerr);
	if (error == 0 && fwerr != 0)
		error = EIO;
	return (error);
}

static int
bwfm_pci_bs_dcmd_set(struct bwfm_softc *bsc, uint32_t cmd, const void *buf,
    size_t len)
{
	struct bwfm_pci_softc *sc = SC_TO_PCI(bsc);
	size_t rlen = 0;
	int32_t fwerr = 0;
	int error;

	error = bwfm_pci_msgbuf_dcmd(sc, cmd, true, buf, len,
	    NULL, &rlen, &fwerr);
	if (error == 0 && fwerr != 0)
		error = EIO;
	return (error);
}

static int
bwfm_pci_bs_iovar_get(struct bwfm_softc *bsc, const char *name, void *buf,
    size_t *lenp)
{
	struct bwfm_pci_softc *sc = SC_TO_PCI(bsc);

	return (bwfm_pci_msgbuf_dcmd_get_var(sc, name, buf, lenp));
}

static int
bwfm_pci_bs_iovar_set(struct bwfm_softc *bsc, const char *name,
    const void *buf, size_t len)
{
	struct bwfm_pci_softc *sc = SC_TO_PCI(bsc);

	return (bwfm_pci_msgbuf_dcmd_set_var(sc, name, buf, len));
}

static void
bwfm_pci_bs_flowring_purge(struct bwfm_softc *bsc)
{
	struct bwfm_pci_softc *sc = SC_TO_PCI(bsc);

	if (!bwfm_pci_gate_enter(sc))
		return;
	bwfm_pci_msgbuf_flowring_delete_all(sc);
	bwfm_pci_gate_exit(sc);
}

static int
bwfm_pci_bs_wait_eapol_drain(struct bwfm_softc *bsc, int timeout_ms)
{
	struct bwfm_pci_softc *sc = SC_TO_PCI(bsc);
	int error;

	if (!bwfm_pci_gate_enter(sc))
		return (ENXIO);
	error = bwfm_pci_msgbuf_wait_eapol_drain(sc, timeout_ms);
	bwfm_pci_gate_exit(sc);
	return (error);
}

static const struct bwfm_bus_ops bwfm_pci_bus_ops = {
	.bs_txctl	= bwfm_pci_bs_txctl,
	.bs_rxctl	= bwfm_pci_bs_rxctl,
	.bs_txdata	= bwfm_pci_bs_txdata,
	.bs_stop	= bwfm_pci_bs_stop,
	.bs_dcmd_get	= bwfm_pci_bs_dcmd_get,
	.bs_dcmd_set	= bwfm_pci_bs_dcmd_set,
	.bs_iovar_get	= bwfm_pci_bs_iovar_get,
	.bs_iovar_set	= bwfm_pci_bs_iovar_set,
	.bs_flowring_purge = bwfm_pci_bs_flowring_purge,
	.bs_peer_gone	= bwfm_pci_bs_peer_gone,
	.bs_wait_eapol_drain = bwfm_pci_bs_wait_eapol_drain,
	/* No bs_pump_rx: the msgbuf ISR delivers asynchronously. */
};

static void	bwfm_pci_autostart(void *);

static int
bwfm_pci_attach(device_t dev)
{
	struct bwfm_pci_softc *sc = device_get_softc(dev);
	int error;

	sc->sc_dev = dev;
	sc->bus_sc.sc_dev = dev;
	sc->sc_devid = pci_get_device(dev);
	sc->sc_revid = pci_get_revid(dev);
	sc->sc_chip = bwfm_pci_chip_lookup(sc->sc_devid);
	if (sc->sc_chip == NULL) {
		device_printf(dev,
		    "attach: no chip-info entry for devid 0x%04x: "
		    "bringup will be refused\n", sc->sc_devid);
	} else {
		device_printf(dev, "attach: chip %s (rambase=0x%x, fw=%s%s)\n",
		    sc->sc_chip->notes, sc->sc_chip->rambase,
		    sc->sc_chip->fw_name,
		    sc->sc_chip->bringup_supported ? "" :
		    ", bring-up not implemented for this chip");
	}

	/*
	 * Set up the shared bwfm_softc for a later bwfm_attach().  The
	 * transport owns these mutexes.
	 */
	sc->bus_sc.sc_dev = dev;
	sc->bus_sc.sc_bus_ops = &bwfm_pci_bus_ops;
	mtx_init(&sc->bus_sc.sc_mtx, device_get_nameunit(dev), NULL, MTX_DEF);
	mtx_init(&sc->bus_sc.sc_ctl_mtx, "bwfm_pci ctl", NULL, MTX_DEF);
	TAILQ_INIT(&sc->bus_sc.sc_ctl_pending);

	/*
	 * Go to D0 first.  On Apple machines EFI leaves the BCM43602 in
	 * D3cold and the first BAR0 write faults the host.  Wait 10 ms.
	 */
	{
		int pstate_before = pci_get_powerstate(dev);

		if (pstate_before != PCI_POWERSTATE_D0) {
			pci_set_powerstate(dev, PCI_POWERSTATE_D0);
			DELAY(10000);
			BWFM_PCI_DPRINTF(sc, "power state: %s -> D0 (%s)\n",
			    pstate_before == PCI_POWERSTATE_D1 ? "D1" :
			    pstate_before == PCI_POWERSTATE_D2 ? "D2" :
			    pstate_before == PCI_POWERSTATE_D3 ? "D3" :
			    "unknown",
			    pci_get_powerstate(dev) == PCI_POWERSTATE_D0 ?
			        "ok" : "FAILED");
		}
	}

	pci_enable_busmaster(dev);
	/*
	 * Behind the Apple A1398 PCH bridges memory decoding is not
	 * enabled by the resource allocation, and BAR0 reads 0xffffffff.
	 */
	pci_enable_io(dev, SYS_RES_MEMORY);
	{
		uint16_t cmd = pci_read_config(dev, PCIR_COMMAND, 2);
		BWFM_PCI_DPRINTF(sc,
		    "PCI command 0x%04x (busmaster=%d, mem=%d, io=%d)\n",
		    cmd,
		    (cmd & PCIM_CMD_BUSMASTEREN) ? 1 : 0,
		    (cmd & PCIM_CMD_MEMEN)       ? 1 : 0,
		    (cmd & PCIM_CMD_PORTEN)      ? 1 : 0);
	}

	error = bwfm_pci_alloc_bars(sc);
	if (error != 0)
		goto fail;
	error = bwfm_pci_alloc_irq(sc);
	if (error != 0)
		goto fail;

	/*
	 * The Apple AML methods (APPU, the bridge's _PS0, ARPT._PS0) poll
	 * for up to 10 s under the ACPICA interpreter mutex and trip the
	 * spin lock timeout, so they are not evaluated; the APPU sequence
	 * is done in C below.  Until then log only config space.
	 */
	{
		const char *irqkind = sc->sc_msix_count > 0 ? "MSI-X" :
		    sc->sc_msi ? "MSI" : "INTx";

		device_printf(dev,
		    "PCI %04x:%04x rev=0x%02x bar0=%#jx/%ju bar2=%#jx/%ju "
		    "irq=%s(%d)\n",
		    BWFM_PCI_VENDOR_BROADCOM, sc->sc_devid, sc->sc_revid,
		    (uintmax_t)rman_get_start(sc->sc_bar0),
		    (uintmax_t)rman_get_size(sc->sc_bar0),
		    sc->sc_bar2 != NULL ?
		        (uintmax_t)rman_get_start(sc->sc_bar2) : (uintmax_t)0,
		    sc->sc_bar2 != NULL ?
		        (uintmax_t)rman_get_size(sc->sc_bar2) : (uintmax_t)0,
		    irqkind,
		    sc->sc_msix_count > 0 ? sc->sc_msix_count : 1);
	}

	/*
	 * No BAR0 access in attach: on Apple machines a read before the
	 * warm sequence below causes a machine check.  Bring-up runs later
	 * in the autostart thread.
	 */
	/*
	 * Firmware crash-recovery task.  Off by default (threshold 0); see
	 * sc_crash_recover_threshold.
	 */
	/* Crash recovery task; off unless the threshold is set. */
	TASK_INIT(&sc->sc_crash_recover_task, 0,
	    bwfm_pci_crash_recover_task, sc);
	sc->sc_recover_tq = taskqueue_create("bwfm_pci_recover", M_WAITOK,
	    taskqueue_thread_enqueue, &sc->sc_recover_tq);
	taskqueue_start_threads(&sc->sc_recover_tq, 1, PI_NET, "%s recover",
	    device_get_nameunit(dev));
	mtx_init(&sc->sc_flowq_mtx, "bwfm_pci flowq", NULL, MTX_DEF);
	mbufq_init(&sc->sc_flowq[0], BWFM_PCI_FLOWQ_LEN);
	mbufq_init(&sc->sc_flowq[1], BWFM_PCI_FLOWQ_LEN);
	TASK_INIT(&sc->sc_flow_task, 0, bwfm_pci_flow_task, sc);
	sc->sc_crash_recover_threshold = 0;

	/* After the gate mutex: sysctl handlers send firmware commands. */
	bwfm_pci_attach_sysctls(sc);

	/*
	 * Run the APPU sequence before any BAR0 access.  A warm chip
	 * answers on the first poll.  On failure attach still succeeds and
	 * the sysctls remain for manual recovery.
	 */
	{
		int do_appu = bwfm_pci_attach_appu_warm_dflt;
		int rc;

		if (!do_appu) {
			device_printf(dev,
			    "attach: hw.bwfm_pci.attach_appu_warm=0 - "
			    "skipping APPU (opt-out).\n");
		} else {
			rc = bwfm_pci_apple_appu_warm(sc);
			if (rc != 0) {
				device_printf(dev,
				    "attach: APPU warm failed rc=%d - chip "
				    "likely unusable this session.\n",
				    rc);
				goto attach_done;
			}
			device_printf(dev, "attach: APPU warm succeeded.\n");
		}

		/* Then dstate_cycle and chip_probe, config space only. */
		rc = bwfm_pci_apple_dstate_cycle(sc);
		if (rc != 0) {
			device_printf(dev,
			    "attach: dstate_cycle failed rc=%d - "
			    "continuing.\n",
			    rc);
		}

		{
			uint16_t vid, did, cmd;

			vid = pci_read_config(dev, PCIR_VENDOR, 2);
			did = pci_read_config(dev, PCIR_DEVICE, 2);
			cmd = pci_read_config(dev, PCIR_COMMAND, 2);
			device_printf(dev,
			    "attach: chip_probe vid=0x%04x did=0x%04x "
			    "cmd=0x%04x memen=%d bme=%d\n",
			    vid, did, cmd,
			    (cmd & PCIM_CMD_MEMEN) ? 1 : 0,
			    (cmd & PCIM_CMD_BUSMASTEREN) ? 1 : 0);
			sc->sc_chip_alive = (vid != 0xffff &&
			    (cmd & PCIM_CMD_MEMEN) != 0);
		}

		BWFM_PCI_DPRINTF(sc,
		    "attach: warm sequence complete (APPU + dstate_cycle + "
		    "chip_probe).\n");
	}

	/*
	 * Point the BAR0 window at ChipCommon.  It is often left at the
	 * PCIe2 core, whose offset 0 reads 0xffffffff like a cold chip.
	 */
	pci_write_config(dev, BWFM_PCI_BAR0_WINDOW, 0x18000000, 4);
	(void)pci_read_config(dev, BWFM_PCI_BAR0_WINDOW, 4);
	device_printf(dev,
	    "attach: BAR0_WIN1 (cfg 0x%02x) = 0x18000000 (CHIPCOMMON)\n",
	    BWFM_PCI_BAR0_WINDOW);

attach_done:

	sc->bus_sc.sc_dev = dev;
	sc->bus_sc.sc_bus_ops = &bwfm_pci_bus_ops;

	if (bwfm_pci_autostart_dflt && sc->sc_chip_alive &&
	    sc->sc_chip != NULL && sc->sc_chip->bringup_supported) {
		char name[MAXCOMLEN + 1];

		atomic_store_bool(&sc->sc_autostart_running, true);
		snprintf(name, sizeof(name), "%s start",
		    device_get_nameunit(dev));
		if (bwfm_kproc_start(bwfm_pci_autostart, sc,
		    &sc->sc_autostart_proc, name) != 0) {
			atomic_store_bool(&sc->sc_autostart_running, false);
			device_printf(dev, "attach: could not start the "
			    "autostart thread\n");
		}
	}
	return (0);

fail:
	bwfm_pci_free_irq(sc);
	bwfm_pci_free_bars(sc);
	pci_disable_busmaster(dev);
	return (error);
}

static int
bwfm_pci_detach(device_t dev)
{
	struct bwfm_pci_softc *sc = device_get_softc(dev);
	struct bwfm_softc *bsc = &sc->bus_sc;

	/*
	 * Refuse while net80211 is attached: destroy wlan0 and run the
	 * net80211_detach sysctl first.
	 */
	if (BWFM_IC_UP(bsc)) {
		device_printf(dev,
		    "detach refused: net80211 still attached "
		    "(sysctl dev.bwfm_pci.%d.net80211_detach=1 first, "
		    "after `ifconfig wlan0 destroy`)\n", device_get_unit(dev));
		return (EBUSY);
	}

	/* Mark dying and drop the recovery queue, then wait for a run. */
	{
		struct taskqueue *tq = NULL;

		if (mtx_initialized(&sc->sc_flowq_mtx)) {
			mtx_lock(&sc->sc_flowq_mtx);
			atomic_store_bool(&bsc->sc_dying, true);
			tq = sc->sc_recover_tq;
			sc->sc_recover_tq = NULL;
			mtx_unlock(&sc->sc_flowq_mtx);
		} else
			atomic_store_bool(&bsc->sc_dying, true);
		if (tq != NULL) {
			taskqueue_drain(tq, &sc->sc_crash_recover_task);
			taskqueue_free(tq);
		}
	}

	/*
	 * Teardown, reverse of attach:
	 *   1. Set sc_dying and wake command sleepers.
	 *   2. WLC_DOWN if the chip is up.
	 *   3. msgbuf_detach.
	 *   4. Drain the bwfm.c tasks and the flow task.
	 *   5. Free the IRQ and BARs.
	 *   6. Destroy sc_ctl_mtx and sc_mtx.
	 *   7. pci_disable_busmaster.
	 */

	atomic_store_bool(&bsc->sc_dying, true);
	if (mtx_initialized(&bsc->sc_ctl_mtx)) {
		struct bwfm_ctl_req *r;

		mtx_lock(&bsc->sc_ctl_mtx);
		TAILQ_FOREACH(r, &bsc->sc_ctl_pending, link)
			wakeup(r);
		/* Wait for command sleepers to see sc_dying (1 s each). */
		while (bsc->sc_in_flight_dcmd != 0)
			(void)mtx_sleep(&bsc->sc_in_flight_dcmd,
			    &bsc->sc_ctl_mtx, 0, "bwfmdcd", hz);
		mtx_unlock(&bsc->sc_ctl_mtx);
	}
	/* A bring-up in progress stops at its next step. */
	bwfm_kproc_wait(&sc->sc_autostart_proc);

	/*
	 * WLC_DOWN so the firmware stops event and scan DMA before the ISR
	 * goes.  The result is ignored; the chip may already be halted.
	 */
	if (BWFM_WLC_UP(bsc)) {
		(void)bwfm_pci_msgbuf_dcmd_set_int(sc, BWFM_C_DOWN, 0);
		atomic_store_bool(&bsc->sc_wlc_up, false);
	}

	/* Shut transmit out before the rings and pktid table are freed. */
	if (mtx_initialized(&sc->sc_flowq_mtx))
		bwfm_pci_gate_close(sc);

	/*
	 * WLC_DOWN does not stop completion and RX DMA, so stop bus
	 * mastering before the rings are freed.
	 */
	pci_disable_busmaster(dev);

	/* Safe if msgbuf was never attached. */
	bwfm_pci_msgbuf_detach(sc);

	/*
	 * Drain the bwfm.c tasks; bwfm_detach does not.  The ISR is
	 * already unbound.
	 */
	bwfm_rx_close(bsc);
	bwfm_drain_tasks(bsc);
	if (bsc->sc_tasks_inited) {
		mtx_destroy(&bsc->sc_key_mtx);
		bsc->sc_tasks_inited = false;
	}
	taskqueue_drain(taskqueue_thread, &sc->sc_flow_task);
	if (mtx_initialized(&sc->sc_flowq_mtx)) {
		mbufq_drain(&sc->sc_flowq[0]);
		mbufq_drain(&sc->sc_flowq[1]);
		mtx_destroy(&sc->sc_flowq_mtx);
	}

	bwfm_pci_free_irq(sc);
	bwfm_pci_free_bars(sc);

	if (sc->sc_fw != NULL) {
		firmware_put(sc->sc_fw, FIRMWARE_UNLOAD);
		sc->sc_fw = NULL;
	}

	/* The transport owns these mutexes; no sleepers remain. */
	if (mtx_initialized(&bsc->sc_ctl_mtx))
		mtx_destroy(&bsc->sc_ctl_mtx);
	if (mtx_initialized(&bsc->sc_mtx))
		mtx_destroy(&bsc->sc_mtx);
	bsc->sc_bus_ops = NULL;
	return (0);
}

/*
 * Accessors for bwfm_pci_msgbuf.c, so it needs no view of
 * bwfm_pci_softc.
 */
uint32_t
bwfm_pci_msgbuf_pcie2_base(struct bwfm_pci_softc *sc)
{
	int i;

	for (i = 0; i < sc->sc_ncores; i++)
		if (sc->sc_cores[i].id == BWFM_CORE_PCIE2)
			return (sc->sc_cores[i].base);
	return (0);
}

void
bwfm_pci_msgbuf_set_window(struct bwfm_pci_softc *sc, uint32_t addr)
{
	bwfm_pci_set_window(sc, addr);
}

struct resource *
bwfm_pci_msgbuf_bar0(struct bwfm_pci_softc *sc)		{ return (sc->sc_bar0); }
struct resource *
bwfm_pci_msgbuf_bar2(struct bwfm_pci_softc *sc)		{ return (sc->sc_bar2); }
bus_space_tag_t
bwfm_pci_msgbuf_bar0_tag(struct bwfm_pci_softc *sc)	{ return (sc->sc_bar0_t); }
bus_space_handle_t
bwfm_pci_msgbuf_bar0_handle(struct bwfm_pci_softc *sc)	{ return (sc->sc_bar0_h); }
bus_space_tag_t
bwfm_pci_msgbuf_bar2_tag(struct bwfm_pci_softc *sc)	{ return (sc->sc_bar2_t); }
bus_space_handle_t
bwfm_pci_msgbuf_bar2_handle(struct bwfm_pci_softc *sc)	{ return (sc->sc_bar2_h); }
device_t
bwfm_pci_msgbuf_dev(struct bwfm_pci_softc *sc)		{ return (sc->sc_dev); }
int
bwfm_pci_msgbuf_debug(struct bwfm_pci_softc *sc)	{ return (sc->bus_sc.sc_debug); }
uint32_t
bwfm_pci_msgbuf_rambase(struct bwfm_pci_softc *sc __unused)
{
	return (BWFM_PCI_RAMBASE_43602);
}
uint32_t
bwfm_pci_msgbuf_ramsize(struct bwfm_pci_softc *sc)
{
	/*
	 * Use the cached value: the query halts the CR4 and would kill the
	 * running firmware.
	 */
	if (sc->sc_fw_ramsize != 0)
		return (sc->sc_fw_ramsize);
	/* Before bring-up has cached it. */
	{
		uint32_t sz = 0;
		(void)bwfm_pci_ramsize_query(sc, &sz);
		return (sz);
	}
}
struct bwfm_pci_msgbuf *
bwfm_pci_msgbuf_state(struct bwfm_pci_softc *sc)
{
	return (&sc->sc_msgbuf);
}

int
bwfm_pci_msgbuf_bind_intr(struct bwfm_pci_softc *sc,
    driver_filter_t *filter, driver_intr_t *thread, void *arg)
{
	int error;

	if (sc->sc_irq == NULL)
		return (ENXIO);
	if (sc->sc_irq_handle != NULL)
		return (EBUSY);
	error = bus_setup_intr(sc->sc_dev, sc->sc_irq,
	    INTR_TYPE_NET | INTR_MPSAFE, filter, thread, arg,
	    &sc->sc_irq_handle);
	if (error != 0) {
		device_printf(sc->sc_dev,
		    "msgbuf: bus_setup_intr failed: %d\n", error);
		sc->sc_irq_handle = NULL;
	}
	return (error);
}

void
bwfm_pci_msgbuf_event_up(struct bwfm_pci_softc *sc, const uint8_t *payload,
    size_t len)
{
	if (!BWFM_IC_UP(&sc->bus_sc))
		return;
	/*
	 * Event frame: 14 B Ethernet header, 10 B bwfm_ethhdr, 48 B
	 * bwfm_event_msg, data.  The event_msg starts at offset 24.
	 */
	if (!bwfm_is_event_frame(payload, len) || !bwfm_rx_enter(&sc->bus_sc))
		return;
	bwfm_handle_event(&sc->bus_sc, payload, len, 24);
	bwfm_rx_exit(&sc->bus_sc);
}

void
bwfm_pci_msgbuf_rx_up(struct bwfm_pci_softc *sc, struct mbuf *m, int rssi_dbm)
{
	if (!BWFM_IC_UP(&sc->bus_sc) || m == NULL) {
		if (m != NULL)
			m_freem(m);
		return;
	}
	(void)rssi_dbm;
#ifdef BWFM_PCI_PROBE_ONLY
	m_freem(m);
#else
	/* Data and EAPOL alike: the framework delivers to the vap. */
	if (!bwfm_rx_enter(&sc->bus_sc)) {
		m_freem(m);
		return;
	}
	bwfm_rx_data(&sc->bus_sc, m);
	bwfm_rx_exit(&sc->bus_sc);
#endif
}

/* The msgbuf rx buffer pool is full again after a shortage. */
void
bwfm_pci_msgbuf_rx_starved(struct bwfm_pci_softc *sc)
{
#ifndef BWFM_PCI_PROBE_ONLY
	if (BWFM_IC_UP(&sc->bus_sc))
		bwfm_rx_starved(&sc->bus_sc);
#else
	(void)sc;
#endif
}

void
bwfm_pci_msgbuf_unbind_intr(struct bwfm_pci_softc *sc)
{
	if (sc->sc_irq_handle == NULL)
		return;
	bus_teardown_intr(sc->sc_dev, sc->sc_irq, sc->sc_irq_handle);
	sc->sc_irq_handle = NULL;
}

/* WLC_GET_VAR */
#define	BWFM_DCMD_GET_VAR	262

/* Firmware setup run before net80211 attach and after a cold reattach. */
static void
bwfm_pci_preinit_dcmds(struct bwfm_pci_softc *sc)
{
	uint8_t evmask[BWFM_EVENT_MASK_LEN];
	uint8_t buf[128];
	size_t rlen;
	uint32_t v;
	int error;

	/* Informational. */
	error = bwfm_pci_msgbuf_dcmd_get_int(sc, BWFM_C_GET_REVINFO, &v);
	device_printf(sc->sc_dev,
	    "preinit: GET revinfo=0x%08x (err=%d)\n", v, error);

	/* Informational. */
	memset(buf, 0, sizeof(buf));
	rlen = sizeof(buf);
	error = bwfm_pci_msgbuf_dcmd_get_var(sc, "ver", buf, &rlen);
	if (error == 0 && rlen > 0) {
		buf[sizeof(buf) - 1] = 0;
		device_printf(sc->sc_dev,
		    "preinit: GET ver=\"%s\"\n", (char *)buf);
	}

	v = htole32(1);
	error = bwfm_pci_msgbuf_dcmd_set_var(sc, "mpc", &v, sizeof(v));
	device_printf(sc->sc_dev,
	    "preinit: SET mpc=1 (err=%d)\n", error);

	/*
	 * Add the handled events to event_msgs.  The 43602 defaults lack
	 * ESCAN_RESULT, so use the same set as SDIO.
	 */
	memset(evmask, 0, sizeof(evmask));
	rlen = sizeof(evmask);
	error = bwfm_pci_msgbuf_dcmd_get_var(sc, "event_msgs", evmask,
	    &rlen);
	device_printf(sc->sc_dev,
	    "preinit: GET event_msgs (err=%d)\n", error);
#define	SETBIT(m, b)	((m)[(b) / 8] |= 1u << ((b) % 8))
	SETBIT(evmask, BWFM_E_IF);
	SETBIT(evmask, BWFM_E_TYPE_ESCAN_RESULT);
	SETBIT(evmask, BWFM_E_TYPE_LINK);
	SETBIT(evmask, BWFM_E_TYPE_AUTH);
	SETBIT(evmask, BWFM_E_TYPE_ASSOC);
	SETBIT(evmask, BWFM_E_TYPE_DISASSOC);
	SETBIT(evmask, BWFM_E_DEAUTH);
	SETBIT(evmask, BWFM_E_TYPE_SET_SSID);
	SETBIT(evmask, BWFM_E_TYPE_JOIN);
	SETBIT(evmask, BWFM_E_AUTH_IND);	/* AP mode */
	SETBIT(evmask, BWFM_E_DEAUTH_IND);
	SETBIT(evmask, BWFM_E_ASSOC_IND);
	SETBIT(evmask, BWFM_E_REASSOC_IND);
	SETBIT(evmask, BWFM_E_DISASSOC_IND);
	SETBIT(evmask, BWFM_E_ROAM);
#undef	SETBIT
	error = bwfm_pci_msgbuf_dcmd_set_var(sc, "event_msgs", evmask,
	    sizeof(evmask));
	device_printf(sc->sc_dev,
	    "preinit: SET event_msgs (err=%d)\n", error);

	error = bwfm_pci_msgbuf_dcmd_set_int(sc,
	    BWFM_C_SET_SCAN_CHANNEL_TIME, 40);
	device_printf(sc->sc_dev,
	    "preinit: SET SCAN_CHANNEL_TIME=40 (err=%d)\n", error);

	error = bwfm_pci_msgbuf_dcmd_set_int(sc,
	    BWFM_C_SET_SCAN_UNASSOC_TIME, 40);
	device_printf(sc->sc_dev,
	    "preinit: SET SCAN_UNASSOC_TIME=40 (err=%d)\n", error);

	/* txbf=1, best effort. */
	v = htole32(1);
	error = bwfm_pci_msgbuf_dcmd_set_var(sc, "txbf", &v, sizeof(v));
	device_printf(sc->sc_dev,
	    "preinit: SET txbf=1 (err=%d)\n", error);
}

/*
 * Attach net80211: read the MAC address, set up bwfm_softc, run the
 * preinit commands and call bwfm_attach().  Returns 0 if already
 * attached.
 */
static int
bwfm_pci_net80211_attach(struct bwfm_pci_softc *sc)
{
	struct bwfm_softc *bsc = &sc->bus_sc;
	uint8_t mac[6] = { 0 };
	size_t rlen = sizeof(mac);
	int error;

	if (BWFM_IC_UP(bsc)) {
		device_printf(sc->sc_dev,
		    "net80211_attach: already attached\n");
		return (0);
	}
	error = bwfm_pci_msgbuf_dcmd_get_var(sc, "cur_etheraddr", mac, &rlen);
	if (error != 0 || rlen != sizeof(mac)) {
		device_printf(sc->sc_dev,
		    "net80211_attach: cur_etheraddr get failed (err=%d "
		    "rlen=%zu): did you run msgbuf_attach first?\n",
		    error, rlen);
		return (error != 0 ? error : EIO);
	}
	memcpy(bsc->sc_macaddr, mac, sizeof(mac));
	device_printf(sc->sc_dev,
	    "net80211_attach: chip MAC %02x:%02x:%02x:%02x:%02x:%02x\n",
	    mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);

	/* Configure the chip before userland can scan or join. */
	bwfm_pci_preinit_dcmds(sc);

	error = bwfm_attach(bsc);
	if (error != 0) {
		device_printf(sc->sc_dev,
		    "net80211_attach: bwfm_attach failed %d\n", error);
		return (error);
	}
	/*
	 * Leave sup_wpa unset; the join code sets it.  bwfm_join_wpa2 uses
	 * the firmware supplicant (sup_wpa=1), bwfm_join_wpa2_host_eapol
	 * uses wpa_supplicant (sup_wpa=0).
	 */
	device_printf(sc->sc_dev,
	    "net80211_attach: OK: create wlan0 with "
	    "`ifconfig wlan0 create wlandev %s`\n",
	    device_get_nameunit(sc->sc_dev));
	return (0);
}

/*
 * Full bring-up in its own thread: firmware (unless running), msgbuf,
 * WLC_UP, net80211.  Stops between steps if detaching.
 */
static void
bwfm_pci_autostart(void *arg)
{
	struct bwfm_pci_softc *sc = arg;
	struct bwfm_softc *bsc = &sc->bus_sc;
	const char *step = "firmware";
	int error = 0;

	device_printf(sc->sc_dev, "autostart: bringing the chip up\n");
	if (!atomic_load_bool(&sc->sc_fw_running) &&
	    (error = bwfm_pci_bringup_sequence(sc)) != 0)
		goto out;
	if (BWFM_DYING(bsc))
		goto out;
	step = "msgbuf";
	if ((error = bwfm_pci_msgbuf_attach(sc)) != 0)
		goto out;
	pause("bwfmup", 2 * hz);
	if (BWFM_DYING(bsc))
		goto out;
	step = "WLC_UP";
	if ((error = bwfm_pci_msgbuf_dcmd_set_int(sc, BWFM_C_UP, 0)) != 0)
		goto out;
	atomic_store_bool(&bsc->sc_wlc_up, true);
	pause("bwfmup", hz);
	if (BWFM_DYING(bsc))
		goto out;
	step = "net80211";
	error = bwfm_pci_net80211_attach(sc);
out:
	if (BWFM_DYING(bsc))
		device_printf(sc->sc_dev, "autostart: stopped at %s for "
		    "detach\n", step);
	else if (error != 0)
		device_printf(sc->sc_dev, "autostart: %s failed (%d)\n",
		    step, error);
	else
		device_printf(sc->sc_dev, "autostart: up; %s is in "
		    "net.wlan.devices\n", device_get_nameunit(sc->sc_dev));
	atomic_thread_fence_rel();
	atomic_store_bool(&sc->sc_autostart_running, false);
	kproc_exit(0);
}

/* Sysctl: detach net80211 (undo net80211_attach). */
static int
bwfm_pci_sysctl_net80211_detach(SYSCTL_HANDLER_ARGS)
{
	struct bwfm_pci_softc *sc = arg1;
	struct bwfm_softc *bsc = &sc->bus_sc;
	int trig = 0, error;

	error = sysctl_handle_int(oidp, &trig, 0, req);
	if (error != 0 || req->newptr == NULL || trig == 0)
		return (error);

	if (!BWFM_IC_UP(bsc)) {
		device_printf(sc->sc_dev,
		    "net80211_detach: not attached\n");
		return (0);
	}
	bwfm_detach(bsc);
	device_printf(sc->sc_dev, "net80211_detach: OK\n");
	return (0);
}

/*
 * Suspend and resume, off unless hw.bwfm_pci.pm_supported=1.
 * Suspend puts the vaps in INIT, sends WLC_DOWN and the D3 inform
 * (2 s for the ack).  Resume sends D0 inform, which is not acked, and
 * WLC_UP; if that fails the chip is rebuilt with cold_reattach.
 */
static int bwfm_pci_pm_supported = 0;
SYSCTL_INT(_hw_bwfm_pci, OID_AUTO, pm_supported, CTLFLAG_RDTUN,
    &bwfm_pci_pm_supported, 0,
    "Allow S3/D3 suspend/resume attempts.  Default 0 = refuse suspend "
    "(safe).  Set to 1 in loader.conf for best-effort warm-resume; "
    "cold resume still requires kldunload+kldload.");

static int
bwfm_pci_suspend(device_t dev)
{
	struct bwfm_pci_softc *sc = device_get_softc(dev);
	struct bwfm_softc *bsc = &sc->bus_sc;
	struct ieee80211vap *vap;
	uint32_t v;

	if (!bwfm_pci_pm_supported) {
		device_printf(dev,
		    "suspend refused (hw.bwfm_pci.pm_supported=0); "
		    "set to 1 in loader.conf to opt into best-effort PM\n");
		return (EOPNOTSUPP);
	}

	/* Vaps to INIT, then WLC_DOWN to stop firmware DMA. */
	if (BWFM_IC_UP(bsc)) {
		vap = TAILQ_FIRST(&bsc->sc_ic.ic_vaps);
		if (vap != NULL)
			(void)ieee80211_new_state(vap, IEEE80211_S_INIT, -1);
	}
	if (BWFM_WLC_UP(bsc)) {
		v = htole32(0);
		(void)bwfm_dcmd_set(bsc, BWFM_C_DOWN, &v, sizeof(v));
		atomic_store_bool(&bsc->sc_wlc_up, false);
	}

	/*
	 * D3 inform, then wait up to 2 s for the ack.  No ack is not
	 * fatal; resume handles whatever state is left.
	 */
	{
		int rc = bwfm_pci_msgbuf_send_mb_data(sc,
		    BWFM_H2D_HOST_D3_INFORM);
		if (rc == 0) {
			rc = bwfm_pci_msgbuf_wait_mb_ack(sc,
			    BWFM_D2H_DEV_D3_ACK, 2000);
			device_printf(dev,
			    "suspend: D3_INFORM sent, D3_ACK rc=%d\n", rc);
		} else {
			device_printf(dev,
			    "suspend: D3_INFORM send rc=%d: proceeding "
			    "without ack\n", rc);
		}
	}
	device_printf(dev, "suspend: WLC_DOWN + D3, awaiting resume\n");
	return (0);
}

static int
bwfm_pci_resume(device_t dev)
{
	struct bwfm_pci_softc *sc = device_get_softc(dev);
	struct bwfm_softc *bsc = &sc->bus_sc;
	uint32_t v;

	if (!bwfm_pci_pm_supported)
		return (0);

	/*
	 * The firmware needs D0 inform before it accepts traffic again.
	 * It does not ack it.
	 */
	(void)bwfm_pci_msgbuf_send_mb_data(sc, BWFM_H2D_HOST_D0_INFORM);

	/* Chip still answers in config space: try WLC_UP only. */
	if (bwfm_pci_chip_alive_cfg(sc)) {
		v = htole32(1);
		if (bwfm_dcmd_set(bsc, BWFM_C_UP, &v, sizeof(v)) == 0) {
			atomic_store_bool(&bsc->sc_wlc_up, true);
			device_printf(dev,
			    "resume: warm ok (chip retained)\n");
			return (0);
		}
		device_printf(dev,
		    "resume: warm WLC_UP failed: falling back to cold\n");
	} else {
		device_printf(dev,
		    "resume: chip cfg absent: cold reattach\n");
	}

	/* Cold: rebuild.  net80211 stays attached and reassociates. */
	if (bwfm_pci_cold_reattach(sc) != 0) {
		device_printf(dev,
		    "resume: cold reattach failed: kldunload+kldload "
		    "to recover\n");
	}
	return (0);
}

static device_method_t bwfm_pci_methods[] = {
	DEVMETHOD(device_probe,		bwfm_pci_probe),
	DEVMETHOD(device_attach,	bwfm_pci_attach),
	DEVMETHOD(device_detach,	bwfm_pci_detach),
	DEVMETHOD(device_suspend,	bwfm_pci_suspend),
	DEVMETHOD(device_resume,	bwfm_pci_resume),
	DEVMETHOD_END
};

static driver_t bwfm_pci_driver = {
	"bwfm_pci",
	bwfm_pci_methods,
	sizeof(struct bwfm_pci_softc)
};

DRIVER_MODULE(bwfm_pci, pci, bwfm_pci_driver, NULL, NULL);
MODULE_DEPEND(bwfm_pci, pci, 1, 1, 1);
#ifndef BWFM_PCI_PROBE_ONLY
MODULE_DEPEND(bwfm_pci, wlan, 1, 1, 1);
#endif
MODULE_VERSION(bwfm_pci, 1);
