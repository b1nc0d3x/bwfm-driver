/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kyle Crenshaw <b1nc0d3x@gmail.com>
 *
 * Broadcom FullMAC USB transport for bwfm.
 *
 * Attach reads the boot ROM version with DL_GETVER.  If the chip already
 * reports BWFM_POSTBOOT_ID the firmware is running; otherwise the TRX
 * image is downloaded (DL_START, bulk-OUT chunks, DL_GO) and DL_GETVER
 * is polled until it does.  Control messages go out as class requests
 * on EP0 and replies are read by a kernel thread.
 *
 * The download and control protocol follow OpenBSD if_bwfm_usb.c
 * rev 1.21 and Linux brcmfmac usb.c.
 */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/kernel.h>
#include <sys/bus.h>
#include <sys/endian.h>
#include <sys/firmware.h>
#include <sys/kthread.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mbuf.h>
#include <sys/module.h>
#include <sys/mutex.h>
#include <sys/proc.h>
#include <sys/queue.h>
#include <sys/sysctl.h>
#include <sys/taskqueue.h>

#include <sys/socket.h>

#include <net/if.h>
#include <net/if_var.h>
#include <net/if_media.h>
#include <net/ethernet.h>

#include <net80211/ieee80211_var.h>

#include <dev/usb/usb.h>
#include <dev/usb/usbdi.h>
#include <dev/usb/usbdi_util.h>

#include "bwfmvar.h"
#include "bwfmreg.h"

#define	BWFM_USB_DESC	"Broadcom FullMAC USB"

/*
 * Transfer slots.  DL_OUT is used only for firmware download.  INT_IN
 * carries 8-byte dongle status, which is ignored.
 */
enum {
	BWFM_BULK_DL_OUT,
	BWFM_BULK_TX_OUT,
	BWFM_BULK_RX_IN,
	BWFM_INT_IN,
	BWFM_N_XFER,
};

#define	BWFM_TX_BUFSZ		2048
#define	BWFM_CTL_REPLY_MAX	4096

/* Bulk-OUT queue limit; frames past it are dropped. */
#define	BWFM_USB_TXQ_LEN	256

/* USB softc.  bus_sc is first; see SC_TO_USB(). */
struct bwfm_usb_softc {
	struct bwfm_softc	 bus_sc;	/* must be first */
	struct usb_device	*sc_udev;	/* USB device handle */
	struct usb_xfer		*sc_xfer[BWFM_N_XFER];	/* USB transfer slots */
	struct proc		*sc_ctlrx_proc;	/* control-read thread */
	u_int			 sc_ctl_want;	/* sent, reply not yet read */
	uint8_t			 sc_iface_index;	/* USB interface number */
	uint8_t			 sc_rx_ep;	/* bulk-in endpoint */
	uint8_t			 sc_tx_ep;	/* bulk-out endpoint */

	struct mbufq		 sc_tx_q;	/* frames waiting to send */
	bool			 sc_tx_running;	/* true while the tx pipe is busy */
	bool			 sc_tx_cur_eapol; /* the frame in flight is EAPOL */
	u_int			 sc_tx_eapol;	/* EAPOL frames not yet sent */
	struct timeval		 sc_txerr_last;	/* TX error printf rate limit */
	int			 sc_txerr_pps;

	/* Firmware download cursor (DL phase only). */
	const uint8_t		*sc_dl_buf;
	size_t			 sc_dl_len;
	size_t			 sc_dl_sent;
	int			 sc_dl_err;
	int			 sc_dl_done;
};

#define	SC_TO_USB(sc)	__containerof((sc), struct bwfm_usb_softc, bus_sc)

static const STRUCT_USB_HOST_ID bwfm_usb_devs[] = {
	{ USB_VPI(BWFM_USB_VENDOR_BROADCOM,
	    BWFM_USB_PRODUCT_BCM43143, 0) },
	{ USB_VPI(BWFM_USB_VENDOR_BROADCOM,
	    BWFM_USB_PRODUCT_BCM43236, 0) },
	{ USB_VPI(BWFM_USB_VENDOR_BROADCOM,
	    BWFM_USB_PRODUCT_BCM43242, 0) },
	{ USB_VPI(BWFM_USB_VENDOR_BROADCOM,
	    BWFM_USB_PRODUCT_BCM43569, 0) },
	{ USB_VPI(BWFM_USB_VENDOR_BROADCOM,
	    BWFM_USB_PRODUCT_BCMFW,    0) },
};

static usb_callback_t	bwfm_usb_dl_cb;
static usb_callback_t	bwfm_usb_bulk_rx_cb;
static usb_callback_t	bwfm_usb_bulk_tx_cb;
static usb_callback_t	bwfm_usb_int_in_cb;

static void	bwfm_usb_ctlrx_thread(void *);

static int	bwfm_usb_dl_cmd(struct bwfm_usb_softc *, uint8_t,
		    void *, int);
static int	bwfm_usb_load_firmware(struct bwfm_usb_softc *,
		    const uint8_t *, size_t);
static int	bwfm_usb_read_bootrom(struct bwfm_usb_softc *);
static int	bwfm_usb_enumerate_endpoints(struct bwfm_usb_softc *,
		    struct usb_attach_arg *);

static int	bwfm_usb_bs_txctl(struct bwfm_softc *, const void *, size_t);
static int	bwfm_usb_bs_rxctl(struct bwfm_softc *, void *, size_t *, int);
static int	bwfm_usb_bs_txdata(struct bwfm_softc *, struct mbuf *);
static int	bwfm_usb_bs_wait_eapol_drain(struct bwfm_softc *, int);
static void	bwfm_usb_bs_stop(struct bwfm_softc *);

static const struct bwfm_bus_ops bwfm_usb_bus_ops = {
	.bs_txctl = bwfm_usb_bs_txctl,
	.bs_rxctl = bwfm_usb_bs_rxctl,
	.bs_txdata = bwfm_usb_bs_txdata,
	.bs_wait_eapol_drain = bwfm_usb_bs_wait_eapol_drain,
	.bs_stop = bwfm_usb_bs_stop,
	.bs_ht = true,
};

static const struct usb_config bwfm_usb_config[BWFM_N_XFER] = {
	[BWFM_BULK_DL_OUT] = {
		.type = UE_BULK,
		.endpoint = UE_ADDR_ANY,
		.direction = UE_DIR_OUT,
		.bufsize = BWFM_TRX_RDL_CHUNK,
		.flags = { .pipe_bof = 1, .force_short_xfer = 1, },
		.callback = bwfm_usb_dl_cb,
		.timeout = 5000,
	},
	[BWFM_BULK_TX_OUT] = {
		.type = UE_BULK,
		.endpoint = UE_ADDR_ANY,
		.direction = UE_DIR_OUT,
		.bufsize = BWFM_TX_BUFSZ,
		.flags = { .pipe_bof = 1, .force_short_xfer = 1, },
		.callback = bwfm_usb_bulk_tx_cb,
		.timeout = 5000,
	},
	[BWFM_BULK_RX_IN] = {
		.type = UE_BULK,
		.endpoint = UE_ADDR_ANY,
		.direction = UE_DIR_IN,
		.bufsize = 2048,
		.flags = { .pipe_bof = 1, .short_xfer_ok = 1, },
		.callback = bwfm_usb_bulk_rx_cb,
		.timeout = 0,
	},
	[BWFM_INT_IN] = {
		.type = UE_INTERRUPT,
		.endpoint = UE_ADDR_ANY,
		.direction = UE_DIR_IN,
		.bufsize = 64,
		.flags = { .pipe_bof = 1, .short_xfer_ok = 1, },
		.callback = bwfm_usb_int_in_cb,
		.timeout = 0,
	},
};

/*
 * Use the first bulk-IN and bulk-OUT endpoints.  Boot ROM and firmware
 * share them; images with four endpoints still work with the first pair.
 */
static int
bwfm_usb_enumerate_endpoints(struct bwfm_usb_softc *sc,
    struct usb_attach_arg *uaa)
{
	struct usb_endpoint_descriptor *ed;

	/*
	 * The usbd_find_descriptor() subtype filter matches byte 2, which
	 * for an endpoint is bEndpointAddress, so check bmAttributes here.
	 */
	ed = NULL;
	while ((ed = usbd_find_descriptor(uaa->device, ed,
	    sc->sc_iface_index, UDESC_ENDPOINT, 0xff, 0, 0)) != NULL) {
		if ((ed->bmAttributes & UE_XFERTYPE) != UE_BULK)
			continue;
		if (UE_GET_DIR(ed->bEndpointAddress) == UE_DIR_IN) {
			if (sc->sc_rx_ep == 0)
				sc->sc_rx_ep = ed->bEndpointAddress;
		} else {
			if (sc->sc_tx_ep == 0)
				sc->sc_tx_ep = ed->bEndpointAddress;
		}
	}
	if (sc->sc_rx_ep == 0 || sc->sc_tx_ep == 0) {
		device_printf(sc->bus_sc.sc_dev,
		    "missing bulk endpoints: rx=0x%02x tx=0x%02x\n",
		    sc->sc_rx_ep, sc->sc_tx_ep);
		return (ENXIO);
	}
	return (0);
}

/* Synchronous boot ROM vendor read request; bRequest is the command. */
static int
bwfm_usb_dl_cmd(struct bwfm_usb_softc *sc, uint8_t cmd, void *buf, int len)
{
	struct usb_device_request req;
	usb_error_t err;
	uint16_t alen;

	req.bmRequestType = UT_READ_VENDOR_INTERFACE;
	req.bRequest = cmd;
	USETW(req.wValue, 0);
	USETW(req.wIndex, sc->sc_iface_index);
	USETW(req.wLength, len);

	err = usbd_do_request_flags(sc->sc_udev, NULL, &req, buf,
	    USB_SHORT_XFER_OK, &alen, USB_DEFAULT_TIMEOUT);
	if (err != USB_ERR_NORMAL_COMPLETION) {
		device_printf(sc->bus_sc.sc_dev,
		    "boot-ROM cmd 0x%02x failed: %s (got %u bytes)\n",
		    cmd, usbd_errstr(err), alen);
		return (EIO);
	}
	return (0);
}

/* Firmware download: send sc_dl_buf in chunks, then wake the loader. */
static void
bwfm_usb_dl_cb(struct usb_xfer *xfer, usb_error_t error)
{
	struct bwfm_usb_softc *sc = usbd_xfer_softc(xfer);
	struct usb_page_cache *pc;
	size_t chunk;

	switch (USB_GET_STATE(xfer)) {
	case USB_ST_TRANSFERRED:
		sc->sc_dl_sent += usbd_xfer_frame_len(xfer, 0);
		if (sc->sc_dl_sent >= sc->sc_dl_len) {
			sc->sc_dl_done = 1;
			wakeup(&sc->sc_dl_done);
			break;
		}
		/* FALLTHROUGH */
	case USB_ST_SETUP:
		chunk = sc->sc_dl_len - sc->sc_dl_sent;
		if (chunk > BWFM_TRX_RDL_CHUNK)
			chunk = BWFM_TRX_RDL_CHUNK;
		if (chunk == 0)
			break;
		pc = usbd_xfer_get_frame(xfer, 0);
		usbd_copy_in(pc, 0, sc->sc_dl_buf + sc->sc_dl_sent, chunk);
		usbd_xfer_set_frame_len(xfer, 0, chunk);
		usbd_transfer_submit(xfer);
		break;
	default:
		if (error != USB_ERR_CANCELLED) {
			sc->sc_dl_err = EIO;
			wakeup(&sc->sc_dl_done);
		}
		break;
	}
}

/*
 * Download a TRX image: DL_START (expect DL_WAITING), bulk-OUT chunks,
 * DL_GETSTATE (expect DL_RUNNABLE), then DL_GO.
 */
static int
bwfm_usb_load_firmware(struct bwfm_usb_softc *sc, const uint8_t *ucode,
    size_t size)
{
	const struct bwfm_trx_header *trx;
	struct bwfm_rdl_state state;
	int error;

	if (size < sizeof(*trx))
		return (EINVAL);
	trx = (const struct bwfm_trx_header *)ucode;
	if (le32toh(trx->magic) != BWFM_TRX_MAGIC ||
	    (le32toh(trx->flag_version) & BWFM_TRX_UNCOMP_IMAGE) == 0) {
		device_printf(sc->bus_sc.sc_dev, "invalid TRX header\n");
		return (EINVAL);
	}

	memset(&state, 0, sizeof(state));
	error = bwfm_usb_dl_cmd(sc, BWFM_DL_START, &state, sizeof(state));
	if (error != 0)
		return (error);
	if (le32toh(state.state) != BWFM_DL_WAITING) {
		device_printf(sc->bus_sc.sc_dev,
		    "DL_START refused (state=%u)\n", le32toh(state.state));
		return (EIO);
	}

	sc->sc_dl_buf = ucode;
	sc->sc_dl_len = size;
	sc->sc_dl_sent = 0;
	sc->sc_dl_err = 0;
	sc->sc_dl_done = 0;

	mtx_lock(&sc->bus_sc.sc_mtx);
	usbd_transfer_start(sc->sc_xfer[BWFM_BULK_DL_OUT]);
	while (sc->sc_dl_done == 0 && sc->sc_dl_err == 0 &&
	    !sc->bus_sc.sc_dying) {
		(void)mtx_sleep(&sc->sc_dl_done, &sc->bus_sc.sc_mtx, 0,
		    "bwfmdl", hz * 5);
	}
	usbd_transfer_stop(sc->sc_xfer[BWFM_BULK_DL_OUT]);
	mtx_unlock(&sc->bus_sc.sc_mtx);

	if (sc->sc_dl_err != 0)
		return (sc->sc_dl_err);

	memset(&state, 0, sizeof(state));
	error = bwfm_usb_dl_cmd(sc, BWFM_DL_GETSTATE, &state, sizeof(state));
	if (error != 0)
		return (error);
	if (le32toh(state.state) != BWFM_DL_RUNNABLE) {
		device_printf(sc->bus_sc.sc_dev,
		    "chip not runnable after upload (state=%u)\n",
		    le32toh(state.state));
		return (EIO);
	}
	return (bwfm_usb_dl_cmd(sc, BWFM_DL_GO, &state, sizeof(state)));
}

static int
bwfm_usb_read_bootrom(struct bwfm_usb_softc *sc)
{
	memset(&sc->bus_sc.sc_brom, 0, sizeof(sc->bus_sc.sc_brom));
	return (bwfm_usb_dl_cmd(sc, BWFM_DL_GETVER, &sc->bus_sc.sc_brom,
	    sizeof(sc->bus_sc.sc_brom)));
}

/*
 * Bulk-IN: pass each frame to bwfm_rx_frame() and resubmit.  Called
 * with sc_mtx held; drop it around bwfm_rx_frame(), which can enter
 * net80211 and re-enter the driver.
 */
static void
bwfm_usb_bulk_rx_cb(struct usb_xfer *xfer, usb_error_t error)
{
	struct bwfm_usb_softc *sc = usbd_xfer_softc(xfer);
	struct usb_page_cache *pc;
	struct mbuf *m;
	int actlen;

	usbd_xfer_status(xfer, &actlen, NULL, NULL, NULL);

	switch (USB_GET_STATE(xfer)) {
	case USB_ST_TRANSFERRED:
		if (actlen <= 0)
			goto resubmit;
		m = m_getcl(M_NOWAIT, MT_DATA, M_PKTHDR);
		if (m == NULL)
			goto resubmit;
		pc = usbd_xfer_get_frame(xfer, 0);
		usbd_copy_out(pc, 0, mtod(m, void *), actlen);
		m->m_len = m->m_pkthdr.len = actlen;
		mtx_unlock(&sc->bus_sc.sc_mtx);
		/* Events arrive in band on USB. */
		bwfm_rx_frame(&sc->bus_sc, m, true);
		mtx_lock(&sc->bus_sc.sc_mtx);
		/* FALLTHROUGH */
	case USB_ST_SETUP:
resubmit:
		usbd_xfer_set_frame_len(xfer, 0, usbd_xfer_max_len(xfer));
		usbd_transfer_submit(xfer);
		break;
	default:
		if (error != USB_ERR_CANCELLED) {
			usbd_xfer_set_stall(xfer);
			goto resubmit;
		}
		break;
	}
}

/* Account for a finished EAPOL frame.  Called with sc_mtx held. */
static void
bwfm_usb_eapol_done(struct bwfm_usb_softc *sc)
{
	if (!sc->sc_tx_cur_eapol)
		return;
	sc->sc_tx_cur_eapol = false;
	bwfm_eapol_sent(&sc->bus_sc);
	if (sc->sc_tx_eapol > 0 && --sc->sc_tx_eapol == 0)
		wakeup(&sc->sc_tx_eapol);
}

/* Bulk-OUT: send the next queued frame behind a 4-byte BCDC header. */
static void
bwfm_usb_bulk_tx_cb(struct usb_xfer *xfer, usb_error_t error)
{
	struct bwfm_usb_softc *sc = usbd_xfer_softc(xfer);
	struct usb_page_cache *pc;
	struct bwfm_bcdc_hdr hdr;
	struct mbuf *m;
	int actlen, payload_len;

	usbd_xfer_status(xfer, &actlen, NULL, NULL, NULL);

	/* The previous frame is done, sent or not. */
	if (USB_GET_STATE(xfer) != USB_ST_SETUP)
		bwfm_usb_eapol_done(sc);

	switch (USB_GET_STATE(xfer)) {
	case USB_ST_TRANSFERRED:
		/* FALLTHROUGH */
	case USB_ST_SETUP:
tr_setup_tx:
		m = mbufq_dequeue(&sc->sc_tx_q);
		if (m == NULL) {
			sc->sc_tx_running = false;
			return;
		}
		sc->sc_tx_cur_eapol = bwfm_mbuf_is_eapol(m);

		payload_len = m->m_pkthdr.len;
		if (payload_len + (int)sizeof(hdr) > BWFM_TX_BUFSZ) {
			m_freem(m);
			bwfm_usb_eapol_done(sc);
			goto tr_setup_tx;
		}

		memset(&hdr, 0, sizeof(hdr));
		hdr.flags = BWFM_BCDC_FLAG_VER(BWFM_BCDC_FLAG_PROTO_VER);
		pc = usbd_xfer_get_frame(xfer, 0);
		usbd_copy_in(pc, 0, &hdr, sizeof(hdr));
		usbd_m_copy_in(pc, sizeof(hdr), m, 0, payload_len);
		usbd_xfer_set_frame_len(xfer, 0,
		    sizeof(hdr) + payload_len);
		m_freem(m);
		usbd_transfer_submit(xfer);
		sc->sc_tx_running = true;
		return;
	default:
		if (error == USB_ERR_CANCELLED) {
			sc->sc_tx_running = false;
			return;
		}
		if (ppsratecheck(&sc->sc_txerr_last, &sc->sc_txerr_pps, 1))
			device_printf(sc->bus_sc.sc_dev, "TX error: %s\n",
			    usbd_errstr(error));
		/* Clear the endpoint halt and carry on with the queue. */
		usbd_xfer_set_stall(xfer);
		goto tr_setup_tx;
	}
}

/* keep the interrupt endpoint's status transfer running */
static void
bwfm_usb_int_in_cb(struct usb_xfer *xfer, usb_error_t error)
{
	switch (USB_GET_STATE(xfer)) {
	case USB_ST_TRANSFERRED:
		/* FALLTHROUGH */
	case USB_ST_SETUP:
		usbd_xfer_set_frame_len(xfer, 0, usbd_xfer_max_len(xfer));
		usbd_transfer_submit(xfer);
		break;
	default:
		if (error != USB_ERR_CANCELLED) {
			/* The clear-stall goes out with the next submit. */
			usbd_xfer_set_stall(xfer);
			usbd_xfer_set_frame_len(xfer, 0,
			    usbd_xfer_max_len(xfer));
			usbd_transfer_submit(xfer);
		}
		break;
	}
}

/*
 * Control reply thread.  Reads BCDC replies with class request 1 on
 * EP0 and passes them to bwfm_rxctl().  Exits when sc_dying is set.
 */
static void
bwfm_usb_ctlrx_thread(void *arg)
{
	struct bwfm_usb_softc *sc = arg;
	uint8_t buf[BWFM_CTL_REPLY_MAX];
	struct usb_device_request req;
	uint16_t actlen;
	usb_error_t err;

	while (!sc->bus_sc.sc_dying) {
		/*
		 * Read only while a reply is expected.  A pending read
		 * holds the control pipe and delays the next command's
		 * write by seconds, enough to time out a join.
		 */
		mtx_lock(&sc->bus_sc.sc_ctl_mtx);
		while (sc->sc_ctl_want == 0 && !sc->bus_sc.sc_dying)
			mtx_sleep(&sc->sc_ctl_want, &sc->bus_sc.sc_ctl_mtx,
			    0, "bwfmcti", hz / 2);
		if (TAILQ_EMPTY(&sc->bus_sc.sc_ctl_pending))
			sc->sc_ctl_want = 0;	/* waiter gave up */
		mtx_unlock(&sc->bus_sc.sc_ctl_mtx);
		if (sc->bus_sc.sc_dying)
			break;
		if (sc->sc_ctl_want == 0)
			continue;

		req.bmRequestType = UT_READ_CLASS_INTERFACE;
		req.bRequest = 1;
		USETW(req.wValue, 0);
		USETW(req.wIndex, sc->sc_iface_index);
		USETW(req.wLength, sizeof(buf));
		actlen = 0;
		err = usbd_do_request_flags(sc->sc_udev, NULL, &req, buf,
		    USB_SHORT_XFER_OK, &actlen, 100);
		if (sc->bus_sc.sc_dying)
			break;
		if (err == USB_ERR_TIMEOUT)
			continue;
		if (err != USB_ERR_NORMAL_COMPLETION) {
			pause("bwfmctl", hz / 10);
			continue;
		}
		/* Count a read only when it matched a waiting request. */
		if (actlen >= sizeof(struct bwfm_bcdc_dcmd) &&
		    bwfm_rxctl(&sc->bus_sc, buf, actlen)) {
			mtx_lock(&sc->bus_sc.sc_ctl_mtx);
			if (sc->sc_ctl_want > 0)
				sc->sc_ctl_want--;
			mtx_unlock(&sc->bus_sc.sc_ctl_mtx);
		}
	}
	kproc_exit(0);
}

static int
bwfm_usb_bs_txctl(struct bwfm_softc *bsc, const void *buf, size_t len)
{
	struct bwfm_usb_softc *sc = SC_TO_USB(bsc);
	struct usb_device_request req;
	usb_error_t err;

	req.bmRequestType = UT_WRITE_CLASS_INTERFACE;
	req.bRequest = 0;
	USETW(req.wValue, 0);
	USETW(req.wIndex, sc->sc_iface_index);
	USETW(req.wLength, len);

	err = usbd_do_request(sc->sc_udev, NULL, &req,
	    __DECONST(void *, buf));
	if (err != USB_ERR_NORMAL_COMPLETION) {
		const struct bwfm_bcdc_dcmd *d = buf;
		const char *name = "";
		int nlen = 0;

		/* An iovar name follows the header. */
		if (len > sizeof(*d) &&
		    (le32toh(d->cmd) == BWFM_C_GET_VAR ||
		    le32toh(d->cmd) == BWFM_C_SET_VAR)) {
			name = (const char *)(d + 1);
			nlen = MIN(len - sizeof(*d), 32);
		}
		device_printf(bsc->sc_dev, "txctl failed: %s (cmd %u %.*s)\n",
		    usbd_errstr(err), le32toh(d->cmd), nlen, name);
		return (EIO);
	}
	mtx_lock(&bsc->sc_ctl_mtx);
	sc->sc_ctl_want++;
	wakeup(&sc->sc_ctl_want);
	mtx_unlock(&bsc->sc_ctl_mtx);
	return (0);
}

static int
bwfm_usb_bs_rxctl(struct bwfm_softc *bsc, void *buf, size_t *lenp,
    int timeout_ms)
{
	/* Unused: bwfm_usb_ctlrx_thread() delivers replies. */
	(void)bsc;
	(void)buf;
	(void)lenp;
	(void)timeout_ms;
	return (ENOTSUP);
}

static int
bwfm_usb_bs_txdata(struct bwfm_softc *bsc, struct mbuf *m)
{
	struct bwfm_usb_softc *sc = SC_TO_USB(bsc);
	bool eapol;
	int err;

	/* The firmware takes 802.3 frames; see bwfm.c. */
	if ((err = bwfm_deencap_80211(&m)) != 0) {
		if (m != NULL)
			m_freem(m);
		return (err == EAGAIN ? 0 : err);	/* EAGAIN: mgmt, dropped */
	}
	mtx_lock(&bsc->sc_mtx);
	if (bsc->sc_dying) {
		mtx_unlock(&bsc->sc_mtx);
		m_freem(m);
		return (ENXIO);
	}
	eapol = bwfm_mbuf_is_eapol(m);
	if (mbufq_enqueue(&sc->sc_tx_q, m) != 0) {
		if (!sc->sc_tx_running)
			usbd_transfer_start(sc->sc_xfer[BWFM_BULK_TX_OUT]);
		mtx_unlock(&bsc->sc_mtx);
		m_freem(m);
		return (ENOBUFS);
	}
	if (eapol)
		sc->sc_tx_eapol++;
	if (!sc->sc_tx_running)
		usbd_transfer_start(sc->sc_xfer[BWFM_BULK_TX_OUT]);
	mtx_unlock(&bsc->sc_mtx);
	return (0);
}

/* Wait until queued EAPOL frames have gone to the chip. */
static int
bwfm_usb_bs_wait_eapol_drain(struct bwfm_softc *bsc, int timeout_ms)
{
	struct bwfm_usb_softc *sc = SC_TO_USB(bsc);
	sbintime_t end;
	int error = 0;

	end = getsbinuptime() + timeout_ms * SBT_1MS;
	mtx_lock(&bsc->sc_mtx);
	while (sc->sc_tx_eapol > 0) {
		if (bsc->sc_dying) {
			error = ENXIO;
			break;
		}
		if (getsbinuptime() >= end) {
			error = ETIMEDOUT;
			break;
		}
		(void)mtx_sleep(&sc->sc_tx_eapol, &bsc->sc_mtx, 0,
		    "bwfmeap", MAX(1, hz / 100));
	}
	mtx_unlock(&bsc->sc_mtx);
	return (error);
}

/*
 * Teardown for detach and for attach failure after the control thread
 * has started.  The thread must exit before usbd_transfer_unsetup(),
 * and the locks are destroyed last.
 */
static void
bwfm_usb_teardown(struct bwfm_usb_softc *sc)
{
	struct bwfm_softc *bsc = &sc->bus_sc;

	bwfm_transport_teardown(bsc);

	if (mtx_initialized(&bsc->sc_ctl_mtx)) {
		/* Wake the control thread so it sees sc_dying. */
		mtx_lock(&bsc->sc_ctl_mtx);
		wakeup(&sc->sc_ctl_want);
		mtx_unlock(&bsc->sc_ctl_mtx);
	}
	bwfm_kproc_wait(&sc->sc_ctlrx_proc);

	if (sc->sc_xfer[0] != NULL)
		usbd_transfer_unsetup(sc->sc_xfer, BWFM_N_XFER);

	mbufq_drain(&sc->sc_tx_q);

	if (mtx_initialized(&bsc->sc_ctl_mtx)) {
		sx_destroy(&bsc->sc_bcdc_sx);
		mtx_destroy(&bsc->sc_ctl_mtx);
	}
	if (mtx_initialized(&bsc->sc_mtx))
		mtx_destroy(&bsc->sc_mtx);
}

static void
bwfm_usb_bs_stop(struct bwfm_softc *bsc)
{
	struct bwfm_usb_softc *sc = SC_TO_USB(bsc);
	int i;

	/* Stop transfers only; detach frees the rest. */
	if (sc->sc_xfer[0] == NULL)
		return;
	mtx_lock(&bsc->sc_mtx);
	for (i = 0; i < BWFM_N_XFER; i++)
		if (sc->sc_xfer[i] != NULL)
			usbd_transfer_stop(sc->sc_xfer[i]);
	mtx_unlock(&bsc->sc_mtx);
}

static int
bwfm_usb_probe(device_t dev)
{
	struct usb_attach_arg *uaa = device_get_ivars(dev);

	if (uaa->usb_mode != USB_MODE_HOST)
		return (ENXIO);
	if (uaa->info.bConfigIndex != 0)
		return (ENXIO);
	if (uaa->info.bIfaceIndex != 0)
		return (ENXIO);
	return (usbd_lookup_id_by_uaa(bwfm_usb_devs,
	    sizeof(bwfm_usb_devs), uaa));
}

static int
bwfm_usb_attach(device_t dev)
{
	struct bwfm_usb_softc *sc = device_get_softc(dev);
	struct bwfm_softc *bsc = &sc->bus_sc;
	struct usb_attach_arg *uaa = device_get_ivars(dev);
	const struct firmware *fw;
	uint32_t chip, chiprev;
	int error;

	bsc->sc_dev = dev;
	bsc->sc_bus_ops = &bwfm_usb_bus_ops;
	sc->sc_udev = uaa->device;
	sc->sc_iface_index = uaa->info.bIfaceIndex;

	mtx_init(&bsc->sc_mtx, device_get_nameunit(dev), NULL, MTX_DEF);
	mtx_init(&bsc->sc_ctl_mtx, "bwfm ctl", NULL, MTX_DEF);
	sx_init(&bsc->sc_bcdc_sx, "bwfm bcdc");
	TAILQ_INIT(&bsc->sc_ctl_pending);
	mbufq_init(&sc->sc_tx_q, BWFM_USB_TXQ_LEN);
	/* Events on EP0 carry id 0, so start request ids at 1. */
	bsc->sc_bcdc_reqid = 1;

	SYSCTL_ADD_INT(device_get_sysctl_ctx(dev),
	    SYSCTL_CHILDREN(device_get_sysctl_tree(dev)), OID_AUTO,
	    "debug", CTLFLAG_RWTUN, &bsc->sc_debug, 0,
	    "Debug mask of BWFM_DEBUG_* bits (bwfmvar.h), 0 = off");

	device_set_usb_desc(dev);

	error = bwfm_usb_enumerate_endpoints(sc, uaa);
	if (error != 0) {
		device_printf(dev, "endpoint discovery failed: %d\n", error);
		goto fail;
	}

	error = usbd_transfer_setup(uaa->device, &sc->sc_iface_index,
	    sc->sc_xfer, bwfm_usb_config, BWFM_N_XFER, sc, &bsc->sc_mtx);
	if (error != 0) {
		device_printf(dev, "USB xfer setup failed: %s\n",
		    usbd_errstr(error));
		error = ENXIO;
		goto fail;
	}

	error = bwfm_usb_read_bootrom(sc);
	if (error != 0)
		goto fail;

	chip = le32toh(bsc->sc_brom.chip);
	chiprev = le32toh(bsc->sc_brom.chiprev);

	if (chip != BWFM_POSTBOOT_ID) {
		bsc->sc_chip = bwfm_chip_lookup(chip, chiprev);
		if (bsc->sc_chip == NULL) {
			device_printf(dev,
			    "unsupported chip 0x%04x rev %u\n", chip, chiprev);
			error = ENXIO;
			goto fail;
		}
		device_printf(dev, "%s (chip 0x%04x rev %u)\n",
		    bsc->sc_chip->desc, chip, chiprev);

		/* bwfm_runtime_iovars() uses this to find the CLM. */
		strlcpy(bsc->sc_fw_basename, bsc->sc_chip->fwname,
		    sizeof(bsc->sc_fw_basename));

		fw = firmware_get(bsc->sc_chip->fwname);
		if (fw == NULL) {
			device_printf(dev,
			    "firmware \"%s\" not registered; install via "
			    "firmware(9)\n", bsc->sc_chip->fwname);
			error = ENOENT;
			goto fail;
		}
		error = bwfm_usb_load_firmware(sc, fw->data, fw->datasize);
		firmware_put(fw, FIRMWARE_UNLOAD);
		if (error != 0)
			goto fail;

		/* Wait up to 1 s for BWFM_POSTBOOT_ID. */
		for (int i = 0; i < 20; i++) {
			pause_sbt("bwfmpb", SBT_1MS * 50, 0, 0);
			memset(&bsc->sc_brom, 0, sizeof(bsc->sc_brom));
			if (bwfm_usb_dl_cmd(sc, BWFM_DL_GETVER, &bsc->sc_brom,
			    sizeof(bsc->sc_brom)) != 0)
				continue;
			if (le32toh(bsc->sc_brom.chip) == BWFM_POSTBOOT_ID)
				break;
		}
		if (le32toh(bsc->sc_brom.chip) != BWFM_POSTBOOT_ID) {
			device_printf(dev,
			    "firmware did not boot (chip=0x%08x)\n",
			    le32toh(bsc->sc_brom.chip));
			error = EIO;
			goto fail;
		}
		device_printf(dev,
		    "firmware running; arming BCDC + net80211\n");
	} else {
		device_printf(dev,
		    "chip already in firmware mode\n");
	}

	error = bwfm_kproc_start(bwfm_usb_ctlrx_thread, sc,
	    &sc->sc_ctlrx_proc, "bwfm_ctlrx");
	if (error != 0) {
		device_printf(dev, "ctlrx thread spawn failed: %d\n", error);
		goto fail;
	}

	mtx_lock(&bsc->sc_mtx);
	usbd_transfer_start(sc->sc_xfer[BWFM_BULK_RX_IN]);
	usbd_transfer_start(sc->sc_xfer[BWFM_INT_IN]);
	mtx_unlock(&bsc->sc_mtx);

	/* bwfm_attach() needs the MAC; it stays zero if this fails. */
	{
		size_t maclen = sizeof(bsc->sc_macaddr);
		(void)bwfm_iovar_get(bsc, "cur_etheraddr", bsc->sc_macaddr,
		    &maclen);
	}

	/*
	 * Firmware was already running, so ask it for the chip; without
	 * sc_chip chanspecs are encoded as D11AC, which BCM43236 rejects.
	 * In brcmf_rev_info_le chiprev is word 3 and chipnum word 11.
	 */
	if (bsc->sc_chip == NULL) {
		uint32_t rev[17];
		size_t rlen = sizeof(rev);

		memset(rev, 0, sizeof(rev));
		if (bwfm_dcmd_get(bsc, BWFM_C_GET_REVINFO, rev, &rlen) == 0 &&
		    rlen >= 12 * sizeof(uint32_t)) {
			chip = le32toh(rev[11]);
			chiprev = le32toh(rev[3]);
			bsc->sc_chip = bwfm_chip_lookup(chip, chiprev);
		}
		device_printf(dev, "running firmware reports chip 0x%04x "
		    "rev %u: %s\n", chip, chiprev,
		    bsc->sc_chip != NULL ? bsc->sc_chip->desc : "unknown");
		if (bsc->sc_chip != NULL)
			strlcpy(bsc->sc_fw_basename, bsc->sc_chip->fwname,
			    sizeof(bsc->sc_fw_basename));
	}

	bwfm_regulatory_init(bsc);
	error = bwfm_attach(bsc);
	if (error != 0)
		goto fail;
	bwfm_runtime_iovars(bsc);

	return (0);

fail:
	bwfm_usb_teardown(sc);
	return (error);
}

static int
bwfm_usb_detach(device_t dev)
{
	struct bwfm_usb_softc *sc = device_get_softc(dev);

	bwfm_usb_teardown(sc);
	return (0);
}

static device_method_t bwfm_usb_methods[] = {
	DEVMETHOD(device_probe, bwfm_usb_probe),
	DEVMETHOD(device_attach, bwfm_usb_attach),
	DEVMETHOD(device_detach, bwfm_usb_detach),
	DEVMETHOD_END
};

static driver_t bwfm_usb_driver = {
	"bwfm",
	bwfm_usb_methods,
	sizeof(struct bwfm_usb_softc),
};

DRIVER_MODULE(bwfm, uhub, bwfm_usb_driver, NULL, NULL);
MODULE_DEPEND(bwfm, usb, 1, 1, 1);
MODULE_DEPEND(bwfm, wlan, 1, 1, 1);
MODULE_VERSION(bwfm, 1);
USB_PNP_HOST_INFO(bwfm_usb_devs);
