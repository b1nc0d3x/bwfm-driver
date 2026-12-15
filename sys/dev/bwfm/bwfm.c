/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kyle Crenshaw <b1nc0d3x@gmail.com>
 *
 * Broadcom FullMAC (bwfm) bus-agnostic core.
 *
 * This module is the layer above the transport (USB, SDIO, PCIe).  It
 * owns the chip-info dispatch table, the BCDC dcmd / iovar request
 * machinery, and the net80211 attachment (ieee80211_ifattach,
 * vap_create, scans, joins and key install).  Bus transports call into here
 * via bwfm_attach() and the bus_ops vtable; we call back through
 * sc->sc_bus_ops to push BCDC frames out to the chip.
 *
 * Design reference: OpenBSD sys/dev/ic/bwfm.c rev 1.113.  No source
 * lines are carried over; the protocol-level structure mirrors Patrick Wildt's
 * 2016-2017 work but the FreeBSD-native shape (taskqueue(9),
 * mtx + sx locks, ieee80211vap clone tracking, firmware(9) loader,
 * malloc(9) M_BWFM region) is original.
 */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/kernel.h>
#include <sys/kthread.h>
#include <sys/limits.h>
#include <sys/bus.h>
#include <sys/endian.h>
#include <sys/firmware.h>
#include <sys/malloc.h>
#include <sys/module.h>
#include <sys/mutex.h>
#include <sys/priv.h>	/* priv_check(td, PRIV_DRIVER) */
#include <sys/proc.h>
#include <sys/sched.h>
#include <sys/queue.h>
#include <sys/socket.h>
#include <sys/sbuf.h>
#include <sys/sysctl.h>
#include <sys/taskqueue.h>
#include <sys/unistd.h>

#include <net/if.h>
#include <net/if_var.h>
#include <net/if_media.h>
#include <net/ethernet.h>

#include <net80211/ieee80211_var.h>
#include <net80211/ieee80211_regdomain.h>
#include <net80211/ieee80211_input.h>
#include <net80211/ieee80211_scan.h>

#include "bwfmvar.h"
#include "bwfmreg.h"
#include <net80211/ieee80211_fullmac.h>

MALLOC_DEFINE(M_BWFM, "bwfm", "Broadcom FullMAC scratch");

/*
 * Cached chanspec from the last ESCAN_RESULT for a given BSSID:
 * lets the join path send the chip's preferred wire-format
 * chanspec (40MHz / VHT etc.) rather than our minimal 20MHz
 * recomputation that misses the AP's actual bandwidth.  One entry per
 * device: chanspecs are in the firmware's own encoding (D11N or
 * D11AC), so one chip's value is wrong for another.  A BCM43236 (D11N)
 * handed a BCM43455's D11AC chanspec for the same AP fails the join
 * with BCME_BADCHAN.
 */
static void
bwfm_cache_bssid_chanspec(struct bwfm_softc *sc, const uint8_t bssid[6],
    uint16_t chanspec)
{
	u_int i;

	for (i = 0; i < nitems(sc->sc_bss_cs); i++)
		if (memcmp(sc->sc_bss_cs[i].bssid, bssid, 6) == 0)
			break;
	if (i == nitems(sc->sc_bss_cs))
		i = sc->sc_bss_cs_next++ % nitems(sc->sc_bss_cs);
	memcpy(sc->sc_bss_cs[i].bssid, bssid, 6);
	sc->sc_bss_cs[i].chanspec = chanspec;
}

/* recall the saved channel for an AP, or 0 if none */
static uint16_t
bwfm_lookup_bssid_chanspec(struct bwfm_softc *sc, const uint8_t bssid[6])
{
	u_int i;

	for (i = 0; i < nitems(sc->sc_bss_cs); i++)
		if (memcmp(sc->sc_bss_cs[i].bssid, bssid, 6) == 0)
			return (sc->sc_bss_cs[i].chanspec);
	return (0);
}

/*
 * Acquire sc_join_busy with stale-timeout recovery.  If a prior join
 * dispatch wedged (chip silently never emitted LINK/SET_SSID/DISASSOC),
 * sc_join_busy stays set forever and blocks every subsequent attempt.
 *
 * Caller pattern: `if (bwfm_join_busy_acquire(sc, "open")) return EAGAIN;`
 * Returns 0 on success (busy now claimed) or 1 if another join is
 * legitimately in flight (less than BWFM_JOIN_BUSY_TIMEOUT_S old).
 *
 * 15 s is our own choice.  Linux brcmfmac has no driver-side join timeout
 * (cfg80211's SME owns it); its BRCMF_VIF_EVENT_TIMEOUT is 1.5 s and only
 * covers virtual-interface add/delete events.
 */
#define	BWFM_JOIN_BUSY_TIMEOUT_S	15

static int
bwfm_join_busy_acquire(struct bwfm_softc *sc, const char *who)
{
	time_t now = time_uptime;

	/* Claim atomically: the sysctl, assoc and roam paths race here. */
	if (!atomic_cmpset_int((volatile u_int *)&sc->sc_join_busy, 0, 1)) {
		if (sc->sc_join_busy_ts != 0 &&
		    now - sc->sc_join_busy_ts >= BWFM_JOIN_BUSY_TIMEOUT_S) {
			device_printf(sc->sc_dev,
			    "%s: stale join_busy after %llds: force-reset\n",
			    who,
			    (long long)(now - sc->sc_join_busy_ts));
			/* still set to 1; claim it */
		} else {
			return (1);	/* in-flight, retry later */
		}
	}
	sc->sc_join_busy_ts = now;
	sc->sc_join_leave_seq = atomic_load_int(&sc->sc_leave_seq);
	sc->sc_join_seen = true;
	return (0);
}

/*
 * Chip dispatch table.  Lookup is keyed on (chip silicon ID, chiprev)
 * returned by DL_GETVER.  fwname is the firmware(9) name (no .bin
 * suffix; firmware(9) handles resolution).  Adding a row makes a new
 * chip recognized across all transports.
 */
const struct bwfm_chip_info bwfm_chip_table[] = {
	{ 0xa887, 0,  0xff, "brcmfmac43143",  "BCM43143",        true  },
	{ 0xa8e4, 3,  0xff, "brcmfmac43236b", "BCM43236 rev B",  true  },
	{ 0xa8ea, 0,  0xff, "brcmfmac43242a", "BCM43242",        true  },
	{ 0xaa31, 0,  0xff, "brcmfmac43569",  "BCM43569",        false },
	{ 0,      0,  0,    NULL,             NULL,              false },
};

/* find the table entry for a given chip id and revision */
const struct bwfm_chip_info *
bwfm_chip_lookup(uint32_t chip, uint32_t chiprev)
{
	const struct bwfm_chip_info *info;

	for (info = bwfm_chip_table; info->fwname != NULL; info++) {
		if (info->chip != chip)
			continue;
		if (chiprev < info->chiprev_min ||
		    chiprev > info->chiprev_max)
			continue;
		return (info);
	}
	return (NULL);
}

/*
 * Pack a BCDC dcmd request into a host buffer for bs_txctl.  Returns
 * the number of bytes written.  The layout is:
 *
 *     +-----------+----- 16 bytes ------+
 *     |  cmd (LE) | len | flags | status |
 *     +-----------+--------------------+
 *     |  payload (payload_len bytes)   |
 *     +--------------------------------+
 *
 * reqid is packed into the high 16 bits of flags so the rxctl side
 * can demultiplex replies vs. unrelated events.
 */
size_t
bwfm_proto_bcdc_pack(uint16_t reqid, uint32_t cmd, uint32_t flags,
    const void *payload, size_t payload_len, void *out, size_t out_cap)
{
	struct bwfm_bcdc_dcmd hdr;
	uint8_t *p = out;

	if (out_cap < sizeof(hdr) + payload_len)
		return (0);

	memset(&hdr, 0, sizeof(hdr));
	hdr.cmd = htole32(cmd);
	hdr.len = htole32((uint32_t)payload_len);
	hdr.flags = htole32(flags |
	    (((uint32_t)reqid & BWFM_BCDC_DCMD_ID_MASK) <<
	    BWFM_BCDC_DCMD_ID_SHIFT));
	hdr.status = 0;
	memcpy(p, &hdr, sizeof(hdr));
	if (payload_len != 0)
		memcpy(p + sizeof(hdr), payload, payload_len);
	return (sizeof(hdr) + payload_len);
}

/*
 * Wait up to 2 s for the reply to req, holding sc_ctl_mtx.
 * Not interruptible, and the deadline is fixed.
 */
static void
bwfm_ctl_wait(struct bwfm_softc *sc, struct bwfm_ctl_req *req)
{
	int deadline, left;

	mtx_assert(&sc->sc_ctl_mtx, MA_OWNED);
	deadline = ticks + hz * 2;
	while (!req->done && !BWFM_DYING(sc)) {
		left = deadline - ticks;
		if (left <= 0)
			break;
		(void)mtx_sleep(req, &sc->sc_ctl_mtx, 0, "bwfmdcmd", left);
	}
	/*
	 * From here the caller reads the reply without the lock, and a
	 * duplicate or late reply must not write into its buffer.
	 */
	req->closed = true;
}

/*
 * Issue a BCDC GET dcmd and wait for the matching reply.  The reply
 * payload (after the 16-byte BCDC header the firmware echoes) is
 * copied into buf; *lenp updates to the actual length.  Returns 0 on
 * success or an errno on failure.
 *
 * The reply demultiplex happens in the bus transport: it parses
 * incoming control packets, looks them up by reqid in sc_ctl_pending,
 * and copies the payload into the matching req's reply_buf.
 */
int
bwfm_dcmd_get(struct bwfm_softc *sc, uint32_t cmd, void *buf, size_t *lenp)
{
	uint8_t *stage;
	size_t stagelen;
	struct bwfm_ctl_req req;
	uint32_t flags;
	size_t framelen;
	size_t want;
	int error;

	/*
	 * Transports that own their own command protocol (PCIe MSGBUF
	 * for the BCM4360 / BCM43602 / BCM4366 family) install a
	 * bs_dcmd_get hook on the bus_ops vtable and bypass the
	 * BCDC + sc_ctl_pending machinery below.  USB leaves the slot
	 * NULL and uses the in-core BCDC path.
	 */
	if (sc->sc_bus_ops == NULL)	/* detached */
		return (ENXIO);
	if (sc->sc_bus_ops->bs_dcmd_get != NULL)
		return (sc->sc_bus_ops->bs_dcmd_get(sc, cmd, buf, lenp));

	if (lenp == NULL)
		return (EINVAL);
	want = *lenp;
	if (want > 4096)
		return (E2BIG);
	stagelen = sizeof(struct bwfm_bcdc_dcmd) + want;
	stage = malloc(stagelen, M_BWFM, M_WAITOK);

	memset(&req, 0, sizeof(req));
	mtx_lock(&sc->sc_ctl_mtx);
	if (BWFM_DYING(sc)) {
		mtx_unlock(&sc->sc_ctl_mtx);
		free(stage, M_BWFM);
		return (ENXIO);
	}
	sc->sc_in_flight_dcmd++;
	mtx_unlock(&sc->sc_ctl_mtx);
	/* one at a time: the dongle drops a request sent while one is out */
	sx_xlock(&sc->sc_bcdc_sx);
	mtx_lock(&sc->sc_ctl_mtx);
	if (++sc->sc_bcdc_reqid == 0)	/* skip 0 on wrap */
		sc->sc_bcdc_reqid = 1;
	req.reqid = sc->sc_bcdc_reqid;
	req.reply_buf = buf;
	req.reply_capacity = want;
	TAILQ_INSERT_TAIL(&sc->sc_ctl_pending, &req, link);
	mtx_unlock(&sc->sc_ctl_mtx);

	flags = BWFM_BCDC_DCMD_GET;
	framelen = bwfm_proto_bcdc_pack(req.reqid, cmd, flags, buf, want,
	    stage, stagelen);
	if (framelen == 0) {
		error = ENOMEM;
		goto out;
	}

	error = sc->sc_bus_ops->bs_txctl(sc, stage, framelen);
	if (error != 0)
		goto out;

	/*
	 * Wait for the rxctl path to mark req.done.  Timeout is generous
	 * (2 seconds) since dcmd round-trips on USB are usually < 50 ms
	 * but can stall during firmware boot.  Detach wakes every entry
	 * on sc_ctl_pending so a dying transport breaks the sleep
	 * immediately rather than running out the 2 s timeout.
	 */
	mtx_lock(&sc->sc_ctl_mtx);
	bwfm_ctl_wait(sc, &req);
	mtx_unlock(&sc->sc_ctl_mtx);

	if (!req.done) {
		error = BWFM_DYING(sc) ? ENXIO : ETIMEDOUT;
		goto out;
	}
	*lenp = req.reply_actlen;
	if (req.reply_flags & BWFM_BCDC_DCMD_ERROR) {
		device_printf(sc->sc_dev,
		    "dcmd_get cmd=%u BCME=%d\n", cmd, req.reply_status);
		error = EIO;
	} else
		error = 0;
out:
	zfree(stage, M_BWFM);	/* may carry key material */
	mtx_lock(&sc->sc_ctl_mtx);
	TAILQ_REMOVE(&sc->sc_ctl_pending, &req, link);
	mtx_unlock(&sc->sc_ctl_mtx);
	/* unlock before the count drops, so detach never destroys it held */
	sx_xunlock(&sc->sc_bcdc_sx);
	mtx_lock(&sc->sc_ctl_mtx);
	sc->sc_in_flight_dcmd--;
	if (sc->sc_in_flight_dcmd == 0 && BWFM_DYING(sc))
		wakeup(&sc->sc_in_flight_dcmd);
	mtx_unlock(&sc->sc_ctl_mtx);
	return (error);
}

/* send a command with data to the firmware */
int
bwfm_dcmd_set(struct bwfm_softc *sc, uint32_t cmd, const void *buf, size_t len)
{
	uint8_t *stage;
	size_t stagelen;
	struct bwfm_ctl_req req;
	uint32_t flags;
	size_t framelen;
	int error;

	/* See banner on bwfm_dcmd_get for the rationale. */
	if (sc->sc_bus_ops == NULL)	/* detached */
		return (ENXIO);
	if (sc->sc_bus_ops->bs_dcmd_set != NULL)
		return (sc->sc_bus_ops->bs_dcmd_set(sc, cmd, buf, len));

	if (len > 4096)
		return (E2BIG);
	stagelen = sizeof(struct bwfm_bcdc_dcmd) + len;
	stage = malloc(stagelen, M_BWFM, M_WAITOK);

	memset(&req, 0, sizeof(req));
	mtx_lock(&sc->sc_ctl_mtx);
	if (BWFM_DYING(sc)) {
		mtx_unlock(&sc->sc_ctl_mtx);
		free(stage, M_BWFM);
		return (ENXIO);
	}
	sc->sc_in_flight_dcmd++;
	mtx_unlock(&sc->sc_ctl_mtx);
	/* one at a time: the dongle drops a request sent while one is out */
	sx_xlock(&sc->sc_bcdc_sx);
	mtx_lock(&sc->sc_ctl_mtx);
	if (++sc->sc_bcdc_reqid == 0)	/* skip 0 on wrap */
		sc->sc_bcdc_reqid = 1;
	req.reqid = sc->sc_bcdc_reqid;
	TAILQ_INSERT_TAIL(&sc->sc_ctl_pending, &req, link);
	mtx_unlock(&sc->sc_ctl_mtx);

	flags = BWFM_BCDC_DCMD_SET;
	framelen = bwfm_proto_bcdc_pack(req.reqid, cmd, flags, buf, len,
	    stage, stagelen);
	if (framelen == 0) {
		error = ENOMEM;
		goto out;
	}

	error = sc->sc_bus_ops->bs_txctl(sc, stage, framelen);
	if (error != 0)
		goto out;

	mtx_lock(&sc->sc_ctl_mtx);
	bwfm_ctl_wait(sc, &req);
	mtx_unlock(&sc->sc_ctl_mtx);

	if (!req.done)
		error = BWFM_DYING(sc) ? ENXIO : ETIMEDOUT;
	else if (req.reply_flags & BWFM_BCDC_DCMD_ERROR) {
		/*
		 * Expose the firmware BCME_* code so join
		 * failures (rc=EIO from callers) point at the real cause
		 * (e.g. BCME_UNSUPPORTED, BCME_BADARG, BCME_NOTFOUND).
		 */
		device_printf(sc->sc_dev, "dcmd_set cmd=%u len=%zu BCME=%d\n",
		    cmd, len, req.reply_status);
		error = EIO;
	} else
		error = 0;
out:
	zfree(stage, M_BWFM);	/* may carry key material */
	mtx_lock(&sc->sc_ctl_mtx);
	TAILQ_REMOVE(&sc->sc_ctl_pending, &req, link);
	mtx_unlock(&sc->sc_ctl_mtx);
	/* unlock before the count drops, so detach never destroys it held */
	sx_xunlock(&sc->sc_bcdc_sx);
	mtx_lock(&sc->sc_ctl_mtx);
	sc->sc_in_flight_dcmd--;
	if (sc->sc_in_flight_dcmd == 0 && BWFM_DYING(sc))
		wakeup(&sc->sc_in_flight_dcmd);
	mtx_unlock(&sc->sc_ctl_mtx);
	return (error);
}

/*
 * IOVAR get/set are convenience wrappers around dcmd GET_VAR /
 * SET_VAR (262 / 263).  Payload layout is NUL-terminated iovar name
 * followed by the value.
 */
int
bwfm_iovar_get(struct bwfm_softc *sc, const char *name, void *buf, size_t *lenp)
{
	uint8_t scratch[1024];
	size_t namelen, want, total;
	int error;

	if (lenp == NULL || name == NULL)
		return (EINVAL);

	/*
	 * MSGBUF chips have no chip-side iovar string table; the
	 * transport translates `name` to a numeric ID against its own
	 * fwil-style table.  ENOENT means "name not in my table" and
	 * lets us fall through to the BCDC dcmd-shaped path below
	 * (still useful for iovars we haven't catalogued numerically).
	 */
	if (sc->sc_bus_ops == NULL)	/* detached */
		return (ENXIO);
	if (sc->sc_bus_ops->bs_iovar_get != NULL) {
		error = sc->sc_bus_ops->bs_iovar_get(sc, name, buf, lenp);
		if (error != ENOENT)
			return (error);
	}

	namelen = strlen(name) + 1;
	want = *lenp;
	total = namelen + want;
	if (total > sizeof(scratch))
		return (E2BIG);

	memset(scratch, 0, sizeof(scratch));
	memcpy(scratch, name, namelen);
	*lenp = total;
	error = bwfm_dcmd_get(sc, BWFM_C_GET_VAR, scratch, lenp);
	if (error == 0) {
		if (*lenp > want)
			*lenp = want;
		memcpy(buf, scratch, *lenp);
	}
	explicit_bzero(scratch, total);
	return (error);
}

/* set a named firmware variable */
int
bwfm_iovar_set(struct bwfm_softc *sc, const char *name, const void *buf,
    size_t len)
{
	uint8_t scratch[1024];
	size_t namelen, total;
	int error;

	if (name == NULL)
		return (EINVAL);

	/* See banner on bwfm_iovar_get for the fallback rationale. */
	if (sc->sc_bus_ops == NULL)	/* detached */
		return (ENXIO);
	if (sc->sc_bus_ops->bs_iovar_set != NULL) {
		error = sc->sc_bus_ops->bs_iovar_set(sc, name, buf, len);
		if (error != ENOENT)
			return (error);
	}

	namelen = strlen(name) + 1;
	total = namelen + len;
	if (total > sizeof(scratch))
		return (E2BIG);

	memset(scratch, 0, sizeof(scratch));
	memcpy(scratch, name, namelen);
	if (len != 0)
		memcpy(scratch + namelen, buf, len);
	error = bwfm_dcmd_set(sc, BWFM_C_SET_VAR, scratch, total);
	explicit_bzero(scratch, total);
	return (error);
}

/*
 * Variant of bwfm_iovar_get that lets the caller append `plen` bytes
 * of params after the iovar name, then fetches up to `*lenp` bytes of
 * reply.  Used by sta_info (and any other iovar that wants
 * input params): the chip's iovar dispatcher only forwards bytes
 * AFTER the name into the handler's params buffer.
 */
int
bwfm_iovar_get_with_params(struct bwfm_softc *sc, const char *name,
    const void *params, size_t plen, void *buf, size_t *lenp)
{
	uint8_t scratch[1024];
	size_t namelen, want, total, cap;
	int error;

	if (lenp == NULL || name == NULL)
		return (EINVAL);
	namelen = strlen(name) + 1;
	want = cap = *lenp;
	if (want < plen)
		want = plen;
	total = namelen + want;
	if (total > sizeof(scratch))
		return (E2BIG);

	memset(scratch, 0, sizeof(scratch));
	memcpy(scratch, name, namelen);
	if (params != NULL && plen != 0)
		memcpy(scratch + namelen, params, plen);
	*lenp = total;
	error = bwfm_dcmd_get(sc, BWFM_C_GET_VAR, scratch, lenp);
	if (error == 0) {
		/* buf holds the caller's original *lenp, not plen. */
		if (*lenp > cap)
			*lenp = cap;
		memcpy(buf, scratch, *lenp);
	}
	explicit_bzero(scratch, total);
	return (error);
}

/*
 * RXCTL dispatch.  Called by the transport when a BCDC control reply
 * arrives.  Strips the dcmd header, matches reqid, copies payload to
 * the waiting request and wakes the caller.  Replies that do not
 * match an outstanding reqid are silently dropped (they're typically
 * events the transport is routing through the wrong path).
 */
/*
 * Returns true when the reply matched a waiting request, so a
 * transport that counts outstanding replies can tell a stale one.
 */
bool
bwfm_rxctl(struct bwfm_softc *sc, const void *buf, size_t len)
{
	struct bwfm_bcdc_dcmd hdr;
	struct bwfm_ctl_req *req;
	uint32_t flags;
	uint16_t reqid;
	size_t payload_len;

	bool matched = false;

	if (len < sizeof(hdr))
		return (false);
	memcpy(&hdr, buf, sizeof(hdr));
	flags = le32toh(hdr.flags);
	reqid = (flags >> BWFM_BCDC_DCMD_ID_SHIFT) & BWFM_BCDC_DCMD_ID_MASK;
	payload_len = len - sizeof(hdr);

	/*
	 * reqid 0 is reserved for async events (firmware emits them with
	 * id 0 in this slot).  Refusing to match it keeps our first dcmd
	 * (id 1) from ever colliding with an event that races in at boot.
	 */
	if (reqid == 0)
		return (false);

	mtx_lock(&sc->sc_ctl_mtx);
	TAILQ_FOREACH(req, &sc->sc_ctl_pending, link) {
		if (req->reqid != reqid || req->done || req->closed)
			continue;
		if (payload_len > req->reply_capacity)
			payload_len = req->reply_capacity;
		if (req->reply_buf != NULL && payload_len != 0)
			memcpy(req->reply_buf,
			    (const uint8_t *)buf + sizeof(hdr),
			    payload_len);
		req->reply_actlen = payload_len;
		req->reply_flags = flags;
		req->reply_status = (int32_t)le32toh(hdr.status);
		req->done = true;
		wakeup(req);
		matched = true;
		break;
	}
	mtx_unlock(&sc->sc_ctl_mtx);
	return (matched);
}

/*
 * Describe one firmware bss_info as a FullMAC framework BSS (for scan
 * results and roams), keeping the BSSID's chanspec for the join path.
 * The framework builds net80211's entry from the IE blob; only the
 * Broadcom decoding happens here.  bb points into bss.
 */
static int
bwfm_bss_to_fmac(struct bwfm_softc *sc, const struct bwfm_bss_info *bss,
    uint32_t blen, int16_t rssi, struct ieee80211_fmac_bss *bb)
{
	uint16_t ie_offset, chanspec;
	uint32_t ie_length;
	uint8_t chan;
	bool is5g;

	ie_offset = le16toh(bss->ie_offset);
	ie_length = le32toh(bss->ie_length);
	if ((size_t)ie_offset + ie_length > blen || ie_length > 2048)
		return (EINVAL);
	chanspec = le16toh(bss->chanspec);
	bwfm_cache_bssid_chanspec(sc, bss->bssid, chanspec);
	is5g = bwfm_chanspec_is_5ghz(chanspec);
	chan = bss->ctl_ch != 0 ? bss->ctl_ch :
	    bwfm_chanspec_to_chan(sc, chanspec);

	memset(bb, 0, sizeof(*bb));
	memcpy(bb->fb_bssid, bss->bssid, IEEE80211_ADDR_LEN);
	bb->fb_capinfo = le16toh(bss->capability);
	bb->fb_bintval = le16toh(bss->beacon_period);
	bb->fb_rssi = rssi;
	bb->fb_noise = bss->phy_noise;
	bb->fb_chan_freq = ieee80211_ieee2mhz(chan,
	    is5g ? IEEE80211_CHAN_5GHZ : IEEE80211_CHAN_2GHZ);
	bb->fb_chan_flags = is5g ? 5 : 2;
	bb->fb_ies = (const uint8_t *)bss + ie_offset;
	bb->fb_ielen = ie_length;
	return (0);
}

/* one BSS from the firmware's scan, for net80211's scan cache */
static void
bwfm_add_scan_result(struct bwfm_softc *sc,
    const struct bwfm_bss_info *bss, uint32_t blen, int16_t rssi)
{
	struct ieee80211_fmac_bss bb;

	if (!BWFM_IC_UP(sc) || bwfm_bss_to_fmac(sc, bss, blen, rssi, &bb))
		return;
	/* flags 0x01: heard in a beacon, not a probe response */
	if ((sc->sc_debug & BWFM_DEBUG_SCAN) != 0)
		device_printf(sc->sc_dev,
		    "scan_result freq=%u rssi=%d ie_len=%zu bssid=%6D "
		    "flags=0x%02x\n", bb.fb_chan_freq, (int)rssi, bb.fb_ielen,
		    bss->bssid, ":", bss->flags);
	ieee80211_fmac_scan_result(&sc->sc_ic, &bb);
}

/*
 * Walk the bss_info entries in an ESCAN_RESULT PARTIAL event and feed
 * each as a synthesised beacon to net80211's scan cache.
 */
static void
bwfm_parse_escan_partial(struct bwfm_softc *sc, const uint8_t *p, size_t len,
    size_t pos)
{
	const struct bwfm_escan_results *res;
	const struct bwfm_bss_info *bss;
	const uint8_t *cursor, *end;
	uint32_t blen;
	uint16_t bss_count;
	int16_t rssi;

	if (len < pos + sizeof(*res))
		return;
	res = (const struct bwfm_escan_results *)(p + pos);
	/*
	 * bss_count is uint16_t on the wire (see bwfm_escan_results in
	 * bwfmreg.h).  A 32-bit read would pick up the first 2 bytes of
	 * the bss_info that follows, and the resulting huge count would
	 * walk the loop through arbitrary kernel memory.
	 */
	bss_count = le16toh(res->bss_count);
	cursor = p + pos + sizeof(*res);
	end = p + len;

	for (uint32_t i = 0; i < bss_count && cursor < end; i++) {
		if (cursor + sizeof(*bss) > end)
			break;
		bss = (const struct bwfm_bss_info *)cursor;
		blen = le32toh(bss->length);
		if (blen < sizeof(*bss) || cursor + blen > end)
			break;

		rssi = (int16_t)le16toh((uint16_t)bss->rssi);
		BWFM_DPRINTF(sc, BWFM_DEBUG_SCAN,
		    "bss[%u]: ver=%u len=%u bssid=%02x:%02x:%02x:"
		    "%02x:%02x:%02x rssi=%d phy_noise=%d snr=%d chanspec="
		    "0x%04x ctl_ch=%u\n",
		    i, le32toh(bss->version), blen,
		    bss->bssid[0], bss->bssid[1], bss->bssid[2],
		    bss->bssid[3], bss->bssid[4], bss->bssid[5],
		    rssi, (int)bss->phy_noise, (int)le16toh(bss->snr),
		    le16toh(bss->chanspec), bss->ctl_ch);
		bwfm_add_scan_result(sc, bss, blen, rssi);

		cursor += blen;
	}
}


/* a station vap is authenticating, associating or associated */
static bool
bwfm_sta_joining(struct ieee80211com *ic)
{
	struct ieee80211vap *vap;
	bool joining = false;

	IEEE80211_LOCK(ic);
	TAILQ_FOREACH(vap, &ic->ic_vaps, iv_next)
		if (vap->iv_opmode == IEEE80211_M_STA &&
		    vap->iv_state >= IEEE80211_S_AUTH)
			joining = true;
	IEEE80211_UNLOCK(ic);
	return (joining);
}
/*
 * Handle one decoded BWFM firmware event.  Called from bwfm_rx_frame
 * after the BCDC + Ethernet + BWFM headers have been peeled.  Each
 * event_type runs a tiny state machine over net80211: most fast
 * transitions belong here because the firmware has already done the
 * mgmt-frame work for us.
 *
 * Caller must NOT be holding the transport sc_mtx; this code reaches
 * into ieee80211_new_state / ieee80211_scan_done which can re-enter
 * the driver.
 */
static bool	bwfm_handle_ap_event(struct bwfm_softc *,
		    const struct bwfm_event_msg *, uint32_t, uint32_t,
		    const uint8_t *, size_t);

/*
 * External SAE events: the firmware wants SAE run with an access point
 * (EXT_AUTH_REQ), or passes up one of the access point's Authentication
 * frames (EXT_AUTH_FRAME_RX).  Linux rebuilds the frame's header, as
 * brcmf_notify_auth_frame_rx does, since the firmware's copy of it
 * cannot be trusted; we do the same with the access point as sender and
 * BSSID.
 */
static void
bwfm_handle_sae_event(struct bwfm_softc *sc, const struct bwfm_event_msg *emsg,
    uint32_t evtype, uint32_t status, const uint8_t *data, size_t datalen)
{
	struct ieee80211com *ic = &sc->sc_ic;
	const struct bwfm_auth_req_status *req;
	const struct bwfm_rx_mgmt_data *rx;
	struct ieee80211vap *vap;
	struct ieee80211_frame *wh;
	uint8_t *frame;
	size_t flen;
	uint16_t chanspec, freq;
	int chan;

	if (!BWFM_IC_UP(sc))
		return;
	switch (evtype) {
	case BWFM_E_EXT_AUTH_REQ:
		if (datalen < sizeof(*req))
			return;
		req = (const struct bwfm_auth_req_status *)data;
		device_printf(sc->sc_dev, "SAE: firmware asks the host to "
		    "authenticate with %6D\n", req->peer_mac, ":");
		ieee80211_fmac_extauth_req(ic, req->peer_mac, req->ssid,
		    MIN(le32toh(req->ssid_len), sizeof(req->ssid)));
		break;
	case BWFM_E_EXT_AUTH_FRAME_RX:
		if (datalen < sizeof(*rx) + sizeof(*wh))
			return;
		rx = (const struct bwfm_rx_mgmt_data *)data;
		flen = datalen - sizeof(*rx);
		vap = TAILQ_FIRST(&ic->ic_vaps);
		frame = malloc(flen, M_DEVBUF, M_NOWAIT | M_ZERO);
		if (frame == NULL || vap == NULL) {
			free(frame, M_DEVBUF);
			return;
		}
		memcpy(frame, rx + 1, flen);
		wh = (struct ieee80211_frame *)frame;
		wh->i_fc[0] = IEEE80211_FC0_VERSION_0 |
		    IEEE80211_FC0_TYPE_MGT | IEEE80211_FC0_SUBTYPE_AUTH;
		IEEE80211_ADDR_COPY(wh->i_addr1, vap->iv_myaddr);
		IEEE80211_ADDR_COPY(wh->i_addr2, emsg->addr);
		IEEE80211_ADDR_COPY(wh->i_addr3, emsg->addr);
		chanspec = be16toh(rx->chanspec);
		chan = bwfm_chanspec_to_chan(sc, chanspec);
		freq = chan == 0 ? 0 : (chan <= 14 ?
		    ieee80211_ieee2mhz(chan, IEEE80211_CHAN_2GHZ) :
		    ieee80211_ieee2mhz(chan, IEEE80211_CHAN_5GHZ));
		device_printf(sc->sc_dev,
		    "SAE: frame from %6D len %zu seq %u status "
		    "%u\n", emsg->addr, ":", flen,
		    flen >= sizeof(*wh) + 4 ? le16dec(frame + sizeof(*wh) + 2) :
		    0, flen >= sizeof(*wh) + 6 ?
		    le16dec(frame + sizeof(*wh) + 4) : 0);
		ieee80211_fmac_mgmt_rx(ic, frame, flen, freq,
		    (int8_t)be32toh(rx->rssi));
		free(frame, M_DEVBUF);
		break;
	case BWFM_E_MGMT_FRAME_TXSTATUS:
		device_printf(sc->sc_dev,
		    "SAE: mgmt_frame tx status %u\n", status);
		break;
	}
}

void
bwfm_handle_event(struct bwfm_softc *sc, const uint8_t *p, size_t len,
    size_t evpos)
{
	const struct bwfm_event_msg *emsg;
	struct ieee80211com *ic = &sc->sc_ic;
	struct ieee80211vap *vap;
	uint32_t evtype, status;
	uint16_t eflags;

	if (len < evpos + sizeof(*emsg))
		return;
	emsg = (const struct bwfm_event_msg *)(p + evpos);
	evtype = be32toh(emsg->event_type);
	status = be32toh(emsg->status);

	if (evtype == BWFM_E_EXT_AUTH_REQ ||
	    evtype == BWFM_E_EXT_AUTH_FRAME_RX ||
	    evtype == BWFM_E_MGMT_FRAME_TXSTATUS) {
		size_t doff = evpos + sizeof(*emsg);
		size_t dlen = be32toh(emsg->datalen);

		if (doff > len || dlen > len - doff)
			dlen = 0;
		bwfm_handle_sae_event(sc, emsg, evtype, status, p + doff,
		    dlen);
		return;
	}

	/* An access point's station events go their own way. */
	vap = BWFM_IC_UP(sc) ? TAILQ_FIRST(&ic->ic_vaps) : NULL;
	if (vap != NULL && vap->iv_opmode == IEEE80211_M_HOSTAP) {
		size_t doff = evpos + sizeof(*emsg);
		size_t dlen = be32toh(emsg->datalen);

		if (doff > len || dlen > len - doff)
			dlen = 0;
		if (bwfm_handle_ap_event(sc, emsg, evtype, status,
		    p + doff, dlen))
			return;
	}

	if (evtype == BWFM_E_TYPE_ESCAN_RESULT &&
	    status == BWFM_E_STATUS_PARTIAL) {
		bwfm_parse_escan_partial(sc, p, len, evpos + sizeof(*emsg));
		return;
	}
	if (evtype == BWFM_E_ROAM) {
		/*
		 * The firmware roamed on its own, as Linux brcmfmac's
		 * brcmf_notify_roaming_status handles BRCMF_E_ROAM: read the
		 * new BSS back and move net80211 onto it, from a task since
		 * that needs a firmware command.
		 */
		/* a weak link makes the firmware report every failed search */
		if (status == BWFM_E_STATUS_SUCCESS ||
		    (sc->sc_debug & BWFM_DEBUG_STATE) != 0)
			device_printf(sc->sc_dev,
			    "ROAM status=%u reason=%u %6D\n",
			    status, be32toh(emsg->reason), emsg->addr, ":");
		if (status == BWFM_E_STATUS_SUCCESS && BWFM_IC_UP(sc))
			(void)taskqueue_enqueue(taskqueue_thread,
			    &sc->sc_roam_task);
		return;
	}
	if (evtype == BWFM_E_TYPE_ESCAN_RESULT &&
	    status != BWFM_E_STATUS_PARTIAL) {
		/*
		 * Terminator ESCAN_RESULT: status is SUCCESS, ABORT,
		 * or one of the failure codes.  Clear the in-flight
		 * guard so the next cmd_scan can proceed (matches
		 * Linux brcmf_notify_escan_complete clearing
		 * BRCMF_SCAN_STATUS_BUSY).
		 */
		BWFM_DPRINTF(sc, BWFM_DEBUG_SCAN,
		    "scan complete (status=%u)\n", status);
		BWFM_BUSY_CLEAR(&sc->sc_scan_busy);
		if (BWFM_IC_UP(sc)) {
			(void)taskqueue_enqueue(taskqueue_thread,
			    &sc->sc_scan_done_task);
		}
		return;
	}
	if (evtype == BWFM_E_TYPE_LINK) {
		eflags = be16toh(emsg->flags);
		device_printf(sc->sc_dev, "LINK %s status=%u\n",
		    (eflags & BWFM_E_FLAG_LINK_UP) ? "up" : "down", status);
		atomic_store_bool(&sc->sc_link_up, (eflags & BWFM_E_FLAG_LINK_UP) != 0);
		BWFM_BUSY_CLEAR(&sc->sc_join_busy);	/* terminator: either success or fail */
		if (BWFM_IC_UP(sc)) {
			(void)taskqueue_enqueue(taskqueue_thread,
			    &sc->sc_link_task);
		}
		return;
	}
	if (evtype == BWFM_E_TYPE_SET_SSID) {
		/*
		 * Per Linux brcmf_is_linkup (cfg80211.c:6040), E_SET_SSID
		 * status=SUCCESS is the PRIMARY linkup trigger for our
		 * host-EAPOL path (FWSUP_NONE).  E_LINK with LINK_UP flag
		 * may fire much later or not at all on some fw.  Process
		 * this as the linkup signal too: belt + braces with the
		 * existing E_LINK handler above.
		 */
		device_printf(sc->sc_dev, "SET_SSID status=%u%s\n", status,
		    status == BWFM_E_STATUS_SUCCESS ?
		    " -> linkup" : " -> failure");
		if (status == BWFM_E_STATUS_SUCCESS) {
			atomic_store_bool(&sc->sc_link_up, 1);
			BWFM_BUSY_CLEAR(&sc->sc_join_busy);
			if (BWFM_IC_UP(sc)) {
				(void)taskqueue_enqueue(taskqueue_thread,
				    &sc->sc_link_task);
			}
		} else {
			/* connect failure (NO_NETWORKS, timeout, etc.) */
			BWFM_BUSY_CLEAR(&sc->sc_join_busy);
			/*
			 * Tell wpa_supplicant, which otherwise waits out its
			 * own ten-second timeout before trying again, as
			 * Linux does with cfg80211_connect_done.  For SAE it
			 * also drops the PMKSA it tried, so a stale one
			 * costs one attempt.
			 */
			if (BWFM_IC_UP(sc))
				ieee80211_fmac_assoc_reject(ic,
				    sc->sc_join_bssid,
				    IEEE80211_STATUS_UNSPECIFIED);
		}
		return;
	}
	if (evtype == BWFM_E_TYPE_AUTH || evtype == BWFM_E_TYPE_ASSOC) {
		BWFM_DPRINTF(sc, BWFM_DEBUG_STATE, "%s status=%u reason=%u\n",
		    evtype == BWFM_E_TYPE_AUTH ? "AUTH" : "ASSOC",
		    status, be32toh(emsg->reason));
		/*
		 * On ASSOC success, dispatch post-assoc handshake taskqueue.
		 * Linux brcmfmac issues these GETs (assoc_info, assoc_req_ies,
		 * assoc_resp_ies, wme_ac_sta via brcmf_get_assoc_ies, then
		 * GET_BSS_INFO via brcmf_update_bss_info) from
		 * brcmf_bss_connect_done on the SET_SSID-success linkup; we
		 * issue them earlier, on E_ASSOC.  Chip may tear down LINK if
		 * host doesn't interact within a window: keep chip happy.
		 *
		 * Also treat E_TYPE_ASSOC SUCCESS as the linkup trigger:
		 * BCM43455 fw 7.45.x never emits E_TYPE_LINK (16) nor
		 * E_TYPE_SET_SSID (0) on the host-EAPOL path until AFTER
		 * 4-way completes.  If we wait for those, wpa_supplicant
		 * stalls at ASSOCIATING (no RTM_IEEE80211_ASSOC on
		 * PF_ROUTE) and never drives the 4-way in response to the
		 * EAPOL M1 we already forwarded to wlan0 via
		 * ieee80211_fmac_rx.  Linux reports the connection
		 * (cfg80211_connect_done) on E_SET_SSID success; this fw does
		 * not send that before the 4-way, so we use E_ASSOC instead.
		 * Walk vap AUTH/ASSOC -> RUN via the framework's
		 * fast-forward (link_task -> ieee80211_fmac_link_up).
		 */
		if (evtype == BWFM_E_TYPE_ASSOC &&
		    status == BWFM_E_STATUS_SUCCESS && BWFM_IC_UP(sc)) {
			(void)taskqueue_enqueue(taskqueue_thread,
			    &sc->sc_post_assoc_task);
			atomic_store_bool(&sc->sc_link_up, 1);
			BWFM_BUSY_CLEAR(&sc->sc_join_busy);
			(void)taskqueue_enqueue(taskqueue_thread,
			    &sc->sc_link_task);
		}
		return;
	}
	/*
	 * The access point deauthenticating or disassociating us (the *_IND
	 * events) ends the link too, as in Linux brcmf_is_linkdown.  Left
	 * alone, the firmware rejoins by itself while the host still
	 * thinks it is connected, and with external SAE that rejoin waits
	 * forever on a supplicant that never saw the link drop.
	 */
	if (evtype == BWFM_E_TYPE_DISASSOC || evtype == BWFM_E_DEAUTH ||
	    evtype == BWFM_E_DEAUTH_IND || evtype == BWFM_E_DISASSOC_IND) {
		device_printf(sc->sc_dev,
		    "DISASSOC (event %u) reason=%u\n", evtype,
		    be32toh(emsg->reason));
		/* our own leave, sent before the join now under way */
		if (evtype == BWFM_E_TYPE_DISASSOC && sc->sc_join_seen &&
		    atomic_load_int(&sc->sc_leave_seq) ==
		    sc->sc_join_leave_seq) {
			device_printf(sc->sc_dev,
			    "  from before the current join; "
			    "ignored\n");
			return;
		}
		/* not joined and not joining: nothing to lose */
		if (BWFM_IC_UP(sc) && !BWFM_LINK_UP(sc) &&
		    !bwfm_sta_joining(ic)) {
			BWFM_DPRINTF(sc, BWFM_DEBUG_STATE,
			    "  not joined; ignored\n");
			return;
		}
		BWFM_BUSY_CLEAR(&sc->sc_join_busy);	/* allow next join attempt */
		if (BWFM_IC_UP(sc)) {
			/* no STA vap in the framework: scan directly */
			if (ieee80211_fmac_link_down(ic,
			    (uint16_t)be32toh(emsg->reason)) != 0) {
				vap = TAILQ_FIRST(&ic->ic_vaps);
				if (vap != NULL)
					(void)ieee80211_new_state(vap,
					    IEEE80211_S_SCAN, -1);
			}
		}
		return;
	}
	BWFM_DPRINTF(sc, BWFM_DEBUG_EVENT, "evt type=%u status=%u datalen=%u\n",
	    evtype, status, be32toh(emsg->datalen));
}

/* Receive gate entry; the fence pairs with the one in bwfm_rx_close. */
bool
bwfm_rx_enter(struct bwfm_softc *sc)
{
	atomic_add_int(&sc->sc_rx_busy, 1);
	atomic_thread_fence_seq_cst();
	if (atomic_load_int(&sc->sc_rx_closed) != 0) {
		bwfm_rx_exit(sc);
		return (false);
	}
	return (true);
}

void
bwfm_rx_exit(struct bwfm_softc *sc)
{
	atomic_subtract_rel_int(&sc->sc_rx_busy, 1);
}

/* Turn receive away and wait for the paths already inside to leave. */
void
bwfm_rx_close(struct bwfm_softc *sc)
{
	atomic_add_int(&sc->sc_rx_closed, 1);
	atomic_thread_fence_seq_cst();
	while (atomic_load_acq_int(&sc->sc_rx_busy) != 0)
		pause("bwfmrxc", 1);
}

/*
 * Mark a long chip operation in flight so teardown waits for it.
 * Refused once the device is going away.
 */
int
bwfm_op_enter(struct bwfm_softc *sc)
{
	if (!mtx_initialized(&sc->sc_ctl_mtx))
		return (ENXIO);
	mtx_lock(&sc->sc_ctl_mtx);
	if (BWFM_DYING(sc)) {
		mtx_unlock(&sc->sc_ctl_mtx);
		return (ENXIO);
	}
	sc->sc_in_flight_dcmd++;
	mtx_unlock(&sc->sc_ctl_mtx);
	return (0);
}

void
bwfm_op_exit(struct bwfm_softc *sc)
{
	mtx_lock(&sc->sc_ctl_mtx);
	sc->sc_in_flight_dcmd--;
	if (sc->sc_in_flight_dcmd == 0 && BWFM_DYING(sc))
		wakeup(&sc->sc_in_flight_dcmd);
	mtx_unlock(&sc->sc_ctl_mtx);
}

/* Undo one bwfm_rx_close; receive opens when no closer is left. */
void
bwfm_rx_reopen(struct bwfm_softc *sc)
{
	KASSERT(sc->sc_rx_closed > 0, ("bwfm_rx_reopen: not closed"));
	atomic_subtract_rel_int(&sc->sc_rx_closed, 1);
}

/* Wipe the secrets kept in the softc; newbus frees it uncleared. */
static void
bwfm_wipe_secrets(struct bwfm_softc *sc)
{
	explicit_bzero(sc->sc_wpa_pmk_raw, sizeof(sc->sc_wpa_pmk_raw));
	atomic_store_bool(&sc->sc_wpa_pmk_raw_set, false);
}

/* taskqueue_drain_timeout allows one drainer at a time. */
static void
bwfm_drain_assoc_task(struct bwfm_softc *sc)
{

	sx_xlock(&sc->sc_drain_sx);
	taskqueue_drain_timeout(taskqueue_thread, &sc->sc_assoc_task);
	sx_xunlock(&sc->sc_drain_sx);
}

/*
 * Drain every core task and free what the key task had queued.  Call
 * with receive closed, so no event can queue them again.
 */
void
bwfm_drain_tasks(struct bwfm_softc *sc)
{
	struct bwfm_key_op *ko;

	if (!sc->sc_tasks_inited)
		return;
	taskqueue_drain(taskqueue_thread, &sc->sc_scan_done_task);
	taskqueue_drain(taskqueue_thread, &sc->sc_link_task);
	bwfm_drain_assoc_task(sc);
	taskqueue_drain(taskqueue_thread, &sc->sc_disassoc_task);
	taskqueue_drain(taskqueue_thread, &sc->sc_post_assoc_task);
	taskqueue_drain(taskqueue_thread, &sc->sc_roam_task);
	taskqueue_drain(taskqueue_thread, &sc->sc_key_task);
	sx_xlock(&sc->sc_drain_sx);
	taskqueue_drain_timeout(taskqueue_thread, &sc->sc_lh_task);
	sx_xunlock(&sc->sc_drain_sx);
	mtx_lock(&sc->sc_key_mtx);
	while ((ko = TAILQ_FIRST(&sc->sc_key_ops)) != NULL) {
		TAILQ_REMOVE(&sc->sc_key_ops, ko, ko_link);
		zfree(ko, M_BWFM);	/* holds key material */
	}
	mtx_unlock(&sc->sc_key_mtx);
}

/* True when the 0x886c frame at p carries Broadcom's event signature. */
bool
bwfm_is_event_frame(const uint8_t *p, size_t len)
{
	const struct bwfm_bwfm_ethhdr *bh;

	if (len < ETHER_HDR_LEN + sizeof(*bh) +
	    sizeof(struct bwfm_event_msg))
		return (false);
	bh = (const struct bwfm_bwfm_ethhdr *)(p + ETHER_HDR_LEN);
	return (be16dec(&bh->subtype) == BWFM_BWFM_SUBTYPE_VENDOR_LONG &&
	    memcmp(bh->oui, "\x00\x10\x18", sizeof(bh->oui)) == 0 &&
	    be16dec(&bh->usr_subtype) == BWFM_BWFM_SUBTYPE_EVENT);
}

/*
 * RX data path.  Transport supplies an mbuf with the BCDC bulk-IN
 * header at the head.  We strip the BCDC header, demultiplex BWFM
 * event frames (ethertype 0x886c) from real 802.3 data, and either
 * dispatch the event or hand the frame to net80211 via
 * ieee80211_input_all.
 *
 * events_ok is false when the transport received the frame on a data
 * channel.  A station on the air can send a 0x886c frame, and the
 * firmware passes it up as data; taking it for an event would let
 * the station drive the driver (CVE-2019-9503).  SDIO has a separate
 * event channel and passes false for data; USB has only the one pipe.
 */
static void	bwfm_rx_frame_body(struct bwfm_softc *, struct mbuf *, bool);

/* Hand an 802.3 data frame to the vap, counting unicast for the link check. */
void
bwfm_rx_data(struct bwfm_softc *sc, struct mbuf *m)
{

	if (m->m_len > 0 && (mtod(m, const uint8_t *)[0] & 0x01) == 0)
		atomic_add_int(&sc->sc_lh_rx, 1);
	ieee80211_fmac_rx(&sc->sc_ic, m);
}

void
bwfm_rx_frame(struct bwfm_softc *sc, struct mbuf *m, bool events_ok)
{

	if (m == NULL)
		return;
	if (!bwfm_rx_enter(sc)) {
		m_freem(m);
		return;
	}
	bwfm_rx_frame_body(sc, m, events_ok);
	bwfm_rx_exit(sc);
}

static void
bwfm_rx_frame_body(struct bwfm_softc *sc, struct mbuf *m, bool events_ok)
{
	struct bwfm_bcdc_hdr bcdc;
	const uint8_t *p;
	size_t offset, len, evpos;
	uint16_t ethertype;

	if (m->m_pkthdr.len < (int)sizeof(bcdc)) {
		m_freem(m);
		return;
	}
	m_copydata(m, 0, sizeof(bcdc), (caddr_t)&bcdc);
	offset = sizeof(bcdc) + ((size_t)bcdc.data_offset * 4);
	if ((int)offset > m->m_pkthdr.len) {
		m_freem(m);
		return;
	}
	m_adj(m, offset);

	/*
	 * Need a contiguous mbuf head over the Ethernet header to read
	 * the ethertype.  The bus drivers always hand us a freshly
	 * allocated single-cluster mbuf, but be defensive.
	 */
	if (m->m_pkthdr.len < 14) {
		m_freem(m);
		return;
	}
	if (m->m_len < 14) {
		m = m_pullup(m, 14);
		if (m == NULL)
			return;
	}
	p = mtod(m, const uint8_t *);
	len = m->m_pkthdr.len;
	ethertype = (uint16_t)p[12] << 8 | p[13];

	if (ethertype != BWFM_ETHERTYPE_BWFM) {
		/*
		 * The firmware hands up decrypted 802.3 frames, EAPOL among
		 * them while the host runs the supplicant (sup_wpa=0); the
		 * framework delivers both to the vap.
		 */
		if (!BWFM_IC_UP(sc)) {
			m_freem(m);
			return;
		}
		if (ethertype == 0x888e ||
		    (sc->sc_debug & BWFM_DEBUG_RX) != 0)
			device_printf(sc->sc_dev, "DATA eth=0x%04x len=%zu\n",
			    ethertype, len);
		bwfm_rx_data(sc, m);
		return;
	}

	/* bwfm_handle_event reads the event as one contiguous run. */
	if (!events_ok || len > MCLBYTES) {
		m_freem(m);
		return;
	}
	if (m->m_next != NULL) {
		struct mbuf *n = m_defrag(m, M_NOWAIT);

		if (n == NULL) {
			m_freem(m);
			return;
		}
		m = n;
		p = mtod(m, const uint8_t *);
	}
	if (!bwfm_is_event_frame(p, len)) {
		m_freem(m);
		return;
	}
	evpos = ETHER_HDR_LEN + sizeof(struct bwfm_bwfm_ethhdr);
	bwfm_handle_event(sc, p, len, evpos);
	m_freem(m);
}

/*
 * Push a WPA2 PMK / passphrase down to the firmware so its 4-way
 * handshake runs without host involvement.  Pulls the staged secret
 * from the softc: raw 32-byte PMK preferred if both are set.
 * Tries BWFM_C_SET_WSEC_PMK opcode 268 (legacy / 2011 firmware) first
 * and falls back to the SET_VAR "wsec_pmk" iovar.
 */
/* Copy out the PMK under sc_key_mtx; false if none is set. */
static bool
bwfm_pmk_copy(struct bwfm_softc *sc, uint8_t *out)
{
	bool set;

	mtx_lock(&sc->sc_key_mtx);
	set = sc->sc_wpa_pmk_raw_set;
	if (set)
		memcpy(out, sc->sc_wpa_pmk_raw, sizeof(sc->sc_wpa_pmk_raw));
	mtx_unlock(&sc->sc_key_mtx);
	return (set);
}

static int
bwfm_install_pmk(struct bwfm_softc *sc)
{
	struct bwfm_wsec_pmk wp;
	int error_op, error_iovar;

	memset(&wp, 0, sizeof(wp));

	if (!bwfm_pmk_copy(sc, wp.key))
		return (EINVAL);
	wp.key_len = htole16(BWFM_WSEC_MAX_PSK_LEN);
	wp.flags = 0;

	/*
	 * Linux brcmfmac drives this exclusively via BWFM_C_SET_WSEC_PMK
	 * opcode 268, never the "wsec_pmk" iovar.  For the 2011 firmware
	 * the iovar string is not in the dispatcher at all (confirmed by
	 * scanning the blob's string table), so the opcode is the only
	 * working path here.  Try the opcode first; keep the iovar
	 * fallback for completeness so newer firmware that exposes it as
	 * a named iovar also works.
	 */
	error_op = bwfm_dcmd_set(sc, BWFM_C_SET_WSEC_PMK, &wp, sizeof(wp));
	error_iovar = 0;
	if (error_op != 0)
		error_iovar = bwfm_iovar_set(sc, "wsec_pmk", &wp, sizeof(wp));
	explicit_bzero(&wp, sizeof(wp));
	if (error_op == 0 || error_iovar == 0)
		return (0);
	device_printf(sc->sc_dev,
	    "install_pmk: opcode 268 rc=%d, iovar wsec_pmk rc=%d "
	    "(payload %u bytes)\n",
	    error_op, error_iovar, (unsigned)sizeof(wp));
	return (error_op);
}

/*
 * Program WPA2-PSK security and dispatch SET_SSID with the given
 * BSSID + SSID, from net80211's newstate hook (passing vap->iv_bss
 * bits).
 *
 * Our own order: DOWN -> infra / auth / wsec / wpa_auth / sup_wpa /
 * wsec_pmk -> UP -> join.  (OpenBSD bwfm sets wpaie / wpa_auth / wsec /
 * auth / mfp with no DOWN/UP and leaves the 4-way to the host.)  The 2011
 * firmware rejects wsec_pmk with -23 (BCME_UNSUPPORTED) unless the data
 * plane is DOWN.  A wsec_pmk failure is non-fatal here so the join can
 * still proceed if the chip's supplicant already holds the credentials
 * from an earlier join.
 */
static int
bwfm_join_wpa2_raw(struct bwfm_softc *sc, const uint8_t bssid[6],
    const char *ssid, size_t ssid_len)
{
	uint32_t v;
	int error;

	if (bwfm_join_busy_acquire(sc, "wpa2_raw"))
		return (EAGAIN);
	if (ssid_len > BWFM_MAX_SSID_LEN)
		ssid_len = BWFM_MAX_SSID_LEN;

	v = htole32(0);
	(void)bwfm_dcmd_set(sc, BWFM_C_DOWN, &v, sizeof(v));

	v = htole32(1);
	error = bwfm_dcmd_set(sc, BWFM_C_SET_INFRA, &v, sizeof(v));
	if (error != 0)
		goto fail;

	v = htole32(BWFM_AUTH_OPEN);
	error = bwfm_dcmd_set(sc, BWFM_C_SET_AUTH, &v, sizeof(v));
	if (error != 0)
		goto fail;

	v = htole32(BWFM_WSEC_AES);
	error = bwfm_iovar_set(sc, "wsec", &v, sizeof(v));
	if (error != 0)
		goto fail;

	v = htole32(BWFM_WPA_AUTH_WPA2_PSK);
	error = bwfm_iovar_set(sc, "wpa_auth", &v, sizeof(v));
	if (error != 0)
		goto fail;

	/*
	 * Enable the in-firmware supplicant, after wsec/wpa_auth are set.
	 * Required by BCM43455 fw 7.45.x: without sup_wpa=1 the chip
	 * rejects the wsec_pmk install with BCME_BADARG (-2) and the 4-way
	 * handshake never runs.  Linux brcmfmac sets this before
	 * brcmf_set_pmk for FWSUP_PSK, at connect time rather than at
	 * bringup.  Do NOT gate this on bwfm_probe_wpa_sup(): the bringup
	 * probe can reject sup_wpa before the security mode is configured.
	 * A failure is logged so it surfaces, but the join carries on.
	 */
	{
		v = htole32(1);
		error = bwfm_iovar_set(sc, "sup_wpa", &v, sizeof(v));
		if (error != 0) {
			device_printf(sc->sc_dev,
			    "sup_wpa=1 rejected at join (rc=%d): "
			    "wsec_pmk install may fail with BCME_BADARG\n",
			    error);
		} else {
			sc->sc_sup_wpa_ok = true;
			sc->sc_sup_wpa_current = 1;
		}
	}

	error = bwfm_install_pmk(sc);
	if (error != 0) {
		device_printf(sc->sc_dev,
		    "wsec_pmk failed (%d): continuing; firmware may "
		    "fall back to open mode or fail at 4-way handshake\n",
		    error);
	}

	v = htole32(1);
	(void)bwfm_dcmd_set(sc, BWFM_C_UP, &v, sizeof(v));

	/* join_pref: matches Linux brcmf_c_set_joinpref_default. */
	{
		struct bwfm_join_pref_params jp[2];
		int rc;

		memset(jp, 0, sizeof(jp));
		jp[0].type = BWFM_JOIN_PREF_RSSI_DELTA;
		jp[0].len = 2;
		jp[0].rssi_gain = BWFM_JOIN_PREF_RSSI_BOOST;
		jp[0].band = BWFM_WLC_BAND_5G;
		jp[1].type = BWFM_JOIN_PREF_RSSI;
		jp[1].len = 2;
		jp[1].rssi_gain = 0;
		jp[1].band = 0;
		rc = bwfm_iovar_set(sc, "join_pref", jp, sizeof(jp));
		device_printf(sc->sc_dev, "join WPA2: join_pref rc=%d\n", rc);
	}

	/*
	 * Dispatch via the "join" iovar (bsscfg:join) with the 70-byte
	 * ext_join_params, exactly as Linux brcmfmac does during connect
	 * (docs/LINUX_MFP_IOVAR_TRACE.md).  The SET_SSID dcmd leaves the
	 * fw-supplicant 4-way incomplete on this fw (LINK reason=2).
	 */
	{
		struct bwfm_ext_join_params ejp;
		size_t join_params_size;
		uint16_t chanspec;

		chanspec = bwfm_lookup_bssid_chanspec(sc, bssid);
		if (chanspec == 0) {
			/*
			 * The chanspec cache holds only the last-scanned
			 * bssid; on a miss, fall back to the net80211 bss
			 * node channel (populated by ieee80211_sta_join),
			 * else bsscfg:join auto-scans and can miss the AP
			 * (SET_SSID NO_NETWORKS).
			 */
			struct ieee80211vap *jv =
			    TAILQ_FIRST(&sc->sc_ic.ic_vaps);
			if (jv != NULL && jv->iv_bss != NULL &&
			    jv->iv_bss->ni_chan != NULL &&
			    jv->iv_bss->ni_chan != IEEE80211_CHAN_ANYC &&
			    jv->iv_bss->ni_chan->ic_ieee != 0)
				chanspec = bwfm_chan_to_chanspec(sc,
				    jv->iv_bss->ni_chan->ic_ieee);
		}

		memset(&ejp, 0, sizeof(ejp));
		ejp.ssid.len = htole32(ssid_len);
		memcpy(ejp.ssid.ssid, ssid, ssid_len);
		ejp.scan.scan_type = 0;
		ejp.scan.home_time = htole32((uint32_t)-1);
		memcpy(ejp.assoc.bssid, bssid, 6);
		if (chanspec != 0) {
			ejp.assoc.chanspec_num = htole32(1);
			ejp.assoc.chanspec_list[0] = htole16(chanspec);
			ejp.scan.active_time  = htole32(320);
			ejp.scan.passive_time = htole32(400);
			ejp.scan.nprobes      = htole32(16);
			join_params_size = sizeof(ejp);
		} else {
			ejp.scan.nprobes      = htole32((uint32_t)-1);
			ejp.scan.active_time  = htole32((uint32_t)-1);
			ejp.scan.passive_time = htole32((uint32_t)-1);
			join_params_size =
			    offsetof(struct bwfm_ext_join_params, assoc) +
			    offsetof(struct bwfm_ext_assoc_params,
			    chanspec_list);
		}

		device_printf(sc->sc_dev, "join WPA2: ssid=\"%.*s\" "
		    "bssid=%02x:%02x:%02x:%02x:%02x:%02x chanspec=0x%04x "
		    "size=%zu (bsscfg:join)\n",
		    (int)ssid_len, ssid,
		    bssid[0], bssid[1], bssid[2], bssid[3], bssid[4], bssid[5],
		    chanspec, join_params_size);

		error = bwfm_iovar_set(sc, "join", &ejp, join_params_size);
		if (error != 0)
			goto fail;
	}
	/* sc_join_busy stays set until LINK or DISASSOC event clears it. */
	return (0);
fail:
	BWFM_BUSY_CLEAR(&sc->sc_join_busy);
	return (error);
}

/*
 * Remember what we asked the firmware to join, so the link-up path can
 * put net80211 on the same BSS if it is still in SCAN when the firmware
 * reports the link (bwfm_link_task).  Every join path must call it: a
 * join that skips it leaves the previous network here, and the link
 * task then anchors net80211 to that BSS instead, which wpa_supplicant
 * sees as the wrong BSSID and disconnects from.
 */
static void
bwfm_note_join(struct bwfm_softc *sc, const struct ieee80211_node *ni)
{
	memcpy(sc->sc_join_bssid, ni->ni_bssid, sizeof(sc->sc_join_bssid));
	sc->sc_join_ssid_len = (uint8_t)MIN(ni->ni_esslen, BWFM_MAX_SSID_LEN);
	memcpy(sc->sc_join_ssid, ni->ni_essid, sc->sc_join_ssid_len);
	sc->sc_join_ssid[sc->sc_join_ssid_len] = '\0';
}

/* join a WPA2 network using the stored passphrase */
static int
bwfm_join_wpa2(struct bwfm_softc *sc, struct ieee80211_node *ni)
{
	bwfm_note_join(sc, ni);
	return (bwfm_join_wpa2_raw(sc, ni->ni_bssid,
	    (const char *)ni->ni_essid, ni->ni_esslen));
}

/*
 * Drive an open-system join via BCDC.  Build the join params from the
 * VAP's bss_node (SSID + BSSID picked by net80211's scan picker) and
 * issue SET_SSID; firmware does auth + assoc and emits a LINK event
 * on success.
 */
static int
bwfm_join_open(struct bwfm_softc *sc, struct ieee80211_node *ni)
{
	struct bwfm_join_params join;
	size_t jlen;
	uint16_t chanspec;
	uint8_t slen;
	uint32_t v;
	int error;

	/* the radio is down; this join could never finish */
	if (!BWFM_WLC_UP(sc))
		return (ENETDOWN);
	if (bwfm_join_busy_acquire(sc, "open"))
		return (EAGAIN);

	slen = ni->ni_esslen;
	if (slen > BWFM_MAX_SSID_LEN)
		slen = BWFM_MAX_SSID_LEN;

	/*
	 * Reset chip security/infra state to known-open before
	 * SET_SSID.  Without this, leftover wsec=AES + wpa_auth=
	 * WPA2_PSK from an earlier bwfm_join_wpa2_raw keeps the
	 * chip in WPA2 mode: it'll silently drop probe responses
	 * that don't include matching RSN IEs and never reach AUTH.
	 *
	 * Do NOT wrap in DOWN/UP: Linux brcmfmac doesn't, and the
	 * BCM43455 fw 7.45.98 join state machine never fires AUTH
	 * after a DOWN/UP cycle (the iovars take effect, but
	 * SET_SSID returns 0 and nothing goes out on the air).
	 * Just program the iovars on the already-UP chip.
	 */
	v = htole32(1);
	(void)bwfm_dcmd_set(sc, BWFM_C_SET_INFRA, &v, sizeof(v));
	v = htole32(BWFM_AUTH_OPEN);
	(void)bwfm_dcmd_set(sc, BWFM_C_SET_AUTH, &v, sizeof(v));
	v = htole32(0);
	(void)bwfm_iovar_set(sc, "wsec", &v, sizeof(v));
	v = htole32(0);
	(void)bwfm_iovar_set(sc, "wpa_auth", &v, sizeof(v));

	bwfm_note_join(sc, ni);
	memset(&join, 0, sizeof(join));
	join.ssid.len = htole32(slen);
	memcpy(join.ssid.ssid, ni->ni_essid, slen);
	memcpy(join.assoc.bssid, ni->ni_bssid, 6);

	/*
	 * Push the fw-cached chanspec into the SET_SSID payload when we
	 * have one.  chanspec_num=0 ("any channel") forces the chip to
	 * re-scan for the target SSID, and on BCM43455 fw 7.45.x that
	 * silent-scan path doesn't always converge to AUTH (SET_SSID
	 * returns rc=0 but no AUTH event ever fires).  Passing the
	 * exact chanspec the fw itself reported in the last ESCAN_RESULT
	 * lets the chip skip the rediscovery and park directly.
	 */
	chanspec = bwfm_lookup_bssid_chanspec(sc, ni->ni_bssid);
	if (chanspec != 0) {
		join.assoc.chanspec_num = htole32(1);
		join.assoc.chanspec_list[0] = htole16(chanspec);
		jlen = BWFM_JOIN_PARAMS_FIXED_SIZE + sizeof(uint16_t);
	} else {
		join.assoc.chanspec_num = 0;
		jlen = BWFM_JOIN_PARAMS_FIXED_SIZE;
	}

	device_printf(sc->sc_dev,
	    "join OPEN: ssid=\"%.*s\" bssid=%02x:%02x:%02x:%02x:%02x:%02x "
	    "chanspec=0x%04x jlen=%zu\n",
	    (int)slen, ni->ni_essid,
	    ni->ni_bssid[0], ni->ni_bssid[1], ni->ni_bssid[2],
	    ni->ni_bssid[3], ni->ni_bssid[4], ni->ni_bssid[5],
	    chanspec, jlen);

	error = bwfm_dcmd_set(sc, BWFM_C_SET_SSID, &join, jlen);
	device_printf(sc->sc_dev, "join OPEN: SET_SSID rc=%d\n", error);
	if (error != 0)
		BWFM_BUSY_CLEAR(&sc->sc_join_busy);
	return (error);
}

/*
 * Trace-only newstate hook.  AUTH/ASSOC join dispatch is owned by
 * the FullMAC framework (fmac_newstate -> bwfm_fmop_assoc, which
 * defers to bwfm_assoc_task on taskqueue_thread); this wrapper
 * keeps the per-transition log line and chains to net80211's
 * default sta_newstate so SCAN / INIT / RUN walks behave.
 */
static int
bwfm_newstate(struct ieee80211vap *vap, enum ieee80211_state nstate, int arg)
{
	struct bwfm_vap *bv = BWFM_VAP(vap);
	struct bwfm_softc *sc = vap->iv_ic->ic_softc;

	BWFM_DPRINTF(sc, BWFM_DEBUG_STATE, "newstate %d -> %d arg=%d\n",
	    vap->iv_state, nstate, arg);
	/*
	 * Give the bss node its association ID before net80211 runs RUN,
	 * not after (bwfm_link_ran does it too, late).  sta_newstate's RUN
	 * notifies wpa_supplicant, which answers an already-queued message
	 * 1 within a millisecond.  When the firmware's EAPOL arrives ahead
	 * of the link-up and ni_associd is still 0, ieee80211_start_pkt
	 * drops message 2 as "sta not associated", the send fails and
	 * wpa_supplicant deauthenticates with reason 1.  The FullMAC
	 * firmware owns the real AID.
	 */
	if (nstate == IEEE80211_S_RUN && vap->iv_opmode == IEEE80211_M_STA &&
	    vap->iv_bss != NULL && vap->iv_bss->ni_associd == 0) {
		vap->iv_bss->ni_associd = 1;
		vap->iv_bss->ni_flags |= IEEE80211_NODE_ASSOCID;
	}
	return (bv->bv_newstate(vap, nstate, arg));
}

/*
 * Deferred scan-completion notifier.  Runs on taskqueue_thread so we
 * call ieee80211_scan_done() with the correct lock context; USB
 * callback context is not safe.
 */
static void
bwfm_scan_done_task(void *arg, int pending)
{
	struct bwfm_softc *sc = arg;


	if (!BWFM_IC_UP(sc))
		return;
	/* The firmware's escan has delivered every result. */
	ieee80211_fmac_scan_done(&sc->sc_ic);
}

/*
 * Deferred link state transition.  Firmware emits LINK up when it's
 * fully associated and the 4-way handshake completed; net80211 at
 * that point is sitting in AUTH (from ieee80211_sta_join walking the
 * vap there).  We fast-forward
 * AUTH -> ASSOC -> RUN here because the firmware did the actual
 * mgmt-frame work that net80211's SoftMAC state machine would
 * otherwise expect us to do.
 *
 * This is the iwm-style hook-override pattern: each transition
 * shortcuts to the next because the chip is already past it.
 */
static int	bwfm_sta_join_from_cache(struct bwfm_softc *sc);

static int	bwfm_scb_authorize(struct bwfm_softc *, const uint8_t[6]);
static bool	bwfm_vap_bssid(struct ieee80211vap *,
		    uint8_t[IEEE80211_ADDR_LEN]);

/* frames we must send before silence counts as a dead link */
#define	BWFM_LH_MIN_TX	5
#define	BWFM_LH_TICK	2	/* seconds between checks */
/* seconds after an rx buffer shortage that silence is checked closely */
#define	BWFM_STARVE_WINDOW	30
/* silence, in seconds, that earns a PM toggle inside that window */
#define	BWFM_STARVE_SILENT	3

/*
 * net80211 has just been walked to RUN on the firmware's link-up: give
 * the bss node an association ID and, when the firmware ran the 4-way
 * itself, open the 802.1x port.
 */
static void
bwfm_link_ran(struct bwfm_softc *sc, struct ieee80211vap *vap)
{
	struct ieee80211_node *ni;

	/*
	 * net80211 was fast-forwarded to RUN without parsing a real
	 * association response, so the bss node's association ID stays
	 * 0.  ieee80211_start_pkt() discards every data frame from a
	 * node with ni_associd == 0 ("sta not associated"), which
	 * silently drops all DHCP/IP traffic before it reaches the
	 * driver.  The FullMAC firmware owns the real association; give
	 * net80211 a valid-looking (nonzero) AID so the data path opens.
	 */
	/* The com lock keeps iv_bss in place; the reference outlasts it. */
	IEEE80211_LOCK(vap->iv_ic);
	ni = vap->iv_bss;
	if (ni != NULL) {
		if (ni->ni_associd == 0) {
			ni->ni_associd = 1;
			ni->ni_flags |= IEEE80211_NODE_ASSOCID;
		}
		(void)ieee80211_ref_node(ni);
	}
	IEEE80211_UNLOCK(vap->iv_ic);
	/*
	 * FullMAC port authorization.  When the firmware ran the
	 * 4-way itself (fw supplicant, sup_wpa=1) there is no host
	 * supplicant to open net80211's 802.1x controlled port, so
	 * net80211 leaves it closed and only EAPOL crosses the link:
	 * DHCP/IP get dropped and the vap is torn down.  The fw
	 * link-up means the 4-way completed and keys are plumbed in
	 * the chip, so open the port here to let data flow.
	 */
	if (sc->sc_sup_wpa_current != 0 && ni != NULL) {
		ieee80211_node_authorize(ni);
		/*
		 * Also authorize the chip data-plane SCB, or the
		 * fw drops every data frame despite the completed
		 * 4-way.  The host-EAPOL path does this from
		 * bwfm_fmop_set_key; the fw-supplicant path never
		 * calls set_key, so do it here on link-up.
		 */
		(void)bwfm_scb_authorize(sc, ni->ni_bssid);
		device_printf(sc->sc_dev, "link task: authorized 802.1x port "
		    "+ SCB data plane (fw supplicant)\n");
	}
	if (ni != NULL)
		ieee80211_free_node(ni);
	/* a fresh link starts with a clean slate */
	sc->sc_lh_rx_seen = atomic_load_int(&sc->sc_lh_rx);
	sc->sc_lh_tx_base = atomic_load_int(&sc->sc_lh_tx);
	sc->sc_lh_rx_ts = time_uptime;
	sc->sc_lh_nudged = false;
	if (sc->sc_lh_secs > 0)
		taskqueue_enqueue_timeout(taskqueue_thread, &sc->sc_lh_task,
		    BWFM_LH_TICK * hz);
}

/* Flip PM away from its current mode and back, so the AP hears our state. */
static void
bwfm_linkcheck_nudge(struct bwfm_softc *sc, const char *why)
{
	uint32_t pm, v;
	size_t len = sizeof(pm);

	pm = 0;
	if (bwfm_dcmd_get(sc, BWFM_C_GET_PM, &pm, &len) != 0)
		pm = htole32(BWFM_PM_OFF);
	v = htole32(le32toh(pm) == BWFM_PM_OFF ? 1 : BWFM_PM_OFF);
	(void)bwfm_dcmd_set(sc, BWFM_C_SET_PM, &v, sizeof(v));
	pause("bwfmpm", hz / 5);
	(void)bwfm_dcmd_set(sc, BWFM_C_SET_PM, &pm, sizeof(pm));
	device_printf(sc->sc_dev,
	    "link check: %s; toggled PM from %u to wake the AP\n",
	    why, le32toh(pm));
}

/* Fw dozes when short of host rx buffers and may not wake when they return. */
void
bwfm_rx_starved(struct bwfm_softc *sc)
{

	atomic_store_long(&sc->sc_starve_ts, time_uptime);
}

/* Nudge, then leave, a STA link that sends unicast but hears none. */
static void
bwfm_linkcheck_task(void *arg, int pending __unused)
{
	struct bwfm_softc *sc = arg;
	struct ieee80211vap *vap;
	u_int rx, tx;
	time_t quiet;
	bool fast;

	if (BWFM_DYING(sc) || !BWFM_IC_UP(sc) || !BWFM_LINK_UP(sc) ||
	    sc->sc_lh_secs <= 0)
		return;
	vap = TAILQ_FIRST(&sc->sc_ic.ic_vaps);
	if (vap == NULL || vap->iv_opmode != IEEE80211_M_STA ||
	    vap->iv_state != IEEE80211_S_RUN)
		return;
	rx = atomic_load_int(&sc->sc_lh_rx);
	tx = atomic_load_int(&sc->sc_lh_tx);
	/* Right after an rx buffer shortage, nudge after a short silence. */
	fast = !sc->sc_lh_nudged &&
	    time_uptime - atomic_load_long(&sc->sc_starve_ts) <=
	    BWFM_STARVE_WINDOW &&
	    sc->sc_lh_secs > BWFM_STARVE_SILENT;
	quiet = fast ? BWFM_STARVE_SILENT : sc->sc_lh_secs;
	if (rx != sc->sc_lh_rx_seen) {
		sc->sc_lh_rx_seen = rx;
		sc->sc_lh_tx_base = tx;
		sc->sc_lh_rx_ts = time_uptime;
		sc->sc_lh_nudged = false;
	} else if (tx - sc->sc_lh_tx_base >= BWFM_LH_MIN_TX &&
	    time_uptime - sc->sc_lh_rx_ts >= quiet &&
	    !sc->sc_lh_nudged) {
		/* The AP may think we doze; a PM change sends it fresh nulls. */
		sc->sc_lh_nudged = true;
		bwfm_linkcheck_nudge(sc, fast ?
		    "no unicast heard just after an rx buffer shortage" :
		    "no unicast heard for link_check_secs");
		sc->sc_lh_rx_ts = time_uptime;
	} else if (tx - sc->sc_lh_tx_base >= BWFM_LH_MIN_TX &&
	    time_uptime - sc->sc_lh_rx_ts >= sc->sc_lh_secs) {
		device_printf(sc->sc_dev,
		    "link check: %u unicast sent, none heard in "
		    "%jd s; leaving the network\n", tx - sc->sc_lh_tx_base,
		    (intmax_t)(time_uptime - sc->sc_lh_rx_ts));
		atomic_store_int(&sc->sc_disassoc_reason,
		    IEEE80211_REASON_ASSOC_EXPIRE);
		(void)taskqueue_enqueue(taskqueue_thread,
		    &sc->sc_disassoc_task);
		return;
	}
	taskqueue_enqueue_timeout(taskqueue_thread, &sc->sc_lh_task,
	    BWFM_LH_TICK * hz);
}

/* hand the framework the elements of the association request the firmware sent */
static void
bwfm_assoc_ies(struct bwfm_softc *sc)
{
	uint8_t *buf;
	size_t len, req_len = 0;
	bool rsnxe = false;

	buf = malloc(IEEE80211_FMAC_ASSOC_IE_MAX, M_TEMP, M_WAITOK | M_ZERO);
	len = IEEE80211_FMAC_ASSOC_IE_MAX;
	if (bwfm_iovar_get(sc, "assoc_info", buf, &len) == 0 && len >= 4)
		req_len = le32dec(buf);
	len = IEEE80211_FMAC_ASSOC_IE_MAX;
	if (req_len == 0 || req_len > IEEE80211_FMAC_ASSOC_IE_MAX ||
	    bwfm_iovar_get(sc, "assoc_req_ies", buf, &len) != 0 ||
	    len < req_len)
		req_len = 0;
	for (len = 0; len + 2 <= req_len &&
	    len + 2 + buf[len + 1] <= req_len; len += 2 + buf[len + 1])
		if (buf[len] == 0xf4)	/* RSNXE */
			rsnxe = true;
	BWFM_DPRINTF(sc, BWFM_DEBUG_STATE,
	    "assoc request: %zu bytes of elements, %s RSNXE\n",
	    req_len, rsnxe ? "with" : "no");
	ieee80211_fmac_assoc_ies(&sc->sc_ic, buf, req_len);
	free(buf, M_TEMP);
}

static void
bwfm_link_task(void *arg, int pending)
{
	static const uint8_t zerobssid[IEEE80211_ADDR_LEN];
	struct bwfm_softc *sc = arg;
	struct ieee80211vap *vap;
	uint8_t bssid[IEEE80211_ADDR_LEN];
	bool stale;


	if (!BWFM_IC_UP(sc)) {
		device_printf(sc->sc_dev,
		    "link task: ic not attached; firmware link %s ignored\n",
		    BWFM_LINK_UP(sc) ? "up" : "down");
		return;
	}
	vap = TAILQ_FIRST(&sc->sc_ic.ic_vaps);
	if (vap == NULL) {
		device_printf(sc->sc_dev, "link task: no vap\n");
		return;
	}

	if (!BWFM_LINK_UP(sc)) {
		device_printf(sc->sc_dev, "link task: firmware link down\n");
		(void)ieee80211_fmac_link_down(&sc->sc_ic, 0);
		return;
	}

	/*
	 * Ask the FullMAC framework to fast-forward to RUN.  It only
	 * does the walk when the vap is already in AUTH/ASSOC with a
	 * populated iv_bss + ni_chan, exactly the safe case for
	 * ieee80211_sync_curchan.  ENOENT means "not in a fast-
	 * forwardable state": fall back to the driver-specific
	 * scan-cache lookup / kick-a-scan recovery below.  Without
	 * this fallback, raw join dispatch leaves the vap stuck in
	 * INIT and the EAPOL frames the chip is forwarding hit a vap
	 * with no listener.
	 */
	/* net80211 still holds an older BSS than the one the firmware joined */
	stale = vap->iv_opmode == IEEE80211_M_STA &&
	    sc->sc_join_ssid_len != 0 && bwfm_vap_bssid(vap, bssid) &&
	    !IEEE80211_ADDR_EQ(sc->sc_join_bssid, zerobssid) &&
	    !IEEE80211_ADDR_EQ(bssid, zerobssid) &&
	    !IEEE80211_ADDR_EQ(bssid, sc->sc_join_bssid);
	bwfm_assoc_ies(sc);
	if (stale)
		device_printf(sc->sc_dev,
		    "link task: vap is on %6D but the firmware "
		    "joined %6D; joining it from the cache\n",
		    bssid, ":", sc->sc_join_bssid, ":");
	else if (ieee80211_fmac_link_up(&sc->sc_ic, NULL) == 0) {
		device_printf(sc->sc_dev,
		    "link task: framework walked vap to RUN\n");
		bwfm_link_ran(sc, vap);
		return;
	}

	/*
	 * The firmware is joined but net80211 is still in INIT or SCAN (a
	 * join that wpa_supplicant's MLME request could not anchor, or a
	 * scan still running): put net80211 on the BSS from the scan
	 * cache, then finish the walk to RUN here.  The firmware sends one
	 * LINK up per join, so waiting for the next LINK event would wait
	 * forever and wpa_supplicant would time out.
	 */
	if ((stale || vap->iv_state == IEEE80211_S_INIT ||
	    vap->iv_state == IEEE80211_S_SCAN) &&
	    sc->sc_join_ssid_len != 0) {
		int i, rc;

		/*
		 * Stop net80211's scan before joining from its cache.  Calling
		 * sta_join while the scan task is still adding and ageing
		 * entries corrupts the scan list, and the next flush on INIT
		 * panics in sta_flush.
		 */
		if (sc->sc_ic.ic_flags & IEEE80211_F_SCAN) {
			ieee80211_cancel_scan(vap);
			for (i = 0; i < 20 &&
			    (sc->sc_ic.ic_flags & IEEE80211_F_SCAN); i++)
				pause("bwfmscx", hz / 20);
			if (sc->sc_ic.ic_flags & IEEE80211_F_SCAN) {
				device_printf(sc->sc_dev,
				    "link task: scan would not stop; "
				    "not joining from the cache\n");
				return;
			}
		}
		rc = bwfm_sta_join_from_cache(sc);

		device_printf(sc->sc_dev, "link task: vap state=%d, "
		    "sta_join_from_cache rc=%d\n", vap->iv_state, rc);
		/* The vap went down while this task slept. */
		if (rc == ENETDOWN)
			return;
		if (rc != 0) {
			/* Nothing to join to in cache yet.  Kick a scan so
			 * the next LINK up has a populated cache to anchor
			 * the vap walk on. */
			if (vap->iv_state == IEEE80211_S_INIT || stale)
				(void)ieee80211_new_state(vap,
				    IEEE80211_S_SCAN, -1);
			return;
		}
		/* sta_join's walk to AUTH runs on net80211's taskqueue. */
		for (i = 0; i < 20 && !BWFM_DYING(sc) && BWFM_LINK_UP(sc); i++) {
			pause("bwfmlnk", hz / 10);
			/* the link or the radio went away while we slept */
			if (!BWFM_LINK_UP(sc) || !BWFM_WLC_UP(sc)) {
				device_printf(sc->sc_dev,
				    "link task: link lost during "
				    "sta_join; not walking to RUN\n");
				return;
			}
			if (ieee80211_fmac_link_up(&sc->sc_ic, NULL) == 0) {
				device_printf(sc->sc_dev,
				    "link task: walked vap to RUN "
				    "after sta_join (%d ms)\n", (i + 1) * 100);
				bwfm_link_ran(sc, vap);
				return;
			}
		}
		device_printf(sc->sc_dev,
		    "link task: vap never reached AUTH/ASSOC "
		    "after sta_join (state=%d)\n", vap->iv_state);
		return;
	}
	/* The firmware reports one join by both LINK and SET_SSID. */
	if (vap->iv_state == IEEE80211_S_RUN) {
		BWFM_DPRINTF(sc, BWFM_DEBUG_STATE,
		    "link task: already in RUN\n");
		return;
	}
	device_printf(sc->sc_dev,
	    "link task: vap state=%d; framework declined "
	    "and no cache fallback applies\n", vap->iv_state);
}

/*
 * Install a derived PTK / GTK / WEP key on the chip via
 * the "wsec_key" iovar.  Called from iv_key_set after userspace
 * wpa_supplicant completes the 4-way handshake and hands us the PTK
 * (key_index=0 with peer EA + PRIMARY_KEY flag) and GTK
 * (key_index=1..3 with broadcast EA).  algo=OFF + len=0 clears the
 * slot.
 */
static int
bwfm_set_key(struct bwfm_softc *sc, uint32_t key_index, uint32_t algo,
    uint32_t flags, const uint8_t *key, uint32_t key_len,
    const uint8_t ea[6])
{
	struct bwfm_wsec_key_le wk;
	int error;

	if (key_len > sizeof(wk.data))
		return (EINVAL);

	/*
	 * 164-byte "wsec_key" iovar: matches Linux brcmf_wsec_key_le
	 * exactly.  Used instead of the 37-byte BWFM_C_SET_KEY=45 dcmd:
	 * BCM43455 fw 7.45.x rejects the legacy dcmd with BCME_BADARG
	 * and only services the iovar form.
	 */
	memset(&wk, 0, sizeof(wk));
	wk.index = htole32(key_index);
	wk.len = htole32(key_len);
	if (key_len > 0 && key != NULL)
		memcpy(wk.data, key, key_len);
	wk.algo = htole32(algo);
	wk.flags = htole32(flags);
	memcpy(wk.ea, ea, 6);

	device_printf(sc->sc_dev,
	    "wsec_key: idx=%u len=%u algo=%u flags=0x%x peer=%02x:%02x"
	    ":%02x:%02x:%02x:%02x\n",
	    key_index, key_len, algo, flags,
	    ea[0], ea[1], ea[2], ea[3], ea[4], ea[5]);

	error = bwfm_iovar_set(sc, "wsec_key", &wk, sizeof(wk));
	explicit_bzero(&wk, sizeof(wk));
	device_printf(sc->sc_dev, "wsec_key: rc=%d\n", error);
	return (error);
}

/*
 * BRCMF_C_SET_SCB_AUTHORIZE (121) with the AP's MAC.  Linux sends it when
 * cfg80211's change_station marks the peer authorized (wpa_supplicant
 * does that after the 4-way); we send it after the pairwise key.  It
 * tells the chip's data-plane that frames to/from the AP are now authorized
 * (i.e. keys are in place and encryption can run).  Without this
 * the chip drops every data frame even after successful 4-way.
 */
static int
bwfm_scb_authorize(struct bwfm_softc *sc, const uint8_t ap_mac[6])
{
	uint8_t buf[6];
	int error;

	memcpy(buf, ap_mac, 6);
	error = bwfm_dcmd_set(sc, BWFM_C_SET_SCB_AUTHORIZE,
	    buf, sizeof(buf));
	device_printf(sc->sc_dev,
	    "scb_authorize: ap=%02x:%02x:%02x:%02x:%02x:%02x rc=%d\n",
	    buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], error);
	return (error);
}

/*
 * FullMAC key hooks.  userspace wpa_supplicant runs the 4-way
 * handshake (because sup_wpa=0 disables the firmware supplicant) and
 * then asks net80211 to install the derived PTK + GTK.  net80211 calls
 * these hooks; we forward the keys to the chip via the "wsec_key" iovar.
 *
 * net80211's IEEE80211_CIPHER_* maps to BWFM_CRYPTO_ALGO_* one-to-one
 * for AES-CCM and TKIP.  WEP is supported for completeness.
 */
static uint32_t
bwfm_cipher_to_algo(uint8_t cipher)
{

	switch (cipher) {
	case IEEE80211_CIPHER_AES_CCM:
		return (BWFM_CRYPTO_ALGO_AES_CCM);
	case IEEE80211_CIPHER_BIP_CMAC_128:
		/*
		 * The IGTK goes in as AES-CCM with key index 4 or 5; the
		 * firmware uses BIP for those indexes.  Linux brcmfmac's
		 * brcmf_cfg80211_add_key does the same.
		 */
		return (BWFM_CRYPTO_ALGO_AES_CCM);
	case IEEE80211_CIPHER_TKIP:
		return (BWFM_CRYPTO_ALGO_TKIP);
	case IEEE80211_CIPHER_WEP:
		return (BWFM_CRYPTO_ALGO_WEP1);
	default:
		return (BWFM_CRYPTO_ALGO_OFF);
	}
}

/*
 * net80211 vap clone hook.  Returns a freshly-minted ieee80211vap
 * wrapper; we chain the parent's iv_newstate through bv_newstate so
 * the bwfm hook can intercept transitions and push them to the
 * firmware before falling through to the net80211 default.
 */
/*
 * Give the firmware the vap's address.  A FullMAC chip builds and filters
 * frames on the chip from its cur_etheraddr, so a vap created with an
 * address of its own (wlan create ... wlanaddr, which lagg(4) failover
 * needs so the wired and wireless ports share one) does nothing until the
 * firmware has it.  Written on every create, which also puts the factory
 * address back after an override.
 */
static void
bwfm_set_fw_macaddr(struct bwfm_softc *sc,
    const uint8_t mac[IEEE80211_ADDR_LEN])
{
	uint8_t cur[IEEE80211_ADDR_LEN];
	size_t len = sizeof(cur);
	uint32_t v = 0;
	int error;

	if (bwfm_iovar_get(sc, "cur_etheraddr", cur, &len) == 0 &&
	    len >= sizeof(cur) && IEEE80211_ADDR_EQ(cur, mac))
		return;
	/*
	 * Change it with the WLC down.  Linux sets cur_etheraddr directly;
	 * the DOWN/UP around it is our own: changed with the radio up, this
	 * firmware kept join state from the old address, and joins from the
	 * new one timed out authenticating.
	 */
	(void)bwfm_dcmd_set(sc, BWFM_C_DOWN, &v, sizeof(v));
	error = bwfm_iovar_set(sc, "cur_etheraddr", mac, IEEE80211_ADDR_LEN);
	(void)bwfm_dcmd_set(sc, BWFM_C_UP, &v, sizeof(v));
	if (error != 0)
		device_printf(sc->sc_dev, "vap: setting cur_etheraddr %6D "
		    "failed (%d); the chip keeps its own address\n", mac, ":",
		    error);
	else if (!IEEE80211_ADDR_EQ(mac, sc->sc_macaddr))
		device_printf(sc->sc_dev, "vap: using address %6D in place of "
		    "the chip's %6D\n", mac, ":", sc->sc_macaddr, ":");
}

static struct ieee80211vap *
bwfm_vap_create(struct ieee80211com *ic, const char name[IFNAMSIZ],
    int unit, enum ieee80211_opmode opmode, int flags,
    const uint8_t bssid[IEEE80211_ADDR_LEN],
    const uint8_t mac[IEEE80211_ADDR_LEN])
{
	struct bwfm_softc *sc = ic->ic_softc;
	struct bwfm_vap *bv;
	struct ieee80211vap *vap;

	if (!TAILQ_EMPTY(&ic->ic_vaps))
		return (NULL);

	bv = malloc(sizeof(*bv), M_BWFM, M_WAITOK | M_ZERO);
	vap = &bv->bv_vap;
	if (ieee80211_vap_setup(ic, vap, name, unit, opmode,
	    flags | IEEE80211_CLONE_NOBEACONS, bssid) != 0) {
		free(bv, M_BWFM);
		return (NULL);
	}

	bv->bv_newstate = vap->iv_newstate;
	vap->iv_newstate = bwfm_newstate;

	bwfm_set_fw_macaddr(sc, mac);

	/*
	 * Wire the standard net80211 ifmedia callbacks.  With NULL
	 * media_status wpa_supplicant's BSD driver bails at
	 * SIOCGIFMEDIA with "Programming error" and never runs a
	 * scan, and the kernel logs `wlan0: ifmedia_ioctl: ifm_status
	 * is NULL; please fix miibus/driver order`.  wlan.ko exports
	 * both functions, and userland tools rely on them being wired.
	 */
	ieee80211_vap_attach(vap, ieee80211_media_change,
	    ieee80211_media_status, mac);
	ic->ic_opmode = opmode;
	return (vap);
}

/*
 * Leave the current network now, telling the AP: WLC_DISASSOC with reason
 * 3 (deauthenticated because the station is leaving) to the BSS we are
 * joined to.  Without it, taking wlan0 down or destroying it leaves the
 * firmware, and so the AP, still associated, and the next join to that AP
 * starts from stale state on both sides.  Synchronous: callers can sleep
 * and need it done before they go on.
 */
static void
bwfm_leave_bss(struct bwfm_softc *sc, const uint8_t bssid[6])
{
	struct bwfm_scb_val_le sv;
	int error;

	if (!BWFM_LINK_UP(sc))
		return;
	memset(&sv, 0, sizeof(sv));
	sv.val = htole32(IEEE80211_REASON_AUTH_LEAVE);
	if (bssid != NULL)
		memcpy(sv.ea, bssid, sizeof(sv.ea));
	atomic_add_int(&sc->sc_leave_seq, 1);
	error = bwfm_dcmd_set(sc, BWFM_C_DISASSOC, &sv, sizeof(sv));
	device_printf(sc->sc_dev, "leave: WLC_DISASSOC rc=%d\n", error);
	BWFM_BUSY_CLEAR(&sc->sc_join_busy);
}

/* leave the BSS at detach, while commands still reach the chip */
void
bwfm_detach_leave(struct bwfm_softc *sc)
{
	if (!BWFM_IC_UP(sc) || BWFM_DYING(sc) || sc->sc_bus_ops == NULL)
		return;
	bwfm_leave_bss(sc, sc->sc_join_bssid);
	atomic_store_bool(&sc->sc_link_up, false);
}

/* copy the vap's BSSID under the com lock; false when it has no BSS */
static bool
bwfm_vap_bssid(struct ieee80211vap *vap, uint8_t bssid[IEEE80211_ADDR_LEN])
{
	bool have = false;

	if (vap == NULL)
		return (false);
	IEEE80211_LOCK(vap->iv_ic);
	if (vap->iv_bss != NULL) {
		IEEE80211_ADDR_COPY(bssid, vap->iv_bss->ni_bssid);
		have = true;
	}
	IEEE80211_UNLOCK(vap->iv_ic);
	return (have);
}

static void
bwfm_leave(struct bwfm_softc *sc, struct ieee80211vap *vap)
{
	uint8_t bssid[IEEE80211_ADDR_LEN];

	bwfm_leave_bss(sc, bwfm_vap_bssid(vap, bssid) ? bssid : NULL);
}

/* tear down a virtual wifi interface */
static void
bwfm_vap_delete(struct ieee80211vap *vap)
{
	struct bwfm_vap *bv = BWFM_VAP(vap);
	struct ieee80211com *ic = vap->iv_ic;
	struct bwfm_softc *sc = ic->ic_softc;

	bwfm_leave(sc, vap);
	/*
	 * Forget this vap and let queued core tasks finish with it.
	 * Drain again after vap_detach, since INIT can queue a disassoc.
	 */
	IEEE80211_LOCK(ic);
	if (sc->sc_assoc_vap == vap)
		sc->sc_assoc_vap = NULL;
	IEEE80211_UNLOCK(ic);
	/* Keep receive closed until the vap is gone. */
	bwfm_rx_close(sc);
	bwfm_drain_tasks(sc);
	ieee80211_vap_detach(vap);
	bwfm_drain_tasks(sc);
	bwfm_rx_reopen(sc);
	free(bv, M_BWFM);
}

/*
 * The interface went up or down; net80211 calls this from its taskqueue,
 * so it may sleep.  When the last running vap goes down, leave the
 * network (so "ifconfig wlan0 down" deauthenticates from the AP instead
 * of leaving the firmware joined) and take the radio down with WLC_DOWN.
 * The first one up brings the radio back with WLC_UP.  The firmware
 * stays loaded throughout, so coming back is quick.  Linux brcmfmac
 * likewise disconnects in ndo_stop, but it does not send WLC_DOWN; it
 * sends WLC_UP once, when the dongle is configured on open.
 */
static void
bwfm_parent(struct ieee80211com *ic)
{
	struct bwfm_softc *sc = ic->ic_softc;
	uint32_t v = htole32(1);
	int error;

	if (BWFM_DYING(sc))
		return;
	if (ic->ic_nrunning == 0) {
		/* A join queued before the last vap went down must not run. */
		IEEE80211_LOCK(ic);
		sc->sc_assoc_vap = NULL;
		IEEE80211_UNLOCK(ic);
		bwfm_drain_assoc_task(sc);
		bwfm_leave(sc, TAILQ_FIRST(&ic->ic_vaps));
		atomic_store_bool(&sc->sc_ap_up, false);	/* the BSS goes with the radio */
		if (!BWFM_WLC_UP(sc))
			return;
		error = bwfm_dcmd_set(sc, BWFM_C_DOWN, &v, sizeof(v));
		device_printf(sc->sc_dev,
		    "parent: last vap down; WLC_DOWN rc=%d\n",
		    error);
		if (error == 0) {
			atomic_store_bool(&sc->sc_wlc_up, false);
			/* a join cut off by the radio going down never ends */
			BWFM_BUSY_CLEAR(&sc->sc_join_busy);
		}
	} else {
		if (!BWFM_WLC_UP(sc)) {
			error = bwfm_dcmd_set(sc, BWFM_C_UP, &v, sizeof(v));
			device_printf(sc->sc_dev,
			    "parent: vap up; WLC_UP rc=%d\n",
			    error);
			if (error == 0)
				atomic_store_bool(&sc->sc_wlc_up, true);
		}
		/*
		 * net80211 marks the first vap running and leaves the rest
		 * of its start to us: it expects ic_parent to call
		 * ieee80211_start_all once the device is up.  Without it a
		 * vap brought up by a single SIOCSIFFLAGS, as hostapd does,
		 * stays in INIT and its BSS never starts.
		 */
		ieee80211_start_all(ic);
	}
}

/* hand a data frame to the transport to send */
/*
 * net80211 hands ic_transmit 802.11-encapsulated frames (802.11 header +
 * RFC1042 LLC/SNAP); FullMAC firmware takes plain 802.3 and does its own
 * encapsulation.  Convert back; every transport uses this one.  The
 * firmware cannot parse 802.11 frames sent as if they were Ethernet, and
 * wpa_supplicant's 4-way replies would never reach the AP.
 *
 * 0 with *mp rewritten to 802.3; EAGAIN for a management/control frame
 * (the firmware runs MLME: drop it); or an errno if the mbuf could not be
 * made contiguous (*mp is then NULL).
 */
int
bwfm_deencap_80211(struct mbuf **mp)
{
	struct mbuf *m = *mp;
	struct ieee80211_frame *wh;
	uint8_t dst[6], src[6];
	uint8_t *eh;
	const uint8_t *snap;
	uint16_t etype;
	int hdrlen;

	if (m->m_len < (int)sizeof(struct ieee80211_frame) &&
	    (m = m_pullup(m, sizeof(struct ieee80211_frame))) == NULL) {
		*mp = NULL;
		return (ENOMEM);
	}
	wh = mtod(m, struct ieee80211_frame *);
	if ((wh->i_fc[0] & IEEE80211_FC0_TYPE_MASK) !=
	    IEEE80211_FC0_TYPE_DATA) {
		/* Management/control frame: the firmware runs its own MLME. */
		*mp = m;
		return (EAGAIN);
	}
	hdrlen = ieee80211_hdrsize(wh);
	/* Need the 802.11 header + 8-byte LLC/SNAP contiguous. */
	if (m->m_len < hdrlen + 8 &&
	    (m = m_pullup(m, hdrlen + 8)) == NULL) {
		*mp = NULL;
		return (ENOMEM);
	}
	wh = mtod(m, struct ieee80211_frame *);
	switch (wh->i_fc[1] & IEEE80211_FC1_DIR_MASK) {
	case IEEE80211_FC1_DIR_TODS:		/* STA uplink (normal case) */
		IEEE80211_ADDR_COPY(dst, wh->i_addr3);
		IEEE80211_ADDR_COPY(src, wh->i_addr2);
		break;
	case IEEE80211_FC1_DIR_FROMDS:
		IEEE80211_ADDR_COPY(dst, wh->i_addr1);
		IEEE80211_ADDR_COPY(src, wh->i_addr3);
		break;
	default:				/* NODS */
		IEEE80211_ADDR_COPY(dst, wh->i_addr1);
		IEEE80211_ADDR_COPY(src, wh->i_addr2);
		break;
	}
	/* RFC1042 SNAP: aa aa 03 00 00 00 <ethertype:2>. */
	snap = mtod(m, const uint8_t *) + hdrlen;
	etype = ((uint16_t)snap[6] << 8) | snap[7];
	/* Collapse (802.11 header + SNAP) into a 14-byte ethernet header. */
	m_adj(m, (hdrlen + 8) - ETHER_HDR_LEN);
	eh = mtod(m, uint8_t *);
	IEEE80211_ADDR_COPY(eh, dst);
	IEEE80211_ADDR_COPY(eh + 6, src);
	eh[12] = etype >> 8;
	eh[13] = etype & 0xff;
	*mp = m;
	return (0);
}

static int
bwfm_transmit(struct ieee80211com *ic, struct mbuf *m)
{
	struct bwfm_softc *sc = ic->ic_softc;
	struct ieee80211_node *ni;
	struct ifnet *ifp;
	int error, len;
	bool mcast;

	/*
	 * Each frame carries a node reference in m_pkthdr.rcvif, which
	 * the driver must drop once it has the frame.  On an error
	 * net80211 would drop it itself and free the mbuf, but the
	 * transports always consume the mbuf: bwfm_deencap_80211 may have
	 * replaced its head, and the queues free it when they are full.
	 * Handing back an error would make net80211 use and free it a
	 * second time, which panicked an access point sending faster than
	 * SDIO could carry.  So count the error here and report success.
	 */
	ni = (struct ieee80211_node *)m->m_pkthdr.rcvif;
	m->m_pkthdr.rcvif = NULL;
	/* the transport consumes the mbuf, so note what we count first */
	len = m->m_pkthdr.len;
	mcast = (m->m_flags & (M_BCAST | M_MCAST)) != 0;
	error = sc->sc_bus_ops->bs_txdata(sc, m);
	if (ni != NULL) {
		ifp = ni->ni_vap->iv_ifp;
		if (error != 0)
			if_inc_counter(ifp, IFCOUNTER_OERRORS, 1);
		else {
			/* counted once the chip has it, as tx_complete would */
			if_inc_counter(ifp, IFCOUNTER_OPACKETS, 1);
			if_inc_counter(ifp, IFCOUNTER_OBYTES, len);
			if (mcast)
				if_inc_counter(ifp, IFCOUNTER_OMCASTS, 1);
			else
				atomic_add_int(&sc->sc_lh_tx, 1);
		}
		ieee80211_free_node(ni);
	}
	return (0);
}

/*
 * A raw 802.11 frame from net80211: probe requests from its software
 * scan, and the like.  A FullMAC chip builds and sends its own
 * management frames, and the transports' data path only carries 802.3,
 * so complete the frame as sent and drop it.  Passing it on would be
 * wrong twice over: the chip cannot use it, and on SDIO the send sleeps
 * in the MMC stack while net80211's scan task holds the com lock, which
 * panics ("sleeping thread holds bwfm0_com_lock").
 * ieee80211_tx_complete frees the mbuf and the node reference
 * ieee80211_raw_output took.
 */
static int
bwfm_raw_xmit(struct ieee80211_node *ni, struct mbuf *m,
    const struct ieee80211_bpf_params *params __unused)
{
	ieee80211_tx_complete(ni, m, 0);
	return (0);
}

/*
 * Build an escan request and send it with the "escan" iovar.  All
 * channels; an SSID, when given, is probed for by name next to the
 * wildcard, so every AP heard is still reported.  The firmware emits an
 * ESCAN_RESULT event per BSS discovered, then a terminating
 * ESCAN_RESULT with status=SUCCESS.
 */
static int
bwfm_dispatch_scan(struct bwfm_softc *sc, const uint8_t *ssid,
    size_t ssidlen, bool active)
{
	/* the target and the wildcard follow the fixed parameters */
	struct {
		struct bwfm_escan_params_v0	p;
		struct bwfm_ssid		ssids[2];
	} __packed req;
	struct bwfm_escan_params_v0 *pp = &req.p;
	size_t len;
	int err;

	/*
	 * Refuse if a scan is already in flight.  Mirrors Linux brcmfmac's
	 * BRCMF_SCAN_STATUS_BUSY (cfg80211.c:1524) returning
	 * -EAGAIN.  Without it, three back-to-back
	 * `ifconfig wlan0 scan` invocations push three escan iovars
	 * to the chip and panic the kernel as their ESCAN_RESULT
	 * streams interleave through the SDPCM ctl path.
	 *
	 * Cleared by the terminator ESCAN_RESULT (any non-PARTIAL
	 * status) routed through bwfm_handle_event, mirroring
	 * brcmf_notify_escan_complete.
	 */
	if (!atomic_cmpset_int((volatile u_int *)&sc->sc_scan_busy, 0, 1)) {
		/*
		 * A terminator lost with the firmware would leave the flag
		 * set for good; give up on a scan older than 10 s.
		 */
		if (time_uptime - sc->sc_scan_busy_ts < 10)
			return (EAGAIN);
		device_printf(sc->sc_dev, "scan: stale scan_busy, claiming\n");
	}
	sc->sc_scan_busy_ts = time_uptime;

	memset(&req, 0, sizeof(req));
	memset(pp->scan_params.bssid, 0xff, sizeof(pp->scan_params.bssid));
	pp->scan_params.bss_type = BWFM_DOT11_BSSTYPE_ANY;
	pp->scan_params.scan_type = active ? BWFM_SCANTYPE_ACTIVE :
	    BWFM_SCANTYPE_PASSIVE;
	pp->scan_params.nprobes = htole32((uint32_t)-1);
	pp->scan_params.active_time = htole32((uint32_t)-1);
	pp->scan_params.passive_time = htole32((uint32_t)-1);
	pp->scan_params.home_time = htole32((uint32_t)-1);
	pp->scan_params.channel_num = 0;	/* all channels */
	len = sizeof(*pp);
	/* Probe for the wanted network by name, as Linux brcmf_escan_prep does. */
	if (ssid != NULL && ssidlen > 0 && ssidlen <= BWFM_MAX_SSID_LEN) {
		req.ssids[0].len = htole32((uint32_t)ssidlen);
		memcpy(req.ssids[0].ssid, ssid, ssidlen);
		pp->scan_params.channel_num =
		    htole32(2u << BWFM_SCAN_PARAMS_NSSID_SHIFT);
		len = sizeof(req);
	}

	pp->version = htole32(BWFM_ESCAN_REQ_VERSION);
	pp->action = htole16(BWFM_WL_ESCAN_ACTION_START);
	pp->sync_id = htole16(0x1234);

	err = bwfm_iovar_set(sc, "escan", &req, len);
	if (err != 0) {
		BWFM_BUSY_CLEAR(&sc->sc_scan_busy);	/* fw rejected; nothing to wait for */
		return (err);
	}

	/*
	 * Pump rx synchronously until the terminator ESCAN_RESULT
	 * clears sc_scan_busy (or 3 s elapse).  Required because
	 * SDIO has no async rx thread: events only get processed
	 * inside an rx_frames poll.  Without this the caller returns
	 * before any ESCAN_RESULT is delivered and the scan cache
	 * stays empty AND sc_scan_busy stays set, rejecting the next
	 * scan request with EAGAIN forever.
	 */
	/*
	 * Transports with their own receive context (USB, PCIe) leave the
	 * flag for the terminator event to clear.
	 */
	if (sc->sc_bus_ops->bs_pump_rx != NULL) {
		sc->sc_bus_ops->bs_pump_rx(sc, 3000, &sc->sc_scan_busy);
		if (sc->sc_scan_busy)
			BWFM_BUSY_CLEAR(&sc->sc_scan_busy);	/* pump timed out */
	}
	return (0);
}

/*
 * Nothing to do: the firmware tunes itself for scans and joins take a
 * chanspec.  Only monitor mode would need BWFM_C_SET_CHANNEL.
 */
static void
bwfm_set_channel(struct ieee80211com *ic)
{
	(void)ic;
}

/*
 * Promiscuous-mode and multicast-filter callbacks.  Called from
 * net80211's update_promisc / update_mcast taskqueue entrypoints
 * (ieee80211_proto.c:1832-1846): safe to sleep, BCDC iovars OK.
 *
 * What Linux does (brcmfmac/core.c:_bwfmf_set_multicast_list):
 *   - mcast_list iovar:  list of host's multicast group MAC addresses
 *     so chip RXes their frames.  Payload = {u32 count; u8 mac[count][6];}.
 *   - allmulti iovar:    bool; if true chip RXes ALL multicast (promisc
 *     subset).  Linux sets it from IFF_ALLMULTI, and forces it on if
 *     mcast_list is rejected.
 *   - cmd 10 SET_PROMISC: full promisc mode toggle.
 *
 * We always send allmulti=1 (cheap, chip RXes all multicast), and let
 * SET_PROMISC reflect IFF_PROMISC.  Per-group mcast_list filtering
 * would be an optimisation; the chip-side packet count with
 * allmulti=1 is small enough not to need it.
 *
 * BCME_UNSUPPORTED on SET_PROMISC is OK: chip just doesn't support
 * it; we already filter by MAC at the chip via cur_etheraddr.
 */
static void
bwfm_update_promisc(struct ieee80211com *ic)
{
	struct bwfm_softc *sc = ic->ic_softc;
	struct ieee80211vap *vap = TAILQ_FIRST(&ic->ic_vaps);
	uint32_t v;
	int error;

	if (vap == NULL || vap->iv_ifp == NULL)
		return;
	v = htole32((if_getflags(vap->iv_ifp) & IFF_PROMISC) ? 1 : 0);
	error = bwfm_dcmd_set(sc, 10 /* BWFM_C_SET_PROMISC */,
	    &v, sizeof(v));
	BWFM_DPRINTF(sc, BWFM_DEBUG_CTL,
	    "SET_PROMISC=%u rc=%d\n", le32toh(v), error);
}

/* update the chip's multicast reception setting */
static void
bwfm_update_mcast(struct ieee80211com *ic)
{
	struct bwfm_softc *sc = ic->ic_softc;
	uint32_t v;
	int error;

	v = htole32(1);	/* always-on multicast pass-through */
	error = bwfm_iovar_set(sc, "allmulti", &v, sizeof(v));
	BWFM_DPRINTF(sc, BWFM_DEBUG_CTL, "allmulti=1 rc=%d\n", error);
}

/*
 * Decode the pre-2014 Broadcom chanspec encoding used by the 43236
 * firmware blob.  bits[15:12] = band (1 = 5 GHz, 2 = 2.4 GHz),
 * bits[7:0] = channel number.  Newer firmware uses a different layout
 * (band in the top 2 bits); see below for how both are handled.
 */
bool
bwfm_chanspec_is_5ghz(uint16_t chanspec)
{
	uint8_t chan = (uint8_t)(chanspec & 0xff);

	/*
	 * Two encodings in the wild:
	 *  - Pre-2014 (BCM43236-era): band lives in bits 15-12,
	 *    0x1000 = 5G, 0x2000 = 2G.
	 *  - Modern (BCM43455 fw 7.45.x):
	 *    band in bits 15-14, 0xc000 = 5G, 0x0000 = 2G;
	 *    chanspecs in this scheme look like 0x10xx for 2.4 GHz
	 *    (e.g. 0x1001 for ch 1, 0x1002 for ch 2) where the
	 *    high nibble is BW + sideband, not band.
	 *
	 * Rather than guess which encoding fw is using, derive the
	 * band from the channel number (1-14 = 2.4G, 36+ = 5G).
	 * channel numbers are unambiguous within the regulatory
	 * domain and what `ieee80211_ieee2mhz` actually needs.
	 */
	if (chan >= 1 && chan <= 14)
		return (false);
	if (chan >= 36)
		return (true);
	/* Fall back to the legacy bit pattern for unknown channels. */
	return ((chanspec & 0xf000) == 0x1000);
}

/*
 * The control channel of a chanspec.  The low byte is the centre of a
 * 40/80/160 MHz channel; the sideband bits say where the control channel
 * sits in it (Linux brcmu_d11n_decchspec, brcmu_d11ac_decchspec).
 */
uint8_t
bwfm_chanspec_to_chan(struct bwfm_softc *sc, uint16_t chanspec)
{
	int ch = chanspec & 0xff;
	u_int sb;

	if (sc->sc_chip != NULL && sc->sc_chip->d11n) {
		/* 40 MHz: sideband 1 is the lower 20, 2 the upper */
		if ((chanspec & 0x0c00) == 0x0c00) {
			sb = (chanspec & 0x0300) >> 8;
			if (sb == 1)
				ch -= 2;
			else if (sb == 2)
				ch += 2;
		}
		return ((uint8_t)ch);
	}
	sb = (chanspec & 0x0700) >> 8;
	switch (chanspec & 0x3800) {
	case 0x1800:			/* 40 MHz */
		ch += sb & 1 ? 2 : -2;
		break;
	case 0x2000:			/* 80 MHz */
		ch += (int)(sb & 3) * 4 - 6;
		break;
	case 0x2800:			/* 160 MHz */
		ch += (int)sb * 4 - 14;
		break;
	}
	return (ch < 0 || ch > 255 ? 0 : (uint8_t)ch);
}

/*
 * Compute a Broadcom d11ac chanspec from an IEEE channel number.
 * Used when building bsscfg:join ext_assoc_params for a target AP
 * whose ni_chan->ic_ieee we know.  Format (per Linux brcmu_d11ac):
 *   [15:14] band: 00 = 2.4 GHz, 11 = 5 GHz
 *   [13:11] bw:   010 = 20 MHz (we only set 20 here; chip will
 *                 negotiate wider with the AP via HT/VHT IEs)
 *   [10:8]  sb:   000 = none (control = center for 20 MHz)
 *   [7:0]   channel number
 *
 * Examples: ch1/2.4G/20MHz = 0x1001; ch36/5G/20MHz = 0xd024.
 */
uint16_t
bwfm_chan_to_chanspec_d11ac(uint8_t chan)
{
	uint16_t chanspec = chan;

	chanspec |= 0x1000;	/* 20 MHz */
	if (chan >= 36)
		chanspec |= 0xc000;	/* 5 GHz band */
	return (chanspec);
}

/*
 * D11N chanspec for pre-2014 firmware (BCM43143 / BCM43236 / BCM43242).
 * Layout (Linux brcmu_d11.h, brcmu_d11n_encchspec):
 *   [13:12] band: 0x2000 = 2.4 GHz, 0x1000 = 5 GHz
 *   [11:10] bw:   0x0800 = 20 MHz  (wider negotiated via HT IEs)
 *   [9:8]   sb:   0x0300 = none; brcmu_d11n_encchspec sets it for every
 *                 20 MHz channel (0x0100 and 0x0200 are the 40 MHz
 *                 control sidebands)
 *   [7:0]   channel number
 *
 * Examples: ch9/2.4G/20MHz = 0x2b09; ch36/5G/20MHz = 0x1b24.  The
 * BCM43236b rejects SET_SSID with BCME_BADCHAN (-20) when the sideband
 * is left at 00 (0x2809), and likewise for the D11AC value 0x1009.
 */
uint16_t
bwfm_chan_to_chanspec_d11n(uint8_t chan)
{
	uint16_t chanspec = chan;

	chanspec |= 0x0800;	/* 20 MHz */
	chanspec |= 0x0300;	/* no sideband: the only one a 20 MHz channel has */
	if (chan >= 36)
		chanspec |= 0x1000;	/* 5 GHz */
	else
		chanspec |= 0x2000;	/* 2.4 GHz */
	return (chanspec);
}

/*
 * Dispatcher: pick the encoder that matches the firmware this chip runs.
 * Falls back to D11AC when sc_chip is unset (SDIO recipe path, or an
 * unrecognized chip that reached attach anyway).
 */
uint16_t
bwfm_chan_to_chanspec(struct bwfm_softc *sc, uint8_t chan)
{
	if (sc->sc_chip != NULL && sc->sc_chip->d11n)
		return (bwfm_chan_to_chanspec_d11n(chan));
	return (bwfm_chan_to_chanspec_d11ac(chan));
}

/*
 * GET a firmware variable that takes a 32-bit argument, such as the band
 * for "bw_cap".  GET_VAR carries the name and argument, and the reply
 * overwrites them with the value.
 */
static int
bwfm_iovar_get_arg(struct bwfm_softc *sc, const char *name, uint32_t arg,
    uint32_t *valp)
{
	uint8_t buf[32];
	size_t namelen, len;
	uint32_t v;
	int error;

	namelen = strlen(name) + 1;
	if (namelen + sizeof(arg) > sizeof(buf))
		return (E2BIG);
	memset(buf, 0, sizeof(buf));
	memcpy(buf, name, namelen);
	v = htole32(arg);
	memcpy(buf + namelen, &v, sizeof(v));
	len = namelen + sizeof(v);
	error = bwfm_dcmd_get(sc, BWFM_C_GET_VAR, buf, &len);
	if (error == 0) {
		memcpy(&v, buf, sizeof(v));
		*valp = le32toh(v);
	}
	return (error);
}

/*
 * HT and VHT, as Linux brcmf_setup_wiphybands reads them: "nmode" and
 * "vhtmode", the widths each band allows ("bw_cap", or the older
 * "mimo_bw_cap"), and the receive chains for the stream count.
 */
static void
bwfm_query_ht(struct bwfm_softc *sc)
{
	uint32_t v, chains;
	size_t len;

	sc->sc_radio_ht = sc->sc_radio_vht = false;
	sc->sc_radio_bw2g = sc->sc_radio_bw5g = BWFM_BW_20MHZ_BIT;
	sc->sc_radio_nchains = 1;
	if (!sc->sc_bus_ops->bs_ht)
		return;
	len = sizeof(v);
	if (bwfm_iovar_get(sc, "nmode", &v, &len) != 0 || le32toh(v) == 0)
		return;
	sc->sc_radio_ht = true;
	len = sizeof(v);
	if (bwfm_iovar_get(sc, "vhtmode", &v, &len) == 0 && le32toh(v) != 0)
		sc->sc_radio_vht = true;
	if (bwfm_iovar_get_arg(sc, "bw_cap", BWFM_WLC_BAND_2G, &v) == 0)
		sc->sc_radio_bw2g = v | BWFM_BW_20MHZ_BIT;
	if (bwfm_iovar_get_arg(sc, "bw_cap", BWFM_WLC_BAND_5G, &v) == 0)
		sc->sc_radio_bw5g = v | BWFM_BW_20MHZ_BIT;
	else {
		/* 0: 20 MHz only, 1: 40 MHz in both bands, 2: 40 in 5 GHz */
		len = sizeof(v);
		if (bwfm_iovar_get(sc, "mimo_bw_cap", &v, &len) == 0) {
			v = le32toh(v);
			if (v == 1)
				sc->sc_radio_bw2g |= BWFM_BW_40MHZ_BIT;
			if (v == 1 || v == 2)
				sc->sc_radio_bw5g |= BWFM_BW_40MHZ_BIT;
		}
	}
	len = sizeof(v);
	if (bwfm_iovar_get(sc, "rxchain", &v, &len) == 0) {
		chains = __builtin_popcount(le32toh(v));
		if (chains >= 1 && chains <= 4)
			sc->sc_radio_nchains = chains;
	}
	device_printf(sc->sc_dev, "radio: HT%s, %u stream%s, 2.4 GHz widths "
	    "0x%x, 5 GHz widths 0x%x\n", sc->sc_radio_vht ? " + VHT" : "",
	    sc->sc_radio_nchains, sc->sc_radio_nchains > 1 ? "s" : "",
	    sc->sc_radio_bw2g, sc->sc_radio_bw5g);
}

/*
 * Ask the firmware which channels the radio offers ("chanspecs") so
 * net80211 never offers a band or channel the chip cannot use.  The
 * bands follow from the list itself; WLC_GET_BANDLIST is only a
 * fallback.  Runs once at attach, with the firmware up.  On failure
 * the fixed table in bwfm_getradiocaps stays in use.
 *
 * The list is for the firmware's current country, so the 2.4 GHz
 * side keeps net80211's default channels 1-14 and lets the regdomain
 * choose among them; only 5 GHz, where the chips differ most, comes
 * from the list, merged with the list for DE, where old firmware such
 * as the BCM43236's gives 100-140 that its US list lacks.  It holds
 * every width (20, 40, 80 MHz), which runs past 1 KB on the BCM43455,
 * while the PCIe and USB control paths carry about 1 KB at most.  So
 * try sizes from large to small and keep the first that works.
 */
static const size_t bwfm_chanspecs_sizes[] = { 2048, 1536, 1000 };

/*
 * Merge one chanspecs reply into the radio's bands and sorted 5 GHz
 * channel list.
 */
static void
bwfm_radio_add_chanspecs(struct bwfm_softc *sc, const uint32_t *list,
    size_t len)
{
	uint32_t i, n;
	uint16_t cs;
	uint8_t ch;
	int j, k;
	bool d11n = sc->sc_chip != NULL && sc->sc_chip->d11n;

	if (len < sizeof(uint32_t))
		return;
	n = MIN(le32toh(list[0]), len / sizeof(uint32_t) - 1);
	for (i = 1; i <= n; i++) {
		cs = (uint16_t)le32toh(list[i]);
		/* 20 MHz entries only: one per channel. */
		if (d11n ? (cs & 0x0c00) != 0x0800 :
		    (cs & 0x3800) != 0x1000)
			continue;
		ch = bwfm_chanspec_to_chan(sc, cs);
		if (ch >= 1 && ch <= 14) {
			sc->sc_radio_2g = true;
			continue;
		}
		if (ch < 36)
			continue;
		sc->sc_radio_5g = true;
		if (sc->sc_radio_n5g >= (int)nitems(sc->sc_radio_5g_chans))
			continue;
		/* keep the list sorted and unique */
		for (j = 0; j < sc->sc_radio_n5g &&
		    sc->sc_radio_5g_chans[j] < ch; j++)
			;
		if (j < sc->sc_radio_n5g && sc->sc_radio_5g_chans[j] == ch)
			continue;
		for (k = sc->sc_radio_n5g; k > j; k--)
			sc->sc_radio_5g_chans[k] = sc->sc_radio_5g_chans[k - 1];
		sc->sc_radio_5g_chans[j] = ch;
		sc->sc_radio_n5g++;
	}
}

/*
 * The chanspecs reply for a given country: the request carries a
 * 16-bit chanspec filter (0, none) and then the country code.
 */
static int
bwfm_chanspecs_for_country(struct bwfm_softc *sc, const char *cc,
    uint32_t *list, size_t *lenp)
{
	static const char name[] = "chanspecs";
	uint8_t *b = (uint8_t *)list;

	memset(b, 0, *lenp);
	memcpy(b, name, sizeof(name));
	memcpy(b + sizeof(name) + sizeof(uint16_t), cc, strlen(cc));
	return (bwfm_dcmd_get(sc, BWFM_C_GET_VAR, b, lenp));
}

static void
bwfm_query_radio(struct bwfm_softc *sc)
{
	uint32_t bands[4], *list;
	size_t len;
	uint32_t i, n;
	int rc, rc2;

	sc->sc_radio_known = false;
	sc->sc_radio_2g = sc->sc_radio_5g = false;
	sc->sc_radio_n5g = 0;

	list = malloc(bwfm_chanspecs_sizes[0], M_TEMP, M_WAITOK | M_ZERO);
	rc = ENOENT;
	for (i = 0; i < nitems(bwfm_chanspecs_sizes); i++) {
		memset(list, 0, bwfm_chanspecs_sizes[0]);
		len = bwfm_chanspecs_sizes[i];
		rc = bwfm_iovar_get(sc, "chanspecs", list, &len);
		if (rc == 0)
			break;
	}
	if (rc == 0)
		bwfm_radio_add_chanspecs(sc, list, len);
	/*
	 * Old firmware leaves 100-140 out of its US list; add DE's.  Start
	 * at the size that just worked: on USB a larger request is never
	 * answered and stalls attach for the 5 s control timeout.
	 */
	if (rc == 0 && sc->sc_bus_ops->bs_iovar_get == NULL) {
		rc2 = ENOENT;
		for (; i < nitems(bwfm_chanspecs_sizes) && rc2 != 0; i++) {
			len = bwfm_chanspecs_sizes[i];
			rc2 = bwfm_chanspecs_for_country(sc, "DE", list, &len);
		}
		if (rc2 == 0)
			bwfm_radio_add_chanspecs(sc, list, len);
	}
	free(list, M_TEMP);

	if (!sc->sc_radio_2g && !sc->sc_radio_5g) {
		/* No usable list: ask for the bands alone. */
		memset(bands, 0, sizeof(bands));
		len = sizeof(bands);
		rc = bwfm_dcmd_get(sc, BWFM_C_GET_BANDLIST, bands, &len);
		if (rc == 0 && len >= 2 * sizeof(uint32_t)) {
			n = MIN(le32toh(bands[0]), nitems(bands) - 1);
			for (i = 1; i <= n; i++) {
				if (le32toh(bands[i]) == BWFM_WLC_BAND_2G)
					sc->sc_radio_2g = true;
				else if (le32toh(bands[i]) == BWFM_WLC_BAND_5G)
					sc->sc_radio_5g = true;
			}
		}
	}
	if (!sc->sc_radio_2g && !sc->sc_radio_5g) {
		device_printf(sc->sc_dev, "radio: firmware gave no channel "
		    "or band list (error %d); using fixed channels\n", rc);
		return;
	}
	sc->sc_radio_known = true;
	device_printf(sc->sc_dev, "radio: %s%s%s, %d 5 GHz channels from "
	    "firmware\n", sc->sc_radio_2g ? "2.4 GHz" : "",
	    sc->sc_radio_2g && sc->sc_radio_5g ? " + " : "",
	    sc->sc_radio_5g ? "5 GHz" : "", sc->sc_radio_n5g);
}

/* report which channels the radio supports */
static void
bwfm_getradiocaps(struct ieee80211com *ic, int maxchans, int *nchans,
    struct ieee80211_channel chans[])
{
	struct bwfm_softc *sc = ic->ic_softc;
	static const uint8_t unii_1[] = { 36, 40, 44, 48 };
	static const uint8_t unii_2[] = { 52, 56, 60, 64 };
	static const uint8_t unii_2_ext[] = {
	    100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140,
	};
	static const uint8_t unii_3[] = { 149, 153, 157, 161, 165 };
	uint8_t bands[IEEE80211_MODE_BYTES];
	int cbw;

	*nchans = 0;
	if (!sc->sc_radio_known || sc->sc_radio_2g) {
		memset(bands, 0, sizeof(bands));
		setbit(bands, IEEE80211_MODE_11B);
		setbit(bands, IEEE80211_MODE_11G);
		cbw = 0;
		if (sc->sc_radio_ht) {
			setbit(bands, IEEE80211_MODE_11NG);
			if (sc->sc_radio_bw2g & BWFM_BW_40MHZ_BIT)
				cbw = NET80211_CBW_FLAG_HT40;
		}
		ieee80211_add_channels_default_2ghz(chans, maxchans, nchans,
		    bands, cbw);
	}
	if (sc->sc_radio_known && !sc->sc_radio_5g)
		return;

	memset(bands, 0, sizeof(bands));
	setbit(bands, IEEE80211_MODE_11A);
	cbw = 0;
	if (sc->sc_radio_ht) {
		setbit(bands, IEEE80211_MODE_11NA);
		if (sc->sc_radio_bw5g & BWFM_BW_40MHZ_BIT)
			cbw = NET80211_CBW_FLAG_HT40;
	}
	if (sc->sc_radio_vht) {
		setbit(bands, IEEE80211_MODE_VHT_5GHZ);
		if ((sc->sc_radio_bw5g & (BWFM_BW_40MHZ_BIT | BWFM_BW_80MHZ_BIT)) ==
		    (BWFM_BW_40MHZ_BIT | BWFM_BW_80MHZ_BIT))
			cbw |= NET80211_CBW_FLAG_VHT80;
	}
	if (sc->sc_radio_known && sc->sc_radio_n5g > 0) {
		ieee80211_add_channel_list_5ghz(chans, maxchans, nchans,
		    sc->sc_radio_5g_chans, sc->sc_radio_n5g, bands, cbw);
		return;
	}
	ieee80211_add_channel_list_5ghz(chans, maxchans, nchans,
	    unii_1, nitems(unii_1), bands, cbw);
	ieee80211_add_channel_list_5ghz(chans, maxchans, nchans,
	    unii_2, nitems(unii_2), bands, cbw);
	ieee80211_add_channel_list_5ghz(chans, maxchans, nchans,
	    unii_2_ext, nitems(unii_2_ext), bands, cbw);
	ieee80211_add_channel_list_5ghz(chans, maxchans, nchans,
	    unii_3, nitems(unii_3), bands, cbw);
}

/*
 * FullMAC ops table.  Each op drives the underlying dcmd / iovar.
 *
 * ENXIO is the agreed "I declined this op; framework, fall
 * through to the saved hook" sentinel.  Any other non-zero return
 * propagates to the caller as a real error.
 */
static int
bwfm_fmop_scan_start(struct ieee80211com *ic,
    const uint8_t *ssid, size_t ssidlen, bool active)
{
	struct bwfm_softc *sc = ic->ic_softc;
	uint32_t v;
	int error;

	/*
	 * Bring the WLC layer up first if nothing has yet.
	 *
	 * Firmware refuses a scan with BCME_NOTUP (-4) until it has seen
	 * BWFM_C_UP, and nothing else on the net80211 path issues it.
	 * The fullmac ops have no "interface up" hook, and the join paths
	 * that do issue UP cannot run first, because associating needs
	 * scan results.  Without this a freshly created wlan0 comes up,
	 * reports no carrier and returns an empty scan list forever, the
	 * only clue being a status=-4 on the scan DCMD completion.
	 *
	 * Doing it here rather than adding an op puts it where the
	 * failure is: this is the first thing net80211 asks the chip to
	 * do that firmware can refuse for being down.
	 */
	if (!BWFM_WLC_UP(sc)) {
		v = htole32(1);
		error = bwfm_dcmd_set(sc, BWFM_C_UP, &v, sizeof(v));
		if (error != 0) {
			device_printf(sc->sc_dev,
			    "scan_start: WLC_UP failed rc=%d\n", error);
			return (error);
		}
		atomic_store_bool(&sc->sc_wlc_up, true);
		device_printf(sc->sc_dev, "scan_start: WLC_UP issued\n");
	}

	return (bwfm_dispatch_scan(sc, ssid, ssidlen, active));
}

/*
 * Stop a running firmware scan: a legacy WLC_SCAN request for the
 * single channel -1, as Linux brcmfmac's brcmf_abort_scanning does.
 */
static void
bwfm_fmop_scan_cancel(struct ieee80211com *ic)
{
	struct bwfm_softc *sc = ic->ic_softc;
	struct {
		struct bwfm_scan_params_v0	sp;
		uint16_t			chan;
		uint16_t			pad;
	} __packed req;
	int error;

	memset(&req, 0, sizeof(req));
	memset(req.sp.bssid, 0xff, sizeof(req.sp.bssid));
	req.sp.bss_type = 2;			/* any */
	req.sp.nprobes = htole32(-1);
	req.sp.active_time = htole32(-1);
	req.sp.passive_time = htole32(-1);
	req.sp.home_time = htole32(-1);
	req.sp.channel_num = htole32(1);
	req.chan = htole16(0xffff);
	error = bwfm_dcmd_set(sc, BWFM_C_SCAN, &req, sizeof(req));
	BWFM_DPRINTF(sc, BWFM_DEBUG_SCAN,
	    "scan_cancel: WLC_SCAN abort rc=%d\n", error);
}

/*
 * Configure chip for WPA2 with HOST-side EAPOL.  Used when net80211
 * (or wpa_supplicant via net80211) requests a WPA-protected assoc
 * but no PSK was staged via net.wlan.<n>.fullmac_pmk: meaning the
 * 4-way handshake will run in userspace, not in firmware.
 *
 * Differs from bwfm_join_wpa2_raw in two ways:
 *   - Skips sup_wpa (in-firmware supplicant enable).  BCM43455 fw
 *     7.45.x returns BCME_UNSUPPORTED on it anyway.
 *   - Skips wsec_pmk install entirely.  Host will install PTK/GTK
 *     via iv_key_set -> bwfm_fmop_set_key after the 4-way completes.
 *
 * Chip-side: SET_INFRA + SET_AUTH(OPEN) + wsec=AES + wpa_auth=
 * WPA2_PSK + UP + SET_SSID.  Chip then does OPEN auth + ASSOC with
 * RSN IE; AP sends EAPOL M1 as a regular DATA frame (ethertype
 * 0x888e), which bwfm_rx_frame hands to ieee80211_fmac_rx and on to
 * wpa_supplicant's bpf.
 */
static int
bwfm_join_wpa2_host_eapol(struct bwfm_softc *sc, struct ieee80211vap *vap,
    struct ieee80211_node *ni)
{
	struct bwfm_ext_join_params ejp;
	size_t join_params_size;
	uint16_t chanspec;
	uint8_t slen, chan;
	uint32_t v;
	int error;

	if (bwfm_join_busy_acquire(sc, "host_eapol"))
		return (EAGAIN);

	slen = ni->ni_esslen;
	if (slen > BWFM_MAX_SSID_LEN)
		slen = BWFM_MAX_SSID_LEN;

	/*
	 * BCM43455 fw requires DOWN/UP around wsec + wpa_auth for
	 * the new values to actually take effect (returns BCME_BADARG
	 * if changed while data plane is up).  The chip's internal
	 * BSS table from a prior scan survives DOWN/UP: it's the
	 * RUN-state machinery that resets, not the cache.
	 */
#define	HOSTEAP_RC(iovar_or_cmd, call)					\
	do {								\
		int _rc = (call);					\
		device_printf(sc->sc_dev,				\
		    "host-EAPOL: " iovar_or_cmd " rc=%d\n",	\
		    _rc);						\
	} while (0)

	/*
	 * DOWN before iovar block.  The chip-supplicant path
	 * (bwfm_join_wpa2_raw) does DOWN->iovars->UP->join and
	 * AUTH+ASSOC succeed; without the DOWN/UP wrap here host-EAPOL
	 * gets AUTH status=2 TIMEOUT.  The wpaie, double wpa_auth,
	 * cmd 205 and mfp/join_pref iovars below are compatible with
	 * the DOWN/UP wrap.
	 */
	v = htole32(0);
	(void)bwfm_dcmd_set(sc, BWFM_C_DOWN, &v, sizeof(v));
	device_printf(sc->sc_dev, "host-EAPOL: DOWN\n");

	/*
	 * bs_flowring_purge is deliberately not called here: purging at
	 * this point breaks DHCP against a freshly restarted AP (the STA
	 * associates and the 4-way appears to complete, but DHCPDISCOVER
	 * never gets an OFFER and hostapd disassociates).  The purge
	 * itself works (dev.bwfm_pci.N.delete_flowring); calling it here
	 * is the wrong place.  The cause is not yet understood, likely
	 * M4/M2 racing the PTK install on the fresh TID-7 ring, so the
	 * hook stays in bus_ops until a better trigger point is found.
	 */

	v = htole32(1);
	HOSTEAP_RC("SET_INFRA",
	    bwfm_dcmd_set(sc, BWFM_C_SET_INFRA, &v, sizeof(v)));

	/*
	 * wpaie iovar - required together with the rest of the sequence
	 * (double wpa_auth write, cmd 205, bsscfg:join).
	 *
	 * The RSN IE we send here MUST byte-for-byte match the IE
	 * wpa_supplicant will send in M2 EAPOL / assoc-req.  Prefer the
	 * exact bytes wpa_supplicant deposited into iv_appie_wpa via
	 * IEEE80211_IOC_APPIE(IEEE80211_APPIE_WPA); fall back to a
	 * WPA2-PSK+CCMP+MFPC template only if none was set.
	 *
	 * Also: whether wpa_supplicant advertises MFPC in that IE tells
	 * us whether to set the mfp iovar to CAPABLE: the fw uses that
	 * to include MFP fields in its own beacon-frame processing so
	 * BIP-CMAC-128 mgmt-frame encryption can be negotiated.
	 */
	/*
	 * The AKM wpa_supplicant chose: its association RSN element lists
	 * exactly one.  The final wpa_auth below must name the same one,
	 * as Linux brcmf_set_key_mgmt sets it from the connect request's
	 * AKM; with PSK-SHA256 (which wpa_supplicant picks when MFP is
	 * required) and wpa_auth left at plain PSK, the AP never answers
	 * the association.
	 */
	uint8_t akm_sel = 2;	/* 00-0f-ac-2, PSK */
	uint32_t sta_mfp = BWFM_MFP_NONE;

	{
		const uint8_t *rsn_ie = NULL;
		uint8_t *appie;
		size_t rsn_ie_len = 0;
		uint32_t mfp = BWFM_MFP_NONE;
		bool pmkids = false;
		bool sae_h2e = false;
		static const uint8_t wpa2_psk_ccmp_rsn_ie[] = {
			0x30, 0x14, 0x01, 0x00,
			0x00, 0x0f, 0xac, 0x04,
			0x01, 0x00, 0x00, 0x0f, 0xac, 0x04,
			0x01, 0x00, 0x00, 0x0f, 0xac, 0x02,
			0x0c, 0x00,
		};

		/* copy it under the com lock; setappie frees the old one */
		appie = malloc(IEEE80211_MAX_APPIE, M_TEMP, M_WAITOK | M_ZERO);
		IEEE80211_LOCK(vap->iv_ic);
		if (vap->iv_appie_wpa != NULL &&
		    vap->iv_appie_wpa->ie_len > 4 &&
		    vap->iv_appie_wpa->ie_len <= IEEE80211_MAX_APPIE) {
			rsn_ie_len = vap->iv_appie_wpa->ie_len;
			memcpy(appie, vap->iv_appie_wpa->ie_data, rsn_ie_len);
			rsn_ie = appie;
		}
		IEEE80211_UNLOCK(vap->iv_ic);
		/* split off an RSNXE that follows the RSN element */
		if (rsn_ie != NULL && 2 + (size_t)rsn_ie[1] < rsn_ie_len) {
			size_t o = 2 + rsn_ie[1];

			while (o + 2 <= rsn_ie_len &&
			    o + 2 + rsn_ie[o + 1] <= rsn_ie_len) {
				/* RSNXE with the SAE H2E bit */
				if (rsn_ie[o] == 0xf4 && rsn_ie[o + 1] >= 1 &&
				    (rsn_ie[o + 2] & 0x20) != 0)
					sae_h2e = true;
				o += 2 + rsn_ie[o + 1];
			}
			rsn_ie_len = 2 + rsn_ie[1];
		}
		if (rsn_ie != NULL) {
			/*
			 * Walk the RSN IE to find the RSN capabilities word
			 * and translate MFPC (0x0080) / MFPR (0x0040) into
			 * BWFM_MFP_CAPABLE / BWFM_MFP_REQUIRED.  Layout is
			 * tag(1) len(1) ver(2) group(4) pcnt(2)
			 * pcs(4*pcnt) akmcnt(2) akm(4*akmcnt) caps(2)
			 * ... optional pmkid + group_mgmt after caps.  Send
			 * REQUIRED when the caller's IE has MFPR set,
			 * CAPABLE when only MFPC is set, otherwise NONE.
			 * Fw uses the mfp iovar as its own required/optional
			 * gate during 4-way; a MFP-required AP will reject
			 * an assoc that only advertises MFP_CAPABLE.
			 */
			if (rsn_ie_len >= 10) {
				size_t pcnt = rsn_ie[8] |
				    ((size_t)rsn_ie[9] << 8);
				size_t off = 10 + 4 * pcnt;
				if (off + 2 <= rsn_ie_len) {
					size_t akmcnt = rsn_ie[off] |
					    ((size_t)rsn_ie[off + 1] << 8);
					size_t ai;
					/*
					 * Scan the AKM list for AKM=18 (OWE,
					 * RFC 8110).  BCM43602 fw v7.35.177.61
					 * predates RFC 8110 and has no OWE
					 * support; if userspace tries to join
					 * an OWE-only network the fw would
					 * either reject the AKM or silently
					 * fall back to open (unencrypted).
					 * Log it here so the failure mode is
					 * discoverable in dmesg instead of a
					 * mystery post-assoc data-plane silence.
					 */
					for (ai = 0; ai < akmcnt &&
					    off + 2 + 4 * (ai + 1) <=
					    rsn_ie_len; ai++) {
						const uint8_t *akm =
						    &rsn_ie[off + 2 + 4 * ai];
						if (ai == 0 && akm[0] == 0x00 &&
						    akm[1] == 0x0f &&
						    akm[2] == 0xac)
							akm_sel = akm[3];
						if (akm[0] == 0x00 &&
						    akm[1] == 0x0f &&
						    akm[2] == 0xac &&
						    akm[3] == 18) {
							device_printf(
							    sc->sc_dev,
							    "wpaie: OWE AKM "
							    "(00-0f-ac-18) in "
							    "RSN: fw has no "
							    "OWE support "
							    "(BCM43602 fw "
							    "predates RFC "
							    "8110); assoc "
							    "will fail\n");
						}
					}
					off += 2 + 4 * akmcnt;
					if (off + 2 <= rsn_ie_len) {
						uint16_t caps = rsn_ie[off] |
						    ((uint16_t)rsn_ie[off + 1]
						    << 8);
						if (caps & 0x0040)
							mfp =
							  BWFM_MFP_REQUIRED;
						else if (caps & 0x0080)
							mfp =
							  BWFM_MFP_CAPABLE;
						/* PMKID count after caps */
						if (off + 4 <= rsn_ie_len &&
						    (rsn_ie[off + 2] |
						    rsn_ie[off + 3]) != 0)
							pmkids = true;
					}
				}
			}
		} else {
			rsn_ie = wpa2_psk_ccmp_rsn_ie;
			rsn_ie_len = sizeof(wpa2_psk_ccmp_rsn_ie);
		}
		/*
		 * WPA3-SAE (AKM 00-0f-ac-8): with firmware cap "sae_ext"
		 * the firmware asks wpa_supplicant to run SAE once the
		 * join reaches authentication (BWFM_E_EXT_AUTH_REQ).
		 * SAE requires MFP, so force REQUIRED.
		 */
		sc->sc_sae_join = (akm_sel == 8);
		if (sc->sc_sae_join && !sc->sc_ext_sae)
			device_printf(sc->sc_dev, "host-EAPOL: SAE asked for "
			    "but the firmware has no sae_ext; the join will "
			    "fail\n");
		if (sc->sc_sae_join)
			mfp = BWFM_MFP_REQUIRED;
		/*
		 * A PMKID in wpa_supplicant's RSN element means it is trying
		 * PMKSA caching: open authentication with that PMKID, which
		 * the firmware has from "pmkid_info", instead of SAE.
		 */
		sc->sc_sae_pmksa = sc->sc_sae_join && pmkids;
		/* the firmware adds the RSNXE (H2E) to the association request */
		if (sc->sc_sae_join && sc->sc_ext_sae) {
			uint32_t pwe = htole32(sae_h2e ? 2 : 0);

			HOSTEAP_RC("extsae_pwe", bwfm_iovar_set(sc,
			    "extsae_pwe", &pwe, sizeof(pwe)));
		}

		BWFM_DPRINTF(sc, BWFM_DEBUG_KEY,
		    "wpaie source=%s len=%zu mfp=%u\n",
		    rsn_ie == appie ? "iv_appie_wpa" : "default",
		    rsn_ie_len, mfp);
		HOSTEAP_RC("wpaie",
		    bwfm_iovar_set(sc, "wpaie", rsn_ie, rsn_ie_len));
		free(appie, M_TEMP);
		sta_mfp = mfp;
	}

	/*
	 * Use the BWFM_C_SET_AUTH dcmd (cmd 22) for auth, NOT the "auth"
	 * iovar: the chip-supplicant path (bwfm_join_wpa2_raw) succeeds
	 * with the dcmd form.
	 */
	/*
	 * SAE authentication is auth type 3, as Linux brcmf_set_auth_type;
	 * a PMKSA caching attempt authenticates open.
	 */
	v = htole32(sc->sc_sae_join && !sc->sc_sae_pmksa ?
	    BWFM_AUTH_SAE : BWFM_AUTH_OPEN);
	HOSTEAP_RC("SET_AUTH dcmd",
	    bwfm_dcmd_set(sc, BWFM_C_SET_AUTH, &v, sizeof(v)));

	/*
	 * Linux brcmfmac writes wpa_auth TWICE around wsec/mfp:
	 *   1) 0xc0 = WPA2_UNSPEC | WPA2_PSK  (set_wpa_version)
	 *   2) 0x80 = WPA2_PSK                (set_key_mgmt, after mfp)
	 * The first pass seems to prep the fw's MFP state machine: see
	 * the on-air trace of an identical BCM43602 + fw v7.35.177.61
	 * on Linux brcmfmac connecting to an MFP-capable AP
	 * (docs/LINUX_MFP_IOVAR_TRACE.md).  Without
	 * the first pass, SET_SSID / bsscfg:join returns FAIL(1) when
	 * the mfp iovar is nonzero.
	 */
	if (sc->sc_sae_join) {
		/*
		 * WPA3-SAE (fw offload).  Fw runs the SAE exchange, derives
		 * the PMK, and hands us LINK-up with fw's own supplicant.
		 * SET_WSEC_PMK below carries the plaintext password with
		 * PASSPHRASE flag, same shape as WPA2, different AKM.
		 */
		v = htole32(BWFM_WPA_AUTH_WPA3_SAE_PSK);
		HOSTEAP_RC("wpa_auth=0x40000(SAE)",
		    bwfm_iovar_set(sc, "wpa_auth", &v, sizeof(v)));

		v = htole32(BWFM_WSEC_AES);
		HOSTEAP_RC("wsec", bwfm_iovar_set(sc, "wsec", &v, sizeof(v)));
		v = htole32(sta_mfp);
		HOSTEAP_RC("mfp", bwfm_iovar_set(sc, "mfp", &v, sizeof(v)));

		/* Second wpa_auth pass: keep SAE AKM. */
		v = htole32(BWFM_WPA_AUTH_WPA3_SAE_PSK);
		HOSTEAP_RC("wpa_auth=0x40000(SAE-final)",
		    bwfm_iovar_set(sc, "wpa_auth", &v, sizeof(v)));
	} else {
		v = htole32(BWFM_WPA_AUTH_WPA2_UNSPEC | BWFM_WPA_AUTH_WPA2_PSK);
		HOSTEAP_RC("wpa_auth=0xc0(first)",
		    bwfm_iovar_set(sc, "wpa_auth", &v, sizeof(v)));

		v = htole32(BWFM_WSEC_AES);
		HOSTEAP_RC("wsec", bwfm_iovar_set(sc, "wsec", &v, sizeof(v)));

		/*
		 * mfp after wsec, as Linux brcmf_set_key_mgmt does it: wsec
		 * resets mfp, and a SHA256 AKM sent with MFP off is refused
		 * by the access point ("unsupported request in WPA2 IE").
		 */
		v = htole32(sta_mfp);
		HOSTEAP_RC("mfp", bwfm_iovar_set(sc, "mfp", &v, sizeof(v)));

		/* Second wpa_auth pass = the AKM wpa_supplicant chose. */
		switch (akm_sel) {
		case RSN_ASE_8021X_PSK_SHA256:
			v = BWFM_WPA_AUTH_WPA2_PSK_SHA256;
			break;
		case RSN_ASE_8021X_UNSPEC:
			v = BWFM_WPA_AUTH_WPA2_UNSPEC;
			break;
		case RSN_ASE_8021X_UNSPEC_SHA256:
			v = BWFM_WPA_AUTH_WPA2_1X_SHA256;
			break;
		default:
			v = BWFM_WPA_AUTH_WPA2_PSK;
			break;
		}
		device_printf(sc->sc_dev,
		    "host-EAPOL: AKM 00-0f-ac-%u -> wpa_auth "
		    "0x%x (final)\n", akm_sel, v);
		v = htole32(v);
		HOSTEAP_RC("wpa_auth(final)",
		    bwfm_iovar_set(sc, "wpa_auth", &v, sizeof(v)));
	}

	/*
	 * UP before the join dispatch.  Chip must be UP for the join
	 * state machine to start AUTH.
	 */
	v = htole32(1);
	(void)bwfm_dcmd_set(sc, BWFM_C_UP, &v, sizeof(v));
	atomic_store_bool(&sc->sc_wlc_up, true);
	device_printf(sc->sc_dev, "host-EAPOL: UP\n");

	/*
	 * Push the PMK / passphrase to fw via the 132-byte SAE-capable
	 * form of SET_WSEC_PMK.  Linux pushes the PMK only for
	 * firmware-supplicant joins (FWSUP_PSK / SAE); we push it here as
	 * well, empirically.  The 4-way still runs in userspace either way.
	 */
	/* With SAE the PMK comes out of the SAE exchange instead. */
	if (atomic_load_bool(&sc->sc_wpa_pmk_raw_set) && !sc->sc_sae_join) {
		struct bwfm_wsec_pmk_le wp;
		int rc;

		memset(&wp, 0, sizeof(wp));
		wp.key_len = htole16(BWFM_WSEC_MAX_PSK_LEN);
		wp.flags = 0;
		(void)bwfm_pmk_copy(sc, wp.key);
		rc = bwfm_dcmd_set(sc, BWFM_C_SET_WSEC_PMK, &wp, sizeof(wp));
		explicit_bzero(&wp, sizeof(wp));
		device_printf(sc->sc_dev,
		    "host-EAPOL: SET_WSEC_PMK(132) rc=%d\n", rc);
	}

	/*
	 * join_pref: prefer 5GHz by RSSI boost + fall through to RSSI.
	 * Matches Linux brcmf_c_set_joinpref_default (called during
	 * connect via brcmf_set_join_pref, then the default path).  Not strictly
	 * required for association but fw expects to see it before
	 * bsscfg:join for MFP-negotiated joins.
	 */
	{
		struct bwfm_join_pref_params jp[2];
		int rc;

		memset(jp, 0, sizeof(jp));
		jp[0].type = BWFM_JOIN_PREF_RSSI_DELTA;
		jp[0].len = 2;
		jp[0].rssi_gain = BWFM_JOIN_PREF_RSSI_BOOST;
		jp[0].band = BWFM_WLC_BAND_5G;
		jp[1].type = BWFM_JOIN_PREF_RSSI;
		jp[1].len = 2;
		jp[1].rssi_gain = 0;
		jp[1].band = 0;
		rc = bwfm_iovar_set(sc, "join_pref", jp, sizeof(jp));
		device_printf(sc->sc_dev, "host-EAPOL: join_pref rc=%d\n", rc);

		v = htole32(BWFM_WLC_BAND_AUTO);
		rc = bwfm_dcmd_set(sc, BWFM_C_SET_ASSOC_PREFER, &v, sizeof(v));
		device_printf(sc->sc_dev,
		    "host-EAPOL: SET_ASSOC_PREFER rc=%d\n", rc);
	}

#undef HOSTEAP_RC

	/*
	 * Prefer the "join" iovar (bsscfg:join) on recent fw.  Bundles
	 * scan params + an explicit chanspec_list so the chip parks the
	 * radio on the target channel before issuing AUTH.  Plain
	 * BWFM_C_SET_SSID can leave the chip never reaching AUTH on
	 * BCM43455 fw 7.45.x when no chanspec is known.
	 */
	/*
	 * ni_chan can be IEEE80211_CHAN_ANYC, net80211's (void *)0xffff
	 * for "no channel yet", so a NULL check alone is not enough.
	 */
	chan = (ni->ni_chan != NULL && ni->ni_chan != IEEE80211_CHAN_ANYC &&
	    ni->ni_chan->ic_ieee != 0) ? ni->ni_chan->ic_ieee : 0;
	/*
	 * Always supply chanspec: NEVER send chanspec_num=0 to
	 * bsscfg:join.  Prefer fw-cached value from last ESCAN_RESULT
	 * (captures AP's real BW + sideband); fall back to computed BW20
	 * from ni->ni_chan as last resort.
	 */
	chanspec = bwfm_lookup_bssid_chanspec(sc, ni->ni_bssid);
	if (chanspec == 0 && chan != 0)
		chanspec = bwfm_chan_to_chanspec(sc, chan);

	memset(&ejp, 0, sizeof(ejp));
	ejp.ssid.len = htole32(slen);
	memcpy(ejp.ssid.ssid, ni->ni_essid, slen);
	ejp.scan.scan_type = 0;
	ejp.scan.home_time = htole32((uint32_t)-1);
	memcpy(ejp.assoc.bssid, ni->ni_bssid, 6);
	/*
	 * Variable-length tail:
	 *   base = offsetof(ext_join_params, assoc) +
	 *          offsetof(assoc_params, chanspec_list)
	 *   if (chan)   tail += sizeof(u16);
	 * Sending the full struct with a trailing zero chanspec_list[0]
	 * leaves chanspec_num=0 BUT chanspec_list non-zero, which trips
	 * the chip's "you told me 0 channels but here's 1" sanity check
	 * and the iovar silently doesn't ack (ETIMEDOUT).  Cap len at
	 * the chanspec_list offset when no channel.
	 *
	 * Join-time scan dwells:
	 *   active_time  = 320 ms per channel
	 *   passive_time = 400 ms per channel
	 *   nprobes      = 320/20 = 16 probes per channel
	 * These OVERRIDE the chip's idle SCAN_CHANNEL_TIME (40 ms from
	 * preinit) ONLY during this single join attempt: the longer
	 * window gives the chip room to RX the AP's probe-response +
	 * TX the AUTH frame before the channel slot closes.  Sending
	 * -1/-1/-1 lets the chip fall back to idle defaults, which on
	 * this fw is too short to fit AUTH between dwells.
	 */
	if (chanspec != 0) {
		ejp.assoc.chanspec_num = htole32(1);
		ejp.assoc.chanspec_list[0] = htole16(chanspec);
		ejp.scan.active_time  = htole32(320);
		ejp.scan.passive_time = htole32(400);
		ejp.scan.nprobes      = htole32(16);
		join_params_size = sizeof(ejp);	/* full: includes 1 chanspec */
	} else {
		/* No channel known: let chip auto-scan with its defaults. */
		ejp.scan.nprobes      = htole32((uint32_t)-1);
		ejp.scan.active_time  = htole32((uint32_t)-1);
		ejp.scan.passive_time = htole32((uint32_t)-1);
		join_params_size = offsetof(struct bwfm_ext_join_params,
		    assoc) + offsetof(struct bwfm_ext_assoc_params,
		    chanspec_list);
	}

	bwfm_note_join(sc, ni);

	device_printf(sc->sc_dev, "join WPA2/host-EAPOL: ssid=\"%.*s\" "
	    "bssid=%02x:%02x:%02x:%02x:%02x:%02x chan=%u chanspec=0x%04x "
	    "join_params_size=%zu\n",
	    (int)slen, ni->ni_essid,
	    ni->ni_bssid[0], ni->ni_bssid[1], ni->ni_bssid[2],
	    ni->ni_bssid[3], ni->ni_bssid[4], ni->ni_bssid[5],
	    chan, chanspec, join_params_size);

	/*
	 * Join dispatch: use the "join" iovar (bsscfg:join) with the 70-byte
	 * ext_join_params.  Linux brcmfmac tries this first during connect and
	 * falls back to SET_SSID only if it fails, and the on-air trace on
	 * identical BCM43602 + fw v7.35.177.61 confirms MFP-negotiated
	 * associations only succeed via this path (SET_SSID dcmd 26 returns
	 * FAIL(1) when mfp iovar is nonzero: see
	 * docs/LINUX_MFP_IOVAR_TRACE.md).
	 *
	 * On BCM43455 fw 7.45.18, bsscfg:join hits AUTH status=5 (NO_ACK)
	 * without the preceding SET_WSEC_PMK + join_pref + double-wpa_auth
	 * sequence Linux uses; with the full sequence in place it is the
	 * path the fw expects.
	 */
	error = bwfm_iovar_set(sc, "join", &ejp, join_params_size);
	device_printf(sc->sc_dev,
	    "host-EAPOL: bsscfg:join iovar rc=%d (size=%zu)\n",
	    error, join_params_size);
	if (error != 0)
		BWFM_BUSY_CLEAR(&sc->sc_join_busy);
	return (error);
}


/* deferred work that joins the chosen network */
static void
bwfm_assoc_task(void *arg, int pending __unused)
{
	struct bwfm_softc *sc = arg;
	struct ieee80211vap *vap;
	struct ieee80211_node *ni;
	enum ieee80211_state state;
	bool wpa_vap;
	int error;

	if (!BWFM_IC_UP(sc))
		return;
	/* fmop_assoc and vap teardown set it under the com lock. */
	IEEE80211_LOCK(&sc->sc_ic);
	vap = sc->sc_assoc_vap;
	IEEE80211_UNLOCK(&sc->sc_ic);
	if (vap == NULL)
		return;
	/* The last vap went down after this join was queued. */
	if (vap->iv_ic->ic_nrunning == 0) {
		device_printf(sc->sc_dev,
		    "assoc task: no vap running, join dropped\n");
		return;
	}

	/*
	 * Dispatch by intended security mode:
	 *   - PSK staged via net.wlan.<n>.fullmac_pmk => in-firmware
	 *     supplicant path (legacy / old fw).
	 *   - net80211 vap has WPA flags set but no PSK staged =>
	 *     host-EAPOL path (wpa_supplicant runs the 4-way).
	 *   - Otherwise => open.
	 *
	 * vap->iv_flags WPA bits are set when ifconfig wlan0 wpa /
	 * wpaakm psk / etc. is configured, or when wpa_supplicant
	 * calls SIOCS80211_WPA.
	 */
	wpa_vap = (vap->iv_flags &
	    (IEEE80211_F_WPA1 | IEEE80211_F_WPA2)) != 0;

	/* A join that waited is stale once the vap has left AUTH/ASSOC. */
	IEEE80211_LOCK(vap->iv_ic);
	state = vap->iv_state;
	if (state != IEEE80211_S_AUTH && state != IEEE80211_S_ASSOC) {
		IEEE80211_UNLOCK(vap->iv_ic);
		BWFM_DPRINTF(sc, BWFM_DEBUG_STATE,
		    "assoc task: vap in %s, join dropped\n",
		    ieee80211_state_name[state]);
		return;
	}
	if (vap->iv_bss == NULL) {
		IEEE80211_UNLOCK(vap->iv_ic);
		return;
	}
	/* The joins sleep; hold iv_bss so a reconfigure can't free it. */
	ni = ieee80211_ref_node(vap->iv_bss);
	/* fmop_assoc reads the stamp under the same com lock. */
	sc->sc_last_assoc_ticks = ticks;
	sc->sc_assoc_ticks_set = true;
	IEEE80211_UNLOCK(vap->iv_ic);

	if (atomic_load_bool(&sc->sc_wpa_pmk_raw_set))
		error = bwfm_join_wpa2(sc, ni);
	else if (wpa_vap)
		error = bwfm_join_wpa2_host_eapol(sc, vap, ni);
	else
		error = bwfm_join_open(sc, ni);
	ieee80211_free_node(ni);
	if (error != 0)
		device_printf(sc->sc_dev,
		    "assoc task: join dispatch rc=%d\n", error);
}

/* framework asks us to associate to a network */
static int
bwfm_fmop_assoc(struct ieee80211com *ic, const struct ieee80211_fmac_assoc *fa)
{
	struct bwfm_softc *sc = ic->ic_softc;
	struct ieee80211vap *vap = TAILQ_FIRST(&ic->ic_vaps);
	u_int elapsed, gap;
	int delay;

	(void)fa;	/* helpers read iv_bss directly */
	IEEE80211_LOCK_ASSERT(ic);
	if (vap == NULL || vap->iv_bss == NULL)
		return (EINVAL);

	/*
	 * Space joins at least 1 s apart, counted from the last join
	 * sent; back-to-back join cycles stall the SDIO transport.  A
	 * join that comes too soon waits instead of being dropped, and
	 * well inside net80211's 2 s AUTH timer (IEEE80211_TRANS_WAIT).
	 */
#define	BWFM_ASSOC_MIN_INTERVAL_MS	1000
	elapsed = (u_int)ticks - (u_int)sc->sc_last_assoc_ticks;
	gap = MSEC_2_TICKS(BWFM_ASSOC_MIN_INTERVAL_MS);
	KASSERT(gap <= INT_MAX, ("%s: gap %u ticks", __func__, gap));
	delay = 0;
	if (sc->sc_assoc_ticks_set && elapsed < gap) {
		/* 0 < gap - elapsed <= gap <= INT_MAX */
		delay = (int)(gap - elapsed);
		BWFM_DPRINTF(sc, BWFM_DEBUG_STATE,
		    "fmop_assoc: delayed %d ms\n",
		    delay * 1000 / hz);
	}

	/*
	 * fmop_assoc runs under IEEE80211_LOCK in the framework's
	 * newstate shim.  Defer the sleeping BCDC dcmd to a
	 * taskqueue and return immediately; the firmware's later
	 * LINK event is what fast-forwards net80211 to RUN via
	 * ieee80211_fmac_link_up.
	 */
	sc->sc_assoc_vap = vap;
	(void)taskqueue_enqueue_timeout(taskqueue_thread, &sc->sc_assoc_task,
	    delay);
	return (0);
}

/*
 * Post-ASSOC handshake: issue the iovar GETs Linux issues from
 * brcmf_bss_connect_done (brcmf_get_assoc_ies, brcmf_update_bss_info) on the
 * SET_SSID-success linkup; we issue them on E_ASSOC instead.  On BCM43455 fw
 * 7.45.18 chip appears to tear down LINK reason=2 if host doesn't interact
 * within ~50-100ms of assoc-complete.  These GETs are cheap keepalives that
 * also populate assoc telemetry we can expose to userspace later.
 *
 * Runs on taskqueue_thread; safe to sleep in iovar_get.
 */
static void
bwfm_post_assoc_task(void *arg, int pending __unused)
{
	struct bwfm_softc *sc = arg;
	uint8_t buf[512];
	size_t len;
	int rc;

	if (!BWFM_IC_UP(sc))
		return;

	/*
	 * BRCMF_C_GET_BSS_INFO: Linux (brcmf_update_bss_info) prefixes the
	 * buffer with its __le32 size before the dcmd_get.  Without that
	 * the chip returns -45 (BCME_IOCTL_ERROR).
	 */
	memset(buf, 0, sizeof(buf));
	*(uint32_t *)buf = htole32(sizeof(buf));
	len = sizeof(buf);
	rc = bwfm_dcmd_get(sc, BWFM_C_GET_BSS_INFO, buf, &len);
	device_printf(sc->sc_dev,
	    "post-assoc: GET_BSS_INFO rc=%d len=%zu\n", rc, len);

	/* assoc_info: returns req_len + resp_len */
	len = sizeof(buf);
	rc = bwfm_iovar_get(sc, "assoc_info", buf, &len);
	device_printf(sc->sc_dev,
	    "post-assoc: assoc_info rc=%d len=%zu\n", rc, len);

	/* assoc_req_ies / assoc_resp_ies: IE bytes */
	len = sizeof(buf);
	rc = bwfm_iovar_get(sc, "assoc_req_ies", buf, &len);
	BWFM_DPRINTF(sc, BWFM_DEBUG_STATE,
	    "post-assoc: assoc_req_ies rc=%d len=%zu\n", rc, len);
	len = sizeof(buf);
	rc = bwfm_iovar_get(sc, "assoc_resp_ies", buf, &len);
	BWFM_DPRINTF(sc, BWFM_DEBUG_STATE,
	    "post-assoc: assoc_resp_ies rc=%d len=%zu\n", rc, len);

	/*
	 * wme_ac_sta: Linux brcmfmac reads this in brcmf_get_assoc_ies when
	 * the association response carries IEs, on linkup.  Returns 4 x struct
	 * edcf_acparam (16 bytes, one per BE/BK/VI/VO AC) that AP included in
	 * its assoc-resp WMM Parameter Element.  On BCM43455 fw 7.45.18 the
	 * chip appears to REQUIRE this GET to commit the WMM state internally:
	 * without it, chip treats subsequent EAPOL/DATA frames as invalid
	 * and self-tears down LINK reason=2 within milliseconds of ASSOC.
	 *
	 * Linux then feeds the result into brcmf_wifi_prioritize_acparams
	 * to build the tid->AC map used by their TX classifier.  We don't
	 * classify per-AC yet; getting the values is enough to keep the
	 * chip's link machine happy.
	 */
	len = sizeof(buf);
	rc = bwfm_iovar_get(sc, "wme_ac_sta", buf, &len);
	device_printf(sc->sc_dev,
	    "post-assoc: wme_ac_sta rc=%d len=%zu\n", rc, len);
}

/* deferred work that leaves the current network */
static void
bwfm_disassoc_task(void *arg, int pending __unused)
{
	struct bwfm_softc *sc = arg;
	struct bwfm_scb_val_le sv;
	struct ieee80211vap *vap;
	u_int reason;
	int error;

	if (!BWFM_IC_UP(sc))
		return;

	/*
	 * Linux brcmf_cfg80211_disconnect (cfg80211.c:2595) sends a
	 * 12-byte brcmf_scb_val_le payload to BWFM_C_DISASSOC (cmd 52):
	 *   { __le32 reason; u8 bssid[6]; }
	 * GCC pads to 12 bytes (2-byte alignment after bssid).  A bare
	 * 4-byte zero payload is also accepted, but the 12-byte form is
	 * what the fw expects.
	 *
	 * Reason code: pull from sc->sc_disassoc_reason if set by the
	 * caller (fmop_disassoc stashes vap->iv_disassoc_reason), else
	 * default to IEEE80211_REASON_AUTH_LEAVE (3).
	 */
	memset(&sv, 0, sizeof(sv));
	reason = atomic_swap_int(&sc->sc_disassoc_reason, 0);
	sv.val = htole32(reason != 0 ? reason : 3);
	vap = TAILQ_FIRST(&sc->sc_ic.ic_vaps);
	(void)bwfm_vap_bssid(vap, sv.ea);

	atomic_add_int(&sc->sc_leave_seq, 1);
	error = bwfm_dcmd_set(sc, BWFM_C_DISASSOC, &sv, sizeof(sv));
	if (error != 0)
		device_printf(sc->sc_dev, "disassoc task: WLC_DISASSOC rc=%d "
		    "(reason=%u)\n", error, le32toh(sv.val));
	BWFM_BUSY_CLEAR(&sc->sc_join_busy);	/* explicit operator-requested disassoc */
}

/* framework asks us to leave the network */
static int
bwfm_fmop_disassoc(struct ieee80211com *ic, uint16_t reason)
{
	struct bwfm_softc *sc = ic->ic_softc;
	time_t now;

	/*
	 * Skip the WLC_DISASSOC dcmd entirely when the chip already
	 * reports link down.  Chip-initiated LINK-down events walk the
	 * vap to INIT via fmac_link_down, which calls us again: sending
	 * WLC_DISASSOC then is pure SDIO churn (chip is already at IDLE).
	 * During AP retries the chip fires LINK-down every ~200 ms;
	 * answering each with a WLC_DISASSOC + PMU wake wedges the SDIO
	 * transport after 5-8 cycles.
	 */
	if (!BWFM_LINK_UP(sc))
		return (0);

	/*
	 * Cooldown gate mirroring fmop_assoc.  Even when
	 * sc_link_up is set, wpa_supplicant can bounce us through
	 * INIT/AUTH rapidly.  3 s matches assoc side; drop redundant
	 * fires with rc=0 so the newstate walk still succeeds.
	 */
#define	BWFM_DISASSOC_MIN_INTERVAL_S	3
	now = time_uptime;
	if (sc->sc_last_disassoc_ts != 0 &&
	    now - sc->sc_last_disassoc_ts < BWFM_DISASSOC_MIN_INTERVAL_S) {
		BWFM_DPRINTF(sc, BWFM_DEBUG_STATE,
		    "fmop_disassoc: throttled (%llds since last)\n",
		    (long long)(now - sc->sc_last_disassoc_ts));
		return (0);
	}
	sc->sc_last_disassoc_ts = now;

	/*
	 * fmop_disassoc runs under IEEE80211_LOCK in the framework's
	 * newstate shim.  The BCDC dcmd sleeps over USB, so defer the
	 * actual WLC_DISASSOC (52) to sc_disassoc_task on
	 * taskqueue_thread.  Stash the reason for the task to include
	 * in the 12-byte scb_val payload (Linux-canonical).  Chip walks
	 * itself to IDLE and emits its own DISASSOC event which our
	 * event handler forwards to ieee80211_fmac_link_down: so the
	 * host-side state walk progresses regardless of dcmd timing.
	 */
	atomic_store_int(&sc->sc_disassoc_reason, reason);
	(void)taskqueue_enqueue(taskqueue_thread, &sc->sc_disassoc_task);
	return (0);
}

/* true for an 802.3 frame carrying EAPOL (ethertype 0x888e) */
bool
bwfm_mbuf_is_eapol(struct mbuf *m)
{
	uint8_t et[2];

	if (m == NULL || m->m_pkthdr.len < ETHER_HDR_LEN)
		return (false);
	m_copydata(m, 12, 2, (caddr_t)et);
	return (et[0] == 0x88 && et[1] == 0x8e);
}

/* note that an EAPOL frame has just been written to the chip */
void
bwfm_eapol_sent(struct bwfm_softc *sc)
{
	atomic_store_rel_64(&sc->sc_eapol_sent_sbt, (uint64_t)getsbinuptime());
}

/*
 * Perform one deferred firmware key operation.  net80211 hands us key
 * installs and removals with its node lock held, but the firmware command
 * sleeps, so bwfm_fmop_set_key / bwfm_fmop_del_key only queue the work and
 * this task runs it here on taskqueue_thread, where sleeping is allowed.
 */
static void
bwfm_key_task(void *arg, int pending __unused)
{
	struct bwfm_softc *sc = arg;
	struct bwfm_key_op *ko;
	int rc;

	for (;;) {
		mtx_lock(&sc->sc_key_mtx);
		ko = TAILQ_FIRST(&sc->sc_key_ops);
		if (ko != NULL)
			TAILQ_REMOVE(&sc->sc_key_ops, ko, ko_link);
		mtx_unlock(&sc->sc_key_mtx);
		if (ko == NULL)
			break;

		/*
		 * For a pairwise key, let any queued EAPOL frame reach the
		 * air before the key goes in.  wpa_supplicant sends the final
		 * handshake frame and the key back to back; if the firmware
		 * had the key first, that frame would go out encrypted and the
		 * AP would drop it.  The wait is as long as Linux's.
		 */
		if (ko->ko_wait_eapol && sc->sc_bus_ops != NULL &&
		    sc->sc_bus_ops->bs_wait_eapol_drain != NULL &&
		    sc->sc_bus_ops->bs_wait_eapol_drain(sc, 950) != 0)
			device_printf(sc->sc_dev,
			    "key task: EAPOL still queued after "
			    "950 ms\n");

		/*
		 * The chip still has to send that frame on the air.  Give it
		 * sc_eapol_settle_ms from the last EAPOL write before the key
		 * goes in.
		 */
		if (ko->ko_wait_eapol && sc->sc_eapol_settle_ms > 0) {
			sbintime_t since, settle;

			settle = sc->sc_eapol_settle_ms * SBT_1MS;
			since = getsbinuptime() -
			    (sbintime_t)atomic_load_acq_64(&sc->sc_eapol_sent_sbt);
			if (since >= 0 && since < settle)
				pause_sbt("bwfmset", settle - since, 0, 0);
		}

		rc = bwfm_set_key(sc, ko->ko_index, ko->ko_algo, ko->ko_flags,
		    ko->ko_key, ko->ko_key_len, ko->ko_ea);
		if (rc != 0)
			device_printf(sc->sc_dev, "key task: %s rc=%d\n",
			    ko->ko_algo == BWFM_CRYPTO_ALGO_OFF ?
			    "del_key (failure ignored)" : "set_key", rc);

		/*
		 * After a pairwise key, tell the chip's data path to start
		 * passing this peer's frames.  (Linux sends the same command
		 * when wpa_supplicant marks the peer authorized.)
		 */
		if (rc == 0 && ko->ko_authorize)
			(void)bwfm_scb_authorize(sc, ko->ko_auth_mac);

		zfree(ko, M_BWFM);	/* holds key material */
	}
}

/*
 * Copy a key request onto the deferred queue and wake bwfm_key_task.
 * Safe to call with a net80211 lock held: it allocates with M_NOWAIT and
 * takes only the leaf sc_key_mtx, so it never sleeps.  Returns 0 once the
 * request is queued; the real firmware result is logged from the task.
 */
static int
bwfm_key_enqueue(struct bwfm_softc *sc, uint32_t index, uint32_t algo,
    uint32_t flags, const uint8_t *key, uint32_t key_len, const uint8_t ea[6],
    bool wait_eapol, const uint8_t *authorize_mac)
{
	struct bwfm_key_op *ko;

	ko = malloc(sizeof(*ko), M_BWFM, M_NOWAIT | M_ZERO);
	if (ko == NULL) {
		device_printf(sc->sc_dev, "key enqueue: out of memory\n");
		return (ENOMEM);
	}
	ko->ko_index = index;
	ko->ko_algo = algo;
	ko->ko_flags = flags;
	if (key != NULL && key_len > 0) {
		if (key_len > sizeof(ko->ko_key))
			key_len = sizeof(ko->ko_key);
		memcpy(ko->ko_key, key, key_len);
		ko->ko_key_len = key_len;
	}
	memcpy(ko->ko_ea, ea, 6);
	ko->ko_wait_eapol = wait_eapol;
	if (authorize_mac != NULL) {
		ko->ko_authorize = true;
		memcpy(ko->ko_auth_mac, authorize_mac, 6);
	}

	mtx_lock(&sc->sc_key_mtx);
	TAILQ_INSERT_TAIL(&sc->sc_key_ops, ko, ko_link);
	mtx_unlock(&sc->sc_key_mtx);
	(void)taskqueue_enqueue(taskqueue_thread, &sc->sc_key_task);
	return (0);
}

/* A group key's slot is its place in iv_nw_keys; -1 means pairwise */
static int
bwfm_group_slot(struct ieee80211com *ic, const struct ieee80211_key *k)
{
	struct ieee80211vap *vap = TAILQ_FIRST(&ic->ic_vaps);

	if (vap == NULL || k < &vap->iv_nw_keys[0] ||
	    k >= &vap->iv_nw_keys[nitems(vap->iv_nw_keys)])
		return (-1);
	return ((int)(k - &vap->iv_nw_keys[0]));
}

/* install an encryption key on the chip */
static int
bwfm_fmop_set_key(struct ieee80211com *ic, const struct ieee80211_key *k)
{
	struct bwfm_softc *sc = ic->ic_softc;
	struct ieee80211vap *vap;
	uint32_t algo, flags = 0;
	const uint8_t *ea, *authorize;
	int slot;
	static const uint8_t bcast[6] = {
	    0xff, 0xff, 0xff, 0xff, 0xff, 0xff
	};
	/*
	 * A group key goes in with a zero peer address, as Linux brcmfmac
	 * does (brcmf_cfg80211_add_key, formerly brcmf_add_keyext, fills ea
	 * only for a unicast peer).  The BCM43236's firmware rejects the
	 * broadcast address with BCME_BADARG.
	 */
	static const uint8_t group_ea[6] = { 0 };

	algo = bwfm_cipher_to_algo(k->wk_cipher->ic_cipher);
	if (algo == BWFM_CRYPTO_ALGO_OFF) {
		device_printf(sc->sc_dev,
		    "fmop_set_key: unsupported cipher %u\n",
		    k->wk_cipher->ic_cipher);
		return (EINVAL);
	}

	/*
	 * Pull the peer BSSID off the first STA vap.  bwfm rejects
	 * multi-vap configurations in bwfm_vap_create so this is
	 * unambiguous; if no vap exists yet the broadcast EA is the
	 * safe default for a group key install.
	 */
	vap = TAILQ_FIRST(&ic->ic_vaps);

	slot = bwfm_group_slot(ic, k);
	if (slot < 0) {
		/*
		 * Pairwise key: the peer's address and no flags.  Drain
		 * EAPOL first, and afterwards authorize the peer's data path
		 * (both done by bwfm_key_task).
		 */
		if (vap != NULL && vap->iv_opmode == IEEE80211_M_HOSTAP) {
			/* an access point keys each station by its address */
			ea = k->wk_macaddr;
			authorize = k->wk_macaddr;
		} else {
			ea = (vap != NULL && vap->iv_bss != NULL) ?
			    vap->iv_bss->ni_bssid : bcast;
			authorize = (vap != NULL && vap->iv_bss != NULL) ?
			    vap->iv_bss->ni_bssid : NULL;
		}
		return (bwfm_key_enqueue(sc, 0, algo, flags,
		    k->wk_key, k->wk_keylen, ea, true, authorize));
	}

	/*
	 * Group key: BWFM_WSEC_PRIMARY_KEY and a zero address.  The flag
	 * belongs to the group key, not the pairwise one, as in OpenBSD
	 * bwfm_set_key_cb (set only when !ext_key) and Linux
	 * brcmf_cfg80211_add_key.  With it on the pairwise key instead,
	 * the BCM43455's 7.45 firmware sends unicast frames the AP cannot
	 * use, while broadcast and EAPOL still pass.
	 */
	flags = BWFM_WSEC_PRIMARY_KEY;
	if (algo == BWFM_CRYPTO_ALGO_TKIP) {
		uint8_t tk[32];
		int rc;

		/*
		 * A TKIP key is 32 bytes on the chip: the 16-byte key and
		 * both Michael MIC keys.  net80211 counts only the 16 in
		 * wk_keylen and keeps the MIC keys after them, TX then RX
		 * from this station's side; the firmware wants RX first,
		 * as Linux brcmfmac (brcmf_cfg80211_add_key) swaps them for a
		 * station.  Sending only 16 bytes gets rc=5 and no group key,
		 * and with a TKIP group cipher no broadcast traffic passes.
		 * An access point sends with the group key, so its TX key
		 * comes first and Linux leaves the order alone there.
		 */
		memcpy(tk, k->wk_key, 16);
		if (vap != NULL && vap->iv_opmode == IEEE80211_M_HOSTAP) {
			memcpy(tk + 16, k->wk_txmic, 8);
			memcpy(tk + 24, k->wk_rxmic, 8);
		} else {
			memcpy(tk + 16, k->wk_rxmic, 8);
			memcpy(tk + 24, k->wk_txmic, 8);
		}
		rc = bwfm_key_enqueue(sc, slot, algo, flags, tk,
		    sizeof(tk), group_ea, false, NULL);
		explicit_bzero(tk, sizeof(tk));
		return (rc);
	}
	return (bwfm_key_enqueue(sc, slot, algo, flags,
	    k->wk_key, k->wk_keylen, group_ea, false, NULL));
}

/* remove an encryption key from the chip */
static int
bwfm_fmop_del_key(struct ieee80211com *ic, const struct ieee80211_key *k)
{
	struct bwfm_softc *sc = ic->ic_softc;
	static const uint8_t group_ea[6] = { 0 };
	int slot = bwfm_group_slot(ic, k);

	/*
	 * Clear the key with the address and flags it was installed with.
	 * A failure is logged by the key task but not propagated: a key
	 * the chip no longer has is not worth dropping the link over.
	 */
	if (slot < 0)
		(void)bwfm_key_enqueue(sc, 0, BWFM_CRYPTO_ALGO_OFF, 0, NULL,
		    0, k->wk_macaddr, false, NULL);
	else
		(void)bwfm_key_enqueue(sc, slot, BWFM_CRYPTO_ALGO_OFF,
		    BWFM_WSEC_PRIMARY_KEY, NULL, 0, group_ea, false, NULL);
	return (0);
}

/* tell the chip which country's rules to use */
static int
bwfm_fmop_set_country(struct ieee80211com *ic, const char cc[3])
{
	struct bwfm_softc *sc = ic->ic_softc;
	uint8_t country[4] = { (uint8_t)cc[0], (uint8_t)cc[1], 0, 0 };

	(void)cc[2];
	return (bwfm_iovar_set(sc, "country", country, sizeof(country)));
}

/* switch firmware power save: PM_FAST when on, always awake when off */
static int
bwfm_fmop_set_powersave(struct ieee80211com *ic, bool enabled)
{
	struct bwfm_softc *sc = ic->ic_softc;
	uint32_t v = htole32(enabled ? BWFM_PM_FAST : BWFM_PM_OFF);

	return (bwfm_dcmd_set(sc, BWFM_C_SET_PM, &v, sizeof(v)));
}

/*
 * Signal of the associated AP: WLC_GET_RSSI with a zeroed scb_val
 * (station mode reports the current BSS) and WLC_GET_PHY_NOISE, as
 * Linux brcmfmac's get_station does.
 */
static int
bwfm_fmop_get_signal(struct ieee80211com *ic, int *rssi_dbm, int *noise_dbm)
{
	struct bwfm_softc *sc = ic->ic_softc;
	struct {			/* brcmf_scb_val_le: 12 bytes, */
		int32_t		val;	/* not packed */
		uint8_t		ea[6];
		uint8_t		pad[2];
	} scb;
	int32_t noise = 0;
	size_t len;
	int error;

	memset(&scb, 0, sizeof(scb));
	len = sizeof(scb);
	error = bwfm_dcmd_get(sc, BWFM_C_GET_RSSI, &scb, &len);
	if (error != 0)
		return (error);
	*rssi_dbm = (int32_t)le32toh(scb.val);
	len = sizeof(noise);
	if (bwfm_dcmd_get(sc, BWFM_C_GET_PHY_NOISE, &noise, &len) == 0)
		*noise_dbm = (int32_t)le32toh(noise);
	else
		*noise_dbm = 0;		/* the framework picks a default */
	return (0);
}

/*
 * Keep a PMK for the next join that uses the chip's own supplicant
 * (bwfm_install_pmk pushes it then).  Zero length clears it.
 */
static int
bwfm_fmop_set_pmk(struct ieee80211com *ic, const uint8_t *pmk, size_t len)
{
	struct bwfm_softc *sc = ic->ic_softc;

	if (len != 0 && len != sizeof(sc->sc_wpa_pmk_raw))
		return (EINVAL);
	mtx_lock(&sc->sc_key_mtx);
	if (len == 0)
		explicit_bzero(sc->sc_wpa_pmk_raw, sizeof(sc->sc_wpa_pmk_raw));
	else
		memcpy(sc->sc_wpa_pmk_raw, pmk, len);
	atomic_store_bool(&sc->sc_wpa_pmk_raw_set, len != 0);
	mtx_unlock(&sc->sc_key_mtx);
	return (0);
}

/*
 * Access point.  The firmware runs the BSS: beacons, probe responses,
 * authentication and association, station ageing.  The host configures
 * it here and hears about stations through the *_IND events; hostapd
 * runs the WPA handshake over EAPOL frames, as wpa_supplicant does for
 * a station.  The sequence is OpenBSD's bwfm_hostap and Linux
 * brcmf_cfg80211_start_ap without multiple BSSes: AP mode can only be
 * switched with the radio down, the channel and security go in before
 * WLC_UP, and the SSID (with a broadcast BSSID) starts the BSS.
 */
static int
bwfm_dcmd_set_int(struct bwfm_softc *sc, uint32_t cmd, uint32_t val)
{
	uint32_t v = htole32(val);

	return (bwfm_dcmd_set(sc, cmd, &v, sizeof(v)));
}

static int
bwfm_iovar_set_int(struct bwfm_softc *sc, const char *name, uint32_t val)
{
	uint32_t v = htole32(val);

	return (bwfm_iovar_set(sc, name, &v, sizeof(v)));
}

/* The firmware's wpa_auth for the key management hostapd offers. */
static uint32_t
bwfm_ap_wpa_auth(const struct ieee80211_fmac_ap *ap)
{
	uint32_t wpa_auth = 0;

	if (ap->fp_wpa & 2) {
		if (ap->fp_akms & (1u << RSN_ASE_8021X_PSK))
			wpa_auth |= BWFM_WPA_AUTH_WPA2_PSK;
		if (ap->fp_akms & (1u << RSN_ASE_8021X_UNSPEC))
			wpa_auth |= BWFM_WPA_AUTH_WPA2_UNSPEC;
		if (ap->fp_akms & (1u << RSN_ASE_8021X_PSK_SHA256))
			wpa_auth |= BWFM_WPA_AUTH_WPA2_PSK_SHA256;
		if (ap->fp_akms & (1u << RSN_ASE_8021X_UNSPEC_SHA256))
			wpa_auth |= BWFM_WPA_AUTH_WPA2_1X_SHA256;
		if (ap->fp_akms & (1u << 8))		/* SAE */
			wpa_auth |= BWFM_WPA_AUTH_WPA3_SAE_PSK;
	}
	if (ap->fp_wpa & 1) {
		if (ap->fp_akms & (1u << WPA_ASE_8021X_PSK))
			wpa_auth |= BWFM_WPA_AUTH_WPA_PSK;
		if (ap->fp_akms & (1u << WPA_ASE_8021X_UNSPEC))
			wpa_auth |= BWFM_WPA_AUTH_WPA_UNSPEC;
	}
	return (wpa_auth);
}

/*
 * The chanspec for an access point on net80211's channel: 20 MHz, or 40
 * or 80 MHz when the channel is HT40 or VHT80.  The low byte is the
 * centre channel, and the sideband says where the control channel sits
 * in it (the encodings bwfm_chanspec_to_chan decodes).
 */
static uint16_t
bwfm_ap_chanspec(struct bwfm_softc *sc, const struct ieee80211_fmac_ap *ap)
{
	uint16_t cs;
	uint8_t ctl = ap->fp_chan_ieee, ctr;
	bool d11n = sc->sc_chip != NULL && sc->sc_chip->d11n;
	bool g5 = ctl >= 36;

	if (!d11n && (ap->fp_chan_flags & IEEE80211_CHAN_VHT80) != 0 &&
	    ap->fp_chan_center >= ctl - 6 && ap->fp_chan_center <= ctl + 6) {
		ctr = ap->fp_chan_center;
		/* 80 MHz: sideband 0-3 counts 20 MHz steps from the bottom */
		cs = 0x2000 | ((uint16_t)((ctl - (ctr - 6)) / 4) << 8) | ctr;
		return (cs | (g5 ? 0xc000 : 0));
	}
	if ((ap->fp_chan_flags & IEEE80211_CHAN_HT40) == 0)
		return (bwfm_chan_to_chanspec(sc, ctl));
	/* HT40U: control is the lower half; HT40D: the upper */
	if (ap->fp_chan_flags & IEEE80211_CHAN_HT40U) {
		ctr = ctl + 2;
		cs = d11n ? 0x0100 : 0x0000;
	} else {
		ctr = ctl - 2;
		cs = d11n ? 0x0200 : 0x0100;
	}
	if (d11n)
		return (cs | 0x0c00 | (g5 ? 0x1000 : 0x2000) | ctr);
	return (cs | 0x1800 | (g5 ? 0xc000 : 0) | ctr);
}

static int	bwfm_fmop_stop_ap(struct ieee80211com *);

static int
bwfm_fmop_start_ap(struct ieee80211com *ic, const struct ieee80211_fmac_ap *ap)
{
	struct bwfm_softc *sc = ic->ic_softc;
	struct bwfm_join_params join;
	uint32_t wsec = BWFM_WSEC_NONE, wpa_auth = BWFM_WPA_AUTH_DISABLED;
	uint32_t mfp = BWFM_MFP_NONE, ciphers;
	uint16_t chanspec;
	int error;

	if (ap->fp_ssidlen == 0 || ap->fp_ssidlen > BWFM_MAX_SSID_LEN ||
	    ap->fp_chan_ieee == 0)
		return (EINVAL);
	if (ap->fp_wpa != 0) {
		ciphers = ap->fp_ucast | ap->fp_mcast;
		if (ciphers & (1u << IEEE80211_CIPHER_AES_CCM))
			wsec |= BWFM_WSEC_AES;
		if (ciphers & (1u << IEEE80211_CIPHER_TKIP))
			wsec |= BWFM_WSEC_TKIP;
		wpa_auth = bwfm_ap_wpa_auth(ap);
		if (wsec == BWFM_WSEC_NONE || wpa_auth == 0) {
			device_printf(sc->sc_dev, "AP: unsupported security "
			    "(ciphers 0x%x, key management 0x%x)\n", ciphers,
			    ap->fp_akms);
			return (EOPNOTSUPP);
		}
		if (ap->fp_rsncaps & IEEE80211_FMAC_RSNCAP_MFPR) {
			mfp = BWFM_MFP_REQUIRED;
			/*
			 * As Linux brcmf_configure_wpaie: the firmware puts
			 * a SHA256 suite in its RSN element only alongside
			 * the plain one; with PSK_SHA256 alone the beacon
			 * carries no key management suite at all.
			 */
			if (wpa_auth & BWFM_WPA_AUTH_WPA2_PSK_SHA256)
				wpa_auth |= BWFM_WPA_AUTH_WPA2_PSK;
			else if (wpa_auth & BWFM_WPA_AUTH_WPA2_1X_SHA256)
				wpa_auth |= BWFM_WPA_AUTH_WPA2_UNSPEC;
		} else if (ap->fp_rsncaps & IEEE80211_FMAC_RSNCAP_MFPC) {
			mfp = BWFM_MFP_CAPABLE;
			/*
			 * The 43602 (7.35) turns away a station asking for a
			 * SHA256 suite when MFP is only optional ("unsupported
			 * request in WPA2 IE"), though it advertises one.
			 */
			if (wpa_auth & (BWFM_WPA_AUTH_WPA2_PSK_SHA256 |
			    BWFM_WPA_AUTH_WPA2_1X_SHA256))
				device_printf(sc->sc_dev, "AP: with MFP optional "
				    "(ieee80211w=1) the firmware may refuse "
				    "stations that pick a SHA256 key management; "
				    "offer WPA-PSK alone, or use ieee80211w=2\n");
		}
	} else if (ap->fp_privacy) {
		device_printf(sc->sc_dev, "AP: static WEP is not supported\n");
		return (EOPNOTSUPP);
	}
	chanspec = bwfm_ap_chanspec(sc, ap);

	/*
	 * As Linux brcmf_configure_wpaie does for an access point: keep
	 * WME on when the RSN element announces the WMM replay counters,
	 * and with MFP give the firmware the group management cipher
	 * ("bip", the 4-byte suite).  The 43602 takes bip only while the
	 * radio is up and mfp only while it is down, so bip goes here,
	 * before WLC_DOWN, and the rest of the security after it.
	 */
	if (ap->fp_wpa & 2)
		(void)bwfm_iovar_set_int(sc, "wme_bss_disable",
		    (ap->fp_rsncaps & 0x000c) != 0 ? 0 : 1);
	if (mfp != BWFM_MFP_NONE && ap->fp_mgmt_suite != 0) {
		uint8_t bip[4] = { 0x00, 0x0f, 0xac, ap->fp_mgmt_suite };

		error = bwfm_iovar_set(sc, "bip", bip, sizeof(bip));
		if (error != 0) {
			int32_t bcme = 0;
			size_t blen = sizeof(bcme);

			(void)bwfm_iovar_get(sc, "bcmerror", &bcme, &blen);
			device_printf(sc->sc_dev, "AP: bip 00-0f-ac-%u "
			    "refused: %d (firmware %d)\n", ap->fp_mgmt_suite,
			    error, (int32_t)le32toh(bcme));
		}
	}
	/* restarting a running BSS in place loses the 43236's next UP */
	if (atomic_load_bool(&sc->sc_ap_up))
		(void)bwfm_fmop_stop_ap(ic);
	atomic_store_bool(&sc->sc_ap_up, false);
	atomic_store_bool(&sc->sc_link_up, false);
	/* Rings keyed for the station mode's access point are no use now. */
	if (sc->sc_bus_ops->bs_flowring_purge != NULL)
		sc->sc_bus_ops->bs_flowring_purge(sc);
	(void)bwfm_iovar_set_int(sc, "mpc", 0);
	error = bwfm_dcmd_set_int(sc, BWFM_C_DOWN, 1);
	if (error == 0)
		atomic_store_bool(&sc->sc_wlc_up, false);
	(void)bwfm_dcmd_set_int(sc, BWFM_C_SET_INFRA, 1);
	error = bwfm_dcmd_set_int(sc, BWFM_C_SET_AP, 1);
	if (error != 0) {
		device_printf(sc->sc_dev, "AP: SET_AP failed: %d\n", error);
		goto up;
	}
	(void)bwfm_dcmd_set_int(sc, BWFM_C_SET_BCNPRD, ap->fp_bintval);
	(void)bwfm_dcmd_set_int(sc, BWFM_C_SET_DTIMPRD, ap->fp_dtim);
	error = bwfm_iovar_set_int(sc, "chanspec", chanspec);
	if (error != 0) {
		device_printf(sc->sc_dev, "AP: chanspec 0x%04x (channel %u) "
		    "refused: %d\n", chanspec, ap->fp_chan_ieee, error);
		goto unap;
	}
	/* mfp must follow wsec, or wsec overwrites it. */
	(void)bwfm_dcmd_set_int(sc, BWFM_C_SET_AUTH, BWFM_AUTH_OPEN);
	(void)bwfm_iovar_set_int(sc, "wsec", wsec);
	error = bwfm_iovar_set_int(sc, "mfp", mfp);
	if (error != 0 && mfp != BWFM_MFP_NONE) {
		device_printf(sc->sc_dev, "AP: mfp %u refused: %d\n", mfp,
		    error);
		goto unap;
	}
	(void)bwfm_iovar_set_int(sc, "wpa_auth", wpa_auth);
	error = bwfm_dcmd_set_int(sc, BWFM_C_UP, 1);
	if (error != 0) {
		device_printf(sc->sc_dev, "AP: WLC_UP failed: %d\n", error);
		goto unap;
	}
	atomic_store_bool(&sc->sc_wlc_up, true);

	memset(&join, 0, sizeof(join));
	join.ssid.len = htole32(ap->fp_ssidlen);
	memcpy(join.ssid.ssid, ap->fp_ssid, ap->fp_ssidlen);
	memset(join.assoc.bssid, 0xff, sizeof(join.assoc.bssid));
	error = bwfm_dcmd_set(sc, BWFM_C_SET_SSID, &join,
	    BWFM_JOIN_PARAMS_FIXED_SIZE);
	if (error != 0) {
		device_printf(sc->sc_dev, "AP: SET_SSID failed: %d\n", error);
		goto unap;
	}
	(void)bwfm_iovar_set_int(sc, "closednet", ap->fp_hidden ? 1 : 0);
	atomic_store_bool(&sc->sc_ap_up, true);
	/*
	 * The firmware writes its own RSN element into the beacon, with 16
	 * PTKSA replay counters since it runs WMM, and stations compare it
	 * with hostapd's copy in handshake message 3.  hostapd advertises
	 * 16 only with wmm_enabled=1; otherwise every station gives up
	 * with "IE in 3/4 msg does not match" and reason 17.
	 */
	if ((ap->fp_wpa & 2) != 0 && ap->fp_ielen != 0 &&
	    (ap->fp_rsncaps & 0x000c) != 0x000c)
		device_printf(sc->sc_dev, "AP: hostapd's RSN element differs "
		    "from the firmware's beacon (replay counters); stations "
		    "will fail the handshake.  Set wmm_enabled=1 in "
		    "hostapd.conf\n");
	device_printf(sc->sc_dev, "AP: \"%.*s\" up on channel %u "
	    "(chanspec 0x%04x), wsec 0x%x wpa_auth 0x%x mfp %u\n",
	    ap->fp_ssidlen, ap->fp_ssid, ap->fp_chan_ieee, chanspec, wsec,
	    wpa_auth, mfp);
	return (0);

unap:
	(void)bwfm_dcmd_set_int(sc, BWFM_C_DOWN, 1);
	(void)bwfm_dcmd_set_int(sc, BWFM_C_SET_AP, 0);
up:
	if (ic->ic_nrunning > 0 &&
	    bwfm_dcmd_set_int(sc, BWFM_C_UP, 1) == 0)
		atomic_store_bool(&sc->sc_wlc_up, true);
	return (error);
}

/* Take the BSS down and put the firmware back in station mode. */
static int
bwfm_fmop_stop_ap(struct ieee80211com *ic)
{
	struct bwfm_softc *sc = ic->ic_softc;
	int error;

	if (BWFM_DYING(sc))
		return (0);
	atomic_store_bool(&sc->sc_ap_up, false);
	/* Every station's rings, and the broadcast ring, go with the BSS. */
	if (sc->sc_bus_ops->bs_flowring_purge != NULL)
		sc->sc_bus_ops->bs_flowring_purge(sc);
	if (bwfm_dcmd_set_int(sc, BWFM_C_DOWN, 1) == 0)
		atomic_store_bool(&sc->sc_wlc_up, false);
	error = bwfm_dcmd_set_int(sc, BWFM_C_SET_AP, 0);
	(void)bwfm_iovar_set_int(sc, "wsec", 0);
	(void)bwfm_iovar_set_int(sc, "wpa_auth", 0);
	(void)bwfm_iovar_set_int(sc, "mfp", BWFM_MFP_NONE);
	if (ic->ic_nrunning > 0 &&
	    bwfm_dcmd_set_int(sc, BWFM_C_UP, 1) == 0)
		atomic_store_bool(&sc->sc_wlc_up, true);
	device_printf(sc->sc_dev, "AP: stopped, SET_AP 0 rc=%d\n", error);
	return (error);
}

/* Send a station away (all of them for the broadcast address). */
static int
bwfm_fmop_sta_deauth(struct ieee80211com *ic, const uint8_t mac[6],
    uint16_t reason)
{
	struct bwfm_softc *sc = ic->ic_softc;
	struct bwfm_scb_val_le sv;
	int error;

	if (!atomic_load_bool(&sc->sc_ap_up))
		return (0);
	memset(&sv, 0, sizeof(sv));
	sv.val = htole32(reason);
	memcpy(sv.ea, mac, sizeof(sv.ea));
	error = bwfm_dcmd_set(sc, BWFM_C_SCB_DEAUTHENTICATE_FOR_REASON,
	    &sv, sizeof(sv));
	device_printf(sc->sc_dev,
	    "AP: deauth %6D reason %u rc=%d\n", mac, ":", reason,
	    error);
	return (error);
}

/*
 * How long the firmware has heard nothing from a station of our access
 * point: the "sta_info" iovar with the station's address as its
 * parameter, as Linux brcmfmac's brcmf_cfg80211_get_station reads it
 * for hostapd.  The reply is struct brcmf_sta_info_le, which is not
 * packed: ver, len, cap (2 bytes each, then 2 of padding), flags at 8,
 * idle in seconds at 12 and the station's address at 16.  The address
 * must come back as asked, or the layout is not the one expected.
 */
#define	BWFM_STA_INFO_IDLE	12
#define	BWFM_STA_INFO_EA	16

static int
bwfm_fmop_sta_idle(struct ieee80211com *ic, const uint8_t mac[6],
    uint32_t *idle_sec)
{
	struct bwfm_softc *sc = ic->ic_softc;
	uint8_t buf[256];
	size_t len = sizeof(buf);
	int error;

	if (!atomic_load_bool(&sc->sc_ap_up))
		return (ENXIO);
	memset(buf, 0, sizeof(buf));
	error = bwfm_iovar_get_with_params(sc, "sta_info", mac, 6, buf, &len);
	if (error != 0)
		return (error);
	if (len < BWFM_STA_INFO_EA + 6 ||
	    memcmp(buf + BWFM_STA_INFO_EA, mac, 6) != 0)
		return (EIO);
	*idle_sec = le32dec(buf + BWFM_STA_INFO_IDLE);
	return (0);
}

/*
 * Firmware events while we are an access point.  Stations come and go
 * through the *_IND events, which carry the station's address, and for
 * (re)association its request's elements.  Returns true when the event
 * was an AP event and is dealt with.
 */
static bool
bwfm_handle_ap_event(struct bwfm_softc *sc, const struct bwfm_event_msg *emsg,
    uint32_t evtype, uint32_t status, const uint8_t *data, size_t datalen)
{
	struct ieee80211com *ic = &sc->sc_ic;
	uint32_t reason = be32toh(emsg->reason);

	switch (evtype) {
	case BWFM_E_ASSOC_IND:
	case BWFM_E_REASSOC_IND:
		device_printf(sc->sc_dev,
		    "AP: %s %6D status=%u reason=%u ies=%zu\n",
		    evtype == BWFM_E_ASSOC_IND ? "ASSOC_IND" : "REASSOC_IND",
		    emsg->addr, ":", status, reason, datalen);
		if (status == BWFM_E_STATUS_SUCCESS && reason == 0)
			ieee80211_fmac_sta_join(ic, emsg->addr, data, datalen,
			    evtype == BWFM_E_REASSOC_IND);
		return (true);
	case BWFM_E_DEAUTH_IND:
	case BWFM_E_DISASSOC_IND:
	case BWFM_E_DEAUTH:
	case BWFM_E_TYPE_DISASSOC:
		device_printf(sc->sc_dev,
		    "AP: station %6D left (event %u reason %u)\n",
		    emsg->addr, ":", evtype, reason);
		ieee80211_fmac_sta_leave(ic, emsg->addr, (uint16_t)reason);
		if (sc->sc_bus_ops->bs_peer_gone != NULL)
			sc->sc_bus_ops->bs_peer_gone(sc, emsg->addr);
		return (true);
	case BWFM_E_AUTH_IND:
	case BWFM_E_TYPE_AUTH:
	case BWFM_E_TYPE_ASSOC:
	case BWFM_E_TYPE_SET_SSID:
	case BWFM_E_TYPE_LINK:
	case BWFM_E_TYPE_JOIN:
		BWFM_DPRINTF(sc, BWFM_DEBUG_AP,
		    "AP: event %u %6D status=%u reason=%u "
		    "flags=0x%x\n", evtype, emsg->addr, ":", status, reason,
		    be16toh(emsg->flags));
		return (true);
	default:
		return (false);
	}
}

/*
 * External SAE, as Linux brcmfmac does it with firmware cap "sae_ext"
 * (raspberrypi/linux "brcmfmac: Add sae_ext WPA3 support"): the host's
 * Authentication frames go to the firmware through "mgmt_frame", which
 * wants the frame body without its 24-byte header, and the outcome
 * through "auth_status", after which the firmware associates.
 */
static int
bwfm_fmop_mgmt_tx(struct ieee80211com *ic, const uint8_t *frame, size_t len,
    uint16_t chan)
{
	struct bwfm_softc *sc = ic->ic_softc;
	const struct ieee80211_frame *wh = (const struct ieee80211_frame *)frame;
	struct bwfm_mf_params *mf;
	size_t blen, mlen;
	int error;

	if (len < sizeof(*wh) || len > IEEE80211_MGMT_TX_MAXLEN)
		return (EINVAL);
	blen = len - sizeof(*wh);
	mlen = sizeof(*mf) + blen;
	mf = malloc(mlen, M_DEVBUF, M_WAITOK | M_ZERO);
	mf->dwell_time = htole32(BWFM_MGMT_AUTH_DWELL_MS);
	mf->len = htole16(blen);
	memcpy(&mf->frame_control, wh->i_fc, 2);
	mf->channel = htole16(chan);
	IEEE80211_ADDR_COPY(mf->da, wh->i_addr1);
	IEEE80211_ADDR_COPY(mf->bssid, wh->i_addr3);
	mf->packet_id = htole32(atomic_fetchadd_32(&sc->sc_mgmt_pktid, 1));
	memcpy(mf->data, frame + sizeof(*wh), blen);
	error = bwfm_iovar_set(sc, "mgmt_frame", mf, mlen);
	device_printf(sc->sc_dev,
	    "SAE: mgmt_frame to %6D seq %u len %zu chan %u "
	    "rc=%d\n", wh->i_addr1, ":",
	    blen >= 4 ? le16dec(frame + sizeof(*wh) + 2) : 0, blen, chan,
	    error);
	free(mf, M_DEVBUF);
	return (error);
}

static int
bwfm_fmop_extauth_status(struct ieee80211com *ic, uint16_t status,
    const uint8_t bssid[IEEE80211_ADDR_LEN], const uint8_t *ssid,
    size_t ssid_len)
{
	struct bwfm_softc *sc = ic->ic_softc;
	struct bwfm_auth_req_status st;
	int error;

	memset(&st, 0, sizeof(st));
	st.flags = htole16(status == IEEE80211_STATUS_SUCCESS ?
	    BWFM_EXTAUTH_SUCCESS : BWFM_EXTAUTH_FAIL);
	IEEE80211_ADDR_COPY(st.peer_mac, bssid);
	ssid_len = MIN(ssid_len, sizeof(st.ssid));
	st.ssid_len = htole32(ssid_len);
	memcpy(st.ssid, ssid, ssid_len);
	error = bwfm_iovar_set(sc, "auth_status", &st, sizeof(st));
	device_printf(sc->sc_dev, "SAE with %6D %s (status %u), "
	    "auth_status rc=%d\n", bssid, ":",
	    status == IEEE80211_STATUS_SUCCESS ? "done" : "failed", status,
	    error);
	return (error);
}

/* The PMKSA list goes to the firmware whole, as Linux brcmf_update_pmklist. */
static int
bwfm_fmop_set_pmksa(struct ieee80211com *ic,
    const struct ieee80211_fmac_pmksa *list, int n)
{
	struct bwfm_softc *sc = ic->ic_softc;
	struct bwfm_pmk_list pl;
	int error, i;

	if (n > BWFM_MAXPMKID)
		return (EINVAL);
	memset(&pl, 0, sizeof(pl));
	pl.npmk = htole32(n);
	for (i = 0; i < n; i++) {
		IEEE80211_ADDR_COPY(pl.pmk[i].bssid, list[i].pm_bssid);
		memcpy(pl.pmk[i].pmkid, list[i].pm_pmkid,
		    sizeof(pl.pmk[i].pmkid));
	}
	error = bwfm_iovar_set(sc, "pmkid_info", &pl, sizeof(pl));
	device_printf(sc->sc_dev, "pmkid_info: %d entr%s rc=%d\n", n,
	    n == 1 ? "y" : "ies", error);
	return (error);
}

static const struct ieee80211_fullmac_ops bwfm_fmops = {
	.fmop_name	   = "bwfm",
	.fmop_scan_start   = bwfm_fmop_scan_start,
	.fmop_scan_cancel  = bwfm_fmop_scan_cancel,
	.fmop_assoc	   = bwfm_fmop_assoc,
	.fmop_disassoc	   = bwfm_fmop_disassoc,
	.fmop_set_key	   = bwfm_fmop_set_key,
	.fmop_del_key	   = bwfm_fmop_del_key,
	.fmop_set_country  = bwfm_fmop_set_country,
	.fmop_set_powersave = bwfm_fmop_set_powersave,
	.fmop_get_signal   = bwfm_fmop_get_signal,
	.fmop_set_pmk      = bwfm_fmop_set_pmk,
	.fmop_start_ap     = bwfm_fmop_start_ap,
	.fmop_stop_ap      = bwfm_fmop_stop_ap,
	.fmop_sta_deauth   = bwfm_fmop_sta_deauth,
	.fmop_sta_idle     = bwfm_fmop_sta_idle,
	.fmop_mgmt_tx      = bwfm_fmop_mgmt_tx,
	.fmop_extauth_status = bwfm_fmop_extauth_status,
	.fmop_set_pmksa    = bwfm_fmop_set_pmksa,
};

/*
 * Firmware roaming thresholds, as Linux brcmfmac's brcmf_dongle_roam
 * sets them: WLC_SET_ROAM_TRIGGER and WLC_SET_ROAM_DELTA, each with the
 * value and the band (all).  The firmware roams on its own; roam_off is
 * left alone (see bwfm_runtime_iovars).
 */
static int
bwfm_apply_roam(struct bwfm_softc *sc)
{
	uint32_t v[2];
	int error, error2;

	v[0] = htole32((uint32_t)sc->sc_roam_trigger);
	v[1] = htole32(BWFM_BAND_ALL);
	error = bwfm_dcmd_set(sc, BWFM_C_SET_ROAM_TRIGGER, v, sizeof(v));
	v[0] = htole32((uint32_t)sc->sc_roam_delta);
	error2 = bwfm_dcmd_set(sc, BWFM_C_SET_ROAM_DELTA, v, sizeof(v));
	device_printf(sc->sc_dev,
	    "roam trigger %d dBm (rc=%d) delta %d dB (rc=%d)\n",
	    sc->sc_roam_trigger, error, sc->sc_roam_delta, error2);
	return (error != 0 ? error : error2);
}

/*
 * The firmware roamed (BWFM_E_ROAM): read the BSS it is on now, as
 * Linux brcmfmac's brcmf_bss_roaming_done does, and hand it to the
 * FullMAC framework, which moves net80211 and tells wpa_supplicant.
 */
static void
bwfm_roam_task(void *arg, int pending __unused)
{
	struct bwfm_softc *sc = arg;
	struct ieee80211_fmac_bss bb;
	const struct bwfm_bss_info *bss;
	uint8_t *buf;
	size_t len;
	int rc;

	if (!BWFM_IC_UP(sc) || BWFM_DYING(sc))
		return;
	buf = malloc(1024, M_BWFM, M_WAITOK | M_ZERO);
	/* GET_BSS_INFO wants the buffer size in its first word. */
	*(uint32_t *)buf = htole32(1024);
	len = 1024;
	rc = bwfm_dcmd_get(sc, BWFM_C_GET_BSS_INFO, buf, &len);
	if (rc != 0 || len < 4 + sizeof(*bss)) {
		device_printf(sc->sc_dev, "roam: GET_BSS_INFO failed (%d)\n",
		    rc);
		goto out;
	}
	bss = (const struct bwfm_bss_info *)(buf + 4);
	rc = bwfm_bss_to_fmac(sc, bss, (uint32_t)(len - 4),
	    (int16_t)le16toh(bss->rssi), &bb);
	if (rc != 0) {
		device_printf(sc->sc_dev, "roam: BSS info unusable (%d)\n",
		    rc);
		goto out;
	}
	/* Joins from now on mean the new AP. */
	memcpy(sc->sc_join_bssid, bss->bssid, sizeof(sc->sc_join_bssid));
	bwfm_assoc_ies(sc);
	rc = ieee80211_fmac_roamed(&sc->sc_ic, &bb);
	device_printf(sc->sc_dev, "roam: now on %6D channel %u (%d)\n",
	    bss->bssid, ":", bss->ctl_ch, rc);
out:
	free(buf, M_BWFM);
}

/*
 * Whether the firmware's "cap" iovar, a space-separated list of feature
 * names, includes `name`.  The BCM43455 and BCM43602 firmware list mfp;
 * the 2011 BCM43236 does not.
 */
static bool
bwfm_fw_has_cap(struct bwfm_softc *sc, const char *name)
{
	char buf[512], *p, *tok;
	size_t len = sizeof(buf) - 1;

	memset(buf, 0, sizeof(buf));
	if (bwfm_iovar_get(sc, "cap", buf, &len) != 0)
		return (false);
	buf[sizeof(buf) - 1] = '\0';
	p = buf;
	while ((tok = strsep(&p, " \t\n")) != NULL)
		if (strcmp(tok, name) == 0)
			return (true);
	return (false);
}

/* set up the driver and attach it to the wifi stack */
int
bwfm_attach(struct bwfm_softc *sc)
{
	struct ieee80211com *ic;

	/*
	 * Mutexes + ctl_pending TAILQ are owned by the transport attach,
	 * so they survive a failure after kproc_create.  Re-initing them
	 * here would clobber pointers the ctlrx thread is already using.
	 */
	TASK_INIT(&sc->sc_scan_done_task, 0, bwfm_scan_done_task, sc);
	TASK_INIT(&sc->sc_link_task, 0, bwfm_link_task, sc);
	TIMEOUT_TASK_INIT(taskqueue_thread, &sc->sc_assoc_task, 0,
	    bwfm_assoc_task, sc);
	TASK_INIT(&sc->sc_disassoc_task, 0, bwfm_disassoc_task, sc);
	TASK_INIT(&sc->sc_post_assoc_task, 0, bwfm_post_assoc_task, sc);
	TASK_INIT(&sc->sc_roam_task, 0, bwfm_roam_task, sc);
	TASK_INIT(&sc->sc_key_task, 0, bwfm_key_task, sc);
	TIMEOUT_TASK_INIT(taskqueue_thread, &sc->sc_lh_task, 0,
	    bwfm_linkcheck_task, sc);
	sc->sc_lh_secs = 20;
	mtx_init(&sc->sc_key_mtx, "bwfm key", NULL, MTX_DEF);
	sx_init(&sc->sc_drain_sx, "bwfm drain");
	TAILQ_INIT(&sc->sc_key_ops);
	sc->sc_eapol_settle_ms = 30;
	sc->sc_tasks_inited = true;

	ic = &sc->sc_ic;
	ic->ic_softc = sc;
	ic->ic_name = device_get_nameunit(sc->sc_dev);
	ic->ic_phytype = IEEE80211_T_OFDM;
	ic->ic_opmode = IEEE80211_M_STA;
	ic->ic_caps =
	    IEEE80211_C_STA |
	    IEEE80211_C_WPA;

	/*
	 * Advertise the WPA2 ciphers we can install on the chip via
	 * the "wsec_key" iovar.  This lets userspace wpa_supplicant negotiate
	 * RSN with WPA2-PSK + CCMP and then call iv_key_set with these key
	 * types.  TKIP is added too because some legacy APs require it for the
	 * GTK even when CCMP is the pairwise cipher.
	 */
	ic->ic_cryptocaps =
	    IEEE80211_CRYPTO_AES_CCM |
	    IEEE80211_CRYPTO_TKIP |
	    IEEE80211_CRYPTO_WEP;
	/* 802.11w: the firmware signs and checks management frames. */
	if (bwfm_fw_has_cap(sc, "mfp"))
		ic->ic_cryptocaps |= IEEE80211_CRYPTO_BIP_CMAC_128;

	bwfm_query_radio(sc);
	bwfm_query_ht(sc);
	/*
	 * The firmware aggregates on its own, so no A-MPDU or A-MSDU
	 * capability for net80211 to negotiate.
	 */
	if (sc->sc_radio_ht) {
		ic->ic_htcaps = IEEE80211_HTC_HT | IEEE80211_HTCAP_SHORTGI20 |
		    IEEE80211_HTCAP_MAXAMSDU_3839 | IEEE80211_HTCAP_SMPS_OFF;
		if ((sc->sc_radio_bw2g | sc->sc_radio_bw5g) & BWFM_BW_40MHZ_BIT)
			ic->ic_htcaps |= IEEE80211_HTCAP_CHWIDTH40 |
			    IEEE80211_HTCAP_SHORTGI40;
		ic->ic_txstream = ic->ic_rxstream = sc->sc_radio_nchains;
	}
	if (sc->sc_radio_vht) {
		uint32_t mcs = 0;
		int i;

		for (i = 0; i < 8; i++)
			mcs |= (i < sc->sc_radio_nchains ?
			    IEEE80211_VHT_MCS_SUPPORT_0_9 :
			    IEEE80211_VHT_MCS_NOT_SUPPORTED) << (i * 2);
		ic->ic_flags_ext |= IEEE80211_FEXT_VHT;
		ic->ic_vht_cap.vht_cap_info = IEEE80211_VHTCAP_MAX_MPDU_LENGTH_3895 |
		    IEEE80211_VHTCAP_SHORT_GI_80;
		ic->ic_vht_cap.supp_mcs.rx_mcs_map = mcs;
		ic->ic_vht_cap.supp_mcs.tx_mcs_map = mcs;
	}
	bwfm_getradiocaps(ic, IEEE80211_CHAN_MAX, &ic->ic_nchans,
	    ic->ic_channels);

	IEEE80211_ADDR_COPY(ic->ic_macaddr, sc->sc_macaddr);

	ieee80211_ifattach(ic);
	atomic_thread_fence_rel();
	atomic_store_bool(&sc->sc_ic_attached, true);
	atomic_store_rel_int(&sc->sc_rx_closed, 0);	/* after a detach */

	ic->ic_vap_create = bwfm_vap_create;
	ic->ic_vap_delete = bwfm_vap_delete;
	ic->ic_parent = bwfm_parent;
	ic->ic_transmit = bwfm_transmit;
	ic->ic_raw_xmit = bwfm_raw_xmit;
	ic->ic_set_channel = bwfm_set_channel;
	/* ic_scan_start / ic_scan_end belong to the FullMAC framework. */
	ic->ic_getradiocaps = bwfm_getradiocaps;
	ic->ic_update_promisc = bwfm_update_promisc;
	ic->ic_update_mcast = bwfm_update_mcast;

	/*
	 * Attach the FullMAC framework last, once the ic methods are set:
	 * it takes over ic_scan_start / ic_scan_end and wraps
	 * ic_vap_create, so each vap gets the framework's shims and
	 * defaults.  Its ops are bwfm_fmops minus what the transport
	 * cannot do.
	 */
	sc->sc_fmops = bwfm_fmops;
	if (sc->sc_bus_ops->bs_no_powersave)
		sc->sc_fmops.fmop_set_powersave = NULL;
	if (sc->sc_bus_ops->bs_no_hostap) {
		sc->sc_fmops.fmop_start_ap = NULL;
		sc->sc_fmops.fmop_stop_ap = NULL;
		sc->sc_fmops.fmop_sta_deauth = NULL;
		sc->sc_fmops.fmop_sta_idle = NULL;
	}
	/* WPA3: firmware that hands SAE to the host (wpa_supplicant). */
	sc->sc_ext_sae = bwfm_fw_has_cap(sc, "sae_ext");
	if (!sc->sc_ext_sae) {
		sc->sc_fmops.fmop_mgmt_tx = NULL;
		sc->sc_fmops.fmop_extauth_status = NULL;
		sc->sc_fmops.fmop_set_pmksa = NULL;
	}
	if (ieee80211_fmac_attach(ic, &sc->sc_fmops) != 0)
		device_printf(sc->sc_dev, "FullMAC framework attach failed\n");

	/*
	 * Tell devd the device is ready for a vap.  The firmware can come up
	 * after rc's netif has already created the wlans_<dev> interfaces,
	 * or the device can be plugged in later; etc/devd/bwfm.conf creates
	 * them on this event.
	 */
	devctl_notify("BWFM", device_get_nameunit(sc->sc_dev), "ATTACH", NULL);

	return (0);
}

/*
 * Look up the BSS we just joined in net80211's scan cache and call
 * ieee80211_sta_join with it.  sta_join sets ic_curchan + builds an
 * iv_bss node + transitions vap state, which is exactly the
 * scaffolding our deferred link task needs before it can call
 * ieee80211_new_state(RUN) without NULL-derefing in sync_curchan.
 *
 * The scan cache must be populated for this to work: the caller is
 * expected to have run a scan first.
 */
struct bwfm_mlme_lookup {
	const uint8_t			*bssid;
	const char			*ssid;
	uint8_t				 ssid_len;
	bool				 found;
	struct ieee80211_scan_entry	 se;
};

/* scan-cache callback: match one saved AP entry */
static void
bwfm_mlme_iter(void *arg, const struct ieee80211_scan_entry *se)
{
	struct bwfm_mlme_lookup *l = arg;

	if (l->found)
		return;
	if (!IEEE80211_ADDR_EQ(l->bssid, se->se_macaddr))
		return;
	if (l->ssid_len != 0) {
		if (se->se_ssid[1] != l->ssid_len)
			return;
		if (memcmp(l->ssid, se->se_ssid + 2, l->ssid_len) != 0)
			return;
	}
	/*
	 * Copy the entry, but give the copy its own IE buffer.  The struct
	 * copy shares se_ies.data with the scan entry; ieee80211_ies_init
	 * would reuse that buffer (same length) and ieee80211_ies_cleanup in
	 * bwfm_sta_join_from_cache would free it under the live entry, a
	 * use-after-free that corrupts net80211's scan list.  net80211's own
	 * mlmelookup clears the pointer first for the same reason.
	 */
	l->se = *se;
	l->se.se_ies.data = NULL;
	l->se.se_ies.len = 0;
	if (ieee80211_ies_init(&l->se.se_ies, se->se_ies.data,
	    se->se_ies.len))
		ieee80211_ies_expand(&l->se.se_ies);
	l->found = true;
}

static int
bwfm_sta_join_from_cache(struct bwfm_softc *sc)
{
	struct ieee80211vap *vap;
	struct bwfm_mlme_lookup lookup;
	int rv;

	if (!BWFM_IC_UP(sc))
		return (ENXIO);
	vap = TAILQ_FIRST(&sc->sc_ic.ic_vaps);
	if (vap == NULL)
		return (ENXIO);

	memset(&lookup, 0, sizeof(lookup));
	lookup.bssid = sc->sc_join_bssid;
	lookup.ssid = sc->sc_join_ssid;
	lookup.ssid_len = sc->sc_join_ssid_len;
	ieee80211_scan_iterate(vap, bwfm_mlme_iter, &lookup);
	if (!lookup.found) {
		device_printf(sc->sc_dev,
		    "sta_join: BSS %02x:%02x:%02x:%02x:%02x:%02x not in "
		    "scan cache: run a scan first\n",
		    sc->sc_join_bssid[0], sc->sc_join_bssid[1],
		    sc->sc_join_bssid[2], sc->sc_join_bssid[3],
		    sc->sc_join_bssid[4], sc->sc_join_bssid[5]);
		return (ENOENT);
	}
	/*
	 * No join on a vap that is down: it would swap iv_bss and the
	 * channel for a move to AUTH that fmac_newstate refuses.  The com
	 * lock keeps a down from landing between the check and the join.
	 */
	IEEE80211_LOCK(&sc->sc_ic);
	if (sc->sc_ic.ic_nrunning == 0) {
		IEEE80211_UNLOCK(&sc->sc_ic);
		ieee80211_ies_cleanup(&lookup.se.se_ies);
		device_printf(sc->sc_dev,
		    "sta_join: no vap running, not joined\n");
		return (ENETDOWN);
	}
	rv = ieee80211_sta_join(vap, lookup.se.se_chan, &lookup.se);
	IEEE80211_UNLOCK(&sc->sc_ic);
	ieee80211_ies_cleanup(&lookup.se.se_ies);
	if (rv == 0) {
		device_printf(sc->sc_dev, "sta_join refused the entry\n");
		return (EIO);
	}
	device_printf(sc->sc_dev, "sta_join queued (ic_curchan now set)\n");
	return (0);
}

/*
 * Bring the firmware to the operating point net80211 expects.  Order:
 *   BWFM_C_UP            - data plane up
 *   event_msgs           - subscribe to the events the driver demuxes
 *   country = "US"       - regulatory domain (most blobs refuse to scan
 *                          until country is programmed)
 *   sup_wpa = 0          - host-side EAPOL mode for fresh credentials
 *
 * Called from each transport's attach once the BCDC path is alive.
 * All errors are non-fatal; the transport logs them and continues.
 */
/*
 * CLM (Country Locale Matrix) blob upload via the "clmload" iovar.
 *
 * Mirrors Linux brcmf_c_process_clm_blob + brcmf_c_download_blob.  The
 * BCM43455 chip's TX is restricted to a small default set without this
 * regulatory blob: the chip reports PROBERESP_MSG from the AP but never
 * transmits an AUTH frame, because its regulatory data forbids the
 * operation on the target channel.
 *
 * Walks the blob in MAX_CHUNK_LEN-sized chunks; each chunk wraps the
 * payload in struct bwfm_dload_data and sends via iovar_set("clmload").
 * First chunk has DL_BEGIN, last has DL_END (both set if the whole blob
 * fits in one chunk).
 *
 * fwname comes from the per-chip table; the blob registers as
 * "<fwname>.clm_blob" (see sys/modules/brcmfmac43455_fw/Makefile).
 */
static int
bwfm_upload_clm_blob(struct bwfm_softc *sc, const char *fwname)
{
	const struct firmware *fw;
	struct bwfm_dload_data *hdr;
	char blobname[64];
	size_t hdrsz, bufsz, off;
	uint16_t flag;
	int error;

	if (snprintf(blobname, sizeof(blobname), "%s.clm_blob", fwname) >=
	    (int)sizeof(blobname))
		return (ENAMETOOLONG);
	fw = firmware_get(blobname);
	if (fw == NULL) {
		device_printf(sc->sc_dev,
		    "clmload: no %s firmware registered; chip's TX limited "
		    "to default regulatory set (no AUTH on most channels)\n",
		    blobname);
		return (ENOENT);
	}
	device_printf(sc->sc_dev, "clmload: uploading %s (%zu bytes)\n",
	    blobname, fw->datasize);

	hdrsz = sizeof(*hdr);
	bufsz = hdrsz + BWFM_DLOAD_MAX_CHUNK_LEN;
	hdr = malloc(bufsz, M_BWFM, M_WAITOK | M_ZERO);

	off = 0;
	flag = BWFM_DL_BEGIN;
	error = 0;
	while (off < fw->datasize) {
		size_t chunk = fw->datasize - off;
		if (chunk > BWFM_DLOAD_MAX_CHUNK_LEN)
			chunk = BWFM_DLOAD_MAX_CHUNK_LEN;
		else
			flag |= BWFM_DL_END;

		memcpy(hdr->data, (const uint8_t *)fw->data + off, chunk);

		hdr->flag = htole16(flag |
		    (BWFM_DLOAD_HANDLER_VER << BWFM_DLOAD_FLAG_VER_SHIFT));
		hdr->dload_type = htole16(BWFM_DL_TYPE_CLM);
		hdr->len = htole32((uint32_t)chunk);
		hdr->crc = 0;

		error = bwfm_iovar_set(sc, "clmload", hdr, hdrsz + chunk);
		if (error != 0) {
			device_printf(sc->sc_dev,
			    "clmload: chunk@%zu (%zu bytes) failed rc=%d\n",
			    off, chunk, error);
			break;
		}
		off += chunk;
		flag &= ~BWFM_DL_BEGIN;
	}

	free(hdr, M_BWFM);
	firmware_put(fw, 0);
	if (error == 0)
		device_printf(sc->sc_dev, "clmload: %zu bytes uploaded OK\n",
		    fw->datasize);
	return (error);
}

/* load the CLM blob and set the country, before bwfm_attach reads chanspecs */
void
bwfm_regulatory_init(struct bwfm_softc *sc)
{
	uint8_t country[4] = { 'U', 'S', 0, 0 };
	int error;

	/*
	 * The blob is named after sc_fw_basename, set by the transport at
	 * attach time (SDIO: brcmfmac<n>-sdio; USB: brcmfmac<n>b).
	 * Skipping when the basename is empty is non-fatal: the 2011 BCM43236
	 * blob ships without a CLM and chips with working defaults scan
	 * + AUTH without one.
	 */
	if (sc->sc_fw_basename[0] != '\0')
		(void)bwfm_upload_clm_blob(sc, sc->sc_fw_basename);

	/*
	 * US until a vap exists: ifconfig's create writes the vap's
	 * regdomain back (setdefregdomain), and that reaches the chip
	 * through bwfm_fmop_set_country.
	 */
	error = bwfm_iovar_set(sc, "country", country, sizeof(country));
	device_printf(sc->sc_dev, "country=US iovar rc=%d\n", error);
}

/* program the firmware's default settings after startup */
void
bwfm_runtime_iovars(struct bwfm_softc *sc)
{
	uint8_t mask[BWFM_EVENT_MASK_LEN];
	uint32_t v;
	int error;

	v = htole32(1);
	error = bwfm_dcmd_set(sc, BWFM_C_UP, &v, sizeof(v));
	device_printf(sc->sc_dev, "BWFM_C_UP rc=%d\n", error);

	memset(mask, 0, sizeof(mask));
#define	SETBIT(m, b)	((m)[(b) / 8] |= 1u << ((b) % 8))
	SETBIT(mask, BWFM_E_IF);
	SETBIT(mask, BWFM_E_TYPE_SET_SSID);	/* primary linkup signal */
	SETBIT(mask, BWFM_E_TYPE_JOIN);
	SETBIT(mask, BWFM_E_TYPE_LINK);
	SETBIT(mask, BWFM_E_TYPE_AUTH);
	SETBIT(mask, BWFM_E_TYPE_ASSOC);
	SETBIT(mask, BWFM_E_DEAUTH);
	SETBIT(mask, BWFM_E_TYPE_DISASSOC);
	SETBIT(mask, BWFM_E_TYPE_ESCAN_RESULT);
	SETBIT(mask, BWFM_E_AUTH_IND);		/* access point */
	SETBIT(mask, BWFM_E_DEAUTH_IND);
	SETBIT(mask, BWFM_E_ASSOC_IND);
	SETBIT(mask, BWFM_E_REASSOC_IND);
	SETBIT(mask, BWFM_E_DISASSOC_IND);
	SETBIT(mask, BWFM_E_ROAM);
#undef SETBIT
	error = bwfm_iovar_set(sc, "event_msgs", mask, sizeof(mask));
	device_printf(sc->sc_dev, "event_msgs iovar rc=%d\n", error);

	/*
	 * External SAE's events are numbered past 127, beyond what
	 * "event_msgs" covers; they need "event_msgs_ext".
	 */
	if (bwfm_fw_has_cap(sc, "sae_ext")) {
		struct bwfm_eventmsgs_ext em;

		memset(&em, 0, sizeof(em));
		em.ver = BWFM_EVENTMSGS_VER;
		em.command = BWFM_EVENTMSGS_SET_MASK;
		em.len = BWFM_EVENT_MASK_EXT_LEN;
		memcpy(em.mask, mask, sizeof(mask));
		em.mask[BWFM_E_EXT_AUTH_REQ / 8] |=
		    1u << (BWFM_E_EXT_AUTH_REQ % 8);
		em.mask[BWFM_E_EXT_AUTH_FRAME_RX / 8] |=
		    1u << (BWFM_E_EXT_AUTH_FRAME_RX % 8);
		em.mask[BWFM_E_MGMT_FRAME_TXSTATUS / 8] |=
		    1u << (BWFM_E_MGMT_FRAME_TXSTATUS % 8);
		error = bwfm_iovar_set(sc, "event_msgs_ext", &em, sizeof(em));
		device_printf(sc->sc_dev,
		    "event_msgs_ext (external SAE) rc=%d\n", error);
	}

	/*
	 * Probe the sup_wpa iovar.  We prefer host-side EAPOL at
	 * bringup (sup_wpa=0), but some fw revisions reject the set
	 * (BCM43455 fw 7.45.x returns -23, BCME_UNSUPPORTED: that build
	 * has no in-firmware supplicant).  If the set fails, try a get.  If the iovar
	 * exists, we can toggle it at join time.  If the get also fails,
	 * the fw lacks the iovar entirely and only host-side EAPOL works.  Record the
	 * observed state in sc_sup_wpa_ok / sc_sup_wpa_current.
	 */
	v = htole32(0);
	error = bwfm_iovar_set(sc, "sup_wpa", &v, sizeof(v));
	if (error == 0) {
		sc->sc_sup_wpa_ok = true;
		sc->sc_sup_wpa_current = 0;
		device_printf(sc->sc_dev,
		    "sup_wpa=0 iovar ok (host-side EAPOL)\n");
	} else {
		size_t glen = sizeof(v);
		int gerror;

		v = 0;
		gerror = bwfm_iovar_get(sc, "sup_wpa", &v, &glen);
		if (gerror == 0) {
			sc->sc_sup_wpa_ok = true;
			sc->sc_sup_wpa_current = le32toh(v);
			device_printf(sc->sc_dev,
			    "sup_wpa: set=0 rc=%d rejected, get=%u; "
			    "keeping fw default and toggling at join\n",
			    error, sc->sc_sup_wpa_current);
		} else {
			sc->sc_sup_wpa_ok = false;
			sc->sc_sup_wpa_current = 0;
			device_printf(sc->sc_dev,
			    "sup_wpa iovar unavailable (set rc=%d get "
			    "rc=%d): host-side EAPOL only, wsec_pmk "
			    "installs may fail on fw that requires "
			    "in-firmware supplicant\n", error, gerror);
		}
	}

	/*
	 * Hardening for the 2011 BCM43236 blob.  Only the iovars the
	 * firmware actually accepts go here; tdls/wps iovars are absent
	 * from this firmware revision (Cypress added them later) and
	 * p2p_disc rejects a uint32 write: its argument shape is
	 * undocumented for this blob, so leave it to manual probing via
	 * dev.bwfm.<n>.iovar_set.  See SECURITY.md for the CVE backlog
	 * this firmware predates.
	 *
	 *   mpc=0        - radio stays on; closes the RX-window-gone
	 *                  class of attacks at the cost of more power
	 *
	 * roam_off=1 would close the on-chip beacon-parser surface too,
	 * but breaks joins; see below.
	 */
	v = htole32(0);
	error = bwfm_iovar_set(sc, "mpc", &v, sizeof(v));
	device_printf(sc->sc_dev, "harden mpc=0 rc=%d\n", error);
	/*
	 * mfp=0 (MFP_NONE).  Chip-default on BCM43455 fw 7.45.98 is
	 * mfp=1 (MFP_CAPABLE), which makes the chip advertise PMF in
	 * its assoc-req IEs and refuse to associate to a non-PMF AP.
	 * For a vanilla WPA2-PSK/CCMP target (hostapd's default, no
	 * ieee80211w) the chip emits SET_SSID rc=0 then silently
	 * never fires AUTH because PMF can't be negotiated.  Set
	 * MFP_NONE at attach so any join path (open or WPA2)
	 * lands cleanly.  bwfm_join_wpa2_host_eapol sets mfp again
	 * per join, from the RSN IE.
	 */
	v = htole32(0);
	error = bwfm_iovar_set(sc, "mfp", &v, sizeof(v));
	device_printf(sc->sc_dev, "harden mfp=0 rc=%d\n", error);

	/*
	 * Power management.  Chip default may be PM_MAX (1) = aggressive
	 * doze-between-beacons.  In PM_MAX the chip's PS state machine can hold
	 * TX queues during the doze window, killing the on-air AUTH-frame TX
	 * window during a join.  Linux's brcmf_config_dongle defaults to
	 * PM_FAST (2), or PM_OFF when power save is disabled: wake briefly
	 * between beacons but never doze through AUTH.  We pick PM_OFF (0) =
	 * always-awake at attach: best for debug + initial join, and Linux's
	 * tested PM_FAST path can be enabled later via iovar_set.
	 *
	 *   PM_OFF  = 0  always awake
	 *   PM_MAX  = 1  max power save (chip default suspect)
	 *   PM_FAST = 2  fast power save (Linux default)
	 */
	v = htole32(0);	/* PM_OFF */
	error = bwfm_dcmd_set(sc, BWFM_C_SET_PM, &v, sizeof(v));
	device_printf(sc->sc_dev, "BWFM_C_SET_PM=PM_OFF rc=%d\n", error);

	/*
	 * Beacon timeout = 4 (Linux BRCMF_DEFAULT_BCN_TIMEOUT_ROAM_OFF).
	 * Time in seconds before chip declares the AP gone if no beacon
	 * RXed.  Default may be 2 which is aggressive: if AP misses a
	 * couple of beacons during 4-way the chip self-disassocs.
	 */
	v = htole32(4);
	error = bwfm_iovar_set(sc, "bcn_timeout", &v, sizeof(v));
	device_printf(sc->sc_dev, "bcn_timeout=4 rc=%d\n", error);

	if (sc->sc_roam_trigger == 0) {
		sc->sc_roam_trigger = BWFM_ROAM_TRIGGER_LEVEL;
		sc->sc_roam_delta = BWFM_ROAM_DELTA;
	}
	(void)bwfm_apply_roam(sc);

	/*
	 * Frameburst on: Linux's brcmf_config_dongle sets this for
	 * higher A-MPDU throughput.  Harmless if chip already enables it.
	 */
	v = htole32(1);
	error = bwfm_dcmd_set(sc, BWFM_C_SET_FAKEFRAG, &v, sizeof(v));
	device_printf(sc->sc_dev, "BWFM_C_SET_FAKEFRAG=1 rc=%d\n", error);

	/*
	 * Scan dwell and txbf are left at the chip defaults: setting
	 * either stops AUTH events from firing on BCM43455 fw 7.45.x.
	 * Linux sets these but the values it picks (SCAN_CHANNEL_TIME=
	 * 40 ms) are too aggressive for this fw's join-scan path:
	 * chip can't fit an AUTH window between dwells.
	 */

	/*
	 * roam_off=1 disables the chip's on-chip roaming AND its
	 * pre-assoc beacon parser: which is exactly what consumes
	 * beacons + probe responses during a join.  On BCM43455 fw
	 * 7.45.98 with roam_off=1 set at attach, SET_SSID returns
	 * rc=0 but the chip never emits AUTH/ASSOC because it can't
	 * parse the AP's beacons to know when to fire.  Skip it; the
	 * "hardening" trade isn't worth losing join.
	 */

	device_printf(sc->sc_dev,
	    "WARNING: firmware blob is from 2011 and predates Broadpwn/Kr00k/"
	    "FragAttacks; see the driver's SECURITY.md.  Use for experimental/CTF "
	    "only.\n");
}

/* detach the driver from the wifi stack */
void
bwfm_detach(struct bwfm_softc *sc)
{
	/*
	 * Net80211 detach only.  Transport owns the mutex + ctl_pending
	 * lifetime and tears them down after stopping its own threads.
	 */
	if (BWFM_IC_UP(sc)) {
		bwfm_rx_close(sc);
		bwfm_drain_tasks(sc);
		ieee80211_fmac_detach(&sc->sc_ic);
		ieee80211_ifdetach(&sc->sc_ic);
		atomic_store_bool(&sc->sc_ic_attached, false);
		bwfm_drain_tasks(sc);
	}
	/*
	 * A later net80211_attach runs mtx_init and TASK_INIT again, so
	 * leave nothing initialised behind.
	 */
	if (sc->sc_tasks_inited) {
		mtx_destroy(&sc->sc_key_mtx);
		sx_destroy(&sc->sc_drain_sx);
		sc->sc_tasks_inited = false;
	}
	bwfm_wipe_secrets(sc);
}

/* start a driver kproc held, so detach can wait for it to leave our code */
int
bwfm_kproc_start(void (*func)(void *), void *arg, struct proc **pp,
    const char *name)
{
	struct thread *td;
	int error;

	error = kproc_create(func, arg, pp, RFSTOPPED, 0, "%s", name);
	if (error != 0) {
		*pp = NULL;
		return (error);
	}
	PHOLD(*pp);
	td = FIRST_THREAD_IN_PROC(*pp);
	thread_lock(td);
	sched_add(td, SRQ_BORING);
	return (0);
}

/* wait until a held kproc is inside kproc_exit, then drop the hold */
void
bwfm_kproc_wait(struct proc **pp)
{
	struct proc *p = *pp;

	if (p == NULL)
		return;
	PROC_LOCK(p);
	while ((p->p_flag & P_WEXIT) == 0)
		(void)msleep(p, &p->p_mtx, 0, "bwfmkpx", MAX(1, hz / 100));
	_PRELE(p);
	PROC_UNLOCK(p);
	*pp = NULL;
}

/*
 * Common transport-teardown helper.  Called as the FIRST act of every
 * transport's detach path (SDIO, PCI, USB) and from attach-fail
 * cleanup.  Handles the state that every transport shares:
 *   1. sc_dying: gates future dcmds through ENXIO before any bus
 *      resource goes away.
 *   2. Wake every waiter parked in sc_ctl_pending so sleepers bail
 *      through the sc_dying check.
 *   3. Wait for sc_in_flight_dcmd to drain so no sleeper still owns
 *      &sc_ctl_mtx as its wchan when the caller destroys it.
 *   4. taskqueue_drain the scan-done and link tasks so no deferred
 *      work fires against freed state.
 *   5. ieee80211 ifdetach if attached: drains vaps and their locks.
 *
 * The transport still owns everything AFTER this returns:
 *   - stopping its transport-specific tasks/callouts/kprocs (SDIO
 *     watchdog callout+taskqueue, USB ctlrx_proc, PCI msgbuf reap)
 *   - unwinding its bus resources (BARs, xfers, F1/F2 disable)
 *   - the final mtx_destroy of sc_ctl_mtx / sc_mtx
 *
 * Idempotent w.r.t. sc_ctl_mtx: if the transport bailed before
 * mtx_init, we just flip sc_dying so any late-arriving dcmd fails.
 *
 * Skipping these steps leads to a callout firing after detach (the
 * SDIO watchdog), a sleeping dcmd waking on a destroyed mutex, or BARs
 * freed while the ic is still attached.
 */
void
bwfm_transport_teardown(struct bwfm_softc *sc)
{
	struct bwfm_ctl_req *r;

	if (!mtx_initialized(&sc->sc_ctl_mtx)) {
		atomic_store_bool(&sc->sc_dying, true);
		goto post_ctl;
	}

	bwfm_detach_leave(sc);

	mtx_lock(&sc->sc_ctl_mtx);
	atomic_store_bool(&sc->sc_dying, true);
	TAILQ_FOREACH(r, &sc->sc_ctl_pending, link)
		wakeup(r);
	while (sc->sc_in_flight_dcmd != 0) {
		(void)mtx_sleep(&sc->sc_in_flight_dcmd, &sc->sc_ctl_mtx,
		    0, "bwfmdcd", hz);
	}
	mtx_unlock(&sc->sc_ctl_mtx);

post_ctl:
	/*
	 * Guard the task drains: transport attach can fail (goto fail)
	 * before bwfm_attach() runs TASK_INIT, in which case the task
	 * structs are zeroed memory and taskqueue_drain would be UB.
	 * sc_tasks_inited is set at the end of the TASK_INIT sequence
	 * in bwfm_attach.
	 */
	bwfm_rx_close(sc);
	bwfm_drain_tasks(sc);

	if (BWFM_IC_UP(sc)) {
		ieee80211_fmac_detach(&sc->sc_ic);
		ieee80211_ifdetach(&sc->sc_ic);
		atomic_store_bool(&sc->sc_ic_attached, false);
	}

	if (sc->sc_tasks_inited) {
		/* ifdetach can queue a key delete; drain once more. */
		bwfm_drain_tasks(sc);
		mtx_destroy(&sc->sc_key_mtx);
		sx_destroy(&sc->sc_drain_sx);
		sc->sc_tasks_inited = false;
	}
	bwfm_wipe_secrets(sc);
}
