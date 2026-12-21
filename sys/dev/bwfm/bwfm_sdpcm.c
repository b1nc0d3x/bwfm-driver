/*	$OpenBSD: if_bwfm_sdio.h,v 1.3 2020/03/06 09:28:40 patrick Exp $	*/
/*-
 * SPDX-License-Identifier: ISC
 *
 * Copyright (c) 2010-2016 Broadcom Corporation
 * Copyright (c) 2018 Patrick Wildt <patrick@blueri.se>
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

/*
 * SDPCM framing for Broadcom FullMAC firmware on SDIO function 2.
 * Frame structures from NetBSD/OpenBSD if_bwfm_sdio.h.
 */

#include <sys/cdefs.h>
#include <sys/param.h>
#include <sys/systm.h>
#include <sys/bus.h>
#include <sys/conf.h>
#include <sys/condvar.h>
#include <sys/endian.h>
#include <sys/errno.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/libkern.h>		/* memcpy/memset */
#include <sys/malloc.h>
#include <sys/mbuf.h>
#include <sys/module.h>
#include <sys/mutex.h>
#include <sys/queue.h>
#include <sys/socket.h>		/* struct sockaddr: pulled by net/if.h */

#include <net/if.h>
#include <net/if_var.h>
#include <net/if_media.h>
#include <net/ethernet.h>

#include <dev/bwfm/bwfm_sdio_bus.h>

#include "bwfmvar.h"
#include "bwfmreg.h"
#include "bwfm_sdpcm.h"


struct bwfm_sdio_softc;

/* Framing helpers. */

/*
 * Wire length of a frame (Linux brcmfmac sdio.c).  A frame longer than
 * the F2 block size and not a multiple of it is rounded up to whole
 * blocks; anything else to 4 bytes.
 */
static __inline size_t
bwfm_sdpcm_padded_len(size_t len, uint16_t blksize)
{
	size_t blk = blksize ? (size_t)blksize : 64u;
	size_t roundto = (len > blk && (len % blk) != 0) ? blk : 4u;
	return (roundup(len, roundto));
}

/*
 * Build a CONTROL frame in buf and return its padded length.
 * Caller bumps tx_seq under sp_lock.
 */
static size_t
bwfm_sdpcm_build_ctrl(uint8_t *buf, size_t bufsz,
    const void *payload, size_t len, uint8_t tx_seq, uint16_t blksize)
{
	struct bwfm_sdpcm_hwhdr *hwhdr;
	struct bwfm_sdpcm_swhdr *swhdr;
	size_t framelen;
	size_t padded;

	framelen = sizeof(*hwhdr) + sizeof(*swhdr) + len;
	padded = bwfm_sdpcm_padded_len(framelen, blksize);

	KASSERT(padded <= bufsz, ("bwfm_sdpcm: tx bounce too small"));

	hwhdr = (struct bwfm_sdpcm_hwhdr *)buf;
	hwhdr->frmlen = htole16((uint16_t)framelen);
	hwhdr->cksum  = htole16((uint16_t)~framelen);

	swhdr = (struct bwfm_sdpcm_swhdr *)(hwhdr + 1);
	swhdr->seqnr    = tx_seq;
	swhdr->chanflag = BWFM_SDPCM_SWHDR_CHANNEL_CONTROL;
	swhdr->nextlen  = 0;
	swhdr->dataoff  = (uint8_t)(sizeof(*hwhdr) + sizeof(*swhdr));
	swhdr->flowctl  = 0;
	swhdr->maxseqnr = 0;
	swhdr->res0     = 0;

	memcpy(swhdr + 1, payload, len);

	/* Zero-pad to wire alignment. */
	if (padded > framelen)
		memset(buf + framelen, 0, padded - framelen);

	return (padded);
}

/*
 * Check the received hwhdr and swhdr.  Returns ENOENT for the chip's
 * (0, 0) end-of-stream marker and EINVAL for a bad header.
 */
static int
bwfm_sdpcm_parse_headers(const uint8_t *buf, size_t buflen,
    uint8_t *out_chanflag, uint8_t *out_dataoff,
    uint16_t *out_framelen)
{
	const struct bwfm_sdpcm_hwhdr *hwhdr;
	const struct bwfm_sdpcm_swhdr *swhdr;
	uint16_t framelen, cksum;

	if (buflen < sizeof(*hwhdr) + sizeof(*swhdr))
		return (EINVAL);

	hwhdr = (const struct bwfm_sdpcm_hwhdr *)buf;
	framelen = le16toh(hwhdr->frmlen);
	cksum    = le16toh(hwhdr->cksum);

	/* End-of-stream: the chip publishes (0, 0). */
	if (framelen == 0 && cksum == 0)
		return (ENOENT);

	/* frmlen ^ cksum must be 0xffff. */
	if ((uint16_t)(framelen ^ cksum) != 0xffffu)
		return (EINVAL);

	if (framelen > buflen)
		return (EINVAL);

	swhdr = (const struct bwfm_sdpcm_swhdr *)(hwhdr + 1);
	if (swhdr->dataoff < sizeof(*hwhdr) + sizeof(*swhdr) ||
	    swhdr->dataoff > framelen)
		return (EINVAL);

	*out_chanflag  = swhdr->chanflag & BWFM_SDPCM_SWHDR_CHANNEL_MASK;
	*out_dataoff   = swhdr->dataoff;
	*out_framelen  = framelen;
	return (0);
}

/*
 * CMD53 on F2.  F2 is a fixed-address FIFO, so use incr=false (Linux
 * bcmsdh.c does the same for func != 1); with incr=true each 512-byte
 * chunk lands at a new address and the frame is lost.
 */
static int
bwfm_sdpcm_f2_xfer(struct bwfm_sdpcm_state *st, device_t f2_dev,
    uint32_t addr, void *buf, size_t len, bool write)
{
	if (f2_dev == NULL)
		return (ENXIO);
	uint8_t *p = buf;
	size_t chunk, max, nb;
	int err;

	if (!write)
		st->rx_bytes += len;
	/* Whole blocks in block mode, the tail in byte mode. */
	if (st->blocks_cb != NULL && st->f2_blksize == 512 &&
	    (bwfm_sdpcm_block_mode & (write ? 2 : 1)) != 0) {
		while (len >= st->f2_blksize) {
			nb = MIN(len / st->f2_blksize, 511);
			err = st->blocks_cb(st->blocks_arg, p, nb, write);
			if (err != 0)
				return (err);
			if (!write)
				st->rx_cmd53++;
			p += nb * st->f2_blksize;
			len -= nb * st->f2_blksize;
		}
		if (len == 0)
			return (0);
	}
	if (write)
		return (sdio_write_multi(f2_dev, addr, p, len, false));
	max = bwfm_sdpcm_rx_chunk;
	if (max < 4 || max > 512)
		max = 512;
	while (len > 0) {
		chunk = MIN(len, max);
		err = sdio_read_multi(f2_dev, addr, p, chunk, false);
		if (err != 0)
			return (err);
		st->rx_cmd53++;
		p += chunk;
		len -= chunk;
	}
	return (0);
}

int bwfm_sdpcm_rx_chunk = 512;
int bwfm_sdpcm_block_mode = 3;
int bwfm_sdpcm_glom_ahead = 1;

/* Public API. */

#define BWFM_SDPCM_RX_BOUNCE_MAX	65536u	/* frmlen is 16 bits */

static MALLOC_DEFINE(M_BWFM_SDPCM, "bwfm_sdpcm", "Broadcom SDPCM state");

/*
 * Allocate SDPCM state.  f2_addr is the F2 CMD53 address (usually
 * 0x8000).  f2_blksize 0 means 64.
 */
struct bwfm_sdpcm_state *
bwfm_sdpcm_alloc(uint32_t f2_addr, uint16_t f2_blksize)
{
	struct bwfm_sdpcm_state *st;

	st = malloc(sizeof(*st), M_BWFM_SDPCM, M_WAITOK | M_ZERO);
	mtx_init(&st->sp_lock, "bwfm_sdpcm", NULL, MTX_DEF);
	st->f2_addr = f2_addr;
	st->f2_blksize = f2_blksize ? f2_blksize : 64u;
	st->rx_bounce = malloc(BWFM_SDPCM_RX_BOUNCE_MAX, M_BWFM_SDPCM,
	    M_WAITOK);
	/*
	 * bwfm_rxctl drops replies with reqid 0 (used by events), so start
	 * at 1 and skip 0 on wrap.
	 */
	st->bcdc_reqid = 1;
	st->dying = 0;
	return (st);
}

/* Install or clear the EVENT callback. */
void
bwfm_sdpcm_set_event_handler(struct bwfm_sdpcm_state *st,
    bwfm_sdpcm_event_cb_t cb, void *arg)
{
	if (st == NULL)
		return;
	mtx_lock(&st->sp_lock);
	st->event_cb = cb;
	st->event_arg = arg;
	mtx_unlock(&st->sp_lock);
}

/* Install the raw-payload event callback. */
void
bwfm_sdpcm_set_event_rx(struct bwfm_sdpcm_state *st,
    bwfm_sdpcm_event_rx_cb_t cb, void *arg)
{
	if (st == NULL)
		return;
	mtx_lock(&st->sp_lock);
	st->event_rx_cb = cb;
	st->event_rx_arg = arg;
	mtx_unlock(&st->sp_lock);
}

/* Install the frame-abort callback. */
void
bwfm_sdpcm_set_rxfail(struct bwfm_sdpcm_state *st,
    bwfm_sdpcm_rxfail_cb_t cb, void *arg)
{
	if (st == NULL)
		return;
	mtx_lock(&st->sp_lock);
	st->rxfail_cb = cb;
	st->rxfail_arg = arg;
	mtx_unlock(&st->sp_lock);
}

/* Install the callback that recovers from a failed frame write. */
void
bwfm_sdpcm_set_txfail(struct bwfm_sdpcm_state *st,
    bwfm_sdpcm_txfail_cb_t cb, void *arg)
{
	if (st == NULL)
		return;
	mtx_lock(&st->sp_lock);
	st->txfail_cb = cb;
	st->txfail_arg = arg;
	mtx_unlock(&st->sp_lock);
}

/* A frame write failed part way: have the chip drop what it got. */
static void
bwfm_sdpcm_txfail(struct bwfm_sdpcm_state *st)
{
	bwfm_sdpcm_txfail_cb_t cb;
	void *arg;

	mtx_lock(&st->sp_lock);
	cb = st->txfail_cb;
	arg = st->txfail_arg;
	mtx_unlock(&st->sp_lock);
	if (cb != NULL)
		cb(arg);
}

/* Install the block-mode CMD53 callback. */
void
bwfm_sdpcm_set_blocks(struct bwfm_sdpcm_state *st,
    bwfm_sdpcm_blocks_cb_t cb, void *arg)
{
	if (st == NULL)
		return;
	st->blocks_cb = cb;
	st->blocks_arg = arg;
}

/* Free the SDPCM state and wake any waiters. */
void
bwfm_sdpcm_free(struct bwfm_sdpcm_state *st)
{
	struct mbuf *m;

	if (st == NULL)
		return;
	mtx_lock(&st->sp_lock);
	st->dying = 1;
	wakeup(&st->ctrl_resp);
	while ((m = st->ctrl_resp) != NULL) {
		st->ctrl_resp = m->m_nextpkt;
		m_freem(m);
	}
	st->ctrl_resp_n = 0;
	mtx_unlock(&st->sp_lock);
	mtx_destroy(&st->sp_lock);
	zfree(st->rx_bounce, M_BWFM_SDPCM);	/* last reply may hold a key */
	free(st, M_BWFM_SDPCM);
}

/* Send a CONTROL frame holding a BCDC request. */
int
bwfm_sdpcm_tx_ctrlframe(struct bwfm_sdpcm_state *st, device_t f2_dev,
    const void *payload, size_t len)
{
	uint8_t *bounce;
	size_t padded;
	int err;
	uint8_t tx_seq;

	if (st == NULL)
		return (ENXIO);
	if (payload == NULL || len == 0 || len > 1500)
		return (EINVAL);

	padded = bwfm_sdpcm_padded_len(sizeof(struct bwfm_sdpcm_hwhdr) +
	    sizeof(struct bwfm_sdpcm_swhdr) + len, st->f2_blksize);

	bounce = malloc(padded, M_BWFM_SDPCM, M_NOWAIT | M_ZERO);
	if (bounce == NULL)
		return (ENOMEM);

	mtx_lock(&st->sp_lock);
	tx_seq = st->tx_seq++;
	mtx_unlock(&st->sp_lock);

	(void)bwfm_sdpcm_build_ctrl(bounce, padded, payload, len, tx_seq,
	    st->f2_blksize);

	err = bwfm_sdpcm_f2_xfer(st, f2_dev, st->f2_addr, bounce, padded, true);
	if (err != 0)
		bwfm_sdpcm_txfail(st);

	zfree(bounce, M_BWFM_SDPCM);	/* may hold key material */
	return (err);
}

/* Send a DATA frame.  Always consumes m. */
int
bwfm_sdpcm_tx_dataframe(struct bwfm_sdpcm_state *st, device_t f2_dev,
    struct mbuf *m)
{
	struct bwfm_sdpcm_hwhdr *hwhdr;
	struct bwfm_sdpcm_swhdr *swhdr;
	uint8_t *bounce;
	size_t mlen, framelen, padded;
	int err;
	uint8_t tx_seq;

	if (m == NULL)
		return (ENXIO);
	if (st == NULL) {
		m_freem(m);
		return (ENXIO);
	}
	mlen = m->m_pkthdr.len;
	if (mlen == 0 || mlen > 1514) {
		m_freem(m);
		return (EINVAL);
	}

	/*
	 * Data frames need a 4-byte BDC header before the Ethernet frame
	 * (Linux brcmf_proto_bcdc_hdrpush), or the firmware reads the
	 * start of the destination MAC as the header.
	 */
	framelen = sizeof(*hwhdr) + sizeof(*swhdr) +
	    sizeof(struct bwfm_bcdc_hdr) + mlen;
	padded = bwfm_sdpcm_padded_len(framelen, st->f2_blksize);

	bounce = malloc(padded, M_BWFM_SDPCM, M_NOWAIT | M_ZERO);
	if (bounce == NULL) {
		m_freem(m);
		return (ENOMEM);
	}

	mtx_lock(&st->sp_lock);
	tx_seq = st->tx_seq++;
	mtx_unlock(&st->sp_lock);

	hwhdr = (struct bwfm_sdpcm_hwhdr *)bounce;
	hwhdr->frmlen = htole16((uint16_t)framelen);
	hwhdr->cksum  = htole16((uint16_t)~framelen);

	swhdr = (struct bwfm_sdpcm_swhdr *)(hwhdr + 1);
	swhdr->seqnr    = tx_seq;
	swhdr->chanflag = BWFM_SDPCM_SWHDR_CHANNEL_DATA;
	swhdr->nextlen  = 0;
	swhdr->dataoff  = (uint8_t)(sizeof(*hwhdr) + sizeof(*swhdr));
	swhdr->flowctl  = 0;
	swhdr->maxseqnr = 0;
	swhdr->res0     = 0;

	{
		struct bwfm_bcdc_hdr *bdc = (struct bwfm_bcdc_hdr *)(swhdr + 1);
		uint8_t etb[2] = { 0, 0 };

		memset(bdc, 0, sizeof(*bdc));
		bdc->flags = BWFM_BCDC_FLAG_VER(BWFM_BCDC_FLAG_PROTO_VER);
		/* Send EAPOL at priority 7, as the PCI path does. */
		if (mlen >= ETHER_HDR_LEN)
			m_copydata(m, 12, 2, (caddr_t)etb);
		bdc->priority = (etb[0] == 0x88 && etb[1] == 0x8e) ? 7 : 0;
		m_copydata(m, 0, mlen, (caddr_t)(bdc + 1));
	}
	m_freem(m);

	err = bwfm_sdpcm_f2_xfer(st, f2_dev, st->f2_addr, bounce, padded, true);
	if (err != 0)
		bwfm_sdpcm_txfail(st);

	free(bounce, M_BWFM_SDPCM);
	return (err);
}

/*
 * RX path.  Frames are read into st->rx_bounce, sized for a GLOM
 * superframe.  Callers hold the transport chip lock; sp_lock is not
 * held across the F2 read.
 */

/*
 * Pass an EVENT payload to event_rx_cb, then check the BWFM event
 * header and pass the decoded event to event_cb.
 */
static void
bwfm_sdpcm_dispatch_event(struct bwfm_sdpcm_state *st,
    const uint8_t *body, size_t paylen)
{
	const size_t off_bh = sizeof(struct ether_header);
	const size_t off_msg = off_bh + sizeof(struct bwfm_bwfm_ethhdr);
	const size_t hdr_total = off_msg + sizeof(struct bwfm_event_msg);
	const struct bwfm_bcdc_hdr *bcdc;
	const struct ether_header *eh;
	const struct bwfm_bwfm_ethhdr *bh;
	struct bwfm_event_msg msg;
	size_t datalen, bcdc_skip;

	/* Raw payload first, for bwfm_rx_frame. */
	if (st->event_rx_cb != NULL)
		st->event_rx_cb(st->event_rx_arg, body, paylen, true);

	/*
	 * A 4-byte BCDC header and data_offset words of metadata come
	 * before the Ethernet frame.
	 */
	if (paylen < sizeof(*bcdc))
		return;
	bcdc = (const struct bwfm_bcdc_hdr *)(uintptr_t)body;
	bcdc_skip = sizeof(*bcdc) + ((size_t)bcdc->data_offset << 2);
	if (paylen <= bcdc_skip)
		return;
	body  += bcdc_skip;
	paylen -= bcdc_skip;

	if (paylen < hdr_total)
		return;

	eh = (const struct ether_header *)(uintptr_t)body;
	bh = (const struct bwfm_bwfm_ethhdr *)(uintptr_t)(body + off_bh);

	if (ntohs(eh->ether_type) != BWFM_ETHERTYPE_BWFM)
		return;
	if (memcmp(bh->oui, "\x00\x10\x18", sizeof(bh->oui)) != 0)
		return;
	if (ntohs(bh->usr_subtype) != BWFM_BWFM_SUBTYPE_EVENT)
		return;

	memcpy(&msg, body + off_msg, sizeof(msg));
	msg.version    = ntohs(msg.version);
	msg.flags      = ntohs(msg.flags);
	msg.event_type = ntohl(msg.event_type);
	msg.status     = ntohl(msg.status);
	msg.reason     = ntohl(msg.reason);
	msg.auth_type  = ntohl(msg.auth_type);
	msg.datalen    = ntohl(msg.datalen);

	datalen = paylen - hdr_total;
	if (msg.datalen < datalen)
		datalen = msg.datalen;

	if (st->event_cb != NULL)
		st->event_cb(st->event_arg, &msg, body + hdr_total, datalen);
}

bool
bwfm_sdpcm_tx_credit(struct bwfm_sdpcm_state *st)
{
	uint8_t room;
	bool ok;

	if (st == NULL)
		return (false);
	mtx_lock(&st->sp_lock);
	room = (uint8_t)(st->max_seq - st->tx_seq);
	ok = !st->fc_off && (!st->credit_seen ||
	    (room != 0 && (room & 0x80) == 0));
	mtx_unlock(&st->sp_lock);
	return (ok);
}

/* Read and sort incoming frames from the chip. */
int
bwfm_sdpcm_rx_frames(struct bwfm_sdpcm_state *st, device_t f2_dev)
{
	uint8_t *bounce;
	struct bwfm_sdpcm_hwhdr hwhdr;
	uint8_t chanflag, dataoff;
	uint16_t framelen, fcksum;
	struct mbuf *m;
	size_t nextlen = 0;
	int err;
	int frames = 0;

	if (st == NULL)
		return (ENXIO);

	/* Not zeroed: only bytes read from F2 are parsed. */
	bounce = st->rx_bounce;

	for (;;) {
			/*
			 * Read-ahead: the last swhdr's nextlen gives this frame's
			 * padded length in 16-byte units, so read it in one CMD53
			 * (Linux brcmf_sdio_readframes).
			 */
		if (nextlen != 0) {
			err = bwfm_sdpcm_f2_xfer(st, f2_dev, st->f2_addr, bounce,
			    nextlen, false);
			if (err != 0) {
				goto rxfail;
			}
			memcpy(&hwhdr, bounce, sizeof(hwhdr));
		} else {
		/* No hint: read the hwhdr for the length, then the body. */
		err = bwfm_sdpcm_f2_xfer(st, f2_dev, st->f2_addr, &hwhdr,
		    sizeof(hwhdr), false);
		if (err != 0) {
			goto rxfail;
		}
		}

		framelen = le16toh(hwhdr.frmlen);
		fcksum   = le16toh(hwhdr.cksum);

		if (framelen == 0 && fcksum == 0) {
			/* Clean end-of-stream. */
			break;
		}
		if ((uint16_t)(framelen ^ fcksum) != 0xffffu ||
		    framelen < sizeof(hwhdr) + sizeof(struct bwfm_sdpcm_swhdr) ||
		    roundup2((size_t)framelen, 4) > BWFM_SDPCM_RX_BOUNCE_MAX) {
			err = EINVAL;
			goto rxfail;
		}

		/*
		 * Read the body in whole 32-bit words.  The tail of a read that
		 * is not a multiple of 4 comes back as garbage, which breaks
		 * EAPOL.  The firmware pads frames in the FIFO.
		 */
		if (nextlen != 0) {
			/* Read-ahead fell short: fetch the rest. */
			if (roundup2((size_t)framelen, 4) > nextlen) {
				err = bwfm_sdpcm_f2_xfer(st, f2_dev, st->f2_addr,
				    bounce + nextlen,
				    roundup2((size_t)framelen, 4) - nextlen,
				    false);
				if (err != 0) {
					goto rxfail;
				}
			}
		} else {
			memcpy(bounce, &hwhdr, sizeof(hwhdr));
			err = bwfm_sdpcm_f2_xfer(st, f2_dev, st->f2_addr,
			    bounce + sizeof(hwhdr),
			    roundup2((size_t)framelen - sizeof(hwhdr), 4),
			    false);
			if (err != 0) {
				goto rxfail;
			}
		}
		/*
		 * Next frame's length.  Ignore it for the BCM43455 all-0xff
		 * swhdr and for GLOM, whose nextlen describes its own layout.
		 */
		{
			uint8_t nl = bounce[sizeof(hwhdr) + 2];
			uint8_t cf = bounce[sizeof(hwhdr) + 1] & 0x0f;

			nextlen = (size_t)nl << 4;
			if (nl == 0xff ||
			    cf == BWFM_SDPCM_SWHDR_CHANNEL_GLOM ||
			    nextlen < sizeof(hwhdr) +
			    sizeof(struct bwfm_sdpcm_swhdr) ||
			    nextlen > BWFM_SDPCM_RX_BOUNCE_MAX)
				nextlen = 0;
		}

		err = bwfm_sdpcm_parse_headers(bounce, framelen,
		    &chanflag, &dataoff, &framelen);
		if (err == ENOENT) {
			err = 0;
			break;
		}
		if (err != 0)
			break;

		frames++;
		st->rx_frames++;

		/*
		 * Take the TX window from every frame, with Linux
		 * brcmf_sdio_hdparse's sanity check.  The firmware drops data
		 * sent outside it.
		 */
		{
			const struct bwfm_sdpcm_swhdr *sw =
			    (const struct bwfm_sdpcm_swhdr *)(bounce +
			    sizeof(hwhdr));

			if (!(sw->seqnr == 0xff && sw->chanflag == 0xff)) {
				uint8_t mx = sw->maxseqnr;

				mtx_lock(&st->sp_lock);
				if ((uint8_t)(mx - st->tx_seq) > 0x40)
					mx = st->tx_seq + 2;
				st->max_seq = mx;
				st->credit_seen = true;
				mtx_unlock(&st->sp_lock);
			}
		}

		/*
		 * BCM43455 firmware often sends dcmd replies with swhdr seq,
		 * chan and nextlen all 0xff.  They are CONTROL frames.
		 */
		if (chanflag != BWFM_SDPCM_SWHDR_CHANNEL_CONTROL &&
		    bounce[4] == 0xff && bounce[5] == 0xff &&
		    bounce[6] == 0xff) {
			chanflag = BWFM_SDPCM_SWHDR_CHANNEL_CONTROL;
		}

		if (chanflag == BWFM_SDPCM_SWHDR_CHANNEL_CONTROL) {
			size_t paylen;

			if (dataoff >= framelen) {
				/* Empty payload: discard. */
				continue;
			}
			paylen = (size_t)framelen - (size_t)dataoff;
			m = m_getm2(NULL, paylen, M_NOWAIT, MT_DATA, M_PKTHDR);
			if (m == NULL) {
				/* Drop the frame and keep reading. */
				continue;
			}
			m_copyback(m, 0, paylen, bounce + dataoff);
			m->m_pkthdr.len = paylen;

			mtx_lock(&st->sp_lock);
			/* One command waits at a time; drop the oldest reply. */
			if (st->ctrl_resp_n >= BWFM_SDPCM_CTRL_RESP_MAX) {
				struct mbuf *old = st->ctrl_resp;

				st->ctrl_resp = old->m_nextpkt;
				st->ctrl_resp_n--;
				st->ctrl_resp_drops++;
				m_freem(old);
			}
			st->ctrl_resp_n++;
			/* Enqueue at the tail; waiter unlinks from head. */
			if (st->ctrl_resp == NULL) {
				st->ctrl_resp = m;
			} else {
				struct mbuf *tail = st->ctrl_resp;
				while (tail->m_nextpkt != NULL)
					tail = tail->m_nextpkt;
				tail->m_nextpkt = m;
			}
			wakeup(&st->ctrl_resp);
			mtx_unlock(&st->sp_lock);
		} else if (chanflag == BWFM_SDPCM_SWHDR_CHANNEL_EVENT) {
			bwfm_sdpcm_dispatch_event(st, bounce + dataoff,
			    (size_t)framelen - (size_t)dataoff);
		} else if (chanflag == BWFM_SDPCM_SWHDR_CHANNEL_GLOM) {
			/*
			 * GLOM: a descriptor frame (chanflag bit 7) lists each
			 * sub-frame's padded length; the next superframe holds
			 * them, the first after the superframe's own header.
			 */
			size_t off = dataoff, end = 0;
			u_int di = 0;
			bool use_desc = false;

			if (bounce[sizeof(hwhdr) + 1] & 0x80) {
				u_int k, n = (framelen - dataoff) / 2;

				st->glom_desc_pending = 0;
				if (n == 0 || n > nitems(st->glom_desc_len))
					continue;
				for (k = 0; k < n; k++)
					st->glom_desc_len[k] = le16dec(bounce +
					    dataoff + 2 * k);
				st->glom_desc_n = n;
				st->glom_desc_pending = 1;
				/* Read the superframe in one go, sized by the descriptor. */
				for (k = 0, end = 0; k < n; k++)
					end += st->glom_desc_len[k];
				if (bwfm_sdpcm_glom_ahead &&
				    end >= sizeof(hwhdr) +
				    sizeof(struct bwfm_sdpcm_swhdr) &&
				    end <= BWFM_SDPCM_RX_BOUNCE_MAX)
					nextlen = end;
				continue;
			}
			if (st->glom_desc_pending) {
				u_int k;

				for (k = 0; k < st->glom_desc_n; k++)
					end += st->glom_desc_len[k];
				use_desc = end == framelen;
				end = st->glom_desc_len[0];
				st->glom_desc_pending = 0;
			}
			while (off + sizeof(struct bwfm_sdpcm_hwhdr) +
			    sizeof(struct bwfm_sdpcm_swhdr) <= framelen &&
			    (!use_desc || di < st->glom_desc_n)) {
				uint8_t s_chan, s_doff;
				uint16_t s_flen;
				int rc;

				rc = bwfm_sdpcm_parse_headers(bounce + off,
				    framelen - off, &s_chan, &s_doff, &s_flen);
				if (rc != 0)
					break;
				/* Same 0xff fallback inside GLOM sub-frames. */
				if (s_chan != BWFM_SDPCM_SWHDR_CHANNEL_CONTROL &&
				    bounce[off + 4] == 0xff &&
				    bounce[off + 5] == 0xff &&
				    bounce[off + 6] == 0xff) {
					s_chan = BWFM_SDPCM_SWHDR_CHANNEL_CONTROL;
				}

				if (s_chan == BWFM_SDPCM_SWHDR_CHANNEL_EVENT) {
					if (s_doff < s_flen) {
						bwfm_sdpcm_dispatch_event(st,
						    bounce + off + s_doff,
						    (size_t)s_flen -
						    (size_t)s_doff);
					}
				} else if (s_chan == BWFM_SDPCM_SWHDR_CHANNEL_DATA) {
					if (st->event_rx_cb != NULL &&
					    s_doff < s_flen) {
						st->event_rx_cb(
						    st->event_rx_arg,
						    bounce + off + s_doff,
						    (size_t)s_flen -
						    (size_t)s_doff, false);
					}
				}
				/* Next sub-frame: descriptor boundary, else 4-aligned. */
				if (use_desc) {
					off = end;
					if (++di < st->glom_desc_n)
						end += st->glom_desc_len[di];
				} else
					off += roundup2((size_t)s_flen, 4);
			}
		} else if (chanflag == BWFM_SDPCM_SWHDR_CHANNEL_DATA) {
			/*
			 * DATA has the same BCDC framing as EVENT; bwfm_rx_frame
			 * splits on ethertype, so use event_rx_cb.
			 */
			if (st->event_rx_cb != NULL &&
			    dataoff < framelen) {
				st->event_rx_cb(st->event_rx_arg,
				    bounce + dataoff,
				    (size_t)framelen - (size_t)dataoff,
				    false);
			}
		} else {
			/* TEST or unknown sub-channel: drop. */
		}
	}

	if (frames > 0 && err == ENOENT)
		err = 0;
	return (err);

rxfail:
	/* Stopped inside a frame; have the transport flush the rest. */
	if (st->rxfail_cb != NULL)
		st->rxfail_cb(st->rxfail_arg);
	return (err);
}

/* Wait up to timeout_ms for a CONTROL reply.  NULL on timeout. */
struct mbuf *
bwfm_sdpcm_wait_ctrl_resp(struct bwfm_sdpcm_state *st, int timeout_ms)
{
	struct mbuf *m;
	int rc;

	if (st == NULL)
		return (NULL);

	mtx_lock(&st->sp_lock);
	while (st->ctrl_resp == NULL) {
		if (st->dying) {
			mtx_unlock(&st->sp_lock);
			return (NULL);
		}
		rc = msleep(&st->ctrl_resp, &st->sp_lock, PZERO,
		    "bwfm_sdpcm", MSEC_2_TICKS(timeout_ms));
		if (rc == EWOULDBLOCK) {
			mtx_unlock(&st->sp_lock);
			return (NULL);
		}
		if (st->dying) {
			mtx_unlock(&st->sp_lock);
			return (NULL);
		}
	}
	m = st->ctrl_resp;
	st->ctrl_resp = m->m_nextpkt;
	m->m_nextpkt = NULL;
	st->ctrl_resp_n--;
	mtx_unlock(&st->sp_lock);
	return (m);
}

/*
 * GET_VAR request: dcmd header, then the name padded to resp_len.
 * The firmware writes the value over the name.
 */
size_t
bwfm_bcdc_build_getvar(void *buf, size_t bufsz, const char *name,
    size_t resp_len, uint16_t id_tag)
{
	struct bwfm_bcdc_dcmd *h;
	size_t nlen, payload, total;
	uint32_t flags;

	if (buf == NULL || name == NULL || bufsz < sizeof(*h) + 1)
		return (0);

	nlen = strlen(name) + 1;
	payload = (nlen > resp_len) ? nlen : resp_len;
	total = sizeof(*h) + payload;
	if (total > bufsz)
		return (0);

	memset(buf, 0, total);

	h = (struct bwfm_bcdc_dcmd *)buf;
	h->cmd = htole32(BWFM_C_GET_VAR);
	h->len = htole32((uint32_t)payload);

	/* GET with id_tag; firmware matches the reply by id. */
	flags = ((uint32_t)id_tag &
	    BWFM_BCDC_DCMD_ID_MASK) << BWFM_BCDC_DCMD_ID_SHIFT;
	h->flags = htole32(flags);
	h->status = 0;

	memcpy((uint8_t *)buf + sizeof(*h), name, nlen);
	return (total);
}

/* SET_VAR request: dcmd header, name, then value. */
size_t
bwfm_bcdc_build_setvar(void *buf, size_t bufsz, const char *name,
    const void *val, size_t vallen, uint16_t id_tag)
{
	struct bwfm_bcdc_dcmd *h;
	size_t nlen, payload, total;
	uint32_t flags;

	if (buf == NULL || name == NULL || bufsz < sizeof(*h) + 1)
		return (0);
	if (vallen > 0 && val == NULL)
		return (0);

	nlen = strlen(name) + 1;
	payload = nlen + vallen;
	total = sizeof(*h) + payload;
	if (total > bufsz)
		return (0);

	memset(buf, 0, total);

	h = (struct bwfm_bcdc_dcmd *)buf;
	h->cmd = htole32(BWFM_C_SET_VAR);
	h->len = htole32((uint32_t)payload);

	flags = BWFM_BCDC_DCMD_SET |
	    (((uint32_t)id_tag & BWFM_BCDC_DCMD_ID_MASK) <<
	     BWFM_BCDC_DCMD_ID_SHIFT);
	h->flags = htole32(flags);
	h->status = 0;

	memcpy((uint8_t *)buf + sizeof(*h), name, nlen);
	if (vallen > 0)
		memcpy((uint8_t *)buf + sizeof(*h) + nlen, val, vallen);
	return (total);
}

/* Plain dcmd request, for opcodes that are not iovars (BWFM_C_UP). */
size_t
bwfm_bcdc_build_dcmd(void *buf, size_t bufsz, uint32_t cmd_id,
    const void *val, size_t vallen, int is_set, uint16_t id_tag)
{
	struct bwfm_bcdc_dcmd *h;
	size_t total;
	uint32_t flags;

	if (buf == NULL || bufsz < sizeof(*h))
		return (0);
	if (vallen > 0 && val == NULL)
		return (0);

	total = sizeof(*h) + vallen;
	if (total > bufsz)
		return (0);

	memset(buf, 0, total);
	h = (struct bwfm_bcdc_dcmd *)buf;
	h->cmd = htole32(cmd_id);
	h->len = htole32((uint32_t)vallen);

	flags = (((uint32_t)id_tag & BWFM_BCDC_DCMD_ID_MASK) <<
	    BWFM_BCDC_DCMD_ID_SHIFT);
	if (is_set)
		flags |= BWFM_BCDC_DCMD_SET;
	h->flags = htole32(flags);
	h->status = 0;

	if (vallen > 0)
		memcpy((uint8_t *)buf + sizeof(*h), val, vallen);
	return (total);
}
