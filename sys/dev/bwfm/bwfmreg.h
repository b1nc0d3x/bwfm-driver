/*	$OpenBSD: bwfmreg.h,v 1.26 2022/03/04 22:34:41 kettenis Exp $	*/
/*-
 * SPDX-License-Identifier: BSD-2-Clause AND ISC
 *
 * Copyright (c) 2026 Kyle Crenshaw <b1nc0d3x@gmail.com>
 * Copyright (c) 2010-2016 Broadcom Corporation
 * Copyright (c) 2016,2017 Patrick Wildt <patrick@blueri.se>
 *
 * Broadcom FullMAC (bwfm) firmware interface: USB boot ROM download,
 * BCDC framing, events, and dcmd and iovar payloads.  Based on
 * OpenBSD bwfmreg.h.
 *
 * Portions derived from OpenBSD sys/dev/ic/bwfmreg.h are covered by the
 * following notice:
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

#ifndef _DEV_BWFM_BWFMREG_H_
#define _DEV_BWFM_BWFMREG_H_

#include <sys/types.h>
#include <sys/cdefs.h>

/* USB ids of Broadcom boot ROM devices. */
#define	BWFM_USB_VENDOR_BROADCOM	0x0a5c
#define	BWFM_USB_PRODUCT_BCM43143	0xbd1e
#define	BWFM_USB_PRODUCT_BCM43236	0xbd17
#define	BWFM_USB_PRODUCT_BCM43242	0xbd1f
#define	BWFM_USB_PRODUCT_BCM43569	0xbd27
#define	BWFM_USB_PRODUCT_BCMFW		0x0bdc	/* post-download enumeration */

/* Boot ROM vendor requests on EP0 (bmRequestType 0x40 out, 0xc0 in). */
#define	BWFM_DL_GETSTATE	0
#define	BWFM_DL_CHECK_CRC	1
#define	BWFM_DL_GO		2
#define	BWFM_DL_START		3
#define	BWFM_DL_REBOOT		4
#define	BWFM_DL_GETVER		5
#define	BWFM_DL_GO_PROTECTED	6
#define	BWFM_DL_EXEC		7
#define	BWFM_DL_RESETCFG	8
#define	BWFM_DL_DEFER_RESP_OK	9

/* DL_GETSTATE response state values. */
#define	BWFM_DL_WAITING		0
#define	BWFM_DL_READY		1
#define	BWFM_DL_BAD_HDR		2
#define	BWFM_DL_BAD_CRC		3
#define	BWFM_DL_RUNNABLE	4
#define	BWFM_DL_START_FAIL	5
#define	BWFM_DL_NVRAM_TOOBIG	6
#define	BWFM_DL_IMAGE_TOOBIG	7

/*
 * DL_GETVER reply, little-endian.  Once firmware runs, chip reads
 * BWFM_POSTBOOT_ID.
 */
#define	BWFM_POSTBOOT_ID	0xa123

struct bwfm_bootrom_id {
	uint32_t	chip;	/* chip silicon id */
	uint32_t	chiprev;	/* chip revision */
	uint32_t	ramsize;	/* on-chip RAM size */
	uint32_t	remapbase;	/* RAM remap base */
	uint32_t	boardtype;	/* board type id */
	uint32_t	boardrev;	/* board revision */
} __packed;

/* TRX image header; the boot ROM parses it from the bulk OUT stream. */
#define	BWFM_TRX_MAGIC		0x30524448	/* "HDR0" */
#define	BWFM_TRX_UNCOMP_IMAGE	0x20		/* flag bit: uncompressed */
#define	BWFM_TRX_RDL_CHUNK	1500		/* bulk OUT chunk cap */

struct bwfm_trx_header {
	uint32_t	magic;
	uint32_t	len;
	uint32_t	crc32;
	uint32_t	flag_version;
	uint32_t	offsets[3];
} __packed;

/* DL_START / DL_GETSTATE reply: BWFM_DL_* state and bytes accepted. */
struct bwfm_rdl_state {
	uint32_t	state;
	uint32_t	bytes;
} __packed;

/* Chip table entry, matched on chip id and revision range. */
struct bwfm_chip_info {
	uint32_t	chip;	/* chip silicon id */
	uint32_t	chiprev_min;	/* lowest matching revision */
	uint32_t	chiprev_max;	/* highest matching revision */
	const char	*fwname;	/* firmware blob name */
	const char	*desc;	/* human-readable name */
	/*
	 * Firmware uses D11N chanspecs (BCM43143/43236/43242), else D11AC
	 * (BCM43455, BCM43569).
	 */
	bool		d11n;
};

/*
 * BCDC protocol.  On USB, dcmds use class requests on EP0 (out:
 * 0x21/0, in: 0xa1/1) and data uses the bulk pipes with a 4-byte header.
 */

/* Selected BCDC dcmd opcodes. */
#define	BWFM_C_UP			2	/* bring data plane up */
#define	BWFM_C_DOWN			3	/* tear data plane down */
#define	BWFM_C_SCAN			50	/* start scan (legacy) */
#define	BWFM_C_DISASSOC			52	/* leave current BSS */
#define	BWFM_C_REASSOC			53	/* trigger (re)assoc to last BSS */
#define	BWFM_C_SET_BSSID		54	/* set target BSSID + auto-join */
#define	BWFM_C_SET_ROAM_TRIGGER		55	/* {dBm, band} */
#define	BWFM_C_SET_ROAM_DELTA		57	/* {dBm, band} */
#define	BWFM_C_GET_PM			85
#define	BWFM_C_SET_PM			86	/* PM_OFF/MAX/FAST */
#define	BWFM_C_GET_RSSI			127	/* {int32 dBm, ea[6]} */
#define	BWFM_C_GET_PHY_NOISE		135	/* int32 dBm */
#define	BWFM_C_GET_BANDLIST		140	/* {count, band...} */
#define	BWFM_C_GET_REVINFO		98
#define	BWFM_C_SET_BCNPRD		76	/* beacon interval, TU */
#define	BWFM_C_SET_DTIMPRD		78	/* DTIM period, beacons */
#define	BWFM_C_SET_AP			118	/* 1 = access point */
#define	BWFM_C_SET_SCB_AUTHORIZE	121	/* 6-byte MAC payload */
#define	BWFM_C_SCB_DEAUTHENTICATE_FOR_REASON 201 /* scb_val: reason, MAC */
#define	BWFM_C_GET_BSS_INFO		136
#define	BWFM_C_SET_SCAN_CHANNEL_TIME	185
#define	BWFM_C_SET_SCAN_UNASSOC_TIME	187
#define	BWFM_C_SET_ASSOC_PREFER		205
#define	BWFM_C_SET_FAKEFRAG		219	/* frameburst */
#define	BWFM_C_SET_SCAN_PASSIVE_TIME	258
#define	BWFM_C_GET_VAR			262
#define	BWFM_C_SET_VAR			263

/* SET_PM values */
#define	BWFM_PM_OFF			0	/* always awake */
#define	BWFM_PM_MAX			1	/* max power save */
#define	BWFM_PM_FAST			2	/* fast power save */

/* DISASSOC and deauth payload, 12 bytes. */
struct bwfm_scb_val_le {
	uint32_t	val;		/* reason code (LE) */
	uint8_t		ea[6];		/* BSSID */
	uint8_t		pad[2];		/* align to 12 bytes */
} __packed;
_Static_assert(sizeof(struct bwfm_scb_val_le) == 12,
    "bwfm_scb_val_le must be 12 bytes");

/* Roaming defaults. */
#define	BWFM_ROAM_TRIGGER_LEVEL		(-75)	/* dBm */
#define	BWFM_ROAM_DELTA			20	/* dBm gain to actually roam */
#define	BWFM_BAND_ALL			3

/* "escan" iovar request, v0 format (older firmware such as 43236). */
#define	BWFM_MAX_SSID_LEN		32
#define	BWFM_DOT11_BSSTYPE_ANY		2
#define	BWFM_SCANTYPE_ACTIVE		0
#define	BWFM_SCANTYPE_PASSIVE		1
#define	BWFM_ESCAN_REQ_VERSION		1
#define	BWFM_SCAN_PARAMS_NSSID_SHIFT	16	/* ssid count in channel_num */
#define	BWFM_WL_ESCAN_ACTION_START	1

struct bwfm_ssid {
	uint32_t	len;	/* length of ssid */
	uint8_t		ssid[BWFM_MAX_SSID_LEN];	/* ssid bytes */
} __packed;

struct bwfm_scan_params_v0 {
	struct bwfm_ssid	ssid;	/* target ssid (empty = any) */
	uint8_t			bssid[6];	/* target bssid (broadcast = any) */
	uint8_t			bss_type;	/* infrastructure or any */
	uint8_t			scan_type;	/* active or passive */
	uint32_t		nprobes;	/* probe requests per channel */
	uint32_t		active_time;	/* dwell on an active channel */
	uint32_t		passive_time;	/* dwell on a passive channel */
	uint32_t		home_time;	/* time back on home channel */
	uint32_t		channel_num;	/* channel count (0 = all) */
} __packed;

struct bwfm_escan_params_v0 {
	uint32_t			version;	/* escan request version */
	uint16_t			action;	/* start or abort */
	uint16_t			sync_id;	/* tag echoed back in results */
	struct bwfm_scan_params_v0	scan_params;	/* the scan settings */
} __packed;

/* BCDC data header at the start of every data frame. */
struct bwfm_bcdc_hdr {
	uint8_t		flags;	/* protocol version and flags */
#define	BWFM_BCDC_FLAG_PROTO_VER	2
#define	BWFM_BCDC_FLAG_VER(x)		(((x) & 0xf) << 4)
#define	BWFM_BCDC_FLAG_SUM_GOOD		(1u << 2)	/* rx */
#define	BWFM_BCDC_FLAG_SUM_NEEDED	(1u << 3)	/* tx */
	uint8_t		priority;	/* traffic priority */
#define	BWFM_BCDC_PRIORITY_MASK		0x7u
	uint8_t		flags2;	/* interface index bits */
#define	BWFM_BCDC_FLAG2_IF_MASK		0xfu
	uint8_t		data_offset;	/* extra header words after BCDC */
} __packed;

/* Firmware events arrive as Ethernet frames with this ethertype. */
#define	BWFM_ETHERTYPE_BWFM	0x886c

struct bwfm_bwfm_ethhdr {
	uint16_t	subtype;	/* event subtype */
	uint16_t	length;	/* payload length */
	uint8_t		version;	/* header version */
	uint8_t		oui[3];		/* "\x00\x10\x18" */
	uint16_t	usr_subtype;	/* vendor subtype (event) */
#define	BWFM_BWFM_SUBTYPE_VENDOR_LONG	0x8001
#define	BWFM_BWFM_SUBTYPE_EVENT	1
} __packed;

struct bwfm_event_msg {
	uint16_t	version;	/* message version */
	uint16_t	flags;	/* event flags */
	uint32_t	event_type;	/* which event */
	uint32_t	status;	/* event status */
	uint32_t	reason;	/* reason code */
	uint32_t	auth_type;	/* auth type */
	uint32_t	datalen;	/* length of trailing data */
	uint8_t		addr[6];	/* peer MAC address */
	char		ifname[16];	/* interface name */
	uint8_t		ifidx;	/* interface index */
	uint8_t		bsscfgidx;	/* bss config index */
} __packed;

/* Event types. */
#define	BWFM_E_TYPE_SET_SSID		0
#define	BWFM_E_TYPE_JOIN		1
#define	BWFM_E_TYPE_AUTH		3
#define	BWFM_E_AUTH_IND			4	/* AP: station authenticated */
#define	BWFM_E_DEAUTH			5
#define	BWFM_E_DEAUTH_IND		6	/* AP: station deauthenticated */
#define	BWFM_E_TYPE_ASSOC		7
#define	BWFM_E_ASSOC_IND		8	/* AP: station associated */
#define	BWFM_E_REASSOC_IND		10	/* AP: station reassociated */
#define	BWFM_E_TYPE_DISASSOC		11
#define	BWFM_E_DISASSOC_IND		12	/* AP: station disassociated */
#define	BWFM_E_ROAM			19	/* station roamed to another AP */
#define	BWFM_E_TYPE_LINK		16
#define	BWFM_E_EAPOL_MSG		25
#define	BWFM_E_IF			54
#define	BWFM_E_TYPE_ESCAN_RESULT	69
#define	BWFM_E_TYPE_PSK_SUP		46
#define	BWFM_E_EXT_AUTH_REQ		187	/* run SAE on the host */
#define	BWFM_E_EXT_AUTH_FRAME_RX	188	/* Authentication frame for it */
#define	BWFM_E_MGMT_FRAME_TXSTATUS	189	/* mgmt_frame sent (or not) */
#define	BWFM_E_LAST			128

#define	BWFM_EVENT_MASK_LEN		(BWFM_E_LAST / 8)

/* Events 128 and up need the longer "event_msgs_ext" mask. */
#define	BWFM_E_LAST_EXT			192
#define	BWFM_EVENT_MASK_EXT_LEN		(BWFM_E_LAST_EXT / 8)
#define	BWFM_EVENTMSGS_VER		1
#define	BWFM_EVENTMSGS_SET_MASK		3

struct bwfm_eventmsgs_ext {
	uint8_t		ver;
	uint8_t		command;
	uint8_t		len;
	uint8_t		maxgetsize;
	uint8_t		mask[BWFM_EVENT_MASK_EXT_LEN];
} __packed;

/*
 * Host SAE (firmware cap "sae_ext").  EXT_AUTH_REQ carries a
 * bwfm_auth_req_status, answered with the "auth_status" iovar.  Auth
 * frames go down via "mgmt_frame" (body only, no 802.11 header) and
 * come up in EXT_AUTH_FRAME_RX after a bwfm_rx_mgmt_data.  Layouts from
 * Linux brcmfmac fwil_types.h; not packed.
 */
#define	BWFM_AUTH_SAE			3	/* "auth" for an SAE join */
#define	BWFM_EXTAUTH_FAIL		3
#define	BWFM_EXTAUTH_SUCCESS		4
#define	BWFM_MGMT_AUTH_DWELL_MS		4000

struct bwfm_auth_req_status {
	uint16_t	flags;		/* BWFM_EXTAUTH_* (le) */
	uint8_t		peer_mac[6];
	uint32_t	ssid_len;	/* le */
	uint8_t		ssid[32];
	uint8_t		pmkid[16];
};
_Static_assert(sizeof(struct bwfm_auth_req_status) == 60,
    "bwfm_auth_req_status layout");

/* "pmkid_info": the PMKSA list, as Linux brcmf_pmk_list_le. */
#define	BWFM_MAXPMKID	16
struct bwfm_pmksa {
	uint8_t		bssid[6];
	uint8_t		pmkid[16];
};
struct bwfm_pmk_list {
	uint32_t	npmk;		/* le */
	struct bwfm_pmksa pmk[BWFM_MAXPMKID];
};
_Static_assert(sizeof(struct bwfm_pmk_list) == 356, "bwfm_pmk_list layout");

struct bwfm_mf_params {
	uint32_t	version;
	uint32_t	dwell_time;	/* ms (le) */
	uint16_t	len;		/* bytes of data[] (le) */
	uint16_t	frame_control;	/* as in the frame */
	uint16_t	channel;	/* le */
	uint8_t		da[6];
	uint8_t		bssid[6];
	uint32_t	packet_id;	/* le, at offset 28 */
	uint8_t		data[];
};
_Static_assert(sizeof(struct bwfm_mf_params) == 32,
    "bwfm_mf_params layout");

struct bwfm_rx_mgmt_data {
	uint16_t	version;	/* be */
	uint16_t	chanspec;	/* be */
	uint32_t	rssi;		/* be */
	uint32_t	mactime;	/* be */
	uint32_t	rate;		/* be */
};
_Static_assert(sizeof(struct bwfm_rx_mgmt_data) == 16,
    "bwfm_rx_mgmt_data layout");

/* Event statuses. */
#define	BWFM_E_STATUS_SUCCESS		0
#define	BWFM_E_STATUS_FAIL		1
#define	BWFM_E_STATUS_TIMEOUT		2
#define	BWFM_E_STATUS_PARTIAL		8

/* Event flags. */
#define	BWFM_E_FLAG_LINK_UP		(1 << 0)

/* BWFM_C_SET_SSID join params (legacy non-extended form). */
#define	BWFM_C_SET_INFRA		20
#define	BWFM_C_SET_AUTH			22
#define	BWFM_C_SET_SSID			26
#define	BWFM_C_SET_KEY			45
#define	BWFM_C_SET_ASSOC_PREFER		205	/* WLC_BAND_AUTO */
#define	BWFM_C_SET_WSEC_PMK		268

/* BRCMF_C_SET_ASSOC_PREFER band values. */
#define	BWFM_WLC_BAND_AUTO		0
#define	BWFM_WLC_BAND_5G		1
#define	BWFM_WLC_BAND_2G		2

/* "bw_cap" bits: the channel widths a band allows */
#define	BWFM_BW_20MHZ_BIT		0x01
#define	BWFM_BW_40MHZ_BIT		0x02
#define	BWFM_BW_80MHZ_BIT		0x04

/*
 * BWFM_C_SET_KEY payload (wl_wsec_key_t, 164 bytes).
 *   index  0 pairwise, 1-3 group
 *   len    0 clears the key
 *   ea     peer for pairwise, broadcast for group
 */
#define	BWFM_CRYPTO_ALGO_OFF		0
#define	BWFM_CRYPTO_ALGO_WEP1		1
#define	BWFM_CRYPTO_ALGO_TKIP		2
#define	BWFM_CRYPTO_ALGO_WEP128		3
#define	BWFM_CRYPTO_ALGO_AES_CCM	4

#define	BWFM_WSEC_PRIMARY_KEY		(1u << 1)

struct bwfm_wsec_key {
	uint32_t	index;
	uint32_t	len;
	uint8_t		data[32];
	uint32_t	pad1[18];
	uint32_t	algo;
	uint32_t	flags;
	uint32_t	pad2[3];
	uint32_t	iv_initialized;
	uint32_t	pad3;
	uint32_t	rxiv_hi;
	uint16_t	rxiv_lo;
	uint16_t	pad_align;
	uint32_t	pad4[2];
	uint8_t		ea[6];
	uint16_t	pad_end;
} __packed;

#define	BWFM_AUTH_OPEN			0

#define	BWFM_WSEC_NONE			(0u << 0)
#define	BWFM_WSEC_WEP			(1u << 0)
#define	BWFM_WSEC_TKIP			(1u << 1)
#define	BWFM_WSEC_AES			(1u << 2)

#define	BWFM_WPA_AUTH_DISABLED		(0u << 0)
#define	BWFM_WPA_AUTH_WPA_UNSPEC	(1u << 1)	/* WPA/802.1X */
#define	BWFM_WPA_AUTH_WPA_PSK		(1u << 2)	/* WPA-PSK */
#define	BWFM_WPA_AUTH_WPA2_UNSPEC	(1u << 6)	/* WPA2/802.1X */
#define	BWFM_WPA_AUTH_WPA2_PSK		(1u << 7)	/* WPA2-PSK */
#define	BWFM_WPA_AUTH_WPA2_1X_SHA256	0x1000		/* 802.1X SHA-256 */
#define	BWFM_WPA_AUTH_WPA2_FT		0x4000		/* Fast BSS Transition */
#define	BWFM_WPA_AUTH_WPA2_PSK_SHA256	(1u << 15)	/* WPA2-PSK-SHA256 (MFP) */
#define	BWFM_WPA_AUTH_WPA3_SAE_PSK	0x40000		/* WPA3-SAE PSK */
/*
 * OWE (RFC 8110).  Unconfirmed value; bwfm.bwfm_owe_probe tests
 * whether the firmware takes it.
 */
#define	BWFM_WPA_AUTH_WPA3_OWE		0x100000	/* WPA3-OWE (speculative) */

#define	BWFM_WSEC_MAX_PSK_LEN		32
/*
 * BCM43602/43455 v7.x firmware wants the 132-byte wsec_pmk whatever
 * key_len says; the old 37-byte form gets BCME_BADARG.
 */
#define	BWFM_WSEC_MAX_SAE_PASSWORD_LEN	128
#define	BWFM_WSEC_PASSPHRASE		(1u << 0)

/* "mfp" iovar values; set before each join (brcmf_set_key_mgmt). */
#define	BWFM_MFP_NONE			0
#define	BWFM_MFP_CAPABLE		1
#define	BWFM_MFP_REQUIRED		2

/*
 * CLM blob upload ("clmload" iovar).  Without a CLM the chip will not
 * transmit an AUTH frame.
 */
#define	BWFM_DL_BEGIN			0x0002
#define	BWFM_DL_END			0x0004
#define	BWFM_DL_TYPE_CLM		2
#define	BWFM_DLOAD_HANDLER_VER		1
#define	BWFM_DLOAD_FLAG_VER_SHIFT	12
#define	BWFM_DLOAD_MAX_CHUNK_LEN	1400u

struct bwfm_dload_data {
	uint16_t	flag;	/* begin/end and version bits */
	uint16_t	dload_type;	/* download type */
	uint32_t	len;	/* chunk length */
	uint32_t	crc;	/* chunk checksum */
	uint8_t		data[];	/* chunk bytes */
} __packed;

/* "wsec_key" iovar payload, 164 bytes; used instead of BWFM_C_SET_KEY. */
#define	BWFM_WLAN_MAX_KEY_LEN	32

struct bwfm_wsec_key_le {
	uint32_t	index;			/* key index */
	uint32_t	len;			/* key length */
	uint8_t		data[BWFM_WLAN_MAX_KEY_LEN];
	uint32_t	pad_1[18];
	uint32_t	algo;			/* CRYPTO_ALGO_* */
	uint32_t	flags;			/* BWFM_WSEC_PRIMARY_KEY etc. */
	uint32_t	pad_2[3];
	uint32_t	iv_initialized;
	uint32_t	pad_3;
	struct {
		uint32_t hi;
		uint16_t lo;
	} rxiv;					/* compiler pads lo to 4 (8 B) */
	uint32_t	pad_4[2];
	uint8_t		ea[6];			/* compiler pads to align (8 B) */
};

_Static_assert(sizeof(struct bwfm_wsec_key_le) == 164,
    "bwfm_wsec_key_le wire size != 164");

/*
 * wsec_pmk payload, 132 bytes.  With BWFM_WSEC_PASSPHRASE the firmware
 * derives the PMK itself.
 */
struct bwfm_wsec_pmk {
	uint16_t	key_len;	/* passphrase length */
	uint16_t	flags;	/* passphrase flag */
	uint8_t		key[BWFM_WSEC_MAX_SAE_PASSWORD_LEN];	/* key material */
} __packed;

/*
 * Linux brcmf_wsec_pmk_le.  BCM43602 v7.35.x needs the PMK for MFP
 * joins even with host EAPOL.
 */
#define	BWFM_WSEC_MAX_SAE_PASSWORD_LEN	128
struct bwfm_wsec_pmk_le {
	uint16_t	key_len;	/* key/passphrase length */
	uint16_t	flags;	/* mode flags */
	uint8_t		key[BWFM_WSEC_MAX_SAE_PASSWORD_LEN];	/* key or passphrase bytes */
} __packed;
_Static_assert(sizeof(struct bwfm_wsec_pmk_le) == 132,
    "bwfm_wsec_pmk_le wire size != 132");

/* "join_pref" iovar entry (Linux brcmf_join_pref_params). */
#define	BWFM_JOIN_PREF_RSSI		1
#define	BWFM_JOIN_PREF_WPA		2
#define	BWFM_JOIN_PREF_BAND		3
#define	BWFM_JOIN_PREF_RSSI_DELTA	4

#define	BWFM_JOIN_PREF_RSSI_BOOST	8	/* default 5GHz RSSI gain */

struct bwfm_join_pref_params {
	uint8_t		type;	/* preference type */
	uint8_t		len;	/* entry length */
	uint8_t		rssi_gain;	/* signal boost */
	uint8_t		band;	/* which band */
} __packed;

struct bwfm_assoc_params {
	uint8_t		bssid[6];	/* target bssid */
	uint16_t	pad;
	uint32_t	chanspec_num;	/* channel count */
	uint16_t	chanspec_list[1];	/* optional, send len conditional */
} __packed;

struct bwfm_join_params {
	struct bwfm_ssid		ssid;	/* network name */
	struct bwfm_assoc_params	assoc;	/* association parameters */
} __packed;

/*
 * With no chanspec send BWFM_JOIN_PARAMS_FIXED_SIZE bytes and the chip
 * scans for the SSID; add 2 bytes for one chanspec.
 */
#define	BWFM_JOIN_PARAMS_FIXED_SIZE \
	(sizeof(struct bwfm_ssid) + \
	 offsetof(struct bwfm_assoc_params, chanspec_list))

/* "join" iovar payload, preferred over BWFM_C_SET_SSID on newer firmware. */
struct bwfm_join_scan_params {
	uint8_t		scan_type;	/* 0 = use default */
	uint8_t		pad[3];
	uint32_t	nprobes;	/* -1 = use default */
	uint32_t	active_time;	/* -1 = use default */
	uint32_t	passive_time;	/* -1 = use default */
	uint32_t	home_time;	/* -1 = use default */
} __packed;

struct bwfm_ext_assoc_params {
	uint8_t		bssid[6];	/* target bssid */
	uint8_t		pad[2];		/* align chanspec_num to 4 */
	uint32_t	chanspec_num;	/* channel count */
	uint16_t	chanspec_list[1];	/* channel list */
} __packed;

struct bwfm_ext_join_params {
	struct bwfm_ssid		ssid;	/* network name */
	struct bwfm_join_scan_params	scan;	/* join-scan settings */
	struct bwfm_ext_assoc_params	assoc;	/* association parameters */
} __packed;

/* BSS entry in an ESCAN_RESULT event. */
#define	BWFM_MCSSET_LEN			16

struct bwfm_bss_info {
	uint32_t	version;	/* struct version */
	uint32_t	length;	/* total length */
	uint8_t		bssid[6];	/* AP MAC address */
	uint16_t	beacon_period;	/* beacon interval */
	uint16_t	capability;	/* capability bits */
	uint8_t		ssid_len;	/* length of ssid */
	uint8_t		ssid[BWFM_MAX_SSID_LEN];	/* network name */
	uint8_t		pad0;
	uint32_t	nrates;	/* number of rates */
	uint8_t		rates[16];	/* supported rates */
	uint16_t	chanspec;	/* channel */
	uint16_t	atim_window;	/* ATIM window */
	uint8_t		dtim_period;	/* DTIM period */
	uint8_t		pad1;
	int16_t		rssi;	/* signal strength */
	int8_t		phy_noise;	/* noise floor */
	uint8_t		n_cap;	/* 11n capable */
	uint16_t	pad2;
	uint32_t	nbss_cap;	/* HT capabilities */
	uint8_t		ctl_ch;	/* control channel */
	uint8_t		pad3[3];
	uint32_t	reserved32[1];
	uint8_t		flags;	/* misc flags */
	uint8_t		reserved[3];
	uint8_t		basic_mcs[BWFM_MCSSET_LEN];	/* basic MCS set */
	uint16_t	ie_offset;	/* offset to IEs */
	uint16_t	pad4;
	uint32_t	ie_length;	/* length of IEs */
	int16_t		snr;	/* signal-to-noise ratio */
} __packed;

struct bwfm_escan_results {
	uint32_t			buflen;	/* buffer length */
	uint32_t			version;	/* results version */
	uint16_t			sync_id;	/* tag from the request */
	uint16_t			bss_count;	/* number of BSS entries */
	/* followed by bss_info[bss_count] */
} __packed;

/* dcmd flags bits */
#define	BWFM_BCDC_DCMD_ERROR		(1u << 0)
#define	BWFM_BCDC_DCMD_GET		(0u << 1)
#define	BWFM_BCDC_DCMD_SET		(1u << 1)
#define	BWFM_BCDC_DCMD_IF_SHIFT		12
#define	BWFM_BCDC_DCMD_IF_MASK		0xfu
#define	BWFM_BCDC_DCMD_ID_SHIFT		16
#define	BWFM_BCDC_DCMD_ID_MASK		0xffffu

/*
 * BCDC dcmd header, little-endian.  For an iovar the payload is the
 * NUL-terminated name, then the value.
 */
struct bwfm_bcdc_dcmd {
	uint32_t	cmd;	/* command opcode */
	uint32_t	len;	/* payload length */
	uint32_t	flags;	/* request flags */
	uint32_t	status;	/* firmware status */
} __packed;

#endif /* _DEV_BWFM_BWFMREG_H_ */
