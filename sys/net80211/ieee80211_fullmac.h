/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kyle Crenshaw <b1nc0d3x@gmail.com>
 *
 * net80211 FullMAC adaptation layer.
 *
 * FullMAC firmware runs scan, join and key handling on the chip and
 * passes 802.3 frames to the host.  A driver fills in a struct
 * ieee80211_fullmac_ops and calls ieee80211_fmac_attach() after
 * ieee80211_ifattach(); the framework takes over the matching ic_* and
 * iv_* methods and the driver reports firmware events through the
 * up-calls below.  bwfm(4) is the first user.
 */

#ifndef _NET80211_IEEE80211_FULLMAC_H_
#define _NET80211_IEEE80211_FULLMAC_H_

#ifndef IEEE80211_FMAC_INTREE
#include <sys/types.h>

/*
 * External SAE: the firmware asks the host to run SAE at the
 * authentication step, and wpa_supplicant runs it through the driver.
 * These match ieee80211_freebsd.h and ieee80211_ioctl.h in kernels
 * that carry the framework; this copy is for kernels without it.
 */
#define	RTM_IEEE80211_EXTAUTH		117	/* start/abort external auth */
#define	RTM_IEEE80211_MGMT_RX		118	/* management frame to this vap */
#define	RTM_IEEE80211_ASSOC_REJECT	119	/* the join was refused */

#define	IEEE80211_IOC_MGMT_TX		211	/* send a management frame */
#define	IEEE80211_IOC_EXTAUTH_STATUS	212	/* external auth outcome */
#define	IEEE80211_IOC_EXTAUTH_CAPS	213	/* get: IEEE80211_EXTAUTH_CAP_* */
#define	IEEE80211_IOC_PMKSA		214	/* set: PMKSA cache entry */
#define	IEEE80211_IOC_ASSOC_REQ_IE	215	/* get: own assoc request elements */

#define	IEEE80211_FMAC_ASSOC_IE_MAX	512	/* most elements kept for 215 */

#define	IEEE80211_EXTAUTH_CAP_SAE	0x0001	/* external SAE (station) */

#define	IEEE80211_EXTAUTH_START		0
#define	IEEE80211_EXTAUTH_ABORT		1

/* RTM_IEEE80211_EXTAUTH payload. */
struct ieee80211_extauth_event {
	uint8_t		iev_bssid[6];
	uint8_t		iev_action;		/* IEEE80211_EXTAUTH_* */
	uint8_t		iev_ssid_len;
	uint8_t		iev_ssid[32];
	uint32_t	iev_key_mgmt;		/* AKM suite, e.g. 0x000fac08 */
};

/* RTM_IEEE80211_MGMT_RX payload: this, then iev_len bytes of frame. */
struct ieee80211_mgmt_rx_event {
	uint16_t	iev_len;		/* frame length, header included */
	uint16_t	iev_freq;		/* MHz, 0 if unknown */
	int8_t		iev_rssi;		/* dBm, 0 if unknown */
	uint8_t		iev_pad[3];
};

/* IEEE80211_IOC_EXTAUTH_STATUS i_data; i_val is the 802.11 status. */
struct ieee80211_extauth_status {
	uint8_t		is_bssid[6];
	uint8_t		is_ssid_len;
	uint8_t		is_ssid[32];
	uint8_t		is_pad;
};

#define	IEEE80211_MGMT_TX_MAXLEN	2048

/*
 * PMKSA cache set by wpa_supplicant, so a later join can skip SAE.
 * i_val is the operation, i_data a struct ieee80211_pmksa_req.
 */
#define	IEEE80211_PMKSA_ADD		0
#define	IEEE80211_PMKSA_DEL		1
#define	IEEE80211_PMKSA_FLUSH		2

struct ieee80211_pmksa_req {
	uint8_t		ip_bssid[6];
	uint8_t		ip_pmkid[16];
};

/*
 * RTM_IEEE80211_ASSOC_REJECT payload, so wpa_supplicant retries at
 * once and drops the PMKSA it used.
 */
struct ieee80211_assoc_reject_event {
	uint8_t		iev_bssid[6];
	uint16_t	iev_status;		/* 802.11 status code */
};
#endif /* !IEEE80211_FMAC_INTREE */

#ifdef _KERNEL

#include <net80211/ieee80211_var.h>

struct mbuf;
struct ieee80211com;
struct ieee80211vap;
struct ieee80211_key;
struct ieee80211_scanparams;

/*
 * Noise floor in dBm for net80211, which joins only a BSS above it.
 * Some firmware reports implausible values (BCM43602 gives -22 dBm for
 * every BSS), so use -95 dBm outside the plausible range.
 */
#define	IEEE80211_FMAC_NF_DEFAULT	(-95)
#define	IEEE80211_FMAC_NF_MIN		(-110)
#define	IEEE80211_FMAC_NF_MAX		(-70)

static __inline int
ieee80211_fmac_noise_floor(int dbm)
{
	if (dbm < IEEE80211_FMAC_NF_MIN || dbm > IEEE80211_FMAC_NF_MAX)
		return (IEEE80211_FMAC_NF_DEFAULT);
	return (dbm);
}

/*
 * One BSS from a firmware scan, passed to ieee80211_fmac_scan_result().
 * fb_ies holds the elements as the firmware reported them.
 */
struct ieee80211_fmac_bss {
	uint8_t		fb_bssid[IEEE80211_ADDR_LEN];	/* AP MAC address */
	uint16_t	fb_capinfo;	/* host byte order */
	uint16_t	fb_bintval;	/* beacon interval */
	int		fb_rssi;	/* dBm; negative */
	int		fb_noise;	/* dBm; negative */
	uint16_t	fb_chan_freq;	/* MHz */
	uint8_t		fb_chan_flags;	/* 2 = 2.4 GHz, 5 = 5 GHz */
	const uint8_t  *fb_ies;		/* concatenated TLVs from chip */
	size_t		fb_ielen;	/* length of fb_ies */
};

/*
 * Association request passed to the driver.  ssidlen 0 means use the
 * firmware's stored configuration.
 */
struct ieee80211_fmac_assoc {
	uint8_t		fa_bssid[IEEE80211_ADDR_LEN];	/* AP MAC address to join */
	uint8_t		fa_ssid[IEEE80211_NWID_LEN];	/* network name to join */
	uint8_t		fa_ssidlen;	/* network name length */
	uint16_t	fa_chan_freq;	/* channel frequency (MHz) */
	uint32_t	fa_wpa_auth;	/* WPA_AUTH_* */
	uint32_t	fa_wsec;	/* CRYPTO_WEP/TKIP/AES bits */
	const uint8_t  *fa_ies;		/* host-built RSN IE etc. */
	size_t		fa_ielen;	/* length of fa_ies */
};

/*
 * Access point to run when a hostap vap reaches RUN.  The firmware
 * builds beacons and answers probes.  fp_wpa 0 is open, and fp_privacy
 * alone is static WEP.  Ciphers and fp_akms are (1 << n) bit sets.
 */
struct ieee80211_fmac_ap {
	uint8_t		fp_bssid[IEEE80211_ADDR_LEN];	/* own address */
	uint8_t		fp_ssid[IEEE80211_NWID_LEN];	/* network name */
	uint8_t		fp_ssidlen;
	bool		fp_hidden;	/* no SSID in beacons */
	uint16_t	fp_chan_freq;	/* MHz */
	uint8_t		fp_chan_ieee;	/* channel number */
	bool		fp_chan_auto;	/* none was set: net80211 picked it */
	uint32_t	fp_chan_flags;	/* IEEE80211_CHAN_*: HT40U/D, VHT80 */
	uint8_t		fp_chan_center;	/* VHT80: centre channel number */
	uint16_t	fp_bintval;	/* beacon interval, TU */
	uint8_t		fp_dtim;	/* DTIM period, beacons */
	bool		fp_privacy;	/* privacy bit (WEP or WPA) */
	uint8_t		fp_wpa;		/* 1 = WPA, 2 = RSN, 3 = both */
	uint32_t	fp_ucast;	/* pairwise ciphers */
	uint32_t	fp_mcast;	/* group cipher */
	uint32_t	fp_akms;	/* key management suites */
	uint16_t	fp_rsncaps;	/* RSN capabilities (MFPC 0x80, MFPR 0x40) */
	uint8_t		fp_mgmt_suite;	/* group mgmt cipher, 00-0f-ac-N; 0 none */
	uint8_t		fp_ielen;
	uint8_t		fp_ies[255];	/* hostapd's WPA/RSN elements, raw */
};

#define	IEEE80211_FMAC_RSNCAP_MFPR	0x0040	/* MFP required */
#define	IEEE80211_FMAC_RSNCAP_MFPC	0x0080	/* MFP capable */

/* One cached PMKSA, as fmop_set_pmksa receives the list. */
#define	IEEE80211_FMAC_MAX_PMKSA	16
struct ieee80211_fmac_pmksa {
	uint8_t		pm_bssid[IEEE80211_ADDR_LEN];
	uint8_t		pm_pmkid[16];
};

/*
 * Driver ops.  Optional ones may be NULL.  All are called from process
 * or taskqueue context and return 0 or an errno.
 */
struct ieee80211_fullmac_ops {
	const char	*fmop_name;	/* driver tag for diag (required) */

	/*
	 * Scan.  fmop_scan_start is required; the driver reports results
	 * and then calls ieee80211_fmac_scan_done.  fmop_scan_cancel is
	 * optional.
	 */
	int		(*fmop_scan_start)(struct ieee80211com *,
			    const uint8_t *ssid, size_t ssidlen,
			    bool active);
	void		(*fmop_scan_cancel)(struct ieee80211com *);

	/* Association.  Required. */
	int		(*fmop_assoc)(struct ieee80211com *,
			    const struct ieee80211_fmac_assoc *);
	int		(*fmop_disassoc)(struct ieee80211com *,
			    uint16_t reason);

	/*
	 * Keys.  fmop_set_key is required.  Without fmop_del_key,
	 * net80211's own hook removes keys.
	 */
	int		(*fmop_set_key)(struct ieee80211com *,
			    const struct ieee80211_key *);
	int		(*fmop_del_key)(struct ieee80211com *,
			    const struct ieee80211_key *);

	/* Optional: set the two-letter country code. */
	int		(*fmop_set_country)(struct ieee80211com *,
			    const char cc[3]);

	/*
	 * Optional: PMK for chips that run the 4-way handshake themselves,
	 * set through net.wlan.N.fullmac_pmk.  NULL and 0 clear it.
	 */
	int		(*fmop_set_pmk)(struct ieee80211com *,
			    const uint8_t *pmk, size_t pmklen);


	/*
	 * Optional: power save.  Enables IEEE80211_C_PMGT; the setting is
	 * sent again on each link up.  May sleep.
	 */
	int		(*fmop_set_powersave)(struct ieee80211com *,
			    bool enabled);

	/*
	 * Optional: signal and noise of the associated AP in dBm, polled
	 * every two seconds while a station link is up.
	 */
	int		(*fmop_get_signal)(struct ieee80211com *,
			    int *rssi_dbm, int *noise_dbm);

	/*
	 * Optional: access point.  fmop_start_ap and fmop_stop_ap together
	 * enable IEEE80211_C_HOSTAP; they are called when a hostap vap
	 * enters and leaves RUN.  fmop_sta_deauth sends a station away (a
	 * broadcast address means all).  May sleep.
	 */
	int		(*fmop_start_ap)(struct ieee80211com *,
			    const struct ieee80211_fmac_ap *);
	int		(*fmop_stop_ap)(struct ieee80211com *);
	int		(*fmop_sta_deauth)(struct ieee80211com *,
			    const uint8_t mac[IEEE80211_ADDR_LEN],
			    uint16_t reason);

	/*
	 * Optional: seconds since the firmware last heard from a station.
	 * Without it, net80211 station aging is off and the firmware does
	 * the aging.  A failed query counts as heard.  May sleep.
	 */
	int		(*fmop_sta_idle)(struct ieee80211com *,
			    const uint8_t mac[IEEE80211_ADDR_LEN],
			    uint32_t *idle_sec);

	/*
	 * Optional, as a pair: external SAE.  fmop_mgmt_tx sends a whole
	 * Authentication frame on chan; fmop_extauth_status passes the
	 * 802.11 status (0 lets the firmware associate).  May sleep.
	 */
	int		(*fmop_mgmt_tx)(struct ieee80211com *,
			    const uint8_t *frame, size_t len, uint16_t chan);
	int		(*fmop_extauth_status)(struct ieee80211com *,
			    uint16_t status,
			    const uint8_t bssid[IEEE80211_ADDR_LEN],
			    const uint8_t *ssid, size_t ssid_len);

	/* Optional: load the whole PMKSA list on every change.  May sleep. */
	int		(*fmop_set_pmksa)(struct ieee80211com *,
			    const struct ieee80211_fmac_pmksa *list, int n);
};

/*
 * MFP: if the firmware does BIP, set IEEE80211_CRYPTO_BIP_CMAC_128 in
 * ic_cryptocaps before attach.  The IGTK then reaches fmop_set_key as
 * a group key with index 4 or 5.
 */

/* Attach / detach. */
int	ieee80211_fmac_attach(struct ieee80211com *,
	    const struct ieee80211_fullmac_ops *);
void	ieee80211_fmac_detach(struct ieee80211com *);

/* Firmware events. */
void	ieee80211_fmac_scan_result(struct ieee80211com *,
	    const struct ieee80211_fmac_bss *);
/* Call once the firmware scan is done. */
void	ieee80211_fmac_scan_done(struct ieee80211com *);
/* May call driver ops; call from a context that can sleep. */
int	ieee80211_fmac_link_up(struct ieee80211com *,
	    const uint8_t bssid[IEEE80211_ADDR_LEN]);
int	ieee80211_fmac_link_down(struct ieee80211com *, uint16_t reason);

/* Pass up a received Ethernet frame.  Consumes m. */
void	ieee80211_fmac_rx(struct ieee80211com *, struct mbuf *);

/*
 * The firmware roamed to bb.  Moves the station and sends
 * RTM_IEEE80211_REASSOC.  May sleep.  ENOENT if no station vap is in RUN.
 */
int	ieee80211_fmac_roamed(struct ieee80211com *,
	    const struct ieee80211_fmac_bss *bb);

/*
 * Access point: a station joined (ies from its association request) or
 * left.  Safe from any context.
 */
void	ieee80211_fmac_sta_join(struct ieee80211com *,
	    const uint8_t mac[IEEE80211_ADDR_LEN],
	    const uint8_t *ies, size_t ielen, bool reassoc);
void	ieee80211_fmac_sta_leave(struct ieee80211com *,
	    const uint8_t mac[IEEE80211_ADDR_LEN], uint16_t reason);

/*
 * External SAE: ask wpa_supplicant to run SAE, or pass up a received
 * Authentication frame.  Safe from any context.
 */
void	ieee80211_fmac_extauth_req(struct ieee80211com *,
	    const uint8_t bssid[IEEE80211_ADDR_LEN],
	    const uint8_t *ssid, size_t ssid_len);
void	ieee80211_fmac_mgmt_rx(struct ieee80211com *,
	    const uint8_t *frame, size_t len, uint16_t freq, int8_t rssi);

/* The firmware gave up a join; status 1 if it gave none.  Safe anywhere. */
void	ieee80211_fmac_assoc_reject(struct ieee80211com *,
	    const uint8_t bssid[IEEE80211_ADDR_LEN], uint16_t status);

/*
 * Elements of the sent association request, for IEEE80211_IOC_ASSOC_REQ_IE.
 * Call before ieee80211_fmac_link_up; len 0 clears them.
 */
void	ieee80211_fmac_assoc_ies(struct ieee80211com *,
	    const uint8_t *ies, size_t len);

#endif /* _KERNEL */
#endif /* _NET80211_IEEE80211_FULLMAC_H_ */
