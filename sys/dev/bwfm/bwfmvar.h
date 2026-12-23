/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kyle Crenshaw <b1nc0d3x@gmail.com>
 *
 * Broadcom FullMAC (bwfm) softc and bus interface.  bwfm.c is the
 * bus-agnostic core; the USB, SDIO and PCIe transports fill in a
 * bwfm_bus_ops before calling bwfm_attach().
 */

#ifndef _DEV_BWFM_BWFMVAR_H_
#define _DEV_BWFM_BWFMVAR_H_

#include <sys/param.h>
#include <sys/queue.h>
#include <sys/lock.h>
#include <sys/sx.h>
#include <sys/mutex.h>
#include <sys/taskqueue.h>
#include <sys/mbuf.h>

#include <net80211/ieee80211_var.h>

#include "bwfmreg.h"
#include "bwfm_debug.h"
#include <net80211/ieee80211_fullmac.h>

struct bwfm_softc;

/*
 * Transport operations.  All return 0 on success.
 *
 *   bs_txctl   send a BCDC dcmd; returns once the chip took it
 *   bs_rxctl   wait for a BCDC reply; *lenp in: room, out: length
 *   bs_txdata  send a data mbuf with BCDC header; always consumes it
 *   bs_stop    stop transfers and bus threads before detach
 */
struct bwfm_bus_ops {
	int	(*bs_txctl)(struct bwfm_softc *, const void *buf, size_t len);
	int	(*bs_rxctl)(struct bwfm_softc *, void *buf, size_t *lenp,
		    int timeout_ms);
	int	(*bs_txdata)(struct bwfm_softc *, struct mbuf *);
	void	(*bs_stop)(struct bwfm_softc *);

	/*
	 * Optional: when set, bwfm.c sends dcmds and iovars through these
	 * instead of the BCDC path (PCIe msgbuf).  An iovar hook returning
	 * ENOENT makes bwfm.c fall back to the dcmd path.
	 */
	int	(*bs_dcmd_get)(struct bwfm_softc *, uint32_t cmd, void *buf,
		    size_t *lenp);
	int	(*bs_dcmd_set)(struct bwfm_softc *, uint32_t cmd,
		    const void *buf, size_t len);
	int	(*bs_iovar_get)(struct bwfm_softc *, const char *name,
		    void *buf, size_t *lenp);
	int	(*bs_iovar_set)(struct bwfm_softc *, const char *name,
		    const void *buf, size_t len);

	/*
	 * Poll rx for up to max_ms or until *until_clear is 0.  Used during
	 * scans on SDIO; NULL on transports with their own rx completion.
	 */
	void	(*bs_pump_rx)(struct bwfm_softc *, int max_ms,
		    volatile int *until_clear);

	/* PCIe only: purge msgbuf flow rings. */
	void	(*bs_flowring_purge)(struct bwfm_softc *);
	/* Optional: a station left the AP, drop its state.  May not sleep. */
	void	(*bs_peer_gone)(struct bwfm_softc *, const uint8_t mac[6]);
	/* Wait for queued EAPOL frames to reach the chip. */
	int	(*bs_wait_eapol_drain)(struct bwfm_softc *, int timeout_ms);

	/* No firmware power save (unused since SDIO fw 7.45.265). */
	bool	bs_no_powersave;

	/* Transport cannot carry AP traffic; hostap is not offered. */
	bool	bs_no_hostap;

	/* Transport supports HT and VHT channels. */
	bool	bs_ht;
};

/* net80211 vap with the saved parent newstate. */
struct bwfm_vap {
	struct ieee80211vap	bv_vap;	/* net80211 base vap */
	int			(*bv_newstate)(struct ieee80211vap *,
				    enum ieee80211_state, int);
};
#define	BWFM_VAP(vap)	((struct bwfm_vap *)(vap))

/* A dcmd waiting on sc_ctl_pending for the reply with its reqid. */
struct bwfm_ctl_req {
	TAILQ_ENTRY(bwfm_ctl_req)	link;	/* list linkage */
	uint16_t			reqid;	/* matches a reply to its request */
	bool				done;	/* set true when the reply arrives */
	bool				closed;	/* waiter stopped; take no reply */
	void				*reply_buf;	/* where to copy the reply */
	size_t				reply_capacity;	/* size of reply_buf */
	size_t				reply_actlen;	/* actual reply length */
	uint32_t			reply_flags;	/* reply header flags */
	int32_t				reply_status;	/* firmware status code */
};
TAILQ_HEAD(bwfm_ctl_pending, bwfm_ctl_req);

/*
 * A key install or remove queued for bwfm_key_task.  The net80211 key
 * callbacks hold the node lock and the firmware command sleeps.
 */
struct bwfm_key_op {
	TAILQ_ENTRY(bwfm_key_op) ko_link;
	uint32_t		 ko_index;	/* key slot */
	uint32_t		 ko_algo;	/* BWFM_CRYPTO_ALGO_* */
	uint32_t		 ko_flags;	/* BWFM_WSEC_* */
	uint32_t		 ko_key_len;	/* valid bytes in ko_key */
	uint8_t			 ko_key[32];	/* key material */
	uint8_t			 ko_ea[6];	/* peer or group address */
	bool			 ko_wait_eapol;	/* drain EAPOL TX first */
	bool			 ko_authorize;	/* authorize the peer after */
	uint8_t			 ko_auth_mac[6];/* peer to authorize */
};
TAILQ_HEAD(bwfm_key_ops, bwfm_key_op);

struct bwfm_softc {
	struct ieee80211com		 sc_ic;	/* net80211 common state */
	device_t			 sc_dev;	/* backing device */
	const struct bwfm_bus_ops	*sc_bus_ops;	/* transport operations table */
	int				 sc_debug;	/* BWFM_DEBUG_* mask */
	/* address made by bwfm_fix_macaddr, reused on reattach */
	uint8_t				 sc_macaddr_new[IEEE80211_ADDR_LEN];
	bool				 sc_macaddr_made;
	bool				 sc_ic_attached;	/* net80211 attach done */
	bool				 sc_dying;	/* detach in progress */
	bool				 sc_tasks_inited;	/* TASK_INITs done */
	/* Receive gate (bwfm_rx_enter); sc_rx_closed counts closers. */
	volatile u_int			 sc_rx_closed;
	volatile u_int			 sc_rx_busy;
	uint16_t			 sc_bcdc_reqid;	/* next control request id */
	uint8_t				 sc_macaddr[IEEE80211_ADDR_LEN];	/* MAC address */

	struct mtx			 sc_mtx;	/* main softc lock */
	struct mtx			 sc_ctl_mtx;	/* control-request lock */
	struct sx			 sc_bcdc_sx;	/* one BCDC command at a time */
	struct bwfm_ctl_pending		 sc_ctl_pending;	/* waiting control requests */
	/* dcmd callers in flight; detach waits for 0 to destroy sc_ctl_mtx. */
	uint32_t			 sc_in_flight_dcmd;

	const struct bwfm_chip_info	*sc_chip;	/* matched chip-table entry */
	/* Last scanned AP's chanspec, in this firmware's encoding. */
	struct {
		uint8_t		 bssid[6];
		uint16_t	 chanspec;
	}				 sc_bss_cs[32];	/* per-BSS chanspec */
	u_int				 sc_bss_cs_next;
	struct bwfm_bootrom_id		 sc_brom;	/* boot ROM identity */
	/* Firmware basename for the CLM blob; empty skips the upload. */
	char				 sc_fw_basename[64];

	struct task			 sc_scan_done_task;	/* deferred scan-done work */
	struct task			 sc_link_task;	/* deferred link-change work */
	bool				 sc_link_up;	/* link is currently up */
	bool				 sc_ap_up;	/* firmware runs the BSS */

	/*
	 * Scan in flight; the chip runs one scan at a time.  Cleared by the
	 * final ESCAN_RESULT or the transport's poll timeout.
	 */
	int				 sc_scan_busy;
	time_t				 sc_scan_busy_ts;	/* when scan_busy was set */
	bool				 sc_wlc_up;	/* bwfm_pci: fw pub->up mirror */
	bool				 sc_sae_join;	/* WPA3-SAE join selected (else WPA2-PSK) */
	bool				 sc_ext_sae;	/* firmware leaves SAE to the host */
	bool				 sc_sae_pmksa;	/* SAE join presents a cached PMKID */
	uint32_t			 sc_mgmt_pktid;	/* mgmt_frame packet ids */

	/*
	 * Join in flight, cleared by a LINK or DISASSOC event.  A SET_DOWN
	 * during a 4-way handshake can wedge the chip, so a second join
	 * gets EAGAIN.
	 */
	int				 sc_join_busy;
	time_t				 sc_join_busy_ts;	/* when join_busy was set */
	/*
	 * WLC_DISASSOCs sent, and the count when the last join began; a
	 * DISASSOC event with none sent since is a late one from the old link.
	 */
	volatile u_int			 sc_leave_seq;
	u_int				 sc_join_leave_seq;
	bool				 sc_join_seen;
	/* fmop_assoc spacing; under IEEE80211_LOCK(&sc_ic). */
	int				 sc_last_assoc_ticks;
	bool				 sc_assoc_ticks_set;
	time_t				 sc_last_disassoc_ts;	/* fmop_disassoc rate-limit */

	/* bwfm_fmops minus what the transport cannot do. */
	struct ieee80211_fullmac_ops	 sc_fmops;
	/* Radio caps from bwfm_query_radio; a fixed table if unknown. */
	bool				 sc_radio_known;
	bool				 sc_radio_2g;
	bool				 sc_radio_5g;
	int				 sc_radio_n5g;
	uint8_t				 sc_radio_5g_chans[64];
	/* HT and VHT as the firmware reports them (bs_ht only). */
	bool				 sc_radio_ht;
	bool				 sc_radio_vht;
	uint8_t				 sc_radio_bw2g;	/* BWFM_BW_*_BIT */
	uint8_t				 sc_radio_bw5g;
	uint8_t				 sc_radio_nchains;
	/*
	 * sup_wpa can be set (BCM43455 fw 7.45.x refuses set=0 with -23),
	 * and its last value: 0 host EAPOL, 1 firmware supplicant.
	 */
	bool				 sc_sup_wpa_ok;
	uint32_t			 sc_sup_wpa_current;

	/* Join and leave run from tasks; fmop_assoc holds IEEE80211_LOCK. */
	struct timeout_task		 sc_assoc_task;
	struct ieee80211vap		*sc_assoc_vap;
	struct task			 sc_disassoc_task;
	u_int				 sc_disassoc_reason;	/* IEEE80211 reason */
	struct task			 sc_post_assoc_task;	/* Linux post-ASSOC iovar GETs */
	struct task			 sc_roam_task;	/* follow a firmware roam */
	/*
	 * Link check: a STA that sends unicast but hears none for sc_lh_secs
	 * leaves the network (the AP may have dropped it silently).  0 is off.
	 */
	struct timeout_task		 sc_lh_task;
	volatile u_int			 sc_lh_rx;	/* unicast frames received */
	volatile u_int			 sc_lh_tx;	/* unicast frames sent */
	u_int				 sc_lh_rx_seen;	/* sc_lh_rx at the last check */
	u_int				 sc_lh_tx_base;	/* sc_lh_tx when rx last moved */
	time_t				 sc_lh_rx_ts;	/* uptime when rx last moved */
	int				 sc_lh_secs;
	u_int				 sc_lh_kicks;	/* times it left the network */
	u_int				 sc_lh_nudges;	/* times it toggled PM to wake the AP */
	bool				 sc_lh_nudged;	/* nudged since rx last moved */
	long				 sc_starve_ts;	/* uptime of the last rx buffer shortage */
	u_int				 sc_starve_nudges; /* PM toggles soon after a shortage */
	/* Roam trigger (dBm) and delta (dB), as Linux brcmf_dongle_roam. */
	int				 sc_roam_trigger;
	int				 sc_roam_delta;

	/* Key work queued by the key callbacks, run by sc_key_task. */
	struct mtx			 sc_key_mtx;	/* protects sc_key_ops */
	struct sx			 sc_drain_sx;	/* one drainer of the timeout tasks */
	struct bwfm_key_ops		 sc_key_ops;
	struct task			 sc_key_task;
	/* When the transport last handed an EAPOL frame to the chip. */
	volatile uint64_t		 sc_eapol_sent_sbt;
	int				 sc_eapol_settle_ms;

	/* Target of the most-recent direct join. */
	uint8_t				 sc_join_bssid[6];
	char				 sc_join_ssid[BWFM_MAX_SSID_LEN + 1];
	uint8_t				 sc_join_ssid_len;

	/* PMK from net.wlan.N.fullmac_pmk, for the chip's own supplicant. */
	uint8_t				 sc_wpa_pmk_raw[32];
	bool				 sc_wpa_pmk_raw_set;
};

MALLOC_DECLARE(M_BWFM);

extern const struct bwfm_chip_info bwfm_chip_table[];

/* Bus-agnostic entry points implemented in bwfm.c. */
const struct bwfm_chip_info *bwfm_chip_lookup(uint32_t chip, uint32_t chiprev);
/* Flags read without a lock from other contexts; KCSAN wants these atomic. */
#define	BWFM_DYING(sc)		atomic_load_bool(&(sc)->sc_dying)
#define	BWFM_IC_UP(sc)		atomic_load_bool(&(sc)->sc_ic_attached)
#define	BWFM_LINK_UP(sc)	atomic_load_bool(&(sc)->sc_link_up)
#define	BWFM_WLC_UP(sc)		atomic_load_bool(&(sc)->sc_wlc_up)
#define	BWFM_BUSY_CLEAR(p)	atomic_store_int((volatile u_int *)(p), 0)

int	bwfm_attach(struct bwfm_softc *) __result_use_check;
void	bwfm_detach(struct bwfm_softc *);
/* First call of every transport detach; safe after a failed attach. */
void	bwfm_transport_teardown(struct bwfm_softc *);
void	bwfm_detach_leave(struct bwfm_softc *);
struct proc;
int	bwfm_kproc_start(void (*)(void *), void *, struct proc **,
	    const char *);
void	bwfm_kproc_wait(struct proc **);
void	bwfm_regulatory_init(struct bwfm_softc *);
void	bwfm_runtime_iovars(struct bwfm_softc *);
int	bwfm_dcmd_get(struct bwfm_softc *, uint32_t cmd, void *buf,
	    size_t *lenp) __result_use_check;
int	bwfm_dcmd_set(struct bwfm_softc *, uint32_t cmd, const void *buf,
	    size_t len);
int	bwfm_iovar_get(struct bwfm_softc *, const char *name, void *buf,
	    size_t *lenp) __result_use_check;
int	bwfm_iovar_set(struct bwfm_softc *, const char *name, const void *buf,
	    size_t len);
int	bwfm_iovar_get_with_params(struct bwfm_softc *, const char *name,
	    const void *params, size_t plen, void *buf, size_t *lenp)
	    __result_use_check;

/* Receive path, called by the transport after it strips the BCDC header. */
void	bwfm_rx_frame(struct bwfm_softc *, struct mbuf *, bool events_ok);
bool	bwfm_rx_enter(struct bwfm_softc *) __result_use_check;
void	bwfm_rx_exit(struct bwfm_softc *);
void	bwfm_rx_close(struct bwfm_softc *);
void	bwfm_rx_reopen(struct bwfm_softc *);
int	bwfm_op_enter(struct bwfm_softc *) __result_use_check;
void	bwfm_op_exit(struct bwfm_softc *);
void	bwfm_drain_tasks(struct bwfm_softc *);
bool	bwfm_is_event_frame(const uint8_t *p, size_t len);
bool	bwfm_rxctl(struct bwfm_softc *, const void *buf, size_t len);
/*
 * Firmware event at offset evpos in p (24 for msgbuf: ethhdr plus
 * bwfm_ethhdr).
 */
void	bwfm_handle_event(struct bwfm_softc *, const uint8_t *p, size_t len,
	    size_t evpos);

/* Chanspec helpers (both D11N and D11AC encodings). */
bool	bwfm_chanspec_is_5ghz(uint16_t chanspec);
uint8_t	bwfm_chanspec_to_chan(struct bwfm_softc *, uint16_t);
uint16_t bwfm_chan_to_chanspec_d11ac(uint8_t chan);
uint16_t bwfm_chan_to_chanspec_d11n(uint8_t chan);
uint16_t bwfm_chan_to_chanspec(struct bwfm_softc *sc, uint8_t chan);
struct mbuf;
int	bwfm_deencap_80211(struct mbuf **mp);
bool	bwfm_mbuf_is_eapol(struct mbuf *m);
void	bwfm_rx_data(struct bwfm_softc *, struct mbuf *);
void	bwfm_rx_starved(struct bwfm_softc *);
void	bwfm_eapol_sent(struct bwfm_softc *sc);

/* Build a BCDC dcmd frame for bs_txctl. */
size_t	bwfm_proto_bcdc_pack(uint16_t reqid, uint32_t cmd, uint32_t flags,
	    const void *payload, size_t payload_len, void *out, size_t out_cap);

#endif /* _DEV_BWFM_BWFMVAR_H_ */
