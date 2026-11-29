/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kyle Crenshaw <b1nc0d3x@gmail.com>
 *
 * bwfm debug output: the dev.bwfm.<n>.debug mask and BWFM_DPRINTF.
 */

#ifndef _DEV_BWFM_BWFM_DEBUG_H_
#define _DEV_BWFM_BWFM_DEBUG_H_

/*
 * Debug output, off by default.  dev.bwfm.<n>.debug is a mask of the
 * BWFM_DEBUG_* bits below, one per part of the driver; set a bit to see
 * that part's trace.  Errors and state changes a user should see are
 * printed with device_printf and do not depend on the mask.
 */
#define	BWFM_DEBUG_SCAN		0x00000001	/* scans and scan results */
#define	BWFM_DEBUG_EVENT	0x00000002	/* firmware event headers */
#define	BWFM_DEBUG_STATE	0x00000004	/* net80211 state, join, assoc, roam */
#define	BWFM_DEBUG_KEY		0x00000008	/* keys and RSN elements */
#define	BWFM_DEBUG_AP		0x00000010	/* access point mode */
#define	BWFM_DEBUG_CTL		0x00000020	/* firmware commands (dcmds, iovars) */
#define	BWFM_DEBUG_RX		0x00000040	/* received data frames */
#define	BWFM_DEBUG_USB		0x00000100	/* USB transport */
#define	BWFM_DEBUG_SDIO		0x00000200	/* SDIO transport */
#define	BWFM_DEBUG_PCI		0x00000400	/* PCIe transport */
#define	BWFM_DEBUG_MSGBUF	0x00000800	/* PCIe message rings */
#define	BWFM_DEBUG_ANY		0xffffffff

#define	BWFM_DPRINTF(sc, m, ...)	do {				\
	if (((sc)->sc_debug & (m)) != 0)				\
		device_printf((sc)->sc_dev, __VA_ARGS__);		\
} while (0)

#endif /* _DEV_BWFM_BWFM_DEBUG_H_ */
