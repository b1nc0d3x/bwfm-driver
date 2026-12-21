/*-
 * SPDX-License-Identifier: BSD-2-Clause AND ISC
 *
 * Copyright (c) 2026 Kyle Crenshaw <b1nc0d3x@gmail.com>
 * Copyright (c) 2014 Broadcom Corporation
 *
 * Bus-independent chip layer for Broadcom BCM43xxx chips, modelled on
 * Linux brcmfmac chip.c.  Each transport supplies bwfm_chip_ops.
 *
 * Portions derived from Linux brcmfmac chip.h are ISC licensed.
 */

#ifndef _DEV_BWFM_BWFM_CHIP_H_
#define _DEV_BWFM_BWFM_CHIP_H_

#include <sys/types.h>
#include <sys/queue.h>

/*
 * ChipCommon register offsets, from Linux chipcommon.h struct chipcregs.
 * BWFM_CC_CHIPID and BWFM_CC_EROMPTR are in bwfm_sdio_regs.h.
 */
#define	BWFM_CC_CAPABILITIES		0x004
#define	BWFM_CC_CORECONTROL		0x008
#define	BWFM_CC_OTPSTATUS		0x010
#define	BWFM_CC_OTPCONTROL		0x014
#define	BWFM_CC_OTPPROG			0x018
#define	BWFM_CC_OTPLAYOUT		0x01c
#define	BWFM_CC_CHIPSTATUS		0x02c
#define	BWFM_CC_CAPABILITIES_EXT	0x0ac

/*
 * PMU register offsets, relative to chipcommon.  The basic PMU
 * registers are in bwfm_sdio_regs.h.
 */
#define	BWFM_CC_PMU_CAPABILITIES_EXT	0x64c
#define	BWFM_CC_PMU_CHIPCONTROL_ADDR	0x650
#define	BWFM_CC_PMU_CHIPCONTROL_DATA	0x654
#define	BWFM_CC_PMU_REGCONTROL_ADDR	0x658
#define	BWFM_CC_PMU_REGCONTROL_DATA	0x65c
#define	BWFM_CC_PMU_PLLCONTROL_ADDR	0x660
#define	BWFM_CC_PMU_PLLCONTROL_DATA	0x664
#define	BWFM_CC_PMU_RETENTION_CTL	0x670

/* PMUCONTROL bits. */
#define	BWFM_CC_PMUCTL_RES_RELOAD	0x2u
#define	BWFM_CC_PMUCTL_RES_SHIFT	13

/* OTP window at CC base + 0x800, 768 16-bit words. */
#define	BWFM_CC_SROMOTP_OFFSET		0x800
#define	BWFM_CC_SROMOTP_WORDS		768

/* OTPSTATUS bits. */
#define	BWFM_OTPSTATUS_OL_PRESENT	0x00000001u	/* OTP block present */
#define	BWFM_OTPSTATUS_OL_PROGRAMMED	0x00000004u	/* HW-fuse rows valid */

/* PMU capabilities: pmurev in the low 8 bits. */
#define	BWFM_PMUCAP_REV_MASK		0xffu

/*
 * Chip state.  The transport embeds a struct bwfm_chip and sets ops
 * and ctx; the chip layer fills in the rest.  Transports treat the
 * other fields as read-only.
 */
struct bwfm_chip_core {
	TAILQ_ENTRY(bwfm_chip_core)	link;	/* list linkage */
	uint16_t			id;	/* core id */
	uint16_t			rev;	/* core revision */
	uint32_t			base;	/* register base address */
	uint32_t			wrap;	/* wrapper base address */
};
TAILQ_HEAD(bwfm_chip_corelist, bwfm_chip_core);

/*
 * Transport callbacks.
 *   read32/write32: backplane access; the transport handles windowing.
 *   prepare: bring the chip to ALPAvail before the chip ID read.
 *   activate: write rstvec to address 0 before the ARM is released.
 */
struct bwfm_chip;
struct bwfm_chip_ops {
	uint32_t	(*read32)(void *ctx, uint32_t addr);
	void		(*write32)(void *ctx, uint32_t addr, uint32_t val);
	int		(*prepare)(void *ctx);
	void		(*activate)(void *ctx, struct bwfm_chip *pub,
			    uint32_t rstvec);
};

struct bwfm_chip {
	/* Chip identity (set by recognition). */
	uint32_t			chip;		/* CID_ID */
	uint32_t			chiprev;	/* CID_REV */
	uint32_t			enum_base;	/* SI_ENUM_BASE */
	uint32_t			cc_caps;
	uint32_t			cc_caps_ext;
	uint32_t			pmu_caps;
	uint32_t			pmurev;
	uint32_t			ramsize;
	uint32_t			rambase;

	/* Cores found during the EROM walk. */
	struct bwfm_chip_corelist	cores;
	uint32_t			ncores;

	/* Hook back into the bus driver. */
	const struct bwfm_chip_ops	*ops;
	void				*ctx;
};

/*
 * bwfm_chip_get_pmu() returns chipcommon when the chip has no
 * separate PMU core.
 */
void	bwfm_chip_init(struct bwfm_chip *, const struct bwfm_chip_ops *,
	    void *ctx);
void	bwfm_chip_free(struct bwfm_chip *);

/*
 * Add a core to the list.  SDIO uses this to add chipcommon
 * (0x18000000) before the EROM walk.  wrap may be 0.
 */
int	bwfm_chip_add_core(struct bwfm_chip *, uint16_t coreid, uint16_t rev,
	    uint32_t base, uint32_t wrap);

/*
 * Read chip ID and CC/PMU capabilities.  Needs chipcommon in the
 * list and the chip in ALPAvail.
 */
int	bwfm_chip_probe_caps(struct bwfm_chip *);

struct bwfm_chip_core *bwfm_chip_get_core(struct bwfm_chip *, uint16_t coreid);
struct bwfm_chip_core *bwfm_chip_get_pmu(struct bwfm_chip *);
struct bwfm_chip_core *bwfm_chip_get_chipcommon(struct bwfm_chip *);

/* PMU indirect registers: write the index to _ADDR, then access _DATA. */
int	bwfm_chip_cc_chipcontrol_read32(struct bwfm_chip *, uint32_t reg,
	    uint32_t *out);
int	bwfm_chip_cc_chipcontrol_write32(struct bwfm_chip *, uint32_t reg,
	    uint32_t val);
int	bwfm_chip_cc_regcontrol_read32(struct bwfm_chip *, uint32_t reg,
	    uint32_t *out);
int	bwfm_chip_cc_regcontrol_write32(struct bwfm_chip *, uint32_t reg,
	    uint32_t val);
int	bwfm_chip_cc_pllcontrol_read32(struct bwfm_chip *, uint32_t reg,
	    uint32_t *out);
int	bwfm_chip_cc_pllcontrol_write32(struct bwfm_chip *, uint32_t reg,
	    uint32_t val);

/* OTP. */
bool	bwfm_chip_otp_present(struct bwfm_chip *);
int	bwfm_chip_otp_read16(struct bwfm_chip *, uint32_t word_idx,
	    uint16_t *out);
int	bwfm_chip_otp_dump(struct bwfm_chip *, uint16_t *buf, uint32_t nwords);

/*
 * True if save-restore is enabled.  On BCM4345 and relatives this is
 * PMU chipcontrol[3] bit 2.
 */
bool	bwfm_chip_sr_capable(struct bwfm_chip *);

/*
 * Walk the EROM table from CC.EROMPTR and add each core.  Chipcommon
 * must already be in the list.  Not idempotent: a second call adds
 * duplicates.
 */
int	bwfm_chip_walk_erom(struct bwfm_chip *);

/*
 * Halt and release the ARM core.  From Linux brcmf_chip_disable_arm
 * and brcmf_chip_cr4_set_active.  disable_arm leaves the core halted
 * (CPUHALT) so its TCM can take the firmware; on CM3 it does a full
 * resetcore where Linux only does coredisable.  set_active writes
 * rstvec to address 0 and clears CPUHALT.  Both need the EROM walk.
 */
int	bwfm_chip_disable_arm(struct bwfm_chip *, uint16_t coreid);
int	bwfm_chip_cr4_set_active(struct bwfm_chip *, uint32_t rstvec);

/*
 * AI wrapper core reset.  IOCTL bits: prereset before reset is
 * asserted, reset while held, postreset (with CLK) after release.
 */
int	bwfm_chip_ai_resetcore(struct bwfm_chip *, struct bwfm_chip_core *,
	    uint32_t prereset, uint32_t reset, uint32_t postreset);
bool	bwfm_chip_ai_iscoreup(struct bwfm_chip *, struct bwfm_chip_core *);

#endif /* _DEV_BWFM_BWFM_CHIP_H_ */
