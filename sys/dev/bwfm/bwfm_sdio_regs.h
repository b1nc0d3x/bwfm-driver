/*	$OpenBSD: if_bwfm_sdio.h,v 1.3 2020/03/06 09:28:40 patrick Exp $	*/
/*	$OpenBSD: if_bwfm_sdio.c,v 1.44 2022/04/06 18:59:30 naddy Exp $	*/
/*-
 * SPDX-License-Identifier: BSD-2-Clause AND ISC
 *
 * Copyright (c) 2026 Kyle Crenshaw <b1nc0d3x@gmail.com>
 * Copyright (c) 2010-2016 Broadcom Corporation
 * Copyright (c) 2018 Patrick Wildt <patrick@blueri.se>
 *
 * Broadcom SDIO registers for bwfm_sdio, not part of the SDIO spec.
 * From Linux brcmfmac sdio.h, sdio.c and chip.c, and OpenBSD
 * if_bwfm_sdio; those portions are ISC licensed.
 *
 * Function 1 reaches the chip's backplane through a 32 KB window:
 *   SBADDRLOW/MID/HIGH = chip_addr bits 8..15, 16..23, 24..31
 *   func 1 offset      = chip_addr & SBSDIO_SB_OFT_ADDR_MASK
 * Function 2 carries WLAN frames once the firmware runs.
 */

#ifndef _BWFM_SDIO_REGS_H_
#define _BWFM_SDIO_REGS_H_

/* Function 1 registers outside the backplane window (0x10000-0x1001F). */
#define	SBSDIO_SPROM_CS			0x10000
#define	SBSDIO_SPROM_INFO		0x10001
#define	SBSDIO_SPROM_DATA_LOW		0x10002
#define	SBSDIO_SPROM_DATA_HIGH		0x10003
#define	SBSDIO_SPROM_ADDR_LOW		0x10004
#define	SBSDIO_GPIO_SELECT		0x10005
#define	SBSDIO_GPIO_OUT			0x10006
#define	SBSDIO_GPIO_EN			0x10007
#define	SBSDIO_WATERMARK		0x10008
#define	SBSDIO_DEVICE_CTL		0x10009

#define	SBSDIO_FUNC1_SBADDRLOW		0x1000A
#define	SBSDIO_FUNC1_SBADDRMID		0x1000B
#define	SBSDIO_FUNC1_SBADDRHIGH		0x1000C

#define	SBSDIO_FUNC1_FRAMECTRL		0x1000D
#define	  SBSDIO_FRAMECTRL_RF_TERM	0x01	/* drop the frame being read */
#define	  SBSDIO_FRAMECTRL_WF_TERM	0x02	/* drop the frame in flight */
#define	SBSDIO_FUNC1_CHIPCLKCSR		0x1000E
#define	SBSDIO_FUNC1_SDIOPULLUP		0x1000F

/*
 * CHIPCLKCSR: write a *_REQ bit, then poll for its *_AVAIL bit.
 * Under the boot ROM only ILP and ALP run; CC.CHIPID reads work on
 * ALP, but CR4 wrapper writes need HT.
 */
#define	SBSDIO_FORCE_ALP		0x01
#define	SBSDIO_FORCE_HT			0x02
#define	SBSDIO_FORCE_ILP		0x04
#define	SBSDIO_ALP_AVAIL_REQ		0x08
#define	SBSDIO_HT_AVAIL_REQ		0x10
#define	SBSDIO_FORCE_HW_CLKREQ_OFF	0x20
#define	SBSDIO_ALP_AVAIL		0x40
#define	SBSDIO_HT_AVAIL			0x80
#define	SBSDIO_CSR_MASK			0x1F
#define	SBSDIO_AVBITS	(SBSDIO_HT_AVAIL | SBSDIO_ALP_AVAIL)
#define	SBSDIO_FUNC1_WFRAMEBCLO		0x10019
#define	SBSDIO_FUNC1_WFRAMEBCHI		0x1001A
#define	SBSDIO_FUNC1_RFRAMEBCLO		0x1001B
#define	SBSDIO_FUNC1_RFRAMEBCHI		0x1001C
#define	SBSDIO_FUNC1_MESBUSYCTRL	0x1001D
#define	SBSDIO_FUNC1_WAKEUPCTRL		0x1001E
#define	 SBSDIO_WCTRL_WAKE_TILL_ALP_AVAIL	(1 << 0)
#define	 SBSDIO_WCTRL_WAKE_TILL_HT_AVAIL	(1 << 1)
#define	SBSDIO_FUNC1_SLEEPCSR		0x1001F
#define	 SBSDIO_FUNC1_SLEEPCSR_KSO_MASK		0x01
#define	 SBSDIO_FUNC1_SLEEPCSR_KSO_EN		0x01
#define	 SBSDIO_FUNC1_SLEEPCSR_DEVON_MASK	0x02

/*
 * Backplane window masks.  Without SBSDIO_SB_ACCESS_2_4B_FLAG in the
 * offset the chip serves one byte at a time, even for CMD53.
 */
#define	SBSDIO_SB_OFT_ADDR_MASK		0x07FFF
#define	SBSDIO_SB_OFT_ADDR_LIMIT	0x08000
#define	SBSDIO_SB_ACCESS_2_4B_FLAG	0x08000
#define	SBSDIO_SBWINDOW_MASK		0xFFFF8000U

/*
 * Broadcom vendor CCCR registers.  CARDCAP gives the CMD14 (sleep)
 * variant; SEPINT routes host wake out of band (unused).
 */
#define	SDIO_CCCR_BWFM_CARDCAP			0xF0
#define	 SDIO_CCCR_BWFM_CARDCAP_CMD14_SUPPORT	(1u << 1)
#define	 SDIO_CCCR_BWFM_CARDCAP_CMD14_EXT	(1u << 2)
#define	 SDIO_CCCR_BWFM_CARDCAP_CMD_NODEC	(1u << 3)

#define	SDIO_CCCR_BWFM_CARDCTRL			0xF1
#define	 SDIO_CCCR_BWFM_CARDCTRL_WLANRESET	(1u << 1)

#define	SDIO_CCCR_BWFM_SEPINT			0xF2
#define	 SDIO_CCCR_BWFM_SEPINT_MASK		(1u << 0)
#define	 SDIO_CCCR_BWFM_SEPINT_OE		(1u << 1)
#define	 SDIO_CCCR_BWFM_SEPINT_ACT_HI		(1u << 2)

/* CCCR IO_EN and IO_READY bits for functions 1 and 2 (brcmfmac names). */
#define	SDIO_FUNC_ENABLE_1	0x02
#define	SDIO_FUNC_ENABLE_2	0x04
#define	SDIO_FUNC_READY_1	0x02
#define	SDIO_FUNC_READY_2	0x04

/*
 * ChipCommon sits at 0x18000000 on every BCM43xxx.  CC.CHIPID:
 *   0..15 chip id   16..19 rev   20..23 package
 *   24..27 cores    28..31 interconnect type
 */
#define	BWFM_CC_CORE_BASE	0x18000000U
#define	BWFM_CC_CHIPID		0x00

#define	BWFM_CHIPID_ID(reg)	((reg) & 0x0000FFFF)
#define	BWFM_CHIPID_REV(reg)	(((reg) >> 16) & 0xF)
#define	BWFM_CHIPID_PKG(reg)	(((reg) >> 20) & 0xF)
#define	BWFM_CHIPID_NUMCORES(reg) (((reg) >> 24) & 0xF)

/* Chip ids as read from CC.CHIPID (Linux names 43430 in decimal). */
#define	BWFM_CHIP_BCM43430	0xa9a6	/* Linux: BRCM_CC_43430_CHIP_ID */
#define	BWFM_CHIP_BCM4339	0x4339
#define	BWFM_CHIP_BCM4345	0x4345	/* BCM43455/43456 silicon family */
#define	BWFM_CHIP_BCM4354	0x4354
#define	BWFM_CHIP_BCM4356	0x4356
#define	BWFM_CHIP_BCM4359	0x4359
#define	BWFM_CHIP_BCM4373	0x4373	/* CYW4373 */

/*
 * ARM core type; selects the reset sequence.
 *   CM3  BCM4329, BCM43430, BCM43439; reset through SOCRAM
 *   CR4  BCM4339, BCM4345, BCM4354/6, BCM4359, BCM4373; reset
 *        vector written in TCM
 *   CA7  newer chips (BCM43596)
 */
enum bwfm_arm_core {
	BWFM_ARM_CM3 = 1,
	BWFM_ARM_CR4 = 2,
	BWFM_ARM_CA7 = 3,
};

/* Pointer to the enumeration ROM, which lists every backplane core. */
#define	BWFM_CC_EROMPTR		0xFC

/*
 * EROM entries: 32-bit words, type in the low 4 bits.  Layout from
 * Linux brcmfmac chip.c.
 */
#define	DMP_DESC_TYPE_MSK	0x0000000F
#define	 DMP_DESC_EMPTY		0x00000000
#define	 DMP_DESC_VALID		0x00000001
#define	 DMP_DESC_COMPONENT	0x00000001
#define	 DMP_DESC_MASTER_PORT	0x00000003
#define	 DMP_DESC_ADDRESS	0x00000005
#define	 DMP_DESC_ADDRSIZE_GT32	0x00000008
#define	 DMP_DESC_EOT		0x0000000F

#define	DMP_COMP_PARTNUM	0x000FFF00
#define	DMP_COMP_PARTNUM_S	8
#define	DMP_COMP_REVISION	0xFF000000
#define	DMP_COMP_REVISION_S	24
#define	DMP_COMP_NUM_SWRAP	0x00F80000
#define	DMP_COMP_NUM_SWRAP_S	19
#define	DMP_COMP_NUM_MWRAP	0x0007C000
#define	DMP_COMP_NUM_MWRAP_S	14

#define	DMP_SLAVE_ADDR_BASE	0xFFFFF000
#define	DMP_SLAVE_TYPE		0x000000C0
#define	DMP_SLAVE_TYPE_S	6
#define	 DMP_SLAVE_TYPE_SLAVE	0
#define	 DMP_SLAVE_TYPE_SWRAP	2
#define	 DMP_SLAVE_TYPE_MWRAP	3
#define	DMP_SLAVE_SIZE_TYPE	0x00000030
#define	DMP_SLAVE_SIZE_TYPE_S	4
#define	 DMP_SLAVE_SIZE_4K	0
#define	 DMP_SLAVE_SIZE_8K	1
#define	 DMP_SLAVE_SIZE_DESC	3

/* Core ids (EROM partnum), from Linux include/linux/bcma/bcma.h. */
#define	BCMA_CORE_CHIPCOMMON		0x800
#define	BCMA_CORE_INTERNAL_MEM		0x80E	/* SOCRAM */
#define	BCMA_CORE_PMU			0x827
#define	BCMA_CORE_GCI			0x840	/* General Chip Interface */
#define	BCMA_CORE_80211			0x812	/* d11 (WLAN MAC) */
#define	BCMA_CORE_ARM_CM3		0x82A
#define	BCMA_CORE_ARM_CR4		0x83E
#define	BCMA_CORE_ARM_CA7		0x847
#define	BCMA_CORE_SYS_MEM		0x849
#define	BCMA_CORE_SDIO_DEV		0x829

/* SDIO core registers (struct sdpcmd_regs in Linux brcmfmac sdio.h). */
#define	BWFM_SD_REG_INTSTATUS		0x020

/*
 * Core wrapper registers, same offsets in every core.  CPUHALT keeps
 * the CR4 stopped while its TCM is written.
 */
#define	BCMA_IOCTL			0x408
#define	 BCMA_IOCTL_CLK			0x0001	/* core clock enable */
#define	 BCMA_IOCTL_FGC			0x0002	/* force gated clock */
#define	BCMA_RESET_CTL			0x800
#define	 BCMA_RESET_CTL_RESET		(1u << 0)
#define	ARMCR4_BCMA_IOCTL_CPUHALT	0x0020

/*
 * PMU registers in chipcommon (a separate PMU core on ccrev >= 35
 * with AOB).  If the boot ROM left the resource state partial, HT_AVAIL
 * never comes until RES_RELOAD is written.
 */
#define	BWFM_CC_PMUCONTROL			0x00000600
#define	 BWFM_CC_PMUCONTROL_RES_MASK		0x00006000
#define	 BWFM_CC_PMUCONTROL_RES_SHIFT		13
#define	 BWFM_CC_PMUCONTROL_RES_RELOAD		0x2
#define	BWFM_CC_PMUCAPABILITIES			0x00000604
#define	BWFM_CC_PMUSTATUS			0x00000608
#define	BWFM_CC_PMU_RES_STATE			0x0000060c
#define	BWFM_CC_PMU_RES_PENDING			0x00000610
#define	BWFM_CC_PMU_MIN_RES_MASK		0x00000618
#define	BWFM_CC_PMU_MAX_RES_MASK		0x0000061c
#define	D11_BCMA_IOCTL_PHYCLOCKEN	0x0004
#define	D11_BCMA_IOCTL_PHYRESET		0x0008

/*
 * Per-chip SDIO table, matched on chip id and (1 << rev) in
 * chiprev_mask; firmware changes at some revs (BCM4345 rev 9 is
 * 43456).  ram_base is the firmware load address and CR4 reset
 * vector.  Firmware is brcmfmac<fw_name>-sdio.bin; nvram_board
 * overrides the NVRAM file when not NULL.
 */
struct bwfm_sdio_chip_recipe {
	uint16_t		chip_id;	/* chip family id */
	uint32_t		chiprev_mask;	/* which chip revisions match */
	uint32_t		ram_base;
	enum bwfm_arm_core	arm_core;	/* which ARM core type */
	const char		*fw_name;
	const char		*nvram_board;
	const char		*desc;	/* human-readable name */
};

#endif /* _BWFM_SDIO_REGS_H_ */
