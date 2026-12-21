/*-
 * SPDX-License-Identifier: BSD-2-Clause AND ISC
 *
 * Copyright (c) 2026 Kyle Crenshaw <b1nc0d3x@gmail.com>
 * Copyright (c) 2014 Broadcom Corporation
 *
 * Bus-independent chip layer for Broadcom 802.11 chips: PMU indirect
 * registers, OTP, EROM walk, AI core reset and ARM halt/release.
 *
 * Portions derived from Linux brcmfmac chip.c are ISC licensed.
 */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/kernel.h>
#include <sys/malloc.h>
#include <sys/queue.h>

#include "bwfm_sdio_regs.h"
#include "bwfm_chip.h"

static MALLOC_DEFINE(M_BWFM_CHIP, "bwfm_chip", "Broadcom 802.11 chip layer");

static inline uint32_t
chip_r32(struct bwfm_chip *chip, uint32_t addr)
{

	return (chip->ops->read32(chip->ctx, addr));
}

static inline void
chip_w32(struct bwfm_chip *chip, uint32_t addr, uint32_t val)
{

	chip->ops->write32(chip->ctx, addr, val);
}

void
bwfm_chip_init(struct bwfm_chip *chip, const struct bwfm_chip_ops *ops,
    void *ctx)
{

	bzero(chip, sizeof(*chip));
	TAILQ_INIT(&chip->cores);
	chip->ops = ops;
	chip->ctx = ctx;
}

void
bwfm_chip_free(struct bwfm_chip *chip)
{
	struct bwfm_chip_core *core, *tmp;

	TAILQ_FOREACH_SAFE(core, &chip->cores, link, tmp) {
		TAILQ_REMOVE(&chip->cores, core, link);
		free(core, M_BWFM_CHIP);
	}
	chip->ncores = 0;
}

int
bwfm_chip_add_core(struct bwfm_chip *chip, uint16_t coreid, uint16_t rev,
    uint32_t base, uint32_t wrap)
{
	struct bwfm_chip_core *core;

	core = malloc(sizeof(*core), M_BWFM_CHIP, M_NOWAIT | M_ZERO);
	if (core == NULL)
		return (ENOMEM);
	core->id = coreid;
	core->rev = rev;
	core->base = base;
	core->wrap = wrap;
	TAILQ_INSERT_TAIL(&chip->cores, core, link);
	chip->ncores++;
	return (0);
}

/*
 * Read chip ID and capabilities from chipcommon, which must already
 * be in the core list.  Split from Linux brcmf_chip_setup so it can
 * run before the ARM is released.
 */
#define	CID_ID_MASK		0x0000ffffu
#define	CID_REV_MASK		0x000f0000u
#define	CID_REV_SHIFT		16
#define	CC_CAP_PMU		0x10000000u
#define	BWFM_PCAP_REV_MASK	0xffu

int
bwfm_chip_probe_caps(struct bwfm_chip *chip)
{
	struct bwfm_chip_core *cc;
	uint32_t v;

	cc = bwfm_chip_get_chipcommon(chip);
	if (cc == NULL)
		return (ENXIO);

	v = chip_r32(chip, cc->base + BWFM_CC_CHIPID);
	chip->chip = v & CID_ID_MASK;
	chip->chiprev = (v & CID_REV_MASK) >> CID_REV_SHIFT;
	chip->enum_base = cc->base;

	chip->cc_caps = chip_r32(chip, cc->base + BWFM_CC_CAPABILITIES);
	chip->cc_caps_ext = chip_r32(chip, cc->base + BWFM_CC_CAPABILITIES_EXT);

	if (chip->cc_caps & CC_CAP_PMU) {
		v = chip_r32(chip, cc->base + BWFM_CC_PMUCAPABILITIES);
		chip->pmu_caps = v;
		chip->pmurev = v & BWFM_PCAP_REV_MASK;
	}
	return (0);
}

struct bwfm_chip_core *
bwfm_chip_get_core(struct bwfm_chip *chip, uint16_t coreid)
{
	struct bwfm_chip_core *core;

	TAILQ_FOREACH(core, &chip->cores, link) {
		if (core->id == coreid)
			return (core);
	}
	return (NULL);
}

struct bwfm_chip_core *
bwfm_chip_get_chipcommon(struct bwfm_chip *chip)
{

	return (bwfm_chip_get_core(chip, BCMA_CORE_CHIPCOMMON));
}

/*
 * Most BCM43xxx chips have the PMU inside chipcommon (CC + 0x600).
 * Use a separate PMU core when the EROM lists one; Linux also checks
 * ccrev >= 35 and the AOB capability.
 */
struct bwfm_chip_core *
bwfm_chip_get_pmu(struct bwfm_chip *chip)
{
	struct bwfm_chip_core *pmu;

	pmu = bwfm_chip_get_core(chip, BCMA_CORE_PMU);
	if (pmu != NULL)
		return (pmu);
	return (bwfm_chip_get_chipcommon(chip));
}

/*
 * PMU indirect access: write the index to the addr register, then
 * access the data register.  The caller serializes backplane access
 * so the pair is not split.
 */
static int
pmu_indirect_read(struct bwfm_chip *chip, uint32_t addr_reg,
    uint32_t data_reg, uint32_t reg, uint32_t *out)
{
	struct bwfm_chip_core *pmu;

	pmu = bwfm_chip_get_pmu(chip);
	if (pmu == NULL)
		return (ENXIO);
	chip_w32(chip, pmu->base + addr_reg, reg);
	*out = chip_r32(chip, pmu->base + data_reg);
	return (0);
}

static int
pmu_indirect_write(struct bwfm_chip *chip, uint32_t addr_reg,
    uint32_t data_reg, uint32_t reg, uint32_t val)
{
	struct bwfm_chip_core *pmu;

	pmu = bwfm_chip_get_pmu(chip);
	if (pmu == NULL)
		return (ENXIO);
	chip_w32(chip, pmu->base + addr_reg, reg);
	chip_w32(chip, pmu->base + data_reg, val);
	return (0);
}

int
bwfm_chip_cc_chipcontrol_read32(struct bwfm_chip *chip, uint32_t reg,
    uint32_t *out)
{

	return (pmu_indirect_read(chip, BWFM_CC_PMU_CHIPCONTROL_ADDR,
	    BWFM_CC_PMU_CHIPCONTROL_DATA, reg, out));
}

int
bwfm_chip_cc_chipcontrol_write32(struct bwfm_chip *chip, uint32_t reg,
    uint32_t val)
{

	return (pmu_indirect_write(chip, BWFM_CC_PMU_CHIPCONTROL_ADDR,
	    BWFM_CC_PMU_CHIPCONTROL_DATA, reg, val));
}

int
bwfm_chip_cc_regcontrol_read32(struct bwfm_chip *chip, uint32_t reg,
    uint32_t *out)
{

	return (pmu_indirect_read(chip, BWFM_CC_PMU_REGCONTROL_ADDR,
	    BWFM_CC_PMU_REGCONTROL_DATA, reg, out));
}

int
bwfm_chip_cc_regcontrol_write32(struct bwfm_chip *chip, uint32_t reg,
    uint32_t val)
{

	return (pmu_indirect_write(chip, BWFM_CC_PMU_REGCONTROL_ADDR,
	    BWFM_CC_PMU_REGCONTROL_DATA, reg, val));
}

int
bwfm_chip_cc_pllcontrol_read32(struct bwfm_chip *chip, uint32_t reg,
    uint32_t *out)
{

	return (pmu_indirect_read(chip, BWFM_CC_PMU_PLLCONTROL_ADDR,
	    BWFM_CC_PMU_PLLCONTROL_DATA, reg, out));
}

int
bwfm_chip_cc_pllcontrol_write32(struct bwfm_chip *chip, uint32_t reg,
    uint32_t val)
{

	return (pmu_indirect_write(chip, BWFM_CC_PMU_PLLCONTROL_ADDR,
	    BWFM_CC_PMU_PLLCONTROL_DATA, reg, val));
}

/*
 * From Linux brcmf_chip_sr_capable, BCM4345 case: SR enable is PMU
 * chipcontrol[3] bit 2.  pmurev < 17 has no save-restore.
 */
bool
bwfm_chip_sr_capable(struct bwfm_chip *chip)
{
	uint32_t reg;
	int err;

	if (chip->pmurev < 17)
		return (false);
	err = bwfm_chip_cc_chipcontrol_read32(chip, 3, &reg);
	if (err != 0)
		return (false);
	return ((reg & (1u << 2)) != 0);
}

/*
 * EROM walk, from Linux brcmf_chip_dmp_erom_scan and helpers.  Loops
 * are capped at 256 entries in case the EROM is corrupt.  A component
 * that starts with a MASTER_PORT descriptor (ARM_CR4) takes its MWRAP
 * (0x18102000), others take SWRAP.
 */
static uint32_t
dmp_get_desc(struct bwfm_chip *chip, uint32_t *eromaddr, uint8_t *type)
{
	uint32_t val;

	val = chip_r32(chip, *eromaddr);
	*eromaddr += 4;

	if (type == NULL)
		return (val);

	*type = (uint8_t)(val & DMP_DESC_TYPE_MSK);
	/* Treat both address descriptor sizes as DMP_DESC_ADDRESS. */
	if ((*type & ~DMP_DESC_ADDRSIZE_GT32) == DMP_DESC_ADDRESS)
		*type = DMP_DESC_ADDRESS;
	return (val);
}

static int
dmp_get_regaddr(struct bwfm_chip *chip, uint32_t *eromaddr,
    uint32_t *regbase, uint32_t *wrapbase)
{
	uint32_t val, szdesc;
	uint8_t desc, stype, sztype, wraptype;
	int iter;

	*regbase = 0;
	*wrapbase = 0;

	(void)dmp_get_desc(chip, eromaddr, &desc);
	if (desc == DMP_DESC_MASTER_PORT) {
		wraptype = DMP_SLAVE_TYPE_MWRAP;
	} else if (desc == DMP_DESC_ADDRESS) {
		*eromaddr -= 4;	/* reread in the loop below */
		wraptype = DMP_SLAVE_TYPE_SWRAP;
	} else {
		*eromaddr -= 4;
		return (EILSEQ);
	}

	for (iter = 0; iter < 256; iter++) {
		/* Skip to the next address or component descriptor. */
		do {
			val = dmp_get_desc(chip, eromaddr, &desc);
			if (desc == DMP_DESC_EOT) {
				*eromaddr -= 4;
				return (EFAULT);
			}
		} while (desc != DMP_DESC_ADDRESS &&
		    desc != DMP_DESC_COMPONENT);

		if (desc == DMP_DESC_COMPONENT) {
			*eromaddr -= 4;
			return (0);
		}

		if (val & DMP_DESC_ADDRSIZE_GT32)
			(void)dmp_get_desc(chip, eromaddr, NULL);

		sztype = (uint8_t)((val & DMP_SLAVE_SIZE_TYPE) >>
		    DMP_SLAVE_SIZE_TYPE_S);

		if (sztype == DMP_SLAVE_SIZE_DESC) {
			szdesc = dmp_get_desc(chip, eromaddr, NULL);
			if (szdesc & DMP_DESC_ADDRSIZE_GT32)
				(void)dmp_get_desc(chip, eromaddr, NULL);
		}

		if (sztype != DMP_SLAVE_SIZE_4K &&
		    sztype != DMP_SLAVE_SIZE_8K)
			continue;

		stype = (uint8_t)((val & DMP_SLAVE_TYPE) >> DMP_SLAVE_TYPE_S);
		if (*regbase == 0 && stype == DMP_SLAVE_TYPE_SLAVE)
			*regbase = val & DMP_SLAVE_ADDR_BASE;
		if (*wrapbase == 0 && stype == wraptype)
			*wrapbase = val & DMP_SLAVE_ADDR_BASE;
		if (*regbase != 0 && *wrapbase != 0)
			return (0);
	}
	return (EIO);	/* inner cap hit: bad EROM */
}

int
bwfm_chip_walk_erom(struct bwfm_chip *chip)
{
	struct bwfm_chip_core *cc;
	uint32_t eromaddr, val, base, wrap;
	uint8_t desc_type, nmw, nsw, rev;
	uint16_t id;
	int outer, err;

	cc = bwfm_chip_get_chipcommon(chip);
	if (cc == NULL)
		return (ENXIO);

	eromaddr = chip_r32(chip, cc->base + BWFM_CC_EROMPTR);

	for (outer = 0; outer < 256; outer++) {
		val = dmp_get_desc(chip, &eromaddr, &desc_type);
		if (desc_type == DMP_DESC_EOT)
			break;
		if ((val & DMP_DESC_VALID) == 0)
			continue;
		if (desc_type == DMP_DESC_EMPTY)
			continue;
		if (desc_type != DMP_DESC_COMPONENT)
			continue;

		id = (uint16_t)((val & DMP_COMP_PARTNUM) >> DMP_COMP_PARTNUM_S);

		/* Second component word: rev and master/slave wrap counts. */
		val = dmp_get_desc(chip, &eromaddr, &desc_type);
		if (desc_type != DMP_DESC_COMPONENT)
			return (EFAULT);

		nmw = (uint8_t)((val & DMP_COMP_NUM_MWRAP) >>
		    DMP_COMP_NUM_MWRAP_S);
		nsw = (uint8_t)((val & DMP_COMP_NUM_SWRAP) >>
		    DMP_COMP_NUM_SWRAP_S);
		rev = (uint8_t)((val & DMP_COMP_REVISION) >>
		    DMP_COMP_REVISION_S);

		/* Skip cores with no wrapper, except PMU and GCI, as Linux does. */
		if (nmw + nsw == 0 &&
		    id != BCMA_CORE_PMU && id != BCMA_CORE_GCI)
			continue;

		err = dmp_get_regaddr(chip, &eromaddr, &base, &wrap);
		if (err != 0)
			continue;

		if (base != 0 || nmw + nsw > 0)
			(void)bwfm_chip_add_core(chip, id, rev, base, wrap);
	}
	return (0);
}

/*
 * AI wrapper core control, from Linux brcmf_chip_ai_* (without the
 * second D11 core case).  A core is up when IOCTL has CLK set, FGC
 * clear and RESET_CTL clear.  Delays busy-wait in place of Linux's
 * usleep_range.
 */
bool
bwfm_chip_ai_iscoreup(struct bwfm_chip *chip, struct bwfm_chip_core *core)
{
	uint32_t v;
	bool ok;

	v = chip_r32(chip, core->wrap + BCMA_IOCTL);
	ok = ((v & (BCMA_IOCTL_FGC | BCMA_IOCTL_CLK)) == BCMA_IOCTL_CLK);
	v = chip_r32(chip, core->wrap + BCMA_RESET_CTL);
	ok = ok && ((v & BCMA_RESET_CTL_RESET) == 0);
	return (ok);
}

static void
ai_coredisable(struct bwfm_chip *chip, struct bwfm_chip_core *core,
    uint32_t prereset, uint32_t reset)
{
	uint32_t v;
	int spin;

	v = chip_r32(chip, core->wrap + BCMA_RESET_CTL);
	if ((v & BCMA_RESET_CTL_RESET) != 0)
		goto in_reset_configure;

	/* Pre-reset IOCTL. */
	chip_w32(chip, core->wrap + BCMA_IOCTL,
	    prereset | BCMA_IOCTL_FGC | BCMA_IOCTL_CLK);
	(void)chip_r32(chip, core->wrap + BCMA_IOCTL);

	chip_w32(chip, core->wrap + BCMA_RESET_CTL, BCMA_RESET_CTL_RESET);
	DELAY(20);

	/* Wait up to 300 usec for reset to read back. */
	for (spin = 0; spin < 150; spin++) {
		v = chip_r32(chip, core->wrap + BCMA_RESET_CTL);
		if (v == BCMA_RESET_CTL_RESET)
			break;
		DELAY(2);
	}

in_reset_configure:
	/* In-reset IOCTL. */
	chip_w32(chip, core->wrap + BCMA_IOCTL,
	    reset | BCMA_IOCTL_FGC | BCMA_IOCTL_CLK);
	(void)chip_r32(chip, core->wrap + BCMA_IOCTL);
}

int
bwfm_chip_ai_resetcore(struct bwfm_chip *chip, struct bwfm_chip_core *core,
    uint32_t prereset, uint32_t reset, uint32_t postreset)
{
	uint32_t v;
	int count;

	ai_coredisable(chip, core, prereset, reset);

	/* Release reset: up to 50 tries, 50 usec apart, as in Linux. */
	for (count = 0; count < 50; count++) {
		v = chip_r32(chip, core->wrap + BCMA_RESET_CTL);
		if ((v & BCMA_RESET_CTL_RESET) == 0)
			break;
		chip_w32(chip, core->wrap + BCMA_RESET_CTL, 0);
		DELAY(50);
	}
	if ((v & BCMA_RESET_CTL_RESET) != 0)
		return (EIO);

	/* Leave clock enabled with postreset bits applied. */
	chip_w32(chip, core->wrap + BCMA_IOCTL, postreset | BCMA_IOCTL_CLK);
	(void)chip_r32(chip, core->wrap + BCMA_IOCTL);
	return (0);
}

/*
 * Halt an ARM core.  CR4/CA7 leave reset with CPUHALT set so the boot
 * ROM does not run.  CM3 gets a full resetcore where Linux only does
 * coredisable.
 */
int
bwfm_chip_disable_arm(struct bwfm_chip *chip, uint16_t coreid)
{
	struct bwfm_chip_core *core;
	uint32_t val;

	core = bwfm_chip_get_core(chip, coreid);
	if (core == NULL)
		return (ENXIO);

	switch (coreid) {
	case BCMA_CORE_ARM_CM3:
		return (bwfm_chip_ai_resetcore(chip, core, 0, 0, 0));
	case BCMA_CORE_ARM_CR4:
	case BCMA_CORE_ARM_CA7:
		val = chip_r32(chip, core->wrap + BCMA_IOCTL);
		val &= ARMCR4_BCMA_IOCTL_CPUHALT;
		return (bwfm_chip_ai_resetcore(chip, core, val,
		    ARMCR4_BCMA_IOCTL_CPUHALT, ARMCR4_BCMA_IOCTL_CPUHALT));
	default:
		return (EINVAL);
	}
}

/*
 * Write rstvec to address 0 and release the CR4 with CPUHALT clear.
 * From Linux brcmf_chip_cr4_set_active.
 */
int
bwfm_chip_cr4_set_active(struct bwfm_chip *chip, uint32_t rstvec)
{
	struct bwfm_chip_core *cr4;

	cr4 = bwfm_chip_get_core(chip, BCMA_CORE_ARM_CR4);
	if (cr4 == NULL)
		return (ENXIO);

	if (chip->ops->activate != NULL)
		chip->ops->activate(chip->ctx, chip, rstvec);

	return (bwfm_chip_ai_resetcore(chip, cr4,
	    ARMCR4_BCMA_IOCTL_CPUHALT, 0, 0));
}

/*
 * OTP is read through the sromotp window at CC + 0x800 and needs no
 * unlock on BCM43xxx.  Reads are 32 bits wide: even words are in the
 * low half, odd words in the high half.
 */
bool
bwfm_chip_otp_present(struct bwfm_chip *chip)
{
	struct bwfm_chip_core *cc;
	uint32_t st;

	cc = bwfm_chip_get_chipcommon(chip);
	if (cc == NULL)
		return (false);
	st = chip_r32(chip, cc->base + BWFM_CC_OTPSTATUS);
	return ((st & (BWFM_OTPSTATUS_OL_PRESENT |
	    BWFM_OTPSTATUS_OL_PROGRAMMED)) ==
	    (BWFM_OTPSTATUS_OL_PRESENT | BWFM_OTPSTATUS_OL_PROGRAMMED));
}

int
bwfm_chip_otp_read16(struct bwfm_chip *chip, uint32_t word_idx,
    uint16_t *out)
{
	struct bwfm_chip_core *cc;
	uint32_t addr, w;

	if (word_idx >= BWFM_CC_SROMOTP_WORDS)
		return (EINVAL);
	cc = bwfm_chip_get_chipcommon(chip);
	if (cc == NULL)
		return (ENXIO);
	addr = cc->base + BWFM_CC_SROMOTP_OFFSET + (word_idx & ~1u) * 2u;
	w = chip_r32(chip, addr);
	if ((word_idx & 1u) == 0)
		*out = (uint16_t)(w & 0xffffu);
	else
		*out = (uint16_t)((w >> 16) & 0xffffu);
	return (0);
}

int
bwfm_chip_otp_dump(struct bwfm_chip *chip, uint16_t *buf, uint32_t nwords)
{
	struct bwfm_chip_core *cc;
	uint32_t i, w;

	if (nwords > BWFM_CC_SROMOTP_WORDS)
		nwords = BWFM_CC_SROMOTP_WORDS;
	cc = bwfm_chip_get_chipcommon(chip);
	if (cc == NULL)
		return (ENXIO);
	for (i = 0; i < nwords; i += 2) {
		w = chip_r32(chip, cc->base + BWFM_CC_SROMOTP_OFFSET + i * 2u);
		buf[i] = (uint16_t)(w & 0xffffu);
		if (i + 1 < nwords)
			buf[i + 1] = (uint16_t)((w >> 16) & 0xffffu);
	}
	return (0);
}
