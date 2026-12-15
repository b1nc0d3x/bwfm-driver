/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kyle Crenshaw <b1nc0d3x@gmail.com>
 *
 * The SDIO bus calls bwfm makes, for either FreeBSD SDIO stack.
 *
 * Without BWFM_SDIOB the driver sits on mmc(4) with the sdio_func bus
 * from docs/patches, and this header only pulls in that bus's headers.
 * With BWFM_SDIOB it sits on MMCCAM under sdiob(4), and the same call
 * names are mapped here onto sdiob's sdio_if methods.
 */

#ifndef _DEV_BWFM_BWFM_SDIO_BUS_H_
#define	_DEV_BWFM_BWFM_SDIO_BUS_H_

#ifndef BWFM_SDIOB

#include <dev/mmc/mmc_subr.h>		/* mmc_wait_for_cmd */
#include <dev/mmc/bridge.h>		/* bus_width_4, bus_timing_hs */
#include <dev/mmc/mmcbrvar.h>		/* mmcbr_set_bus_width, _clock */
#include <dev/mmc/sdio_func.h>
#include <dev/mmc/sdioreg.h>

#include "mmcbus_if.h"

#else /* BWFM_SDIOB */

#include <dev/sdio/sdiob.h>

#include "sdio_if.h"

#define	SDIO_VENDOR_BROADCOM		0x02d0
#define	SDIO_DEVICE_BCM4329		0x4329
#define	SDIO_DEVICE_BCM4330		0x4330
#define	SDIO_DEVICE_BCM4334		0x4334
#define	SDIO_DEVICE_BCM43340		0xa94c
#define	SDIO_DEVICE_BCM43341		0xa94d
#define	SDIO_DEVICE_BCM43362		0xa962
#define	SDIO_DEVICE_BCM43364		0xa9a4
#define	SDIO_DEVICE_BCM43430		0xa9a6
#define	SDIO_DEVICE_BCM43455		0xa9bf
#define	SDIO_DEVICE_BCM43456		0xa9c0
#define	SDIO_DEVICE_BCM4339		0x4339
#define	SDIO_DEVICE_BCM4345		0x4345
#define	SDIO_DEVICE_BCM4354		0x4354
#define	SDIO_DEVICE_BCM4356		0x4356
#define	SDIO_DEVICE_BCM4359		0x4359
#define	SDIO_DEVICE_BCM4373		0x4373

/* The ivars, under the names the sdio_func bus gives them. */
#define	sdio_get_func_num(f)	sdio_get_funcnum(f)
#define	sdio_get_manfid(f)	sdio_get_vendor(f)
#define	sdio_get_prodid(f)	sdio_get_device(f)
#define	sdio_get_func_class(f)	sdio_get_class(f)
#define	sdio_get_blocksize(f)	sdio_get_max_blksize(f)

/* One byte in a function's own address space (CMD52). */
static __inline int
sdio_read_byte(device_t func, uint32_t addr, uint8_t *val)
{

	return (SDIO_READ_DIRECT(device_get_parent(func),
	    sdio_get_funcnum(func), addr, val));
}

static __inline int
sdio_write_byte(device_t func, uint32_t addr, uint8_t val)
{

	return (SDIO_WRITE_DIRECT(device_get_parent(func),
	    sdio_get_funcnum(func), addr, val));
}

/* One byte in the card's common registers (function 0). */
static __inline int
sdio_cccr_read_byte(device_t func, uint32_t addr, uint8_t *val)
{

	return (SDIO_READ_DIRECT(device_get_parent(func), 0, addr, val));
}

static __inline int
sdio_cccr_write_byte(device_t func, uint32_t addr, uint8_t val)
{

	return (SDIO_WRITE_DIRECT(device_get_parent(func), 0, addr, val));
}

/* Many bytes (CMD53); sdiob picks block or byte mode from the length. */
static __inline int
sdio_read_multi(device_t func, uint32_t addr, void *buf, size_t len,
    bool incr)
{

	return (SDIO_READ_EXTENDED(device_get_parent(func),
	    sdio_get_funcnum(func), addr, (uint32_t)len, buf, incr));
}

static __inline int
sdio_write_multi(device_t func, uint32_t addr, const void *buf, size_t len,
    bool incr)
{

	return (SDIO_WRITE_EXTENDED(device_get_parent(func),
	    sdio_get_funcnum(func), addr, (uint32_t)len,
	    __DECONST(uint8_t *, buf), incr));
}

/*
 * sdiob answers EBUSY while it is changing another function's interrupt
 * or acknowledging one to the host, which takes a few milliseconds.
 */
#define	BWFM_SDIOB_BUSY_TRIES	200

/* The handler runs from sdiob's task and must quiet the card itself. */
static __inline int
sdio_enable_intr(device_t func, sdio_irq_handler_t handler, void *arg)
{
	int err, i;

	for (i = 0; i < BWFM_SDIOB_BUSY_TRIES; i++) {
		err = SDIO_REGISTER_IRQ(device_get_parent(func),
		    sdio_get_funcnum(func), handler, arg);
		if (err != EBUSY)
			break;
		pause("bwfmirq", hz / 100 + 1);
	}
	return (err);
}

/* A handler left registered would be called after the driver is gone. */
static __inline void
sdio_disable_intr(device_t func)
{
	int err, i;

	for (i = 0; i < BWFM_SDIOB_BUSY_TRIES; i++) {
		err = SDIO_UNREGISTER_IRQ(device_get_parent(func),
		    sdio_get_funcnum(func));
		if (err != EBUSY)
			break;
		pause("bwfmirq", hz / 100 + 1);
	}
	if (err != 0 && err != ENOENT)
		device_printf(func, "card interrupt not released: %d\n", err);
}

/* sdiob lets the next interrupt through itself when the handler returns. */
static __inline void
sdio_intr_rearm(device_t func __unused)
{
}

#endif /* BWFM_SDIOB */

#endif /* _DEV_BWFM_BWFM_SDIO_BUS_H_ */
