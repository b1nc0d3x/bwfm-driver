# Standalone kld for the bwfm SDIO transport.  It attaches under the
# sdio newbus parent (sys/dev/mmc/sdio_func.c) and probes Broadcom
# BCM43xxx WLAN functions.
#
# Stock FreeBSD has no sdio_func layer.  The kernel needs
# docs/patches/freebsd-15.1/01-mmc-sdio-function-driver.diff, and this
# module must be built against that patched tree.  See COMPATIBILITY.md.

.PATH:	${SRCTOP}/sys/dev/bwfm

KMOD=	bwfm_sdio
SRCS=	if_bwfm_sdio.c \
	bwfm_chip.c \
	bwfm_sdpcm.c \
	bwfm.c \
	bus_if.h device_if.h \
	opt_wlan.h

# A kernel tree without the sdio_func patch is taken to be an MMCCAM
# one: attach under sdiob(4) instead.  BWFM_SDIOB=yes or =no overrides.
SYSDIR?=	/usr/src/sys
.if !defined(BWFM_SDIOB)
.if exists(${SYSDIR}/dev/mmc/sdio_func.h)
BWFM_SDIOB=	no
.else
BWFM_SDIOB=	yes
.endif
.endif
.if ${BWFM_SDIOB} == "yes"
.if !exists(${SYSDIR}/dev/sdio/sdio_if.m)
.error BWFM_SDIOB=yes needs ${SYSDIR}/dev/sdio/sdio_if.m (an MMCCAM tree); \
	for a tree with the sdio_func patch use BWFM_SDIOB=no
.endif
SRCS+=	sdio_if.h
CFLAGS+=	-DBWFM_SDIOB
CLEANFILES+=	sdio_if.h
# sdio_if.m is not in kmod.mk's list of interface files.
sdio_if.h: ${SYSDIR}/dev/sdio/sdio_if.m
	${AWK} -f ${SYSDIR}/tools/makeobjops.awk ${SYSDIR}/dev/sdio/sdio_if.m -h
.else
SRCS+=	mmcbr_if.h mmcbus_if.h
.endif

CFLAGS+=	-I${SRCTOP}/sys/dev/bwfm

.include "../bwfm.fullmac.mk"
.include <bsd.kmod.mk>
.include "../bwfm.harden.mk"
