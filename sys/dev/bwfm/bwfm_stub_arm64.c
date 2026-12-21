/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kyle Crenshaw <b1nc0d3x@gmail.com>
 *
 * Stubs for net80211 glue, for kernels whose wlan.ko lacks symbols
 * the driver needs (some arm64 builds).  The PCI side still attaches
 * for chip probe and firmware upload; net80211 attach returns ENOTSUP.
 */

#include <sys/param.h>
#include <sys/types.h>
#include <sys/systm.h>
#include <sys/kernel.h>
#include <sys/mbuf.h>

struct bwfm_softc;

int bwfm_attach(struct bwfm_softc *sc);
void bwfm_detach(struct bwfm_softc *sc);
void bwfm_handle_event(struct bwfm_softc *sc, const uint8_t *p, size_t len,
    size_t evpos);
void bwfm_rx_frame(struct bwfm_softc *sc, struct mbuf *m, bool events_ok);
bool bwfm_rxctl(struct bwfm_softc *sc, const void *buf, size_t len);

/* Report net80211 as unsupported. */
int
bwfm_attach(struct bwfm_softc *sc __unused)
{
	printf("bwfm_attach: stub (net80211 disabled in this build)\n");
	return (ENOTSUP);
}

void
bwfm_detach(struct bwfm_softc *sc __unused)
{
}

void
bwfm_handle_event(struct bwfm_softc *sc __unused,
    const uint8_t *p __unused, size_t len __unused, size_t evpos __unused)
{
}

/* Drop the frame. */
void
bwfm_rx_frame(struct bwfm_softc *sc __unused, struct mbuf *m,
    bool events_ok __unused)
{
	if (m != NULL)
		m_freem(m);
}

bool
bwfm_rxctl(struct bwfm_softc *sc __unused, const void *buf __unused,
    size_t len __unused)
{
	return (false);
}
