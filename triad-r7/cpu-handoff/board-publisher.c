// SPDX-License-Identifier: GPL-2.0+
/* Select the ownerless R7 implementation BEFORE compiling the publisher. An
 * active request is not permission to link a reset vector or an AP launcher.
 * The generated include is the pinned, released CPU0-only triad publisher. */
#if !defined(CONFIG_MOCHA_R7) || CONFIG_MOCHA_R7 != 1
#error "This entry is for the R7 build."
#endif
#if defined(CONFIG_MOCHA_AP_OWNER)
#error "No matched Mocha AP owner is implemented."
#endif
#include "cpu0-publisher.inc"
