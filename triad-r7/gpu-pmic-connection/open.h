#ifndef MOCHA_PMIC_OPEN_H
#define MOCHA_PMIC_OPEN_H

#ifdef __cplusplus
extern "C" {
#endif

/* Board-private, PASSIVE_LEVEL. Caller serializes PnP/D0 and supplies this
 * device's current translated list and an independently attested PMIC ID for
 * this device and this D0 epoch. 0:0 means unavailable; this helper cannot
 * manufacture or validate that external attestation. The list is borrowed.
 * Exactly 1 transfers a new, open, device-parented target to the caller;
 * otherwise *out is NULL. out must point to an empty, writable owner slot.
 */
int MochaPmicOpenAssigned(void *device, void *translated, unsigned low,
                          unsigned high, void **out);

/* After draining users, close exactly once before giving up the D0 epoch.
 * NULL is a no-op; a non-NULL target must be owned from the open above. */
void MochaPmicCloseAssigned(void *target);

#ifdef __cplusplus
}
#endif
#endif
