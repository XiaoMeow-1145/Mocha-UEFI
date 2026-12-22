#ifndef MOCHA_SMPS45_SPB_READ_H
#define MOCHA_SMPS45_SPB_READ_H

/* Board-private, PASSIVE_LEVEL. The caller holds the serialized reservation
 * for the already-open TPS65913 WDFIOTARGET, in D0 for the entire call.
 * This borrows that handle; it neither verifies its binding nor retains it.
 * Exactly 1 publishes the byte. Every other result leaves *out unchanged.
 */
#ifdef __cplusplus
extern "C" {
#endif
int MochaSmps45ReadByte(void *target, unsigned reg, unsigned char *out);
#ifdef __cplusplus
}
#endif
#endif
