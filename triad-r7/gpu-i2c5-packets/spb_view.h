#ifndef MOCHA_I2C5_SPB_VIEW_H
#define MOCHA_I2C5_SPB_VIEW_H

typedef struct MOCHA_I2C5_SPB_VIEW {
    void *PointerMdl;
    void *ReceiveMdl;
} MOCHA_I2C5_SPB_VIEW;

#ifdef __cplusplus
extern "C" {
#endif

/* Inside EvtSpbIoSequence only: expected_target is its SPBTARGET, not the
 * client's WDFIOTARGET. Both handles must be live. A return of 1 publishes
 * two borrowed, opaque MDL identities; 0 leaves the output untouched. Do
 * not retain this view or infer that it grants access to the transfer data.
 * This helper neither performs a transfer nor completes the request. */
int MochaI2c5InspectSequence(void *expected_target, void *request,
                             unsigned callback_count, MOCHA_I2C5_SPB_VIEW *out);

#ifdef __cplusplus
}
#endif
#endif
