#ifndef MOCHA_PMIC_SAMPLE_H
#define MOCHA_PMIC_SAMPLE_H
#include "../gpu-smps45-state/state.h"

/* Private board service at PASSIVE_LEVEL. The request carries opaque tokens
 * minted by the device owner, never values from a user or an AML name. */
typedef struct MOCHA_PMIC_REQUEST {
    void *Client, *Controller;
    unsigned EpochLow, EpochHigh;
} MOCHA_PMIC_REQUEST;

typedef struct MOCHA_PMIC_BINDING {
    MOCHA_PMIC_REQUEST Current;
    void *Translated;             /* Valid WDFCMRESLIST of Current.Client. */
    unsigned IdLow, IdHigh;       /* Independently correlated with this child. */
    unsigned ControllerBase, ControllerLength, RegisterBytes;
    const unsigned char *Descriptor;  /* Exact reviewed child _CRS item. */
    unsigned DescriptorBytes;
} MOCHA_PMIC_BINDING;

typedef struct MOCHA_PMIC_OWNER {
    /* Exactly 1 pins this binding, including its borrowed storage, and takes
     * the controller transfer lock. Only grant with current PnP/D0 refs for
     * both devices, firmware/DFLL handoff, exclusive PMIC access, and joined
     * controller/child/connection identities; teardown drains this grant.
     * On all other returns nothing is transferred; do not retry. */
    int (*Pin)(void *cookie, MOCHA_PMIC_BINDING *binding);
    void (*Unpin)(void *cookie);
} MOCHA_PMIC_OWNER;

enum { PmicSampleInvalid = 32, PmicSampleUnavailable, PmicSampleStale,
       PmicSampleWrongBinding, PmicSampleOpenFailed };

/* Success is SmpsObserved (zero); the remaining Smps* statuses pass through.
 * No handle escapes. All arguments must be non-aliasing. Not a PnP callback. */
int MochaPmicSampleAssigned(const MOCHA_PMIC_OWNER *owner, void *cookie,
                            const MOCHA_PMIC_REQUEST *request, MOCHA_SMPS45_VIEW *out);
#endif
