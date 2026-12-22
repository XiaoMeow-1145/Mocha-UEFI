/* Test-only witness for the private ARM32 callback arguments. */
#include "sample.h"
#define AT(type, member) ((unsigned)__builtin_offsetof(type, member))
const unsigned MochaSampleTestAbi[] = {
    sizeof(MOCHA_PMIC_REQUEST), sizeof(MOCHA_PMIC_BINDING), sizeof(MOCHA_PMIC_OWNER),
    sizeof(MOCHA_SMPS45_VIEW), AT(MOCHA_PMIC_BINDING, Current), AT(MOCHA_PMIC_BINDING, Translated),
    AT(MOCHA_PMIC_BINDING, IdLow), AT(MOCHA_PMIC_BINDING, ControllerBase),
    AT(MOCHA_PMIC_BINDING, Descriptor), AT(MOCHA_PMIC_BINDING, DescriptorBytes)
};
