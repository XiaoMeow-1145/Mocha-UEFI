/* Compile the hash-verified 1607 Microsoft sample in a separate translation unit.
 * /Gy /OPT:REF keeps only the helpers referenced by the board entry point. */
#define DriverEntry MicrosoftSampleEntry
#include "sdhc.c"
