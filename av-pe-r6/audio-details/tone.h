#ifndef MOCHA_SPK_TONE_H
#define MOCHA_SPK_TONE_H
#include <stdint.h>
enum { SPK_RATE=48000, SPK_LEAD=9600, SPK_NOTE=15360, SPK_GAP=9600,
       SPK_TAIL=9600, SPK_FADE=480, SPK_RIGHT=SPK_LEAD+SPK_NOTE+SPK_GAP,
       SPK_FRAMES=SPK_RIGHT+SPK_NOTE+SPK_TAIL };
/* -36.12 dBFS peak and 10 ms attack/release; the opposite channel stays silent. */
static inline int16_t tone_sample(unsigned frame, unsigned ch) {
    static const int16_t sine[32]={0,100,196,284,362,426,473,502,512,502,473,426,362,284,196,100,
                                  0,-100,-196,-284,-362,-426,-473,-502,-512,-502,-473,-426,-362,-284,-196,-100};
    unsigned start=ch?SPK_RIGHT:SPK_LEAD, period=ch?64:96;
    if (ch>1 || frame<start || frame-start>=SPK_NOTE) return 0;
    unsigned i=frame-start, scaled=(i%period)*32, idx=scaled/period, rest=scaled%period;
    int v=(sine[idx]*(int)(period-rest)+sine[(idx+1)&31]*(int)rest)/(int)period;
    unsigned fade=i<SPK_NOTE-1-i ? i:SPK_NOTE-1-i;
    return (int16_t)(fade<SPK_FADE ? v*(int)fade/SPK_FADE : v);
}
#endif
