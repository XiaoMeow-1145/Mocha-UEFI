#pragma once
#include <ntddk.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Mocha AUD0 render ABI. All offsets and lengths are bytes of packed stereo
 * S16LE PCM, four bytes per frame at 48000 Hz. One buffer per board. The MDL
 * describes dedicated, zeroed, page-aligned audio pages suitable for a user
 * mapping. The cache attribute must agree with the backend's kernel mapping.
 * The backend actually transfers these samples to the I2S path. */
typedef VOID (*MOCHA_PERIOD_ELAPSED)(PVOID cookie);

/* PASSIVE_LEVEL. Resource lists belong to PortCls during start only. */
NTSTATUS MochaBoardOpen(PDEVICE_OBJECT fdo, PCM_RESOURCE_LIST raw,
                        PCM_RESOURCE_LIST translated, PVOID *board);
VOID MochaBoardClose(PVOID board);
/* periods == 0 selects polled position. Otherwise each completed hardware
 * period generates a callback at <= DISPATCH_LEVEL. The returned byte count
 * must divide into complete frames and complete equal-sized periods. */
NTSTATUS MochaBoardAlloc(PVOID board, ULONG requestedBytes, ULONG periods,
                         MOCHA_PERIOD_ELAPSED periodElapsed, PVOID cookie,
                         PMDL *mdl, PULONG bytes, MEMORY_CACHING_TYPE *cache);
/* Stop transfers and drain callbacks before freeing pages or cookie. */
VOID MochaBoardFree(PVOID board, PMDL mdl);
/* PASSIVE_LEVEL. KSSTATE_STOP=0, ACQUIRE=1, PAUSE=2, RUN=3. Propagate errors
 * from clock, bus, power, amplifier or engine setup to the audio client. */
/* Internal adapter-only D3 transition: quiesce without clearing a fault. */
#define MOCHA_BOARD_SUSPEND 4u
NTSTATUS MochaBoardState(PVOID board, ULONG ksState);
/* <= DISPATCH_LEVEL. Play cursor and earliest safe write cursor must reflect
 * the hardware path. Both wrap at the actual allocated byte count. */
NTSTATUS MochaBoardPosition(PVOID board, PULONG playByteOffset,
                            PULONG writeByteOffset);

#ifdef __cplusplus
}
#endif
