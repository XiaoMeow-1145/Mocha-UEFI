#ifndef MOCHA_GPU_START_RESOURCES_H
#define MOCHA_GPU_START_RESOURCES_H

#include <ntddk.h>
#include <dispmprt.h>

/* Value records only, with no retained Windows pointers or access rights. */
typedef struct {
    PHYSICAL_ADDRESS Start;
    ULONG Length;
    ULONG DescriptorIndex;
} MOCHA_GPU_RANGE;

typedef struct {
    ULONG Vector;
    ULONG Dirql;
    KAFFINITY Affinity;
    ULONG DescriptorIndex;
} MOCHA_GPU_LINE;

enum { MochaGpuBar0, MochaGpuBar1, MochaGpuApertureCount };
typedef struct {
    MOCHA_GPU_RANGE Aperture[MochaGpuApertureCount];
    MOCHA_GPU_LINE Line[2]; /* group 0, in encounter order; NOT stall/nonstall roles */
} MOCHA_GPU_START_RESOURCES;

/* Call inside the real miniport's DxgkDdiStartDevice at PASSIVE_LEVEL. AddPdo
 * is its own PhysicalDeviceObject from DxgkDdiAddDevice. STATUS_SUCCESS here
 * describes resources only; it is NOT a StartDevice status. Caller serializes
 * with PnP/power, invalidates before each start and on failure, stop, remove or
 * rebalance, and supplies live, aligned, nonoverlapping kernel buffers. */
_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS MochaGpuCollectStartResources(const DXGKRNL_INTERFACE *Dxgk,
    PDEVICE_OBJECT AddPdo, MOCHA_GPU_START_RESOURCES *Out);

/* An owner with an AddDevice context supplies it here as well as its PDO.
 * NULL selects the PDO-only contract of MochaGpuCollectStartResources. */
_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS MochaGpuCollectStartResourcesEx(const DXGKRNL_INTERFACE *Dxgk,
    PDEVICE_OBJECT AddPdo, PVOID ExpectedContext, MOCHA_GPU_START_RESOURCES *Out);

/* For an independently byte-counted COPY of a translated ARM32 CM_RESOURCE_LIST.
 * This decoder cannot prove origin, identity or translation. Never use it to
 * admit a devnode. In particular, do not synthesize a byte count for a live
 * dxgkrnl pointer; use CollectStartResources for that. */
NTSTATUS MochaGpuDecodeTranslatedCopy(const VOID *Copy, SIZE_T Bytes,
    MOCHA_GPU_START_RESOURCES *Out);

/* Return metadata about a nonempty byte range inside an assigned window. No
 * address is converted to a pointer. These are not GPU virtual/DMA addresses. */
NTSTATUS MochaGpuDescribeSpan(const MOCHA_GPU_START_RESOURCES *Resources,
    ULONG Aperture, ULONG Offset, ULONG Bytes, MOCHA_GPU_RANGE *Out);

VOID MochaGpuForgetStartResources(MOCHA_GPU_START_RESOURCES *Resources);

#endif
