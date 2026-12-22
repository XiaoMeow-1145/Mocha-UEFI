#include "start_resources.h"

/* These copies have fixed compile-time extents. Do not pull an ARM runtime
 * memcpy dispatch routine into the isolated freestanding Clang object. */
#ifdef __clang__
#define CopyFixed(d,s,n) __builtin_memcpy_inline((d),(s),(n))
#define ZeroFixed(d,n) __builtin_memset_inline((d),0,(n))
#define PoisonFixed(d,n) __builtin_memset_inline((d),0xff,(n))
#else
#define CopyFixed(d,s,n) RtlCopyMemory((d),(s),(n))
#define ZeroFixed(d,n) RtlZeroMemory((d),(n))
#define PoisonFixed(d,n) RtlFillMemory((d),(n),0xff)
#endif

/* Board policy, not an address source: only values read from an accepted
 * translated descriptor may be returned. The IRQ GSIs are not HAL vectors. */
#define BAR0_LOW 0x57000000ul
#define BAR1_LOW 0x58000000ul
#define BAR_BYTES 0x01000000ul
#define DESCS FIELD_OFFSET(CM_RESOURCE_LIST, List[0].PartialResourceList.PartialDescriptors)
#define FULL_COUNT FIELD_OFFSET(CM_RESOURCE_LIST, List[0].PartialResourceList.Count)
#define RECORD_BYTES (DESCS + 4 * sizeof(CM_PARTIAL_RESOURCE_DESCRIPTOR))
#define INF_PREFIX RTL_SIZEOF_THROUGH_FIELD(DXGKRNL_INTERFACE, DxgkCbGetDeviceInformation)
#define BAD_CONFIG STATUS_DEVICE_CONFIGURATION_ERROR

C_ASSERT(sizeof(PVOID) == 4 && sizeof(KAFFINITY) == 4);
C_ASSERT(sizeof(CM_PARTIAL_RESOURCE_DESCRIPTOR) == 16 && sizeof(CM_RESOURCE_LIST) == 36);
C_ASSERT(sizeof(MOCHA_GPU_START_RESOURCES) == 64);

static BOOLEAN Fits(const VOID *p, SIZE_T bytes)
{
    return p && bytes && (ULONG_PTR)p <= MAXULONG_PTR - (bytes - 1);
}

#define OBJECT_FITS(p, T) (Fits((p), sizeof(T)) && \
    ((ULONG_PTR)(p) & (TYPE_ALIGNMENT(T) - 1)) == 0)

/* Call only after both extents pass Fits. Both endpoints are inclusive. */
static BOOLEAN Overlaps(const VOID *a, SIZE_T na, const VOID *b, SIZE_T nb)
{
    ULONG_PTR x = (ULONG_PTR)a, y = (ULONG_PTR)b;
    return x <= y ? y - x < na : x - y < nb;
}

VOID MochaGpuForgetStartResources(MOCHA_GPU_START_RESOURCES *r)
{
    if (OBJECT_FITS(r, MOCHA_GPU_START_RESOURCES)) ZeroFixed(r, sizeof(*r));
}

static ULONG LoadCount(const UCHAR *p)
{
    ULONG v;
    CopyFixed(&v, p, sizeof(v));
    return v;
}

static BOOLEAN LineOK(ULONG vector, ULONG level, KAFFINITY affinity)
{
    /* Narrow local policy: no zero/sentinel vector, CPU-group zero only. */
    return vector != 0 && vector < CM_RESOURCE_INTERRUPT_MESSAGE_TOKEN &&
        level > DISPATCH_LEVEL && level < HIGH_LEVEL && affinity != 0;
}

static NTSTATUS Decode(const UCHAR *data, MOCHA_GPU_START_RESOURCES *out)
{
    MOCHA_GPU_START_RESOURCES next;
    ULONG bars = 0, lines = 0, i;
    /* The live path has NO API-supplied byte length: trust only the OS
     * allocation, reject each shape before touching its dependent fields.
     * Copy callers check their independent byte length before entering. */
    if (!Fits(data, RECORD_BYTES) || LoadCount(data) != 1 ||
        LoadCount(data + FULL_COUNT) != 4) return BAD_CONFIG;
    for (i = 0; i < 4; ++i) {
        CM_PARTIAL_RESOURCE_DESCRIPTOR d;
        CopyFixed(&d, data + DESCS + i * sizeof(d), sizeof(d));
        if (d.ShareDisposition != CmResourceShareDeviceExclusive) return BAD_CONFIG;
        if (d.Type == CmResourceTypeMemory) {
            ULONG b;
            if (d.Flags != CM_RESOURCE_MEMORY_READ_WRITE || d.u.Memory.Start.HighPart != 0 ||
                d.u.Memory.Length != BAR_BYTES) return BAD_CONFIG;
            if (d.u.Memory.Start.LowPart == BAR0_LOW) b = MochaGpuBar0;
            else if (d.u.Memory.Start.LowPart == BAR1_LOW) b = MochaGpuBar1;
            else return BAD_CONFIG;
            if (bars & (1ul << b)) return BAD_CONFIG;
            bars |= 1ul << b;
            next.Aperture[b].Start = d.u.Memory.Start;
            next.Aperture[b].Length = d.u.Memory.Length;
            next.Aperture[b].DescriptorIndex = i;
        } else if (d.Type == CmResourceTypeInterrupt) {
            if (d.Flags != CM_RESOURCE_INTERRUPT_LEVEL_SENSITIVE || lines >= 2 ||
                !LineOK(d.u.Interrupt.Vector, d.u.Interrupt.Level, d.u.Interrupt.Affinity) ||
                (lines && d.u.Interrupt.Vector == next.Line[0].Vector)) return BAD_CONFIG;
#if defined(NT_PROCESSOR_GROUPS)
            if (d.u.Interrupt.Group != 0) return BAD_CONFIG;
#endif
            next.Line[lines].Vector = d.u.Interrupt.Vector;
            next.Line[lines].Dirql = d.u.Interrupt.Level;
            next.Line[lines].Affinity = d.u.Interrupt.Affinity;
            next.Line[lines].DescriptorIndex = i;
            ++lines;
        } else return BAD_CONFIG;
    }
    if (bars != 3 || lines != 2) return BAD_CONFIG;
    CopyFixed(out, &next, sizeof(next));
    return STATUS_SUCCESS;
}

NTSTATUS MochaGpuDecodeTranslatedCopy(const VOID *copy, SIZE_T bytes,
    MOCHA_GPU_START_RESOURCES *out)
{
    if (!OBJECT_FITS(out, MOCHA_GPU_START_RESOURCES)) return STATUS_INVALID_PARAMETER;
    if (bytes == RECORD_BYTES && Fits(copy, bytes) &&
        Overlaps(copy, bytes, out, sizeof(*out))) return STATUS_INVALID_PARAMETER;
    MochaGpuForgetStartResources(out);
    if (!copy || bytes != RECORD_BYTES) return STATUS_INVALID_PARAMETER;
    return Decode(copy, out);
}

static BOOLEAN EqualsId(const WCHAR *s, ULONG n, const WCHAR *upper, ULONG m)
{
    ULONG i;
    if (n != m) return FALSE;
    for (i = 0; i < n; ++i) {
        WCHAR c = s[i];
        if (c >= L'a' && c <= L'z') c -= L'a' - L'A';
        if (c != upper[i]) return FALSE;
    }
    return TRUE;
}

static NTSTATUS BadReply(NTSTATUS st)
{
    return NT_SUCCESS(st) ? STATUS_UNSUCCESSFUL : st;
}

static NTSTATUS CheckPdo(PDEVICE_OBJECT pdo)
{
    WCHAR ids[256];
    ULONG bytes = 0, n, i = 0;
    BOOLEAN found = FALSE;
    NTSTATUS st;
    /* Missing output bytes must not reuse an earlier ID or terminator. */
    PoisonFixed(ids, sizeof(ids));
    st = IoGetDeviceProperty(pdo, DevicePropertyEnumeratorName,
        sizeof(ids), ids, &bytes);
    if (st != STATUS_SUCCESS) return BadReply(st);
    if (bytes != sizeof(L"ACPI") || ids[4] || !EqualsId(ids, 4, L"ACPI", 4))
        return STATUS_NO_SUCH_DEVICE;
    bytes = 0;
    PoisonFixed(ids, sizeof(ids));
    st = IoGetDeviceProperty(pdo, DevicePropertyHardwareID, sizeof(ids), ids, &bytes);
    if (st != STATUS_SUCCESS) return BadReply(st);
    if (bytes < 3 * sizeof(WCHAR) || bytes > sizeof(ids) || bytes % sizeof(WCHAR))
        return STATUS_NO_SUCH_DEVICE;
    n = bytes / sizeof(WCHAR);
    while (i < n && ids[i]) {
        ULONG start = i;
        while (i < n && ids[i]) {
            if (ids[i] < 0x21 || ids[i] > 0x7e) return STATUS_NO_SUCH_DEVICE;
            ++i;
        }
        if (i == n) return STATUS_NO_SUCH_DEVICE;
        if (EqualsId(ids + start, i - start, L"ACPI\\MOCH0016", RTL_NUMBER_OF(L"ACPI\\MOCH0016") - 1))
            found = TRUE;
        ++i;
    }
    return found && i == n - 1 && !ids[i] ? STATUS_SUCCESS : STATUS_NO_SUCH_DEVICE;
}

_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS MochaGpuCollectStartResourcesEx(const DXGKRNL_INTERFACE *dxgk,
    PDEVICE_OBJECT addPdo, PVOID expectedContext, MOCHA_GPU_START_RESOURCES *out)
{
    DXGK_DEVICE_INFO info;
    NTSTATUS st;
    if (!OBJECT_FITS(out, MOCHA_GPU_START_RESOURCES)) return STATUS_INVALID_PARAMETER;
    MochaGpuForgetStartResources(out);
    if (!addPdo || !Fits(dxgk, INF_PREFIX) || ((ULONG_PTR)dxgk & 3) ||
        dxgk->Size < INF_PREFIX || dxgk->Version < DXGKDDI_INTERFACE_VERSION_VISTA ||
        !dxgk->DeviceHandle || !dxgk->DxgkCbGetDeviceInformation) return STATUS_INVALID_PARAMETER;
    ZeroFixed(&info, sizeof(info));
    st = dxgk->DxgkCbGetDeviceInformation(dxgk->DeviceHandle, &info);
    if (st != STATUS_SUCCESS) return BadReply(st);
    if (info.PhysicalDeviceObject != addPdo ||
        (expectedContext && info.MiniportDeviceContext != expectedContext))
        return STATUS_NO_SUCH_DEVICE;
    st = CheckPdo(addPdo);
    if (st != STATUS_SUCCESS) return st;
    if ((ULONG_PTR)info.TranslatedResourceList & (TYPE_ALIGNMENT(CM_RESOURCE_LIST) - 1))
        return BAD_CONFIG;
    return Decode((const UCHAR *)info.TranslatedResourceList, out);
}

_Use_decl_annotations_
NTSTATUS MochaGpuCollectStartResources(const DXGKRNL_INTERFACE *dxgk,
    PDEVICE_OBJECT addPdo, MOCHA_GPU_START_RESOURCES *out)
{
    return MochaGpuCollectStartResourcesEx(dxgk, addPdo, NULL, out);
}

static BOOLEAN SnapshotOK(const MOCHA_GPU_START_RESOURCES *r)
{
    ULONG b, seen = 0;
    for (b = 0; b < MochaGpuApertureCount; ++b) {
        const MOCHA_GPU_RANGE *a = &r->Aperture[b];
        const MOCHA_GPU_LINE *l = &r->Line[b];
        if (a->Start.HighPart || a->Start.LowPart != (b == MochaGpuBar0 ? BAR0_LOW : BAR1_LOW) ||
            a->Length != BAR_BYTES || a->DescriptorIndex >= 4 || l->DescriptorIndex >= 4 ||
            !LineOK(l->Vector, l->Dirql, l->Affinity)) return FALSE;
        seen |= (1ul << a->DescriptorIndex) | (1ul << l->DescriptorIndex);
    }
    return seen == 15 && r->Line[0].Vector != r->Line[1].Vector &&
        r->Line[0].DescriptorIndex < r->Line[1].DescriptorIndex;
}

NTSTATUS MochaGpuDescribeSpan(const MOCHA_GPU_START_RESOURCES *r, ULONG b,
    ULONG offset, ULONG bytes, MOCHA_GPU_RANGE *out)
{
    const MOCHA_GPU_RANGE *a;
    if (!OBJECT_FITS(out, MOCHA_GPU_RANGE)) return STATUS_INVALID_PARAMETER;
    if (Fits(r, sizeof(*r)) && Overlaps(r, sizeof(*r), out, sizeof(*out)))
        return STATUS_INVALID_PARAMETER;
    ZeroFixed(out, sizeof(*out));
    if (!OBJECT_FITS(r, MOCHA_GPU_START_RESOURCES) || b >= MochaGpuApertureCount)
        return STATUS_INVALID_PARAMETER;
    if (!SnapshotOK(r)) return BAD_CONFIG;
    a = &r->Aperture[b];
    if (!bytes || offset >= a->Length || bytes > a->Length - offset)
        return STATUS_INVALID_PARAMETER;
    out->Start.QuadPart = a->Start.QuadPart + offset;
    out->Length = bytes;
    out->DescriptorIndex = a->DescriptorIndex;
    return STATUS_SUCCESS;
}
