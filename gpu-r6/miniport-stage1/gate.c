#include "gate.h"

static BOOLEAN Same(const WCHAR *s, ULONG n, const WCHAR *expected, ULONG m)
{
    ULONG i;
    if (n != m) return FALSE;
    for (i = 0; i < n; ++i) {
        WCHAR c = s[i];
        if (c >= L'a' && c <= L'z') c -= L'a' - L'A';
        if (c != expected[i]) return FALSE;
    }
    return TRUE;
}

/* Recheck real bus properties, not a caller-supplied compatible ID or an INF label. */
NTSTATUS GateIdentity(PWDFDEVICE_INIT init)
{
    WCHAR buf[256];
    ULONG bytes = 0, n, i = 0;
    BOOLEAN found = FALSE;
    NTSTATUS st = WdfFdoInitQueryProperty(init, DevicePropertyEnumeratorName,
                                         sizeof(buf), buf, &bytes);
    if (!NT_SUCCESS(st)) return st;
    if (bytes != sizeof(L"ACPI") || buf[4] || !Same(buf, 4, L"ACPI", 4))
        return STATUS_NO_SUCH_DEVICE;
    st = WdfFdoInitQueryProperty(init, DevicePropertyHardwareID, sizeof(buf), buf, &bytes);
    if (!NT_SUCCESS(st)) return st;
    if (bytes < 3 * sizeof(WCHAR) || bytes > sizeof(buf) || bytes % sizeof(WCHAR))
        return STATUS_NO_SUCH_DEVICE;
    n = bytes / sizeof(WCHAR);
    while (i < n && buf[i]) {
        ULONG first = i;
        while (i < n && buf[i]) ++i;
        if (i == n) return STATUS_NO_SUCH_DEVICE;
        if (Same(buf + first, i - first, L"ACPI\\MOCH0016",
                 RTL_NUMBER_OF(L"ACPI\\MOCH0016") - 1)) found = TRUE;
        ++i;
    }
    return (found && i == n - 1 && buf[i] == 0) ? STATUS_SUCCESS : STATUS_NO_SUCH_DEVICE;
}

#define BAR0_BASE 0x57000000u
#define BAR1_BASE 0x58000000u
#define BAR_BYTES 0x01000000u
#define STALL_GSI 189u
#define NONSTALL_GSI 190u

/* Four independently paired descriptors. CM vector != GSI after HAL translation. */
NTSTATUS GateResources(WDFCMRESLIST raw, WDFCMRESLIST translated)
{
    ULONG seen = 0, firstVector = 0, i;
    if (!raw || !translated || WdfCmResourceListGetCount(raw) != 4 ||
        WdfCmResourceListGetCount(translated) != 4) return STATUS_DEVICE_CONFIGURATION_ERROR;
    for (i = 0; i != 4; ++i) {
        PCM_PARTIAL_RESOURCE_DESCRIPTOR r = WdfCmResourceListGetDescriptor(raw, i);
        PCM_PARTIAL_RESOURCE_DESCRIPTOR t = WdfCmResourceListGetDescriptor(translated, i);
        ULONG bit;
        if (!r || !t || r->Type != t->Type ||
            r->ShareDisposition != CmResourceShareDeviceExclusive ||
            t->ShareDisposition != CmResourceShareDeviceExclusive)
            return STATUS_DEVICE_CONFIGURATION_ERROR;
        if (r->Type == CmResourceTypeMemory) {
            if (r->Flags != CM_RESOURCE_MEMORY_READ_WRITE || t->Flags != CM_RESOURCE_MEMORY_READ_WRITE ||
                r->u.Memory.Start.HighPart != 0 || t->u.Memory.Start.HighPart != 0 ||
                r->u.Memory.Start.LowPart != t->u.Memory.Start.LowPart ||
                r->u.Memory.Length != BAR_BYTES || t->u.Memory.Length != BAR_BYTES)
                return STATUS_DEVICE_CONFIGURATION_ERROR;
            if (r->u.Memory.Start.LowPart == BAR0_BASE) bit = 1u;
            else if (r->u.Memory.Start.LowPart == BAR1_BASE) bit = 2u;
            else return STATUS_DEVICE_CONFIGURATION_ERROR;
        } else if (r->Type == CmResourceTypeInterrupt) {
            ULONG vector = t->u.Interrupt.Vector;
            if (r->Flags != CM_RESOURCE_INTERRUPT_LEVEL_SENSITIVE ||
                t->Flags != CM_RESOURCE_INTERRUPT_LEVEL_SENSITIVE ||
                (r->u.Interrupt.Level && r->u.Interrupt.Level != r->u.Interrupt.Vector) ||
                t->u.Interrupt.Level <= DISPATCH_LEVEL || t->u.Interrupt.Level >= HIGH_LEVEL ||
                !t->u.Interrupt.Affinity || !vector || vector >= MAXULONG - 1 || vector == firstVector)
                return STATUS_DEVICE_CONFIGURATION_ERROR;
#if defined(NT_PROCESSOR_GROUPS)
            if (r->u.Interrupt.Group || t->u.Interrupt.Group) return STATUS_DEVICE_CONFIGURATION_ERROR;
#endif
            if (r->u.Interrupt.Vector == STALL_GSI) bit = 4u;
            else if (r->u.Interrupt.Vector == NONSTALL_GSI) bit = 8u;
            else return STATUS_DEVICE_CONFIGURATION_ERROR;
            firstVector = vector;
        } else return STATUS_DEVICE_CONFIGURATION_ERROR;
        if (seen & bit) return STATUS_DEVICE_CONFIGURATION_ERROR;
        seen |= bit;
    }
    return seen == 15u ? STATUS_SUCCESS : STATUS_DEVICE_CONFIGURATION_ERROR;
}
