#include <ntddk.h>
#include <wdf.h>
#include <reshub.h>
#include "open.h"

/* A private admission policy, not a WDK limit. Never truncate the list. */
#define MAX_ASSIGNED_DESCRIPTORS 64u
C_ASSERT(RESOURCE_HUB_CONNECTION_FILE_CHARS == 17);

static void hex32(WCHAR *dst, ULONG value)
{
    static const WCHAR digits[] = L"0123456789abcdef";
    for (unsigned i = 8; i != 0; value >>= 4)
        dst[--i] = digits[value & 15];
}

int MochaPmicOpenAssigned(void *device, void *translated, unsigned low,
                          unsigned high, void **out)
{
    WDFCMRESLIST list = (WDFCMRESLIST)translated;
    WDF_OBJECT_ATTRIBUTES attributes;
    WDF_IO_TARGET_OPEN_PARAMS params;
    WDFIOTARGET target = NULL;
    WCHAR path[RESOURCE_HUB_CONNECTION_PATH_CHARS];
    UNICODE_STRING name;
    static const WCHAR hub_prefix[] = RESOURCE_HUB_DEVICE_NAME_PREFIX;
    const size_t prefix = RTL_NUMBER_OF(hub_prefix) - 1;
    ULONG count;
    BOOLEAN found = FALSE;

    if (!out)
        return 0;
    *out = NULL;
    if (!device || !list || !(low | high))
        return 0;

    count = WdfCmResourceListGetCount(list);
    if (!count || count > MAX_ASSIGNED_DESCRIPTORS)
        return 0;
    for (ULONG i = 0; i < count; ++i) {
        const CM_PARTIAL_RESOURCE_DESCRIPTOR *d = WdfCmResourceListGetDescriptor(list, i);
        if (!d)
            return 0;
        if (d->Type != CmResourceTypeConnection)
            continue;
        if (found || d->u.Connection.Class != CM_RESOURCE_CONNECTION_CLASS_SERIAL ||
            d->u.Connection.Type != CM_RESOURCE_CONNECTION_TYPE_SERIAL_I2C ||
            d->u.Connection.IdLowPart != low || d->u.Connection.IdHighPart != high)
            return 0;
        found = TRUE;
    }
    if (!found)
        return 0;

    /* reshub.h formats the suffix as %0*I64x (16 digits). Avoid printf/CRT. */
    RtlCopyMemory(path, hub_prefix, prefix * sizeof(WCHAR));
    hex32(path + prefix, high);
    hex32(path + prefix + 8, low);
    path[prefix + 16] = UNICODE_NULL;
    name.Buffer = path;
    name.Length = (USHORT)(sizeof(path) - sizeof(WCHAR));
    name.MaximumLength = (USHORT)sizeof(path);

    WDF_OBJECT_ATTRIBUTES_INIT(&attributes);
    attributes.ParentObject = (WDFDEVICE)device;
    if (WdfIoTargetCreate((WDFDEVICE)device, &attributes, &target) != STATUS_SUCCESS || !target)
        return 0;
    WDF_IO_TARGET_OPEN_PARAMS_INIT_OPEN_BY_NAME(&params, &name, GENERIC_READ | GENERIC_WRITE);
    if (WdfIoTargetOpen(target, &params) != STATUS_SUCCESS) {
        WdfObjectDelete(target);
        return 0;
    }
    *out = target;
    return 1;
}

void MochaPmicCloseAssigned(void *target)
{
    if (target) {
        WdfIoTargetClose((WDFIOTARGET)target);
        WdfObjectDelete((WDFIOTARGET)target);
    }
}
