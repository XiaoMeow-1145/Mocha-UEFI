/* Test-only ARM layout witness. The R54 fixture supplies the two WDF binding
 * globals when linking the CPU-only image, never in the production object. */
#include <ntddk.h>
#include <wdf.h>
#include <reshub.h>

/* The WDK open-parameter initializer lowers to ordinary kernel memset. The
 * volatile destination prevents this CPU fixture from recursively calling it. */
void *memset(void *dst, int value, size_t bytes)
{
    volatile UCHAR *d = dst;
    while (bytes--)
        *d++ = (UCHAR)value;
    return dst;
}

const ULONG MochaOpenTestAbi[] = {
    WdfFunctionTableNumEntries, WdfCmResourceListGetCountTableIndex,
    WdfCmResourceListGetDescriptorTableIndex, WdfIoTargetCreateTableIndex,
    WdfIoTargetOpenTableIndex, WdfIoTargetCloseTableIndex, WdfObjectDeleteTableIndex,
    sizeof(CM_PARTIAL_RESOURCE_DESCRIPTOR), CmResourceTypeConnection,
    CM_RESOURCE_CONNECTION_CLASS_SERIAL, CM_RESOURCE_CONNECTION_TYPE_SERIAL_I2C,
    FIELD_OFFSET(CM_PARTIAL_RESOURCE_DESCRIPTOR, u.Connection.Class),
    FIELD_OFFSET(CM_PARTIAL_RESOURCE_DESCRIPTOR, u.Connection.Type),
    FIELD_OFFSET(CM_PARTIAL_RESOURCE_DESCRIPTOR, u.Connection.IdLowPart),
    FIELD_OFFSET(CM_PARTIAL_RESOURCE_DESCRIPTOR, u.Connection.IdHighPart),
    sizeof(WDF_OBJECT_ATTRIBUTES), FIELD_OFFSET(WDF_OBJECT_ATTRIBUTES, ParentObject),
    sizeof(WDF_IO_TARGET_OPEN_PARAMS), FIELD_OFFSET(WDF_IO_TARGET_OPEN_PARAMS, TargetDeviceName),
    FIELD_OFFSET(WDF_IO_TARGET_OPEN_PARAMS, DesiredAccess), WdfIoTargetOpenByName,
    GENERIC_READ | GENERIC_WRITE, FILE_OPEN, FILE_NON_DIRECTORY_FILE,
    RESOURCE_HUB_CONNECTION_PATH_SIZE
};
