/* Query an immediate, read-only board method on the actual ACPI PDO. */
#include <ntifs.h>
#include <acpiioct.h>
#include <sdport.h>

NTSTATUS MochaBoardInteger(PSD_MINIPORT miniport, const CHAR method[4], PULONG value)
{
    ACPI_EVAL_INPUT_BUFFER input = {0};
    ACPI_EVAL_OUTPUT_BUFFER output = {0};
    IO_STATUS_BLOCK iosb = {0};
    KEVENT event;
    PIRP irp;
    PDEVICE_OBJECT pdo;
    NTSTATUS status;

    *value = 0;
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) return STATUS_INVALID_DEVICE_STATE;
    if (!miniport || miniport->ConfigurationInfo.BusType != SdBusTypeAcpi ||
        !miniport->ConfigurationInfo.DeviceObject)
        return STATUS_DEVICE_CONFIGURATION_ERROR;
    pdo = IoGetDeviceAttachmentBaseRef(miniport->ConfigurationInfo.DeviceObject);
    if (!pdo)
        return STATUS_NO_SUCH_DEVICE;
    input.Signature = ACPI_EVAL_INPUT_BUFFER_SIGNATURE;
    RtlCopyMemory(input.MethodName, method, 4);
    KeInitializeEvent(&event, NotificationEvent, FALSE);
    irp = IoBuildDeviceIoControlRequest(IOCTL_ACPI_EVAL_METHOD, pdo, &input, sizeof(input),
                                        &output, sizeof(output), FALSE, &event, &iosb);
    if (!irp) {
        ObDereferenceObject(pdo);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    status = IoCallDriver(pdo, irp);
    if (status == STATUS_PENDING) {
        KeWaitForSingleObject(&event, Executive, KernelMode, FALSE, NULL);
        status = iosb.Status;
    }
    ObDereferenceObject(pdo);
    if (!NT_SUCCESS(status)) return status;
    if (iosb.Information < sizeof(output) || output.Signature != ACPI_EVAL_OUTPUT_BUFFER_SIGNATURE ||
        output.Count != 1 || output.Length > iosb.Information || output.Length < sizeof(output) ||
        output.Argument[0].Type != ACPI_METHOD_ARGUMENT_INTEGER ||
        output.Argument[0].DataLength != sizeof(ULONG))
        return STATUS_DEVICE_CONFIGURATION_ERROR;
    *value = output.Argument[0].Argument;
    return STATUS_SUCCESS;
}
