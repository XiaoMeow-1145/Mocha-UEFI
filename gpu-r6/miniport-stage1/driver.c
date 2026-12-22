#include "gate.h"

DRIVER_INITIALIZE DriverEntry;
EVT_WDF_DRIVER_DEVICE_ADD GateAdd;
EVT_WDF_DEVICE_PREPARE_HARDWARE GatePrepare;
EVT_WDF_DEVICE_RELEASE_HARDWARE GateRelease;
EVT_WDF_DEVICE_D0_ENTRY GateEnter;
EVT_WDF_DEVICE_D0_EXIT GateExit;
EVT_WDF_DEVICE_QUERY_STOP GateQueryStop;
EVT_WDF_DEVICE_QUERY_REMOVE GateQueryRemove;
EVT_WDF_DEVICE_SURPRISE_REMOVAL GateSurprise;
EVT_WDF_OBJECT_CONTEXT_CLEANUP GateCleanup;
EVT_WDF_DEVICE_FILE_CREATE GateOpen;
EVT_WDF_IO_QUEUE_IO_DEFAULT GateReject;

NTSTATUS DriverEntry(PDRIVER_OBJECT object, PUNICODE_STRING path)
{
    WDF_DRIVER_CONFIG cfg;
    WDF_DRIVER_CONFIG_INIT(&cfg, GateAdd);
    return WdfDriverCreate(object, path, WDF_NO_OBJECT_ATTRIBUTES, &cfg, WDF_NO_HANDLE);
}

NTSTATUS GateAdd(WDFDRIVER driver, PWDFDEVICE_INIT init)
{
    WDF_PNPPOWER_EVENT_CALLBACKS pnp;
    WDF_FILEOBJECT_CONFIG files;
    WDF_OBJECT_ATTRIBUTES attr;
    WDF_IO_QUEUE_CONFIG queue;
    WDFDEVICE dev;
    NTSTATUS st = GateIdentity(init);
    UNREFERENCED_PARAMETER(driver);
    if (!NT_SUCCESS(st)) return st;
    WDF_PNPPOWER_EVENT_CALLBACKS_INIT(&pnp);
    pnp.EvtDevicePrepareHardware = GatePrepare;
    pnp.EvtDeviceReleaseHardware = GateRelease;
    pnp.EvtDeviceD0Entry = GateEnter;
    pnp.EvtDeviceD0Exit = GateExit;
    pnp.EvtDeviceQueryStop = GateQueryStop;
    pnp.EvtDeviceQueryRemove = GateQueryRemove;
    pnp.EvtDeviceSurpriseRemoval = GateSurprise;
    WdfDeviceInitSetPnpPowerEventCallbacks(init, &pnp);
    WdfDeviceInitSetPowerPolicyOwnership(init, FALSE);
    WdfDeviceInitSetCharacteristics(init, FILE_DEVICE_SECURE_OPEN, TRUE);
    WDF_FILEOBJECT_CONFIG_INIT(&files, GateOpen, NULL, NULL);
    files.AutoForwardCleanupClose = WdfFalse;
    WdfDeviceInitSetFileObjectConfig(init, &files, WDF_NO_OBJECT_ATTRIBUTES);
    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&attr, GATE_CONTEXT);
    attr.EvtCleanupCallback = GateCleanup;
    st = WdfDeviceCreate(&init, &attr, &dev);
    if (!NT_SUCCESS(st)) return st;
    WDF_IO_QUEUE_CONFIG_INIT_DEFAULT_QUEUE(&queue, WdfIoQueueDispatchParallel);
    queue.PowerManaged = WdfFalse;
    queue.EvtIoDefault = GateReject;
    return WdfIoQueueCreate(dev, &queue, WDF_NO_OBJECT_ATTRIBUTES, WDF_NO_HANDLE);
}

static NTSTATUS Advance(WDFDEVICE dev, LONG from, LONG to)
{
    LONG old = InterlockedCompareExchange(&GateContext(dev)->Phase, to, from);
    if (old == from) return STATUS_SUCCESS;
    return old == GATE_GONE ? STATUS_DELETE_PENDING : STATUS_INVALID_DEVICE_STATE;
}

NTSTATUS GatePrepare(WDFDEVICE dev, WDFCMRESLIST raw, WDFCMRESLIST translated)
{
    NTSTATUS st = GateResources(raw, translated);
    return NT_SUCCESS(st) ? Advance(dev, GATE_IDLE, GATE_PREPARED) : st;
}
NTSTATUS GateEnter(WDFDEVICE dev, WDF_POWER_DEVICE_STATE previous)
{
    UNREFERENCED_PARAMETER(previous);
    return Advance(dev, GATE_PREPARED, GATE_D0);
}
NTSTATUS GateExit(WDFDEVICE dev, WDF_POWER_DEVICE_STATE target)
{
    UNREFERENCED_PARAMETER(target);
    /* Surprise removal may precede D0Exit. No work to undo in the dead state. */
    NTSTATUS st = Advance(dev, GATE_D0, GATE_PREPARED);
    return st == STATUS_DELETE_PENDING ? STATUS_SUCCESS : st;
}
NTSTATUS GateRelease(WDFDEVICE dev, WDFCMRESLIST translated)
{
    UNREFERENCED_PARAMETER(translated);
    /* May also run after failed Prepare; never resurrect a surprise-removed FDO. */
    LONG old = InterlockedCompareExchange(&GateContext(dev)->Phase, GATE_IDLE, GATE_PREPARED);
    return old == GATE_D0 ? STATUS_INVALID_DEVICE_STATE : STATUS_SUCCESS;
}
NTSTATUS GateQueryStop(WDFDEVICE dev)
{
    UNREFERENCED_PARAMETER(dev);
    return STATUS_SUCCESS;
}
NTSTATUS GateQueryRemove(WDFDEVICE dev)
{
    UNREFERENCED_PARAMETER(dev);
    return STATUS_SUCCESS;
}
VOID GateSurprise(WDFDEVICE dev)
{
    InterlockedExchange(&GateContext(dev)->Phase, GATE_GONE);
}
VOID GateCleanup(WDFOBJECT obj)
{
    InterlockedExchange(&GateContext(obj)->Phase, GATE_GONE);
}
VOID GateOpen(WDFDEVICE dev, WDFREQUEST req, WDFFILEOBJECT file)
{
    UNREFERENCED_PARAMETER(dev);
    UNREFERENCED_PARAMETER(file);
    WdfRequestComplete(req, STATUS_ACCESS_DENIED);
}
VOID GateReject(WDFQUEUE queue, WDFREQUEST req)
{
    UNREFERENCED_PARAMETER(queue);
    WdfRequestComplete(req, STATUS_INVALID_DEVICE_REQUEST);
}
