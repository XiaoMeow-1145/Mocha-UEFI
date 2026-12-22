#pragma once
#include <ntddk.h>
#include <wdf.h>

typedef struct { volatile LONG Phase; } GATE_CONTEXT;
WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(GATE_CONTEXT, GateContext)

enum { GATE_IDLE, GATE_PREPARED, GATE_D0, GATE_GONE };
NTSTATUS GateIdentity(PWDFDEVICE_INIT init);
NTSTATUS GateResources(WDFCMRESLIST raw, WDFCMRESLIST translated);
