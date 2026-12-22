#pragma once
#include "board.h"
#include <portcls.h>

// Objects and notification records can be reached at DISPATCH_LEVEL.
static const ULONG PoolTag = 'cAoM';
static const ULONG FrameBytes = 4;
static const ULONG SampleRate = 48000;
static const ULONG RenderPin = 0, WaveBridgePin = 1;
static const ULONG TopologyBridgePin = 0, SpeakerPin = 1;

// All objects have one COM identity with a single interface inheritance chain.
template<class Derived, class Interface>
class Referenced : public Interface {
    volatile LONG refs;
public:
    Referenced() : refs(1) {}
    static void* operator new(size_t size) noexcept {
        return ExAllocatePoolWithTag(NonPagedPoolNx, size, PoolTag);
    }
    static void operator delete(void* ptr) noexcept { ExFreePoolWithTag(ptr, PoolTag); }
    STDMETHODIMP_(ULONG) AddRef() override { return InterlockedIncrement(&refs); }
    STDMETHODIMP_(ULONG) Release() override {
        ULONG left = InterlockedDecrement(&refs);
        if (left == 0) delete static_cast<Derived*>(this);
        return left;
    }
protected:
    NTSTATUS Provide(bool supported, void** result) {
        if (!result) return STATUS_INVALID_PARAMETER;
        *result = nullptr;
        if (!supported) return STATUS_NOINTERFACE;
        *result = static_cast<Interface*>(this);
        AddRef();
        return STATUS_SUCCESS;
    }
};

class Adapter final : public Referenced<Adapter, IAdapterPowerManagement> {
    KMUTEX control;
    KSPIN_LOCK positionLock;
    PVOID board;
    PMDL buffer;
    ULONG bufferBytes;
    KSSTATE desired;
    bool connected, powered;
    NTSTATUS positionStatus;
    void Gate(NTSTATUS status);
    void CloseIfIdle();
public:
    volatile LONG streamOpen;
    explicit Adapter(PVOID hardware);
    ~Adapter();
    STDMETHODIMP_(NTSTATUS) QueryInterface(REFIID id, void** result) override;
    STDMETHODIMP_(void) PowerChangeState(POWER_STATE power) override;
    STDMETHODIMP_(NTSTATUS) QueryPowerChangeState(POWER_STATE) override { return STATUS_SUCCESS; }
    STDMETHODIMP_(NTSTATUS) QueryDeviceCapabilities(PDEVICE_CAPABILITIES) override { return STATUS_SUCCESS; }
    void Disconnect();
    NTSTATUS Allocate(ULONG requested, ULONG periods, MOCHA_PERIOD_ELAPSED elapsed,
                      PVOID cookie, PMDL* mdl, PULONG bytes, MEMORY_CACHING_TYPE* cache);
    void Free(PMDL mdl);
    NTSTATUS State(KSSTATE next);
    NTSTATUS Position(PKSAUDIO_POSITION position);
};

extern PCFILTER_DESCRIPTOR WaveFilter, TopologyFilter;
bool SupportedFormat(PKSDATAFORMAT format);
NTSTATUS WaveIntersection(ULONG pin, PKSDATARANGE client, PKSDATARANGE mine,
                          ULONG capacity, PVOID output, PULONG size);
PUNKNOWN CreateWave(Adapter* adapter);
PUNKNOWN CreateTopology();
