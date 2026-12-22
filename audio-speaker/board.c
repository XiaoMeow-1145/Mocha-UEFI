#include <ntifs.h> /* IoGetDeviceAttachmentBaseRef returns a referenced PDO. */
#include "mocha_speaker.h"
#include "ring.h"

#define BOARD_TAG 'AuCM'
#define DMA_ENABLE 0x80000000u
#define DMA_EOC 0x40000000u
#define DMA_CSR (DMA_EOC | (1u << 28) | (1u << 21) | (1u << 16))
#define TX_FIFO_BUS 0x7030000cu
#define CIF_STEREO_S16 0x00113300u

/* Identify an aperture using the untranslated bus address, and map its paired
 * translated address. Resource list order is not part of the firmware ABI. */
static const struct { ULONG base, bytes; } resources[RegionCount] = {
    {0x60006000,0x500}, {0x7000e5a8,4}, {0x70003338,0x18}, {0x700031a0,8},
    {0x6000d384,4}, {0x6000d588,4}, {0x6000d088,4}, {0x7000c000,0x90},
    {0x60020000,0x30}, {0x60021000,0x28}, {0x70300000,0x20},
    {0x70300810,4}, {0x70301000,0x68}
};
static NTSTATUS MapResources(MOCHA_BOARD *b, PCM_RESOURCE_LIST raw, PCM_RESOURCE_LIST translated)
{
    ULONG i, slot;
    PCM_PARTIAL_RESOURCE_LIST a, t;
    BOOLEAN foundIrq=FALSE;
    if (!raw || !translated || raw->Count!=1 || translated->Count!=1) return STATUS_DEVICE_CONFIGURATION_ERROR;
    a=&raw->List[0].PartialResourceList;
    t=&translated->List[0].PartialResourceList;
    if (a->Count!=t->Count) return STATUS_DEVICE_CONFIGURATION_ERROR;
    for (i=0; i<a->Count; ++i) {
        PCM_PARTIAL_RESOURCE_DESCRIPTOR r=&a->PartialDescriptors[i], v=&t->PartialDescriptors[i];
        if (r->Type==CmResourceTypeInterrupt) {
            if (foundIrq || r->u.Interrupt.Vector!=136 || v->Type!=CmResourceTypeInterrupt ||
                (v->Flags & (CM_RESOURCE_INTERRUPT_LATCHED|CM_RESOURCE_INTERRUPT_MESSAGE))) return STATUS_DEVICE_CONFIGURATION_ERROR;
            foundIrq=TRUE;
        }
        if (r->Type!=CmResourceTypeMemory) continue;
        for (slot=0; slot<RegionCount; ++slot) if (r->u.Memory.Start.QuadPart==resources[slot].base) break;
        if (slot==RegionCount) continue;
        if (b->regs[slot] || r->u.Memory.Length<resources[slot].bytes || v->Type!=CmResourceTypeMemory ||
            v->u.Memory.Length<resources[slot].bytes) return STATUS_DEVICE_CONFIGURATION_ERROR;
        if (slot==Car) b->carBytes=(r->u.Memory.Length>=0x560 && v->u.Memory.Length>=0x560) ? 0x560 : resources[Car].bytes;
        b->regs[slot]=(PUCHAR)MmMapIoSpace(v->u.Memory.Start,slot==Car ? b->carBytes : resources[slot].bytes,MmNonCached);
        if (!b->regs[slot]) return STATUS_INSUFFICIENT_RESOURCES;
    }
    for (slot=0; slot<RegionCount; ++slot) if (!b->regs[slot]) return STATUS_DEVICE_CONFIGURATION_ERROR;
    return foundIrq ? STATUS_SUCCESS : STATUS_DEVICE_CONFIGURATION_ERROR;
}

/* The channel reloads the next bank on its final burst. Call with CH0 paused
 * and after clearing its EOC. The APBDMA peripheral address is in bus space. */
static VOID ProgramNext(MOCHA_BOARD *b)
{
    ULONG next=MochaNextPeriod(b->current,b->period,b->bytes);
    Put(b,DmaChannel,0x18,TX_FIFO_BUS);
    Put(b,DmaChannel,0x10,b->logical.LowPart+next);
    Put(b,DmaChannel,0x20,b->period-4);
    Put(b,DmaChannel,0,DMA_CSR|DMA_ENABLE);
}
static VOID Advance(MOCHA_BOARD *b)
{
    Put(b,DmaChannel,4,DMA_EOC);
    b->current=MochaNextPeriod(b->current,b->period,b->bytes);
    if (!b->current) b->wrapped=TRUE;
    ++b->completed;
    ProgramNext(b);
    if (++b->subperiod==b->notifyStride) {
        b->subperiod=0;
        if (b->callback && b->running) {
            ++b->pending;
            KeInsertQueueDpc(&b->periodDpc,NULL,NULL);
        }
    }
}
static BOOLEAN DmaInterrupt(PKINTERRUPT interrupt, PVOID context)
{
    MOCHA_BOARD *b=(MOCHA_BOARD *)context;
    UNREFERENCED_PARAMETER(interrupt);
    if (!b->started || !(Reg(b,DmaChannel,4)&DMA_EOC)) return FALSE;
    Put(b,DmaChannel,0x0c,DMA_ENABLE);
    Advance(b);
    if (b->running) Put(b,DmaChannel,0x0c,0);
    return TRUE;
}
static VOID PeriodDpc(PKDPC dpc, PVOID context, PVOID arg1, PVOID arg2)
{
    MOCHA_BOARD *b=(MOCHA_BOARD *)context;
    ULONG n;
    MOCHA_PERIOD_ELAPSED callback;
    PVOID cookie;
    KIRQL irql;
    UNREFERENCED_PARAMETER(dpc); UNREFERENCED_PARAMETER(arg1); UNREFERENCED_PARAMETER(arg2);
    irql=KeAcquireInterruptSpinLock(b->irq);
    n=b->running ? b->pending : 0;
    b->pending=0;
    callback=b->callback; cookie=b->cookie;
    KeReleaseInterruptSpinLock(b->irq,irql);
    while (n-- && callback) callback(cookie);
}
static VOID Drain(MOCHA_BOARD *b)
{
    KeRemoveQueueDpc(&b->periodDpc);
    KeFlushQueuedDpcs();
}
/* Called with interrupt spin lock held. EOC can arrive while the IRQ itself is
 * masked. Bracket the counter read so it belongs to the same hardware bank. */
static VOID Sample(MOCHA_BOARD *b, PULONG play, PULONG write)
{
    ULONG status=Reg(b,DmaChannel,4), count=Reg(b,DmaChannel,0x24);
    ULONG base=b->current, freeWords=Reg(b,Apbif,8)>>24;
    BOOLEAN wrapped=b->wrapped;
    unsigned p,w;
    if (!(status&DMA_EOC) && (Reg(b,DmaChannel,4)&DMA_EOC)) {
        status|=DMA_EOC;
        count=Reg(b,DmaChannel,0x24);
        freeWords=Reg(b,Apbif,8)>>24;
    }
    if (status&DMA_EOC) {
        base=MochaNextPeriod(base,b->period,b->bytes);
        if (!base) wrapped=TRUE;
    }
    MochaRingPosition(base,count,b->period,b->bytes,wrapped,
                      b->emptyFifo>freeWords ? b->emptyFifo-freeWords : 0,&p,&w);
    *play=p; *write=w;
}
NTSTATUS MochaBoardPosition(PVOID context, PULONG play, PULONG write)
{
    MOCHA_BOARD *b=(MOCHA_BOARD *)context;
    KIRQL irql;
    NTSTATUS status;
    if (!b || !play || !write) return STATUS_INVALID_PARAMETER;
    irql=KeAcquireInterruptSpinLock(b->irq);
    status=b->fault ? STATUS_IO_DEVICE_ERROR : (b->mdl ? STATUS_SUCCESS : STATUS_INVALID_DEVICE_STATE);
    if (b->running) Sample(b,play,write);
    else { *play=b->savedPlay; *write=b->savedWrite; }
    KeReleaseInterruptSpinLock(b->irq,irql);
    return status;
}
static NTSTATUS StartEngine(MOCHA_BOARD *b)
{
    ULONG i;
    KIRQL irql;
    /* The codec is now driving DAP1 SCLK. AUDIO0_SYNC <- I2S0, AUDIO0_2X at 1x. */
    Bits(b,Car,0x4a0,0x1f,1);
    Bits(b,Car,0x49c,1u<<24,1u<<24);
    Bits(b,Car,0x1d8,0xe00000ff,2u<<29);
    Put(b,I2sRoute,0,1);                        /* APBIF0 TX -> I2S0 RX */
    Put(b,I2s,0,3);                              /* I2S, slave, left-low, linear 16 */
    Put(b,I2s,8,0x10001);                        /* one-bit I2S data delay */
    Put(b,I2s,0x0c,0);
    Put(b,I2s,0x14,CIF_STEREO_S16|4);
    Put(b,Apbif,4,DMA_ENABLE);                  /* TX FIFO reset, self-clearing */
    for (i=0; i<1000 && (Reg(b,Apbif,4)&DMA_ENABLE); ++i) KeStallExecutionProcessor(2);
    if (i==1000) return STATUS_IO_TIMEOUT;
    Bits(b,Apbif,0,0x00ff0070,0x00070070);
    Put(b,Apbif,0x14,CIF_STEREO_S16);
    b->emptyFifo=Reg(b,Apbif,8)>>24;
    if (!b->emptyFifo) return STATUS_DEVICE_PROTOCOL_ERROR;
    irql=KeAcquireInterruptSpinLock(b->irq);
    b->current=b->pending=b->subperiod=b->completed=0;
    b->wrapped=FALSE;
    b->maskWasSet=(Reg(b,DmaGlobal,0x1c)&1)!=0;
    Bits(b,DmaGlobal,0,DMA_ENABLE,DMA_ENABLE);  /* shared global gate, never turn off other channels */
    Put(b,DmaGlobal,0x20,1);                    /* mask SET enables CH0's interrupt */
    Put(b,DmaChannel,0x0c,0);
    Put(b,DmaChannel,4,DMA_EOC);
    Put(b,DmaChannel,0x20,b->period-4);
    Put(b,DmaChannel,0,0);
    Put(b,DmaChannel,0,DMA_CSR);
    Put(b,DmaChannel,0x1c,0x20010000);          /* 32-bit APB, one-word wrap */
    Put(b,DmaChannel,0x18,TX_FIFO_BUS);
    Put(b,DmaChannel,0x14,0xa5000000);          /* 32-bit AHB, burst of four, interrupt */
    Put(b,DmaChannel,0x10,b->logical.LowPart);
    Put(b,DmaChannel,0,DMA_CSR|DMA_ENABLE);
    Put(b,DmaChannel,0x0c,DMA_ENABLE);          /* preload before enabling the request */
    ProgramNext(b);
    b->started=b->running=TRUE;
    Put(b,DmaChannel,0x0c,0);
    Bits(b,Apbif,0,DMA_ENABLE,DMA_ENABLE);
    Bits(b,I2s,0,DMA_ENABLE,DMA_ENABLE);
    KeReleaseInterruptSpinLock(b->irq,irql);
    return STATUS_SUCCESS;
}
/* Monotonic modulo 2^32, including an EOC not yet serviced by the ISR.
 * This samples bytes consumed by APBDMA, not bytes in the user's ring. */
static ULONG Transferred(MOCHA_BOARD *b, PULONGLONG time)
{
    ULONG eoc, count, periods;
    ULONGLONG qpc;
    KIRQL irql=KeAcquireInterruptSpinLock(b->irq);
    eoc=Reg(b,DmaChannel,4)&DMA_EOC;
    count=Reg(b,DmaChannel,0x24)&0xfffc;
    if (!eoc && (Reg(b,DmaChannel,4)&DMA_EOC)) {
        eoc=DMA_EOC; count=Reg(b,DmaChannel,0x24)&0xfffc;
    }
    periods=b->completed+(eoc!=0);
    *time=KeQueryInterruptTimePrecise(&qpc); /* 100 ns, not a position source */
    KeReleaseInterruptSpinLock(b->irq,irql);
    if (count>=b->period) count=b->period-4;
    return periods*b->period + (b->period-count-4);
}
/* Subtract in ULONG before widening: the hardware byte total wraps at 4 GiB. */
static NTSTATUS RecordProgress(MOCHA_BOARD *b, ULONG a, ULONGLONG t0, ULONG z, ULONGLONG t1)
{
    ULONG bytes=z-a;
    ULONGLONG actual,expected,tolerance;
    if (!bytes || t1<=t0 || t1-t0<400000 || t1-t0>20000000) return STATUS_IO_TIMEOUT;
    expected=(t1-t0)*192000; /* 48,000 frames/s x 4 bytes */
    actual=(ULONGLONG)bytes*10000000;
    tolerance=expected/25 + (ULONGLONG)64*10000000; /* 4% plus 4 DMA bursts */
    if (actual+tolerance<expected || actual>expected+tolerance) return STATUS_DEVICE_PROTOCOL_ERROR;
    b->progressBytes=z;
    b->progressTime=t1;
    return STATUS_SUCCESS;
}
static NTSTATUS VerifyProgress(MOCHA_BOARD *b)
{
    ULONG a,z;
    ULONGLONG t0,t1;
    DelayMs(5); /* exclude FIFO priming at the start of RUN */
    a=Transferred(b,&t0);
    DelayMs(50);
    z=Transferred(b,&t1);
    return RecordProgress(b,a,t0,z,t1);
}
static NTSTATUS MonitorProgress(MOCHA_BOARD *b)
{
    ULONGLONG now;
    ULONG bytes=Transferred(b,&now);
    /* A timeout can race a new RUN or be serviced very late. In either case
     * measure a fresh interval; don't diagnose drift from an invalid window. */
    if (now<=b->progressTime || now-b->progressTime<400000 || now-b->progressTime>20000000)
        return VerifyProgress(b);
    return RecordProgress(b,b->progressBytes,b->progressTime,bytes,now);
}
static VOID PauseEngine(MOCHA_BOARD *b)
{
    KIRQL irql=KeAcquireInterruptSpinLock(b->irq);
    if (b->running) {
        Put(b,DmaChannel,0x0c,DMA_ENABLE);
        KeStallExecutionProcessor(20);           /* BSP in-flight burst bound */
        Bits(b,I2s,0,DMA_ENABLE,0);
        b->running=FALSE;
        if (Reg(b,DmaChannel,4)&DMA_EOC) Advance(b);
        Sample(b,&b->savedPlay,&b->savedWrite);
    }
    b->pending=0;
    KeReleaseInterruptSpinLock(b->irq,irql);
    Drain(b);
}
static VOID ResumeEngine(MOCHA_BOARD *b)
{
    KIRQL irql=KeAcquireInterruptSpinLock(b->irq);
    b->running=TRUE;
    Bits(b,I2s,0,DMA_ENABLE,DMA_ENABLE);
    Put(b,DmaChannel,0x0c,0);
    KeReleaseInterruptSpinLock(b->irq,irql);
}
static VOID StopEngine(MOCHA_BOARD *b)
{
    KIRQL irql;
    if (!b->started) return;
    PauseEngine(b);
    irql=KeAcquireInterruptSpinLock(b->irq);
    Put(b,DmaChannel,0,(DMA_CSR|DMA_ENABLE) & ~DMA_EOC);
    Put(b,DmaChannel,0,DMA_CSR & ~DMA_EOC);
    Put(b,DmaChannel,4,DMA_EOC);
    Put(b,DmaChannel,0x0c,0);
    Bits(b,Apbif,0,DMA_ENABLE,0);
    Put(b,Apbif,4,DMA_ENABLE);
    if (!b->maskWasSet) Put(b,DmaGlobal,0x24,1);
    b->started=FALSE;
    KeReleaseInterruptSpinLock(b->irq,irql);
}
/* State transitions hold controls at PASSIVE_LEVEL. Even on a persistent I2C
 * failure stop DMA before the user mapping can be freed. Never take the RT
 * clock away from an amp whose PWDN and switching state are uncertain. */
static NTSTATUS Quiesce(MOCHA_BOARD *b, BOOLEAN busHeld)
{
    NTSTATUS status=STATUS_SUCCESS, s;
    BOOLEAN needBus=b->touchedAmps || b->codecOn, acquired=FALSE;
    KIRQL irql;
    if (needBus && !busHeld) {
        status=MochaBusEnter(b);
        if (NT_SUCCESS(status)) acquired=busHeld=TRUE;
    }
    if (b->touchedAmps && busHeld) status=MochaAmpsOff(b);
    StopEngine(b);
    if (b->socOn && !b->touchedAmps) {
        if (b->codecOn && busHeld) {
            /* Avoid APB access to a peripheral left on a stopped sync clock. */
            Bits(b,Car,0x1d8,0xe00000ff,6u<<29);
            KeStallExecutionProcessor(2);
            s=MochaCodecOff(b);
            if (!NT_SUCCESS(s)) status=s;
        }
        if (!b->codecOn) MochaSocOff(b);
    }
    if (acquired) MochaBusLeave(b);
    irql=KeAcquireInterruptSpinLock(b->irq);
    b->savedPlay=b->savedWrite=0;
    KeReleaseInterruptSpinLock(b->irq,irql);
    b->state=0;
    return status;
}
static VOID Latch(MOCHA_BOARD *b, BOOLEAN fault)
{
    KIRQL irql=KeAcquireInterruptSpinLock(b->irq);
    b->fault=fault;
    KeReleaseInterruptSpinLock(b->irq,irql);
}
static VOID Monitor(PVOID context)
{
    MOCHA_BOARD *b=(MOCHA_BOARD *)context;
    BOOLEAN expired=FALSE, armed, held;
    LARGE_INTEGER interval;
    NTSTATUS status;
    interval.QuadPart=-5000000; /* 500 ms; chip protection remains enabled continuously */
    for (;;) {
        KeWaitForSingleObject(&b->controls,Executive,KernelMode,FALSE,NULL);
        if (b->closing) { KeReleaseMutex(&b->controls,FALSE); break; }
        if (expired && b->state==3 && !b->fault) {
            status=MonitorProgress(b);
            held=FALSE;
            if (NT_SUCCESS(status)) {
                status=MochaBusEnter(b);
                held=NT_SUCCESS(status);
                if (held) status=MochaAmpsCheck(b);
            }
            if (!NT_SUCCESS(status)) { (void)Quiesce(b,held); Latch(b,TRUE); }
            if (held) MochaBusLeave(b);
        }
        armed=(b->state==3 && !b->fault);
        KeReleaseMutex(&b->controls,FALSE);
        expired=(KeWaitForSingleObject(&b->monitorWake,Executive,KernelMode,FALSE,armed ? &interval : NULL)==STATUS_TIMEOUT);
    }
    PsTerminateSystemThread(STATUS_SUCCESS);
}
NTSTATUS MochaBoardState(PVOID context, ULONG next)
{
    MOCHA_BOARD *b=(MOCHA_BOARD *)context;
    NTSTATUS status=STATUS_SUCCESS;
    BOOLEAN busHeld=FALSE;
    ULONG previous;
    if (!b || next>MOCHA_BOARD_SUSPEND) return STATUS_INVALID_PARAMETER;
    KeWaitForSingleObject(&b->controls,Executive,KernelMode,FALSE,NULL);
    previous=b->state;
    if (next==0 || next==MOCHA_BOARD_SUSPEND) {
        status=Quiesce(b,FALSE);
        /* A D3/D0 cycle alone must not clear a protection latch. */
        if (next==MOCHA_BOARD_SUSPEND && b->fault && NT_SUCCESS(status)) status=STATUS_IO_DEVICE_ERROR;
        Latch(b,!NT_SUCCESS(status)); goto done;
    }
    if (b->fault) { status=STATUS_IO_DEVICE_ERROR; goto done; }
    if (next==b->state) goto done;
    if (next!=3 && !b->running) { b->state=next; goto done; }
    if (next==3 && !b->mdl) { status=STATUS_INVALID_DEVICE_STATE; goto done; }
    status=MochaBusEnter(b);
    if (!NT_SUCCESS(status)) goto failed;
    busHeld=TRUE;
    if (next==3) {
        if (!b->started) {
            status=MochaSocAvailable(b);
            if (NT_SUCCESS(status)) status=MochaParkPair(b);
            if (NT_SUCCESS(status)) status=MochaSocOn(b);
            if (NT_SUCCESS(status)) status=MochaCodecOn(b);
            if (NT_SUCCESS(status)) status=StartEngine(b);
        } else ResumeEngine(b);
        if (NT_SUCCESS(status)) status=VerifyProgress(b);
        if (NT_SUCCESS(status)) status=MochaAmpsMute(b,FALSE);
    } else {
        status=MochaAmpsMute(b,TRUE);
        if (NT_SUCCESS(status)) PauseEngine(b);
    }
    if (NT_SUCCESS(status)) { b->state=next; goto done; }
failed:
    (void)Quiesce(b,busHeld);
    Latch(b,TRUE);
done:
    if (busHeld) MochaBusLeave(b);
    if (b->state!=previous) KeSetEvent(&b->monitorWake,IO_NO_INCREMENT,FALSE);
    KeReleaseMutex(&b->controls,FALSE);
    return status;
}

NTSTATUS MochaBoardAlloc(PVOID context, ULONG requested, ULONG periods, MOCHA_PERIOD_ELAPSED callback,
                         PVOID cookie, PMDL *mdl, PULONG bytes, MEMORY_CACHING_TYPE *cache)
{
    MOCHA_BOARD *b=(MOCHA_BOARD *)context;
    unsigned size, period, stride;
    ULONG allocation;
    NTSTATUS status=STATUS_INSUFFICIENT_RESOURCES;
    if (!b || !mdl || !bytes || !cache) return STATUS_INVALID_PARAMETER;
    *mdl=NULL; *bytes=0;
    if ((periods && !callback) || !MochaRingSize(requested,periods,&size,&period,&stride)) return STATUS_INVALID_BUFFER_SIZE;
    KeWaitForSingleObject(&b->controls,Executive,KernelMode,FALSE,NULL);
    if (b->mdl) { status=STATUS_DEVICE_BUSY; goto done; }
    allocation=ROUND_TO_PAGES(size);
    b->buffer=b->adapter->DmaOperations->AllocateCommonBuffer(b->adapter,allocation,&b->logical,FALSE);
    if (!b->buffer) goto done;
    /* Common buffers use HAL device addresses. The full allocation must fit
     * CH0's 32-bit AHB pointer and exclusively own every user-mapped page. */
    if (!BYTE_OFFSET(b->buffer) && !(b->logical.LowPart&15) && !b->logical.HighPart &&
        b->logical.LowPart<=MAXULONG-(allocation-1)) {
        RtlZeroMemory(b->buffer,allocation);
        b->mdl=IoAllocateMdl(b->buffer,size,FALSE,FALSE,NULL);
    }
    if (!b->mdl) {
        b->adapter->DmaOperations->FreeCommonBuffer(b->adapter,allocation,b->logical,b->buffer,FALSE);
        b->buffer=NULL; goto done;
    }
    MmBuildMdlForNonPagedPool(b->mdl);
    b->bytes=size; b->period=period; b->notifyStride=stride; b->allocation=allocation;
    b->callback=periods ? callback : NULL; b->cookie=cookie;
    *mdl=b->mdl; *bytes=size; *cache=MmNonCached;
    status=STATUS_SUCCESS;
done:
    KeReleaseMutex(&b->controls,FALSE);
    return status;
}
VOID MochaBoardFree(PVOID context, PMDL mdl)
{
    MOCHA_BOARD *b=(MOCHA_BOARD *)context;
    KIRQL irql;
    if (!b || !mdl) return;
    KeWaitForSingleObject(&b->controls,Executive,KernelMode,FALSE,NULL);
    if (mdl==b->mdl) {
        Latch(b,!NT_SUCCESS(Quiesce(b,FALSE)));
        irql=KeAcquireInterruptSpinLock(b->irq);
        b->mdl=NULL; b->callback=NULL; b->cookie=NULL; b->bytes=0;
        KeReleaseInterruptSpinLock(b->irq,irql);
        IoFreeMdl(mdl);
        b->adapter->DmaOperations->FreeCommonBuffer(b->adapter,b->allocation,b->logical,b->buffer,FALSE);
        b->buffer=NULL;
    }
    KeReleaseMutex(&b->controls,FALSE);
}
NTSTATUS MochaBoardOpen(PDEVICE_OBJECT fdo, PCM_RESOURCE_LIST raw, PCM_RESOURCE_LIST translated, PVOID *out)
{
    UNICODE_STRING lockName;
    DEVICE_DESCRIPTION desc={0};
    IO_CONNECT_INTERRUPT_PARAMETERS connection={0};
    OBJECT_ATTRIBUTES attrs;
    PDEVICE_OBJECT pdo;
    MOCHA_BOARD *b;
    ULONG registers;
    NTSTATUS status;
    if (!fdo || !out) return STATUS_INVALID_PARAMETER;
    *out=NULL;
    b=(MOCHA_BOARD *)ExAllocatePoolWithTag(NonPagedPoolNx,sizeof(*b),BOARD_TAG);
    if (!b) return STATUS_INSUFFICIENT_RESOURCES;
    RtlZeroMemory(b,sizeof(*b));
    KeInitializeMutex(&b->controls,0);
    KeInitializeEvent(&b->monitorWake,SynchronizationEvent,FALSE);
    KeInitializeDpc(&b->periodDpc,PeriodDpc,b);
    status=MapResources(b,raw,translated);
    if (!NT_SUCCESS(status)) goto fail;
    RtlInitUnicodeString(&lockName,L"\\BaseNamedObjects\\MochaI2C1BusV1");
    b->busLock=IoCreateSynchronizationEvent(&lockName,&b->busHandle);
    if (!b->busLock) { status=STATUS_INSUFFICIENT_RESOURCES; goto fail; }
    pdo=IoGetDeviceAttachmentBaseRef(fdo);
    if (!pdo) { status=STATUS_NO_SUCH_DEVICE; goto fail; }
    desc.Version=DEVICE_DESCRIPTION_VERSION2; desc.Master=TRUE; desc.Dma32BitAddresses=TRUE;
    desc.InterfaceType=Internal; desc.MaximumLength=MOCHA_RING_MAX;
    b->adapter=IoGetDmaAdapter(pdo,&desc,&registers);
    if (!b->adapter) status=STATUS_DEVICE_CONFIGURATION_ERROR;
    else {
        connection.Version=CONNECT_LINE_BASED;
        connection.LineBased.PhysicalDeviceObject=pdo;
        connection.LineBased.InterruptObject=&b->irq;
        connection.LineBased.ServiceRoutine=DmaInterrupt;
        connection.LineBased.ServiceContext=b;
        status=IoConnectInterruptEx(&connection);
    }
    ObDereferenceObject(pdo);
    if (!NT_SUCCESS(status)) goto fail;
    InitializeObjectAttributes(&attrs,NULL,OBJ_KERNEL_HANDLE,NULL,NULL);
    status=PsCreateSystemThread(&b->monitorThread,SYNCHRONIZE,&attrs,NULL,NULL,Monitor,b);
    if (!NT_SUCCESS(status)) goto fail;
    *out=b; return STATUS_SUCCESS;
fail:
    MochaBoardClose(b);
    return status;
}
VOID MochaBoardClose(PVOID context)
{
    MOCHA_BOARD *b=(MOCHA_BOARD *)context;
    IO_DISCONNECT_INTERRUPT_PARAMETERS disconnect={0};
    ULONG i;
    if (!b) return;
    if (b->monitorThread) {
        KeWaitForSingleObject(&b->controls,Executive,KernelMode,FALSE,NULL);
        b->closing=TRUE;
        KeReleaseMutex(&b->controls,FALSE);
        KeSetEvent(&b->monitorWake,IO_NO_INCREMENT,FALSE);
        ZwWaitForSingleObject(b->monitorThread,FALSE,NULL);
        ZwClose(b->monitorThread);
    }
    if (b->mdl) MochaBoardFree(b,b->mdl);
    if (b->irq) {
        (void)Quiesce(b,FALSE);
        Drain(b);
        disconnect.Version=CONNECT_LINE_BASED;
        disconnect.ConnectionContext.InterruptObject=b->irq;
        IoDisconnectInterruptEx(&disconnect);
    }
    if (b->adapter) b->adapter->DmaOperations->PutDmaAdapter(b->adapter);
    if (b->busHandle) ZwClose(b->busHandle);
    for (i=0;i<RegionCount;++i) if (b->regs[i]) MmUnmapIoSpace(b->regs[i],i==Car ? b->carBytes : resources[i].bytes);
    ExFreePoolWithTag(b,BOARD_TAG);
}
