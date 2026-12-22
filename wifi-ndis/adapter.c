#include <ntifs.h> /* ZwWaitForSingleObject: join the worker before releasing its image/context. */
#include "sta.h"
static NDIS_HANDLE driver;
DRIVER_INITIALIZE DriverEntry;
static MINIPORT_INITIALIZE StaInitialize;
static MINIPORT_HALT StaHalt;
static MINIPORT_PAUSE StaPause;
static MINIPORT_RESTART StaRestart;
static MINIPORT_OID_REQUEST StaRequest;
static MINIPORT_CANCEL_OID_REQUEST StaCancelOid;
static MINIPORT_SEND_NET_BUFFER_LISTS StaSend;
static MINIPORT_RETURN_NET_BUFFER_LISTS StaReturn;
static MINIPORT_CANCEL_SEND StaCancelSend;
static MINIPORT_UNLOAD StaUnload;
static MINIPORT_SHUTDOWN StaShutdown;
static MINIPORT_DEVICE_PNP_EVENT_NOTIFY StaPnp;
static void wake(STA *s){KeSetEvent(&s->wake,IO_NO_INCREMENT,FALSE);}
NDIS_STATUS StaStatus(mw_result r){switch(r){case MW_OK:return NDIS_STATUS_SUCCESS;case MW_NO_CREDIT:return NDIS_STATUS_RESOURCES;case MW_BUSY:return NDIS_STATUS_MEDIA_BUSY;case MW_OFFLINE:return NDIS_STATUS_ADAPTER_NOT_READY;case MW_RANGE:case MW_FORMAT:return NDIS_STATUS_INVALID_DATA;case MW_UNSUPPORTED:return NDIS_STATUS_NOT_SUPPORTED;default:return NDIS_STATUS_FAILURE;}}
#include "address.h"
NDIS_STATUS StaPower(STA *s, BOOLEAN on)
{
 if (!on) {
  s->retryStart = FALSE;
  StaStopOps(s, DOT11_ASSOC_STATUS_RADIO_OFF);
  if (s->hw || mw_phase(s->fm) == MW_PHASE_FAILED) {
   mw_stop(s->fm, s->removed != 0);
   s->linkPending = 0;
   s->scanPending = FALSE;
   s->fault = 0;
   InterlockedExchange(&s->hw, 0);
  }
  mw_win_close(&s->bus);
  return NDIS_STATUS_SUCCESS;
 }
 if (s->removed) return NDIS_STATUS_ADAPTER_REMOVED;
 if (s->hw) return NDIS_STATUS_SUCCESS;
 if (!s->bus.f2_file) {
  NTSTATUS status = mw_win_open(&s->bus, s->pdo, s->lower, &s->io);
  if (!NT_SUCCESS(status)) {
   s->radioPresent = FALSE;
   s->retryStart = status == STATUS_DEVICE_NOT_READY || status == STATUS_OBJECT_NAME_NOT_FOUND ||
       status == STATUS_OBJECT_PATH_NOT_FOUND || status == STATUS_NO_SUCH_DEVICE ||
       status == STATUS_DEVICE_NOT_CONNECTED || status == STATUS_DEVICE_DOES_NOT_EXIST || status == STATUS_DELETE_PENDING;
   s->retryAfter = KeQueryInterruptTime() + 10000000ull;
   s->radioStatus = (NDIS_STATUS)status;
   return s->retryStart ? NDIS_STATUS_ADAPTER_NOT_READY : (NDIS_STATUS)status;
  }
 }
 struct mw_callbacks callbacks;
 s->retryStart = FALSE;
 StaCallbacks(s, &callbacks);
 s->fault = 0;
 mw_result result = mw_start(s->fm, &s->io, &callbacks, &s->fw, s->mac);
 s->radioPresent = result == MW_OK;
 if (s->radioPresent) InterlockedExchange(&s->hw, 1);
 s->radioStatus = StaStatus(result);
 return s->radioStatus;
}
static void STACallComplete(STA *s,PNET_BUFFER_LIST n,NDIS_STATUS st,ULONG flags){NET_BUFFER_LIST_STATUS(n)=st;NdisMSendNetBufferListsComplete(s->handle,n,flags);}
static void worker(void *context){
 STA *s=context;LARGE_INTEGER delay;KIRQL irq;
 for(;;){PNDIS_OID_REQUEST oid;PNET_BUFFER_LIST tx;BOOLEAN stopping;
  KeAcquireSpinLock(&s->lock,&irq);oid=s->oid;s->oid=NULL;tx=s->txHead;if(tx){s->txHead=NET_BUFFER_LIST_NEXT_NBL(tx);NET_BUFFER_LIST_NEXT_NBL(tx)=NULL;if(!s->txHead)s->txTail=NULL;s->txN--;}stopping=(BOOLEAN)(s->stop!=0);KeReleaseSpinLock(&s->lock,irq);
  if(oid){NDIS_STATUS status=stopping||s->removed?NDIS_STATUS_REQUEST_ABORTED:StaOidWork(s,oid);NdisMOidRequestComplete(s->handle,oid,status);}
  if(s->ready&&!stopping&&!s->removed){
   if(s->retryStart&&!s->paused&&s->swOn&&s->power==NdisDeviceStateD0&&KeQueryInterruptTime()>=s->retryAfter){NDIS_STATUS st=StaPower(s,TRUE);if(st==NDIS_STATUS_SUCCESS){StaRadioState(s);StaLinkState(s);}}
   StaStartOps(s);StaWorkEvents(s);
  }
  if(tx){NDIS_STATUS status=stopping||s->removed?NDIS_STATUS_REQUEST_ABORTED:s->paused?NDIS_STATUS_PAUSED:StaTransmit(s,tx);STACallComplete(s,tx,status,0);}
  if(s->ready&&s->hw&&!stopping&&!s->removed){mw_result rc=mw_service(s->fm);if(rc&&!s->fault)s->fault=rc;StaWorkEvents(s);}
  KeAcquireSpinLock(&s->lock,&irq);BOOLEAN idle=(s->txHead==NULL&&s->oid==NULL);if(s->paused&&idle)KeSetEvent(&s->drained,IO_NO_INCREMENT,FALSE);KeReleaseSpinLock(&s->lock,irq);
  if(stopping&&idle)break;if(idle){delay.QuadPart=s->hw?-100000:-1000000;KeWaitForSingleObject(&s->wake,Executive,KernelMode,FALSE,s->ready&&(s->hw||(s->retryStart&&!s->paused))&&!s->removed?&delay:NULL);}
 }
 StaPower(s,FALSE);PsTerminateSystemThread(STATUS_SUCCESS);
}
static void destroy(STA *s){if(s->thread){InterlockedExchange(&s->stop,1);wake(s);ZwWaitForSingleObject(s->thread,FALSE,NULL);ZwClose(s->thread);}if(s->rxPool)NdisFreeNetBufferListPool(s->rxPool);
 if(s->fm){RtlSecureZeroMemory(s->fm,mw_fullmac_bytes());ExFreePoolWithTag(s->fm,STA_TAG);}if(s->nvram)ExFreePoolWithTag(s->nvram,STA_TAG);ExFreePoolWithTag(s,STA_TAG);}
static NDIS_STATUS StaInitialize(NDIS_HANDLE h,NDIS_HANDLE ctx,PNDIS_MINIPORT_INIT_PARAMETERS params){
 UNREFERENCED_PARAMETER(ctx);UNREFERENCED_PARAMETER(params);STA *s=ExAllocatePoolWithTag(NonPagedPoolNx,sizeof(*s),STA_TAG);if(!s)return NDIS_STATUS_RESOURCES;Z(s);s->handle=h;s->paused=1;s->swOn=TRUE;s->power=NdisDeviceStateD0;s->lookahead=1500;s->retryStart=TRUE;
 StaConfigReset(s);KeInitializeSpinLock(&s->lock);KeInitializeEvent(&s->wake,SynchronizationEvent,FALSE);KeInitializeEvent(&s->drained,NotificationEvent,FALSE);
 NDIS_MINIPORT_ADAPTER_REGISTRATION_ATTRIBUTES a={0};HDR(&a,NDIS_OBJECT_TYPE_MINIPORT_ADAPTER_REGISTRATION_ATTRIBUTES,2,NDIS_SIZEOF_MINIPORT_ADAPTER_REGISTRATION_ATTRIBUTES_REVISION_2);
 a.MiniportAdapterContext=s;a.InterfaceType=NdisInterfacePNPBus;a.AttributeFlags=NDIS_MINIPORT_ATTRIBUTES_HARDWARE_DEVICE|NDIS_MINIPORT_ATTRIBUTES_NDIS_WDM|NDIS_MINIPORT_ATTRIBUTES_SURPRISE_REMOVE_OK|NDIS_MINIPORT_ATTRIBUTES_NO_HALT_ON_SUSPEND;
 NDIS_STATUS st=NdisMSetMiniportAttributes(h,(PNDIS_MINIPORT_ADAPTER_ATTRIBUTES)&a);if(st!=NDIS_STATUS_SUCCESS)goto failed;
 st=StaReadAddress(h,s->mac);if(st!=NDIS_STATUS_SUCCESS)goto failed;
 s->fm=ExAllocatePoolWithTag(NonPagedPoolNx,mw_fullmac_bytes(),STA_TAG);s->nvram=ExAllocatePoolWithTag(NonPagedPoolNx,mw_stock_nvram_bytes(),STA_TAG);
 if(!s->fm||!s->nvram){st=NDIS_STATUS_RESOURCES;goto failed;}RtlZeroMemory(s->fm,mw_fullmac_bytes());st=StaStatus(mw_stock_image(s->mac,s->nvram,mw_stock_nvram_bytes(),&s->fw));if(st!=NDIS_STATUS_SUCCESS)goto failed;
 NET_BUFFER_LIST_POOL_PARAMETERS pool={0};HDR(&pool,NDIS_OBJECT_TYPE_DEFAULT,1,sizeof(pool));pool.ProtocolId=NDIS_PROTOCOL_ID_DEFAULT;pool.fAllocateNetBuffer=TRUE;pool.PoolTag=STA_TAG;
 s->rxPool=NdisAllocateNetBufferListPool(h,&pool);if(!s->rxPool){st=NDIS_STATUS_RESOURCES;goto failed;}
 NdisMGetDeviceProperty(h,&s->pdo,NULL,&s->lower,NULL,NULL);OBJECT_ATTRIBUTES object;InitializeObjectAttributes(&object,NULL,OBJ_KERNEL_HANDLE,NULL,NULL);
 st=PsCreateSystemThread(&s->thread,SYNCHRONIZE,&object,NULL,NULL,worker,s);if(!NT_SUCCESS(st))goto failed;
 st=StaAttributes(s);if(st!=NDIS_STATUS_SUCCESS)goto failed;InterlockedExchange(&s->ready,1);wake(s);return NDIS_STATUS_SUCCESS;
failed:destroy(s);return st;
}
static void StaHalt(NDIS_HANDLE c,NDIS_HALT_ACTION action){STA *s=c;if(action==NdisHaltDeviceSurpriseRemoved){InterlockedExchange(&s->removed,1);mw_win_cancel(&s->bus);}destroy(s);}
static NDIS_STATUS StaPause(NDIS_HANDLE c,PNDIS_MINIPORT_PAUSE_PARAMETERS p){STA *s=c;KIRQL irq;UNREFERENCED_PARAMETER(p);KeAcquireSpinLock(&s->lock,&irq);KeClearEvent(&s->drained);s->paused=1;KeReleaseSpinLock(&s->lock,irq);wake(s);KeWaitForSingleObject(&s->drained,Executive,KernelMode,FALSE,NULL);return NDIS_STATUS_SUCCESS;}
static NDIS_STATUS StaRestart(NDIS_HANDLE c,PNDIS_MINIPORT_RESTART_PARAMETERS p){STA *s=c;UNREFERENCED_PARAMETER(p);InterlockedExchange(&s->paused,0);wake(s);return NDIS_STATUS_SUCCESS;}
static NDIS_STATUS StaRequest(NDIS_HANDLE c,PNDIS_OID_REQUEST r){STA *s=c;KIRQL irq;if(r->PortNumber!=NDIS_DEFAULT_PORT_NUMBER)return NDIS_STATUS_INVALID_PORT;NDIS_STATUS st=NDIS_STATUS_PENDING;
 KeAcquireSpinLock(&s->lock,&irq);if(s->stop||s->removed)st=NDIS_STATUS_ADAPTER_REMOVED;else if(s->oid)st=NDIS_STATUS_RESOURCES;else s->oid=r;KeReleaseSpinLock(&s->lock,irq);wake(s);return st;}
static void StaCancelOid(NDIS_HANDLE c,PVOID id){STA *s=c;KIRQL irq;PNDIS_OID_REQUEST r=NULL;KeAcquireSpinLock(&s->lock,&irq);if(s->oid&&s->oid->RequestId==id){r=s->oid;s->oid=NULL;}KeReleaseSpinLock(&s->lock,irq);if(r)NdisMOidRequestComplete(s->handle,r,NDIS_STATUS_REQUEST_ABORTED);}
static void StaSend(NDIS_HANDLE c,PNET_BUFFER_LIST n,NDIS_PORT_NUMBER port,ULONG flags){STA *s=c;KIRQL irq;while(n){PNET_BUFFER_LIST next=NET_BUFFER_LIST_NEXT_NBL(n);NET_BUFFER_LIST_NEXT_NBL(n)=NULL;NDIS_STATUS st=NDIS_STATUS_SUCCESS;
 KeAcquireSpinLock(&s->lock,&irq);if(s->stop||s->removed)st=NDIS_STATUS_ADAPTER_REMOVED;else if(s->paused)st=NDIS_STATUS_PAUSED;else if(port)st=NDIS_STATUS_INVALID_PORT;else if(s->txN>=STA_MAX_TX)st=NDIS_STATUS_RESOURCES;else {if(s->txTail)NET_BUFFER_LIST_NEXT_NBL(s->txTail)=n;else s->txHead=n;s->txTail=n;s->txN++;}KeReleaseSpinLock(&s->lock,irq);
 if(st!=NDIS_STATUS_SUCCESS)STACallComplete(s,n,st,(flags&NDIS_SEND_FLAGS_DISPATCH_LEVEL)?NDIS_SEND_COMPLETE_FLAGS_DISPATCH_LEVEL:0);n=next;}wake(s);}
static void StaCancelSend(NDIS_HANDLE c,PVOID id){STA *s=c;KIRQL irq;PNET_BUFFER_LIST removed=NULL,prev=NULL,n;KeAcquireSpinLock(&s->lock,&irq);n=s->txHead;while(n){PNET_BUFFER_LIST next=NET_BUFFER_LIST_NEXT_NBL(n);if(NDIS_GET_NET_BUFFER_LIST_CANCEL_ID(n)==id){if(prev)NET_BUFFER_LIST_NEXT_NBL(prev)=next;else s->txHead=next;if(s->txTail==n)s->txTail=prev;NET_BUFFER_LIST_NEXT_NBL(n)=removed;removed=n;s->txN--;NET_BUFFER_LIST_STATUS(n)=NDIS_STATUS_SEND_ABORTED;}else prev=n;n=next;}KeReleaseSpinLock(&s->lock,irq);if(removed)NdisMSendNetBufferListsComplete(s->handle,removed,KeGetCurrentIrql()==DISPATCH_LEVEL?NDIS_SEND_COMPLETE_FLAGS_DISPATCH_LEVEL:0);}
/* Every receive is a synchronous NDIS_RECEIVE_FLAGS_RESOURCES indication. */
static void StaReturn(NDIS_HANDLE c,PNET_BUFFER_LIST n,ULONG f){UNREFERENCED_PARAMETER(c);UNREFERENCED_PARAMETER(n);UNREFERENCED_PARAMETER(f);}
static void StaPnp(NDIS_HANDLE c,PNET_DEVICE_PNP_EVENT p){STA *s=c;if(p->DevicePnPEvent==NdisDevicePnPEventSurpriseRemoved){InterlockedExchange(&s->removed,1);mw_win_cancel(&s->bus);wake(s);}}
static void StaShutdown(NDIS_HANDLE c,NDIS_SHUTDOWN_ACTION action){STA *s=c;(void)action;InterlockedExchange(&s->removed,1);InterlockedExchange(&s->bus.cancelled,1);}
static void StaUnload(PDRIVER_OBJECT o){UNREFERENCED_PARAMETER(o);NdisMDeregisterMiniportDriver(driver);}
NTSTATUS DriverEntry(PDRIVER_OBJECT o,PUNICODE_STRING path){NDIS_MINIPORT_DRIVER_CHARACTERISTICS d={0};HDR(&d,NDIS_OBJECT_TYPE_MINIPORT_DRIVER_CHARACTERISTICS,2,NDIS_SIZEOF_MINIPORT_DRIVER_CHARACTERISTICS_REVISION_2);
 d.MajorNdisVersion=6;d.MinorNdisVersion=30;d.MajorDriverVersion=1;d.Flags=NDIS_WDM_DRIVER;d.InitializeHandlerEx=StaInitialize;d.HaltHandlerEx=StaHalt;d.PauseHandler=StaPause;d.RestartHandler=StaRestart;d.OidRequestHandler=StaRequest;d.CancelOidRequestHandler=StaCancelOid;d.SendNetBufferListsHandler=StaSend;d.CancelSendHandler=StaCancelSend;d.ReturnNetBufferListsHandler=StaReturn;d.DevicePnPEventNotifyHandler=StaPnp;d.ShutdownHandlerEx=StaShutdown;d.UnloadHandler=StaUnload;
 return NdisMRegisterMiniportDriver(o,path,NULL,&d,&driver);}
