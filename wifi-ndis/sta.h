#ifndef MOCHA_STA_H
#define MOCHA_STA_H
#include <ndis.h>
#include "sdbus_io.h"
#include "frames.h"
#define STA_TAG 'StwM'
#define STA_RESTARTS 3 /* automatic firmware reloads after a backend failure, re-armed by an association */
#define STA_MAX_BSS 64u
#define STA_MAX_IE 2304u
#define STA_MAX_TX 64u
#define STA_MAX_MCAST 32u
#define STA_MAX_EXCLUDE 4u
#define STA_MAX_EXEMPT 4u
#define STA_PHY_COUNT 2u
#define STA_FILTERS (NDIS_PACKET_TYPE_DIRECTED|NDIS_PACKET_TYPE_BROADCAST|NDIS_PACKET_TYPE_MULTICAST|NDIS_PACKET_TYPE_ALL_MULTICAST)
#define STA_DOT_FILTERS (DOT11_PACKET_TYPE_DIRECTED_DATA|DOT11_PACKET_TYPE_BROADCAST_DATA|DOT11_PACKET_TYPE_MULTICAST_DATA|DOT11_PACKET_TYPE_ALL_MULTICAST_DATA)
#define HDR(p,t,r,z) do{(p)->Header.Type=(t);(p)->Header.Revision=(r);(p)->Header.Size=(USHORT)(z);}while(0)
#define DOT_HDR(p) HDR((p),NDIS_OBJECT_TYPE_DEFAULT,1,sizeof(*(p)))
#define NUM(a) ((ULONG)RTL_NUMBER_OF(a))
#define EQ(a,b,n) (RtlCompareMemory((a),(b),(n))==(n))
#define CP(d,s,n) RtlCopyMemory((d),(s),(n))
#define Z(p) RtlZeroMemory((p),sizeof(*(p)))
typedef struct { struct mw_ssid ssid; UCHAR mac[6]; ULONG channel,cap,interval,ieLen; LONG rssi; ULONGLONG tsf,host; BOOLEAN tsfValid; UCHAR ie[STA_MAX_IE]; } STA_BSS;
typedef struct { ULONG autoconfig,phy,desiredPhy,keyIndex,unreachable,bssType,auth,uc,mc; BOOLEAN hidden,excludeUnenc,stream; struct mw_ssid ssid; UCHAR target[6],assocTarget[6],excluded[STA_MAX_EXCLUDE][6]; ULONG excludedN,exemptN,ieLen; DOT11_PRIVACY_EXEMPTION exempt[STA_MAX_EXEMPT]; UCHAR ie[STA_MAX_IE]; } STA_CONFIG;
typedef struct {NDIS_HANDLE handle,rxPool; KSPIN_LOCK lock; KEVENT wake,drained; HANDLE thread; volatile LONG stop,removed,paused,ready,hw; BOOLEAN retryStart,radioPresent; UCHAR restarts; ULONGLONG retryAfter; NDIS_STATUS radioStatus;
 PNDIS_OID_REQUEST oid; PNET_BUFFER_LIST txHead,txTail; ULONG txN; PDEVICE_OBJECT pdo,lower; MW_WIN_BUS bus; struct mw_transport io; struct mw_fullmac *fm; struct mw_firmware fw; UCHAR *nvram; UCHAR mac[6];
 STA_CONFIG cfg; STA_BSS bss[2][STA_MAX_BSS],peer; ULONG cacheIndex,bssN,visibleN,observedN,filter,lookahead,mcastN; UCHAR mcast[STA_MAX_MCAST][6]; ULONG seq,scanCmd,joinCmd; BOOLEAN scanning,joining,linked,authorized,disconnecting,pairKey,swOn; PVOID scanId; struct mw_ssid scanSsid; unsigned scanBands; BOOLEAN scanPassive; UCHAR scanBssid[6]; ULONG64 scanTime,joinTime,linkTime; NDIS_DEVICE_POWER_STATE power;
 int linkPending; UCHAR eventPeer[6]; ULONG eventStatus,eventReason; BOOLEAN scanPending; mw_result scanResult,fault;
 UCHAR reqIE[STA_MAX_IE],respIE[STA_MAX_IE],joinIE[STA_MAX_IE]; unsigned reqLen,respLen,joinLen,reassoc; UCHAR eth[STA_ETH_MAX],wlan[STA_WIFI_MAX]; UCHAR early[2][STA_ETH_MAX]; unsigned earlyN,earlyLen[2];
 ULONGLONG txOk,rxOk,txFail,rxDrop,txBytes,rxBytes;
} STA;
extern const NDIS_OID StaOids[]; extern const ULONG StaOidBytes;
extern DOT11_AUTH_CIPHER_PAIR StaPairs[2];
extern const UCHAR StaRates[12],StaBroadcast[6],StaZero[6];
void StaConfigReset(STA *s); void StaPhy(DOT11_PHY_ATTRIBUTES *p,ULONG i); void StaCaps(DOT11_EXTSTA_CAPABILITY *p);
NDIS_STATUS StaAttributes(STA *s); NDIS_STATUS StaOidWork(STA *s,PNDIS_OID_REQUEST r);
NDIS_STATUS StaStatus(mw_result r); void StaInd(STA *s,NDIS_STATUS code,void *data,ULONG len,PVOID id);
void StaWorkEvents(STA *s); void StaStartOps(STA *s); void StaStopOps(STA *s,ULONG reason); void StaCallbacks(STA *s,struct mw_callbacks *cb);
void StaReceive(void *,const mw_u8 *,unsigned); NDIS_STATUS StaTransmit(STA *,PNET_BUFFER_LIST);
NDIS_STATUS StaPower(STA *,BOOLEAN); void StaLinkState(STA *); void StaLinkEnd(STA *,ULONG); void StaRadioState(STA *);
#endif
