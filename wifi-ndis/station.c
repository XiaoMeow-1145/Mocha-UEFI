#include "sta.h"
void StaInd(STA *s,NDIS_STATUS code,void *data,ULONG len,PVOID id){if(!s->ready||s->stop||s->removed)return;NDIS_STATUS_INDICATION i={0};HDR(&i,NDIS_OBJECT_TYPE_STATUS_INDICATION,1,NDIS_SIZEOF_STATUS_INDICATION_REVISION_1);i.SourceHandle=s->handle;i.StatusCode=code;i.StatusBuffer=data;i.StatusBufferSize=len;i.RequestId=id;NdisMIndicateStatusEx(s->handle,&i);}
void StaLinkState(STA *s){NDIS_LINK_STATE link={0};HDR(&link,NDIS_OBJECT_TYPE_DEFAULT,1,NDIS_SIZEOF_LINK_STATE_REVISION_1);link.MediaConnectState=s->linked?MediaConnectStateConnected:MediaConnectStateDisconnected;link.MediaDuplexState=MediaDuplexStateHalf;link.XmitLinkSpeed=link.RcvLinkSpeed=NDIS_LINK_SPEED_UNKNOWN;link.PauseFunctions=NdisPauseFunctionsUnsupported;StaInd(s,NDIS_STATUS_LINK_STATE,&link,sizeof(link),NULL);}
void StaRadioState(STA *s){DOT11_PHY_STATE_PARAMETERS state={0};DOT_HDR(&state);state.uPhyId=DOT11_PHY_ID_ANY;state.bHardwarePhyState=s->radioPresent&&!s->removed;state.bSoftwarePhyState=s->swOn;StaInd(s,NDIS_STATUS_DOT11_PHY_STATE_CHANGED,&state,sizeof(state),NULL);}
static unsigned quality(LONG rssi){return rssi<=-100?0:rssi>=-50?100:(unsigned)(2*(rssi+100));}
static BOOLEAN in_scan_scope(STA *s, unsigned channel, const UCHAR mac[6], const struct mw_ssid *ssid)
{
 unsigned band = channel <= 14 ? MW_SCAN_BAND_2G : MW_SCAN_BAND_5G;
 if (!(s->scanBands & band)) return FALSE;
 if (!EQ(s->scanBssid,StaBroadcast,6) && !EQ(s->scanBssid,StaZero,6) && !EQ(s->scanBssid,mac,6)) return FALSE;
 return !s->scanSsid.length || (s->scanSsid.length == ssid->length && EQ(s->scanSsid.bytes,ssid->bytes,ssid->length));
}
static void bss_event(void *arg, const struct mw_bss *b)
{
 STA *s = arg;
 if (!s->scanning || !b || !b->ssid.length || b->ssid.length > 32 || b->ie_size > STA_MAX_IE ||
     !sta_ies(b->ies,b->ie_size) || !sta_frequency(b->channel) || (b->bssid[0] & 1) ||
     EQ(b->bssid,StaZero,6) || !(b->capability & DOT11_CAPABILITY_INFO_ESS) ||
     !in_scan_scope(s,b->channel,b->bssid,&b->ssid)) return;
 STA_BSS *batch = s->bss[s->cacheIndex ^ 1];
 ULONG pos = 0;
 while (pos < s->observedN && !EQ(batch[pos].mac,b->bssid,6)) ++pos;
 if (pos == STA_MAX_BSS) {
  pos = 0;
  for (ULONG i = 1; i < s->observedN; ++i) if (batch[i].host < batch[pos].host) pos = i;
 } else if (pos == s->observedN) ++s->observedN;
 LARGE_INTEGER now;
 KeQuerySystemTime(&now);
 STA_BSS *e = batch + pos;
 e->ssid=b->ssid; CP(e->mac,b->bssid,6); e->channel=b->channel; e->cap=b->capability;
 e->interval=b->beacon_period; e->rssi=b->rssi_dbm; e->tsfValid=!!b->tsf_valid;
 e->tsf=e->tsfValid?b->tsf:0; e->host=now.QuadPart; e->ieLen=b->ie_size;
 if (e->ieLen) CP(e->ie,b->ies,e->ieLen);
}
/* ENUM_BSS_LIST exposes the completed scan. A later restricted scan must not
   discard an unscanned, still-fresh candidate Windows may already have chosen. */
static void publish_scan(STA *s)
{
 STA_BSS *old = s->bss[s->cacheIndex], *next = s->bss[s->cacheIndex ^ 1];
 ULONG total = s->observedN;
 LARGE_INTEGER now;
 KeQuerySystemTime(&now);
 for (ULONG i = 0; i < s->bssN && total < STA_MAX_BSS; ++i) {
  STA_BSS *b = old + i;
  if (now.QuadPart > (LONGLONG)b->host + 1200000000ll || in_scan_scope(s,b->channel,b->mac,&b->ssid)) continue;
  ULONG j = 0;
  while (j < s->observedN && !EQ(next[j].mac,b->mac,6)) ++j;
  if (j == s->observedN) next[total++] = *b;
 }
 s->visibleN = s->observedN;
 s->bssN = total;
 s->cacheIndex ^= 1;
}
static void scan_event(void *c,mw_result result){STA *s=c;s->scanPending=TRUE;s->scanResult=result;}
static void link_event(void *c,int associated,const mw_u8 mac[6],mw_u32 status,mw_u32 reason){STA *s=c;s->linkPending=associated?1:-1;CP(s->eventPeer,mac,6);s->eventStatus=status;s->eventReason=reason;}
static void fault_event(void *c,mw_result why,mw_u32 fw){STA *s=c;(void)fw;s->fault=why;}
void StaCallbacks(STA *s,struct mw_callbacks *cb){cb->context=s;cb->bss=bss_event;cb->scan_done=scan_event;cb->link=link_event;cb->ethernet=StaReceive;cb->fault=fault_event;}
static void scan_done(STA *s,NDIS_STATUS status){if(s->scanning){if(status==NDIS_STATUS_SUCCESS)publish_scan(s);PVOID id=s->scanId;s->scanning=FALSE;s->scanId=NULL;StaInd(s,NDIS_STATUS_DOT11_SCAN_CONFIRM,&status,sizeof(status),id);}s->scanCmd=0;s->scanPending=FALSE;}
static void connection_done(STA *s,ULONG why){DOT11_CONNECTION_COMPLETION_PARAMETERS p={0};DOT_HDR(&p);p.uStatus=why;StaInd(s,NDIS_STATUS_DOT11_CONNECTION_COMPLETION,&p,sizeof(p),NULL);s->joining=FALSE;s->earlyN=0;}
static void assoc_begin(STA *s){DOT11_ASSOCIATION_START_PARAMETERS p={0};DOT_HDR(&p);CP(p.MacAddr,s->peer.mac,6);p.SSID.uSSIDLength=s->cfg.ssid.length;CP(p.SSID.ucSSID,s->cfg.ssid.bytes,s->cfg.ssid.length);StaInd(s,NDIS_STATUS_DOT11_ASSOCIATION_START,&p,sizeof(p),NULL);}
static void assoc_done(STA *s,ULONG why){
 /* Only advertise frame bodies for which the fixed fields and IEs were observed. */
 typedef struct {DOT11_ASSOCIATION_COMPLETION_PARAMETERS p;ULONG phy;UCHAR body[12+3*STA_MAX_IE];} REPORT;
 REPORT *r=ExAllocatePoolWithTag(NonPagedPoolNx,sizeof(*r),STA_TAG);DOT11_ASSOCIATION_COMPLETION_PARAMETERS fallback={0};DOT11_ASSOCIATION_COMPLETION_PARAMETERS *p=r?&r->p:&fallback;ULONG len=sizeof(*p);if(r)Z(r);
 HDR(p,NDIS_OBJECT_TYPE_DEFAULT,2,sizeof(*p));CP(p->MacAddr,s->peer.mac,6);p->uStatus=why;
 if(why==DOT11_ASSOC_STATUS_SUCCESS){p->AuthAlgo=s->cfg.auth;p->UnicastCipher=s->cfg.uc;p->MulticastCipher=s->cfg.mc;p->bPortAuthorized=s->authorized;p->DSInfo=DOT11_DS_UNKNOWN;
  if(r){r->phy=(s->peer.channel>14);p->uActivePhyListOffset=FIELD_OFFSET(REPORT,phy);p->uActivePhyListSize=sizeof(r->phy);len=FIELD_OFFSET(REPORT,body);
   if(s->peer.ieLen&&s->peer.tsfValid){ULONG off=FIELD_OFFSET(REPORT,body);CP(r->body,&s->peer.tsf,8);USHORT bp=(USHORT)s->peer.interval,cap=(USHORT)s->peer.cap;CP(r->body+8,&bp,2);CP(r->body+10,&cap,2);CP(r->body+12,s->peer.ie,s->peer.ieLen);p->uBeaconOffset=off;p->uBeaconSize=12+s->peer.ieLen;len+=p->uBeaconSize;}
   if(s->reqLen){p->bReAssocReq=(BOOLEAN)s->reassoc;p->uAssocReqOffset=len;p->uAssocReqSize=s->reqLen;CP((UCHAR*)r+len,s->reqIE,s->reqLen);len+=s->reqLen;}
   if(s->respLen){p->bReAssocResp=(BOOLEAN)s->reassoc;p->uAssocRespOffset=len;p->uAssocRespSize=s->respLen;CP((UCHAR*)r+len,s->respIE,s->respLen);len+=s->respLen;}
  }
 }StaInd(s,NDIS_STATUS_DOT11_ASSOCIATION_COMPLETION,p,len,NULL);if(r)ExFreePoolWithTag(r,STA_TAG);
}
void StaLinkEnd(STA *s,ULONG reason){if(s->joining){assoc_done(s,reason);connection_done(s,reason==DOT11_ASSOC_STATUS_CANCELLED?DOT11_CONNECTION_STATUS_CANCELLED:DOT11_CONNECTION_STATUS_FAILURE);}if(s->linked){DOT11_DISASSOCIATION_PARAMETERS p={0};DOT_HDR(&p);CP(p.MacAddr,s->peer.mac,6);p.uReason=reason;s->linked=FALSE;StaInd(s,NDIS_STATUS_DOT11_DISASSOCIATION,&p,sizeof(p),NULL);StaLinkState(s);}s->authorized=s->pairKey=s->disconnecting=FALSE;s->earlyN=0;s->reqLen=s->respLen=0;}
void StaStopOps(STA *s,ULONG reason){s->joinCmd=0;scan_done(s,NDIS_STATUS_REQUEST_ABORTED);StaLinkEnd(s,reason);}
static STA_BSS *choose(STA *s){STA_BSS *best=NULL;LARGE_INTEGER now;KeQuerySystemTime(&now);for(ULONG i=0;i<s->bssN;i++){STA_BSS *e=&s->bss[s->cacheIndex][i];if(now.QuadPart>(LONGLONG)e->host+1200000000ll||e->ssid.length!=s->cfg.ssid.length||!EQ(e->ssid.bytes,s->cfg.ssid.bytes,e->ssid.length))continue;
 if(!EQ(s->cfg.target,StaBroadcast,6)&&!EQ(s->cfg.target,e->mac,6))continue;if(s->cfg.desiredPhy!=DOT11_PHY_ID_ANY&&s->cfg.desiredPhy!=(ULONG)(e->channel>14))continue;
 BOOLEAN exclude=FALSE;for(unsigned j=0;j<s->cfg.excludedN;j++)if(EQ(s->cfg.excluded[j],e->mac,6)||EQ(s->cfg.excluded[j],StaBroadcast,6))exclude=TRUE;if(exclude)continue;
 if(s->cfg.auth==DOT11_AUTH_ALGO_RSNA_PSK){if(!sta_rsn_ccmp(e->ie,e->ieLen))continue;}else if(e->cap&DOT11_CAPABILITY_INFO_PRIVACY)continue;
 if(!best||e->rssi>best->rssi)best=e;
 }return best;}
static void join(STA *s){DOT11_CONNECTION_START_PARAMETERS start={0};DOT_HDR(&start);start.BSSType=dot11_BSS_type_infrastructure;StaInd(s,NDIS_STATUS_DOT11_CONNECTION_START,&start,sizeof(start),NULL);
 STA_BSS *candidate=choose(s);if(!candidate){connection_done(s,DOT11_CONNECTION_STATUS_CANDIDATE_LIST_EXHAUSTED);return;}s->peer=*candidate;assoc_begin(s);
 /* Select exactly one CCMP pairwise cipher and PSK AKM, independently of the AP's other advertised suites. */
 static const UCHAR rsn[]={48,20,1,0,0,15,172,4,1,0,0,15,172,4,1,0,0,15,172,2,0,0};
 struct mw_join_params j={0};j.ssid=s->cfg.ssid;CP(j.bssid,s->peer.mac,6);j.security=s->cfg.auth==DOT11_AUTH_ALGO_RSNA_PSK?MW_WPA2_CCMP:MW_OPEN;
 s->joinLen=0;BOOLEAN haveRsn=FALSE;if(EQ(s->cfg.assocTarget,StaBroadcast,6)||EQ(s->cfg.assocTarget,s->peer.mac,6)){CP(s->joinIE,s->cfg.ie,s->cfg.ieLen);s->joinLen=s->cfg.ieLen;for(unsigned i=0;i<s->joinLen;i+=2+s->joinIE[i+1])if(s->joinIE[i]==48)haveRsn=TRUE;}
 if(j.security&&!haveRsn){if(s->joinLen>sizeof(s->joinIE)-sizeof(rsn)){StaLinkEnd(s,DOT11_ASSOC_STATUS_FAILURE);return;}CP(s->joinIE+s->joinLen,rsn,sizeof(rsn));s->joinLen+=sizeof(rsn);}j.association_ies=s->joinIE;j.ie_size=s->joinLen;
 mw_result rc=mw_join(s->fm,&j);if(rc){s->linkPending=0;StaLinkEnd(s,DOT11_ASSOC_STATUS_FAILURE);}
}
void StaStartOps(STA *s){if(s->scanCmd&&!s->hw){if(!s->retryStart||KeQueryInterruptTime()-s->scanTime>300000000ull)scan_done(s,NDIS_STATUS_ADAPTER_NOT_READY);return;}if(s->scanCmd){s->scanCmd=0;mw_result rc=mw_scan_mode(s->fm,s->scanSsid.length?&s->scanSsid:NULL,s->scanBands,s->scanPassive);if(rc)scan_done(s,StaStatus(rc));}if(s->joinCmd){s->joinCmd=0;join(s);}}
void StaWorkEvents(STA *s){if(s->scanPending)scan_done(s,StaStatus(s->scanResult));if(s->fault){s->fault=0;StaStopOps(s,DOT11_ASSOC_STATUS_SYSTEM_ERROR);InterlockedExchange(&s->hw,0);s->linkPending=0;
 /* The backend has stopped. Stop both functions, drop the F2 reference and report the hardware radio off;
    then reload the firmware through the late-F2 retry after 2, 4 and 8 s. A software radio toggle still restarts it. */
 if(!s->removed){StaPower(s,FALSE);s->radioPresent=FALSE;StaRadioState(s);
  if(s->restarts<STA_RESTARTS){s->restarts++;s->retryStart=TRUE;s->retryAfter=KeQueryInterruptTime()+(10000000ull<<s->restarts);}}
 return;}
 if(!s->linkPending)return;int event=s->linkPending;s->linkPending=0;
 if(event<0){StaLinkEnd(s,s->disconnecting?DOT11_ASSOC_STATUS_DISASSOCIATED_BY_OS:DOT11_ASSOC_STATUS_UNREACHABLE);return;}
 if(!s->joining||s->eventStatus||!EQ(s->eventPeer,s->peer.mac,6)){if(s->linked&&EQ(s->eventPeer,s->peer.mac,6))return;mw_disconnect(s->fm);StaLinkEnd(s,DOT11_ASSOC_STATUS_FAILURE);return;}
 s->reqLen=s->respLen=0;mw_result rc=mw_assoc_frames(s->fm,s->reqIE,sizeof(s->reqIE),&s->reqLen,s->respIE,sizeof(s->respIE),&s->respLen,&s->reassoc);if(rc)s->reqLen=s->respLen=0;
 if(mw_phase(s->fm)!=MW_PHASE_ASSOCIATED||s->linkPending<0){StaLinkEnd(s,DOT11_ASSOC_STATUS_UNREACHABLE);return;}
 s->authorized=(s->cfg.auth==DOT11_AUTH_ALGO_80211_OPEN);if(mw_set_port(s->fm,s->authorized)){StaLinkEnd(s,DOT11_ASSOC_STATUS_FAILURE);return;}
 unsigned early=s->earlyN;s->linked=TRUE;s->restarts=0;s->linkTime=KeQueryInterruptTime();assoc_done(s,DOT11_ASSOC_STATUS_SUCCESS);connection_done(s,DOT11_CONNECTION_STATUS_SUCCESS);StaLinkState(s);
 for(unsigned i=0;i<early;i++)StaReceive(s,s->early[i],s->earlyLen[i]);
}
static BOOLEAN accept(STA *s,const UCHAR *e){ULONG f=s->filter;if(EQ(e,s->mac,6))return !!(f&NDIS_PACKET_TYPE_DIRECTED);if(!(e[0]&1))return FALSE;
 if(EQ(e,StaBroadcast,6))return !!(f&NDIS_PACKET_TYPE_BROADCAST);if(f&NDIS_PACKET_TYPE_ALL_MULTICAST)return TRUE;
 if(f&NDIS_PACKET_TYPE_MULTICAST)for(unsigned i=0;i<s->mcastN;i++)if(EQ(s->mcast[i],e,6))return TRUE;return FALSE;}
void StaReceive(void *arg,const mw_u8 *e,unsigned len){STA *s=arg;if(!s->ready||s->paused||s->removed||s->stop||len<14||len>STA_ETH_MAX)return;
 if(!s->linked&&s->joining&&sta_eapol(e,len)&&s->earlyN<NUM(s->early)){unsigned i=s->earlyN++;CP(s->early[i],e,len);s->earlyLen[i]=len;return;}
 if(!s->linked||(!s->authorized&&!sta_eapol(e,len))||!accept(s,e)){s->rxDrop++;return;}
 /* FullMAC owns decryption. NativeWifiP receives a decrypted/reassembled infrastructure MSDU. */
 UCHAR *buf=ExAllocatePoolWithTag(NonPagedPoolNx,STA_WIFI_MAX,STA_TAG);if(!buf){s->rxDrop++;return;}unsigned n=sta_from_eth(buf,e,len,s->peer.mac,s->seq++);
 PMDL mdl=n?IoAllocateMdl(buf,n,FALSE,FALSE,NULL):NULL;PNET_BUFFER_LIST list=NULL;if(mdl){MmBuildMdlForNonPagedPool(mdl);list=NdisAllocateNetBufferAndNetBufferList(s->rxPool,0,0,mdl,0,n);}
 if(list){DOT11_EXTSTA_RECV_CONTEXT rx={0};DOT_HDR(&rx);rx.uPhyId=s->peer.channel>14;rx.uChCenterFrequency=sta_frequency(s->peer.channel);rx.usNumberOfMPDUsReceived=1;rx.lRSSI=s->peer.rssi;
  list->SourceHandle=s->handle;NET_BUFFER_LIST_INFO(list,MediaSpecificInformation)=&rx;NdisMIndicateReceiveNetBufferLists(s->handle,list,NDIS_DEFAULT_PORT_NUMBER,1,NDIS_RECEIVE_FLAGS_RESOURCES);NdisFreeNetBufferList(list);s->rxOk++;s->rxBytes+=len;
 }else s->rxDrop++;if(mdl)IoFreeMdl(mdl);ExFreePoolWithTag(buf,STA_TAG);
}
NDIS_STATUS StaTransmit(STA *s,PNET_BUFFER_LIST list){if(!s->hw||!s->linked)return NDIS_STATUS_MEDIA_DISCONNECTED;for(PNET_BUFFER nb=NET_BUFFER_LIST_FIRST_NB(list);nb;nb=NET_BUFFER_NEXT_NB(nb)){
 ULONG n=NET_BUFFER_DATA_LENGTH(nb);if(n>sizeof(s->wlan)||n<32)return NDIS_STATUS_INVALID_LENGTH;UCHAR *p=NdisGetDataBuffer(nb,n,s->wlan,1,0);if(!p)return NDIS_STATUS_RESOURCES;
 ULONG len=sta_to_eth(s->eth,p,n,s->mac,s->peer.mac);if(!len||(!s->authorized&&!sta_eapol(s->eth,len))){s->txFail++;return NDIS_STATUS_INVALID_DATA;}
 mw_result rc=mw_send_ethernet(s->fm,s->eth,len);for(unsigned i=0;rc==MW_NO_CREDIT&&i<30&&!s->paused&&!s->stop&&!s->removed;i++){
  LARGE_INTEGER slice;slice.QuadPart=-10000;KeDelayExecutionThread(KernelMode,FALSE,&slice);rc=mw_service(s->fm);StaWorkEvents(s);if(rc||!s->linked)break;rc=mw_send_ethernet(s->fm,s->eth,len);}
 if(rc||!s->linked){s->txFail++;return rc?StaStatus(rc):NDIS_STATUS_MEDIA_DISCONNECTED;}s->txOk++;s->txBytes+=len;
 }return NDIS_STATUS_SUCCESS;}
