#include "sta.h"
#define OID_LIST(X)  X(GEN_SUPPORTED_LIST) X(GEN_HARDWARE_STATUS) X(GEN_MEDIA_SUPPORTED) X(GEN_MEDIA_IN_USE) X(GEN_MAXIMUM_LOOKAHEAD) X(GEN_MAXIMUM_FRAME_SIZE) X(GEN_LINK_SPEED) X(GEN_TRANSMIT_BUFFER_SPACE) X(GEN_RECEIVE_BUFFER_SPACE) X(GEN_TRANSMIT_BLOCK_SIZE) X(GEN_RECEIVE_BLOCK_SIZE) X(GEN_VENDOR_ID) X(GEN_VENDOR_DESCRIPTION) X(GEN_VENDOR_DRIVER_VERSION) X(GEN_CURRENT_PACKET_FILTER) X(GEN_CURRENT_LOOKAHEAD) X(GEN_DRIVER_VERSION) X(GEN_MAXIMUM_TOTAL_SIZE) X(GEN_MAC_OPTIONS) X(GEN_MEDIA_CONNECT_STATUS) X(GEN_MAXIMUM_SEND_PACKETS) X(GEN_PHYSICAL_MEDIUM) X(GEN_LINK_PARAMETERS) X(GEN_INTERRUPT_MODERATION) X(GEN_STATISTICS) X(GEN_XMIT_OK) X(GEN_RCV_OK) X(GEN_XMIT_ERROR) X(GEN_RCV_ERROR) X(GEN_RCV_NO_BUFFER) X(PNP_SET_POWER) X(PNP_QUERY_POWER)  X(DOT11_MPDU_MAX_LENGTH) X(DOT11_OPERATION_MODE_CAPABILITY) X(DOT11_CURRENT_OPERATION_MODE) X(DOT11_CURRENT_PACKET_FILTER) X(DOT11_SCAN_REQUEST) X(DOT11_RESET_REQUEST) X(DOT11_NIC_POWER_STATE) X(DOT11_CURRENT_PHY_TYPE) X(DOT11_OPERATIONAL_RATE_SET) X(DOT11_SUPPORTED_PHY_TYPES) X(DOT11_SUPPORTED_DATA_RATES_VALUE) X(DOT11_CURRENT_CHANNEL) X(DOT11_CURRENT_FREQUENCY) X(DOT11_PERMANENT_ADDRESS) X(DOT11_CURRENT_ADDRESS) X(DOT11_MAC_ADDRESS) X(DOT11_MULTICAST_LIST) X(DOT11_MAXIMUM_LIST_SIZE)  X(DOT11_AUTO_CONFIG_ENABLED) X(DOT11_ENUM_BSS_LIST) X(DOT11_FLUSH_BSS_LIST) X(DOT11_POWER_MGMT_REQUEST) X(DOT11_DESIRED_SSID_LIST) X(DOT11_EXCLUDED_MAC_ADDRESS_LIST) X(DOT11_DESIRED_BSSID_LIST) X(DOT11_DESIRED_BSS_TYPE) X(DOT11_CONNECT_REQUEST) X(DOT11_EXCLUDE_UNENCRYPTED) X(DOT11_STATISTICS) X(DOT11_PRIVACY_EXEMPTION_LIST) X(DOT11_ENABLED_AUTHENTICATION_ALGORITHM) X(DOT11_SUPPORTED_UNICAST_ALGORITHM_PAIR) X(DOT11_ENABLED_UNICAST_CIPHER_ALGORITHM) X(DOT11_SUPPORTED_MULTICAST_ALGORITHM_PAIR) X(DOT11_ENABLED_MULTICAST_CIPHER_ALGORITHM) X(DOT11_CIPHER_DEFAULT_KEY_ID) X(DOT11_CIPHER_DEFAULT_KEY) X(DOT11_CIPHER_KEY_MAPPING_KEY) X(DOT11_ENUM_ASSOCIATION_INFO) X(DOT11_DISCONNECT_REQUEST) X(DOT11_UNICAST_USE_GROUP_ENABLED) X(DOT11_HARDWARE_PHY_STATE) X(DOT11_DESIRED_PHY_LIST) X(DOT11_CURRENT_PHY_ID) X(DOT11_MEDIA_STREAMING_ENABLED) X(DOT11_UNREACHABLE_DETECTION_THRESHOLD) X(DOT11_ACTIVE_PHY_LIST) X(DOT11_EXTSTA_CAPABILITY) X(DOT11_DATA_RATE_MAPPING_TABLE) X(DOT11_SUPPORTED_COUNTRY_OR_REGION_STRING) X(DOT11_PORT_STATE_NOTIFICATION) X(DOT11_IBSS_PARAMS) X(DOT11_SAFE_MODE_ENABLED) X(DOT11_HIDDEN_NETWORK_ENABLED) X(DOT11_ASSOCIATION_PARAMS)
#define ENTRY(name) OID_##name,
const NDIS_OID StaOids[]={OID_LIST(ENTRY)};
const ULONG StaOidBytes=sizeof(StaOids);
/* Every offset is validated before use. Packed variable-length lists may contain unaligned fields on ARM. */
typedef struct {NDIS_OID oid;UCHAR *buf;ULONG in,out,read,written,needed;PVOID id;} IO;
typedef struct {NDIS_OBJECT_HEADER Header;ULONG count,total;} COUNTED;
static BOOLEAN extent(ULONG limit,ULONG off,ULONG count,ULONG stride){return off<=limit&&count<=(limit-off)/stride;}
static NDIS_STATUS put(IO *io,const void *data,ULONG n){if(io->out<n){io->needed=n;return NDIS_STATUS_BUFFER_TOO_SHORT;}if(n)CP(io->buf,data,n);io->written=n;return NDIS_STATUS_SUCCESS;}
static NDIS_STATUS number(IO *io,ULONG value){return put(io,&value,sizeof(value));}
static NDIS_STATUS boolean(IO *io,BOOLEAN value){return put(io,&value,sizeof(value));}
static NDIS_STATUS counter(IO *io,ULONG64 v){if(io->out==4){ULONG low=(ULONG)v;io->needed=8;return put(io,&low,4);}return put(io,&v,8);}
static NDIS_STATUS output_list(IO *io,ULONG obj,ULONG base,const void *entries,ULONG n,ULONG stride){COUNTED h={0};HDR(&h,NDIS_OBJECT_TYPE_DEFAULT,1,obj);ULONG size=base+n*stride;io->needed=size;if(io->out<base)return NDIS_STATUS_BUFFER_TOO_SHORT;
 h.total=n;h.count=min(n,(io->out-base)/stride);RtlZeroMemory(io->buf,base);CP(io->buf,&h,sizeof(h));if(h.count)CP(io->buf+base,entries,h.count*stride);io->written=base+h.count*stride;return h.count==n?NDIS_STATUS_SUCCESS:NDIS_STATUS_BUFFER_OVERFLOW;}
#define LIST(io,T,field,values,n) output_list((io),sizeof(T),FIELD_OFFSET(T,field),(values),(n),sizeof(((T*)0)->field[0]))
static BOOLEAN header(IO *io,ULONG n){if(io->in<sizeof(NDIS_OBJECT_HEADER))return FALSE;NDIS_OBJECT_HEADER h;CP(&h,io->buf,sizeof(h));return h.Type==NDIS_OBJECT_TYPE_DEFAULT&&h.Revision==1&&h.Size>=n;}
static NDIS_STATUS need(IO *io,ULONG n){io->needed=n;return NDIS_STATUS_INVALID_LENGTH;}
static NDIS_STATUS input_list(IO *io,ULONG obj,ULONG off,ULONG stride,ULONG max,ULONG *count){COUNTED h;if(io->in<off)return need(io,off);if(!header(io,obj))return NDIS_STATUS_INVALID_DATA;CP(&h,io->buf,sizeof(h));if(h.count>max)return NDIS_STATUS_INVALID_DATA;if(!extent(io->in,off,h.count,stride))return need(io,off+h.count*stride);*count=h.count;io->read=off+h.count*stride;return NDIS_STATUS_SUCCESS;}
static NDIS_STATUS enum_bss(STA *s,IO *io){DOT11_BYTE_ARRAY arr={0};DOT_HDR(&arr);const ULONG base=FIELD_OFFSET(DOT11_BYTE_ARRAY,ucBuffer),head=FIELD_OFFSET(DOT11_BSS_ENTRY,ucBuffer);LARGE_INTEGER now;KeQuerySystemTime(&now);ULONG used=0,total=0;
 for(ULONG i=0;i<s->visibleN;i++){STA_BSS *b=&s->bss[s->cacheIndex][i];if(now.QuadPart>(LONGLONG)b->host+1200000000ll)continue;ULONG size=head+b->ieLen;total+=size;if(io->out<base+used+size)continue;
  DOT11_BSS_ENTRY item={0};item.uPhyId=b->channel>14;item.PhySpecificInfo.uChCenterFrequency=sta_frequency(b->channel);CP(item.dot11BSSID,b->mac,6);item.dot11BSSType=dot11_BSS_type_infrastructure;item.lRSSI=b->rssi;item.uLinkQuality=b->rssi<=-100?0:b->rssi>=-50?100:2*(b->rssi+100);item.bInRegDomain=TRUE;item.usBeaconPeriod=(USHORT)b->interval;item.ullTimestamp=b->tsf;item.ullHostTimestamp=b->host;item.usCapabilityInformation=(USHORT)b->cap;item.uBufferLength=b->ieLen;
  CP(io->buf+base+used,&item,head);if(b->ieLen)CP(io->buf+base+used+head,b->ie,b->ieLen);used+=size;
 }io->needed=base+total;if(io->out<base)return NDIS_STATUS_BUFFER_OVERFLOW;arr.uNumOfBytes=used;arr.uTotalNumOfBytes=total;CP(io->buf,&arr,base);io->written=base+used;return used==total?NDIS_STATUS_SUCCESS:NDIS_STATUS_BUFFER_OVERFLOW;}
/* The legacy DOT11 filter OID uses different bits from OID_GEN_CURRENT_PACKET_FILTER. */
static ULONG dot_filter(ULONG v){return ((v&NDIS_PACKET_TYPE_DIRECTED)?DOT11_PACKET_TYPE_DIRECTED_DATA:0)|((v&NDIS_PACKET_TYPE_BROADCAST)?DOT11_PACKET_TYPE_BROADCAST_DATA:0)|((v&NDIS_PACKET_TYPE_MULTICAST)?DOT11_PACKET_TYPE_MULTICAST_DATA:0)|((v&NDIS_PACKET_TYPE_ALL_MULTICAST)?DOT11_PACKET_TYPE_ALL_MULTICAST_DATA:0);}
static ULONG ndis_filter(ULONG v){return ((v&DOT11_PACKET_TYPE_DIRECTED_DATA)?NDIS_PACKET_TYPE_DIRECTED:0)|((v&DOT11_PACKET_TYPE_BROADCAST_DATA)?NDIS_PACKET_TYPE_BROADCAST:0)|((v&DOT11_PACKET_TYPE_MULTICAST_DATA)?NDIS_PACKET_TYPE_MULTICAST:0)|((v&DOT11_PACKET_TYPE_ALL_MULTICAST_DATA)?NDIS_PACKET_TYPE_ALL_MULTICAST:0);}
static NDIS_STATUS query(STA *s,IO *io){STA_CONFIG *c=&s->cfg;ULONG phy=c->phy,actual=s->peer.channel>14;switch(io->oid){
 case OID_GEN_SUPPORTED_LIST:return put(io,StaOids,StaOidBytes);case OID_GEN_HARDWARE_STATUS:return number(io,s->hw?NdisHardwareStatusReady:NdisHardwareStatusNotReady);
 case OID_GEN_MEDIA_SUPPORTED:case OID_GEN_MEDIA_IN_USE:return number(io,NdisMediumNative802_11);case OID_GEN_PHYSICAL_MEDIUM:return number(io,NdisPhysicalMediumNative802_11);
 case OID_GEN_MAXIMUM_FRAME_SIZE:case OID_GEN_MAXIMUM_LOOKAHEAD:return number(io,1500);case OID_GEN_MAXIMUM_TOTAL_SIZE:case OID_GEN_TRANSMIT_BLOCK_SIZE:case OID_GEN_RECEIVE_BLOCK_SIZE:case OID_DOT11_MPDU_MAX_LENGTH:return number(io,STA_WIFI_MAX);
 case OID_GEN_TRANSMIT_BUFFER_SPACE:return number(io,STA_WIFI_MAX*STA_MAX_TX);case OID_GEN_RECEIVE_BUFFER_SPACE:return number(io,STA_WIFI_MAX);case OID_GEN_MAXIMUM_SEND_PACKETS:return number(io,STA_MAX_TX);
 case OID_GEN_MAC_OPTIONS:return number(io,NDIS_MAC_OPTION_COPY_LOOKAHEAD_DATA|NDIS_MAC_OPTION_NO_LOOPBACK);case OID_GEN_VENDOR_ID:return number(io,(s->mac[0]<<16)|(s->mac[1]<<8)|s->mac[2]);case OID_GEN_VENDOR_DESCRIPTION:{static const char vendor[]="Mocha BCM4354 Native Wi-Fi";return put(io,vendor,sizeof(vendor));}
 case OID_GEN_DRIVER_VERSION:{USHORT ver=0x61e;return put(io,&ver,sizeof(ver));}case OID_GEN_VENDOR_DRIVER_VERSION:return number(io,0x10000);case OID_GEN_LINK_SPEED:return number(io,0);case OID_GEN_MEDIA_CONNECT_STATUS:return number(io,s->linked?NdisMediaStateConnected:NdisMediaStateDisconnected);
 case OID_DOT11_CURRENT_PACKET_FILTER:return number(io,dot_filter(s->filter));case OID_GEN_CURRENT_PACKET_FILTER:return number(io,s->filter);case OID_GEN_CURRENT_LOOKAHEAD:return number(io,s->lookahead);
 case OID_GEN_INTERRUPT_MODERATION:{NDIS_INTERRUPT_MODERATION_PARAMETERS p={0};DOT_HDR(&p);p.InterruptModeration=NdisInterruptModerationNotSupported;return put(io,&p,sizeof(p));}
 case OID_GEN_XMIT_OK:return counter(io,s->txOk);case OID_GEN_RCV_OK:return counter(io,s->rxOk);case OID_GEN_XMIT_ERROR:return counter(io,s->txFail);case OID_GEN_RCV_NO_BUFFER:case OID_GEN_RCV_ERROR:return counter(io,s->rxDrop);
 case OID_GEN_STATISTICS:{NDIS_STATISTICS_INFO p={0};DOT_HDR(&p);p.SupportedStatistics=NDIS_STATISTICS_FLAGS_VALID_XMIT_ERROR|NDIS_STATISTICS_FLAGS_VALID_RCV_DISCARDS|NDIS_STATISTICS_FLAGS_VALID_BYTES_RCV|NDIS_STATISTICS_FLAGS_VALID_BYTES_XMIT;p.ifInDiscards=s->rxDrop;p.ifOutErrors=s->txFail;p.ifHCInOctets=s->rxBytes;p.ifHCOutOctets=s->txBytes;return put(io,&p,sizeof(p));}
 case OID_DOT11_OPERATION_MODE_CAPABILITY:{DOT11_OPERATION_MODE_CAPABILITY p={0};p.uMajorVersion=2;p.uNumOfTXBuffers=STA_MAX_TX;p.uNumOfRXBuffers=1;p.uOpModeCapability=DOT11_OPERATION_MODE_EXTENSIBLE_STATION;return put(io,&p,sizeof(p));}
 case OID_DOT11_CURRENT_OPERATION_MODE:{DOT11_CURRENT_OPERATION_MODE p={0,DOT11_OPERATION_MODE_EXTENSIBLE_STATION};return put(io,&p,sizeof(p));}
 case OID_DOT11_MAC_ADDRESS:case OID_DOT11_CURRENT_ADDRESS:case OID_DOT11_PERMANENT_ADDRESS:return put(io,s->mac,6);case OID_DOT11_MULTICAST_LIST:return put(io,s->mcast,s->mcastN*6);case OID_DOT11_MAXIMUM_LIST_SIZE:return number(io,STA_MAX_MCAST);
 case OID_DOT11_EXTSTA_CAPABILITY:{DOT11_EXTSTA_CAPABILITY p;StaCaps(&p);return put(io,&p,sizeof(p));}
 case OID_DOT11_SUPPORTED_PHY_TYPES:{struct {ULONG n,total;DOT11_PHY_TYPE types[2];}p={2,2,{dot11_phy_type_erp,dot11_phy_type_ofdm}};return put(io,&p,sizeof(p));}
 case OID_DOT11_CURRENT_PHY_TYPE:{ULONG val=phy?dot11_phy_type_ofdm:dot11_phy_type_erp;return LIST(io,DOT11_PHY_TYPE_LIST,dot11PhyType,&val,1);}
 case OID_DOT11_SUPPORTED_DATA_RATES_VALUE:{DOT11_SUPPORTED_DATA_RATES_VALUE_V2 p={0};ULONG start=phy?4:0;CP(p.ucSupportedTxDataRatesValue,StaRates+start,12-start);CP(p.ucSupportedRxDataRatesValue,StaRates+start,12-start);return put(io,&p,sizeof(p));}
 case OID_DOT11_DATA_RATE_MAPPING_TABLE:{DOT11_DATA_RATE_MAPPING_TABLE p={0};DOT_HDR(&p);ULONG first=phy?4:0;for(ULONG i=first;i<12;i++){DOT11_DATA_RATE_MAPPING_ENTRY *d=&p.DataRateMappingEntries[p.uDataRateMappingLength++];d->ucDataRateIndex=StaRates[i];d->usDataRateValue=StaRates[i];}return put(io,&p,sizeof(p));}
 case OID_DOT11_OPERATIONAL_RATE_SET:{DOT11_RATE_SET p={0};ULONG first=phy?4:0;p.uRateSetLength=12-first;CP(p.ucRateSet,StaRates+first,p.uRateSetLength);return put(io,&p,sizeof(p));}
 case OID_DOT11_CURRENT_CHANNEL:case OID_DOT11_CURRENT_FREQUENCY:if(!s->linked)return NDIS_STATUS_INVALID_STATE;return number(io,io->oid==OID_DOT11_CURRENT_CHANNEL?s->peer.channel:sta_frequency(s->peer.channel));
 case OID_DOT11_CURRENT_PHY_ID:return number(io,phy);case OID_DOT11_DESIRED_PHY_LIST:return LIST(io,DOT11_PHY_ID_LIST,dot11PhyId,&c->desiredPhy,1);case OID_DOT11_ACTIVE_PHY_LIST:return LIST(io,DOT11_PHY_ID_LIST,dot11PhyId,&actual,s->linked?1:0);
 case OID_DOT11_AUTO_CONFIG_ENABLED:return number(io,c->autoconfig);case OID_DOT11_NIC_POWER_STATE:return boolean(io,s->swOn);case OID_DOT11_HARDWARE_PHY_STATE:return boolean(io,s->radioPresent&&!s->removed);
 case OID_DOT11_HIDDEN_NETWORK_ENABLED:return boolean(io,c->hidden);case OID_DOT11_MEDIA_STREAMING_ENABLED:return boolean(io,c->stream);case OID_DOT11_UNREACHABLE_DETECTION_THRESHOLD:return number(io,c->unreachable);
 case OID_DOT11_UNICAST_USE_GROUP_ENABLED:case OID_DOT11_SAFE_MODE_ENABLED:return boolean(io,FALSE);case OID_DOT11_EXCLUDE_UNENCRYPTED:return boolean(io,c->excludeUnenc);case OID_DOT11_POWER_MGMT_REQUEST:return number(io,DOT11_POWER_SAVING_NO_POWER_SAVING);
 case OID_DOT11_SUPPORTED_COUNTRY_OR_REGION_STRING:return LIST(io,DOT11_COUNTRY_OR_REGION_STRING_LIST,CountryOrRegionStrings,NULL,0);
 case OID_DOT11_DESIRED_BSS_TYPE:return number(io,c->bssType);case OID_DOT11_DESIRED_BSSID_LIST:return LIST(io,DOT11_BSSID_LIST,BSSIDs,c->target,1);case OID_DOT11_EXCLUDED_MAC_ADDRESS_LIST:return LIST(io,DOT11_MAC_ADDRESS_LIST,MacAddrs,c->excluded,c->excludedN);
 case OID_DOT11_DESIRED_SSID_LIST:{DOT11_SSID id={0};id.uSSIDLength=c->ssid.length;CP(id.ucSSID,c->ssid.bytes,id.uSSIDLength);return LIST(io,DOT11_SSID_LIST,SSIDs,&id,1);}
 case OID_DOT11_ENABLED_AUTHENTICATION_ALGORITHM:return LIST(io,DOT11_AUTH_ALGORITHM_LIST,AlgorithmIds,&c->auth,1);case OID_DOT11_ENABLED_UNICAST_CIPHER_ALGORITHM:return LIST(io,DOT11_CIPHER_ALGORITHM_LIST,AlgorithmIds,&c->uc,1);case OID_DOT11_ENABLED_MULTICAST_CIPHER_ALGORITHM:return LIST(io,DOT11_CIPHER_ALGORITHM_LIST,AlgorithmIds,&c->mc,1);
 case OID_DOT11_SUPPORTED_MULTICAST_ALGORITHM_PAIR:case OID_DOT11_SUPPORTED_UNICAST_ALGORITHM_PAIR:return LIST(io,DOT11_AUTH_CIPHER_PAIR_LIST,AuthCipherPairs,StaPairs,2);
 case OID_DOT11_PRIVACY_EXEMPTION_LIST:return LIST(io,DOT11_PRIVACY_EXEMPTION_LIST,PrivacyExemptionEntries,c->exempt,c->exemptN);case OID_DOT11_CIPHER_DEFAULT_KEY_ID:return number(io,c->keyIndex);
 case OID_DOT11_ENUM_BSS_LIST:return enum_bss(s,io);
 case OID_DOT11_ENUM_ASSOCIATION_INFO:{DOT11_ASSOCIATION_INFO_EX a={0};if(s->linked){CP(a.PeerMacAddress,s->peer.mac,6);CP(a.BSSID,s->peer.mac,6);a.usCapabilityInformation=(USHORT)s->peer.cap;a.dot11AssociationState=dot11_assoc_state_auth_assoc;a.dot11PowerMode=dot11_power_mode_active;a.liAssociationUpTime.QuadPart=KeQueryInterruptTime()-s->linkTime;a.ullNumOfRxPacketSuccesses=s->rxOk;a.ullNumOfTxPacketSuccesses=s->txOk;}return LIST(io,DOT11_ASSOCIATION_INFO_LIST,dot11AssocInfo,&a,s->linked?1:0);}
 case OID_DOT11_IBSS_PARAMS:{DOT11_IBSS_PARAMS p={0};DOT_HDR(&p);p.bJoinOnly=TRUE;return put(io,&p,sizeof(p));}
 case OID_DOT11_ASSOCIATION_PARAMS:{DOT11_ASSOCIATION_PARAMS p={0};DOT_HDR(&p);CP(p.BSSID,c->assocTarget,6);p.uAssocRequestIEsOffset=sizeof(p);p.uAssocRequestIEsLength=c->ieLen;if(io->out<sizeof(p)+c->ieLen){io->needed=sizeof(p)+c->ieLen;return NDIS_STATUS_BUFFER_TOO_SHORT;}CP(io->buf,&p,sizeof(p));CP(io->buf+sizeof(p),c->ie,c->ieLen);io->written=sizeof(p)+c->ieLen;return NDIS_STATUS_SUCCESS;}
 case OID_DOT11_STATISTICS:{const ULONG size=FIELD_OFFSET(DOT11_STATISTICS,PhyCounters)+2*sizeof(DOT11_PHY_FRAME_STATISTICS);if(io->out<size){io->needed=size;return NDIS_STATUS_BUFFER_TOO_SHORT;}DOT11_STATISTICS *p=(void*)io->buf;RtlFillMemory(p,size,0xff);DOT_HDR(p);p->ullReserved=0;io->written=size;return NDIS_STATUS_SUCCESS;}
 case OID_PNP_QUERY_POWER:return NDIS_STATUS_SUCCESS;
 }return NDIS_STATUS_NOT_SUPPORTED;}
static NDIS_STATUS scan_request(STA *s,IO *io){const ULONG h=FIELD_OFFSET(DOT11_SCAN_REQUEST_V2,ucBuffer);if(io->in<h)return need(io,h);DOT11_SCAN_REQUEST_V2 p;RtlZeroMemory(&p,sizeof(p));CP(&p,io->buf,h);const UCHAR *v=io->buf+h;ULONG n=io->in-h,type=p.dot11ScanType&~(ULONG)dot11_scan_type_forced;
 if(!s->swOn||s->power!=NdisDeviceStateD0)return NDIS_STATUS_DOT11_POWER_STATE_INVALID;if(!s->hw&&!s->retryStart)return NDIS_STATUS_ADAPTER_NOT_READY;if(s->scanning||s->joining)return NDIS_STATUS_MEDIA_BUSY;
 if(p.dot11BSSType!=dot11_BSS_type_infrastructure&&p.dot11BSSType!=dot11_BSS_type_any)return NDIS_STATUS_NOT_SUPPORTED;
 if(type!=dot11_scan_type_active&&type!=dot11_scan_type_auto&&type!=dot11_scan_type_passive)return NDIS_STATUS_NOT_SUPPORTED;
 if(p.uNumOfdot11SSIDs>1||p.bRestrictedScan||p.bUseRequestIE||p.uIEsLength||p.uNumOfRequestIDs)return NDIS_STATUS_NOT_SUPPORTED;
 if(!extent(n,p.udot11SSIDsOffset,p.uNumOfdot11SSIDs,sizeof(DOT11_SSID)))return NDIS_STATUS_INVALID_DATA;
 /* The two registered legacy PHYs represent distinct bands. Even a PHY entry
    with bUseParameters clear still selects the physical layer to scan. */
 unsigned bands = p.uNumOfPhyTypeInfos ? 0 : MW_SCAN_BAND_ALL;
 ULONG off = p.uPhyTypeInfosOffset;
 const ULONG fixed = FIELD_OFFSET(DOT11_PHY_TYPE_INFO, ucChannelListBuffer);
 for (ULONG i = 0; i < p.uNumOfPhyTypeInfos; ++i) {
  DOT11_PHY_TYPE_INFO phy = {0};
  if (!extent(n, off, fixed, 1)) return NDIS_STATUS_INVALID_DATA;
  CP(&phy, v + off, fixed);
  off += fixed;
  if (!extent(n, off, phy.uChannelListSize, 1)) return NDIS_STATUS_INVALID_DATA;
  if (phy.bUseParameters || phy.uChannelListSize) return NDIS_STATUS_NOT_SUPPORTED;
  switch (phy.dot11PhyType) {
  case dot11_phy_type_any: bands |= MW_SCAN_BAND_ALL; break;
  case dot11_phy_type_erp: bands |= MW_SCAN_BAND_2G; break;
  case dot11_phy_type_ofdm: bands |= MW_SCAN_BAND_5G; break;
  default: return NDIS_STATUS_NOT_SUPPORTED;
  }
  off += phy.uChannelListSize;
 }
 struct mw_ssid ssid={0};if(p.uNumOfdot11SSIDs){DOT11_SSID id;CP(&id,v+p.udot11SSIDsOffset,sizeof(id));if(id.uSSIDLength>32)return NDIS_STATUS_INVALID_DATA;ssid.length=id.uSSIDLength;CP(ssid.bytes,id.ucSSID,ssid.length);}
 s->observedN=0;s->scanBands=bands;s->scanPassive=type==dot11_scan_type_passive;s->scanSsid=ssid;CP(s->scanBssid,p.dot11BSSID,6);s->scanId=io->id;s->scanTime=KeQueryInterruptTime();s->scanning=TRUE;s->scanCmd=1;io->read=io->in;return NDIS_STATUS_SUCCESS;}
static NDIS_STATUS key_data(STA *s,struct mw_key *key,const UCHAR *p,ULONG n){NDIS_STATUS st=NDIS_STATUS_INVALID_DATA;if(!s->linked||s->cfg.auth!=DOT11_AUTH_ALGO_RSNA_PSK)return NDIS_STATUS_INVALID_STATE;
 if(!key->remove){const ULONG start=FIELD_OFFSET(DOT11_KEY_ALGO_CCMP,ucCCMPKey);if(n<start+16)return NDIS_STATUS_INVALID_DATA;ULONG len;CP(&len,p+FIELD_OFFSET(DOT11_KEY_ALGO_CCMP,ulCCMPKeyLength),4);if(len!=16)return NDIS_STATUS_INVALID_DATA;CP(key->ccmp,p+start,16);CP(key->receive_pn,p,6);key->has_pn=1;}
 st=StaStatus(mw_set_key(s->fm,key));if(st==NDIS_STATUS_SUCCESS&&key->pairwise){s->pairKey=!key->remove;if(key->remove){s->authorized=FALSE;mw_set_port(s->fm,0);}}RtlSecureZeroMemory(key,sizeof(*key));return st;}
static NDIS_STATUS set_key(STA *s,IO *io){if(io->oid==OID_DOT11_CIPHER_DEFAULT_KEY){const ULONG h=FIELD_OFFSET(DOT11_CIPHER_DEFAULT_KEY_VALUE,ucKey);if(io->in<h)return need(io,h);if(!header(io,sizeof(DOT11_CIPHER_DEFAULT_KEY_VALUE)))return NDIS_STATUS_INVALID_DATA;DOT11_CIPHER_DEFAULT_KEY_VALUE val={0};CP(&val,io->buf,h);if(!extent(io->in,h,val.usKeyLength,1)||val.uKeyIndex>3||val.AlgorithmId!=DOT11_CIPHER_ALGO_CCMP)return NDIS_STATUS_INVALID_DATA;struct mw_key k={0};k.index=val.uKeyIndex;k.remove=val.bDelete;io->read=h+val.usKeyLength;return key_data(s,&k,io->buf+h,val.usKeyLength);}
 const ULONG h=FIELD_OFFSET(DOT11_BYTE_ARRAY,ucBuffer),kh=FIELD_OFFSET(DOT11_CIPHER_KEY_MAPPING_KEY_VALUE,ucKey);if(io->in<h)return need(io,h);if(!header(io,sizeof(DOT11_BYTE_ARRAY)))return NDIS_STATUS_INVALID_DATA;DOT11_BYTE_ARRAY arr={0};CP(&arr,io->buf,h);if(!extent(io->in,h,arr.uNumOfBytes,1)||arr.uNumOfBytes<kh)return NDIS_STATUS_INVALID_DATA;
 DOT11_CIPHER_KEY_MAPPING_KEY_VALUE v={0};CP(&v,io->buf+h,kh);if(v.Direction!=DOT11_DIR_BOTH||v.AlgorithmId!=DOT11_CIPHER_ALGO_CCMP||!EQ(v.PeerMacAddr,s->peer.mac,6)||kh+v.usKeyLength!=arr.uNumOfBytes)return NDIS_STATUS_INVALID_DATA;
 struct mw_key key={0};key.pairwise=1;key.remove=v.bDelete;CP(key.peer,v.PeerMacAddr,6);io->read=h+arr.uNumOfBytes;return key_data(s,&key,io->buf+h+kh,v.usKeyLength);}
static NDIS_STATUS set_list(STA *s,IO *io){STA_CONFIG *c=&s->cfg;ULONG n=0,maxCount=1,stride,base,obj;
 switch(io->oid){case OID_DOT11_DESIRED_SSID_LIST:obj=sizeof(DOT11_SSID_LIST);base=FIELD_OFFSET(DOT11_SSID_LIST,SSIDs);stride=sizeof(DOT11_SSID);break;
 case OID_DOT11_DESIRED_BSSID_LIST:case OID_DOT11_EXCLUDED_MAC_ADDRESS_LIST:obj=sizeof(DOT11_MAC_ADDRESS_LIST);base=FIELD_OFFSET(DOT11_MAC_ADDRESS_LIST,MacAddrs);stride=6;maxCount=io->oid==OID_DOT11_DESIRED_BSSID_LIST?1:STA_MAX_EXCLUDE;break;
 case OID_DOT11_PRIVACY_EXEMPTION_LIST:obj=sizeof(DOT11_PRIVACY_EXEMPTION_LIST);base=FIELD_OFFSET(DOT11_PRIVACY_EXEMPTION_LIST,PrivacyExemptionEntries);stride=sizeof(DOT11_PRIVACY_EXEMPTION);maxCount=STA_MAX_EXEMPT;break;
 default:obj=sizeof(DOT11_AUTH_ALGORITHM_LIST);base=FIELD_OFFSET(DOT11_AUTH_ALGORITHM_LIST,AlgorithmIds);stride=4;break;}
 NDIS_STATUS st=input_list(io,obj,base,stride,maxCount,&n);if(st!=NDIS_STATUS_SUCCESS)return st;UCHAR *v=io->buf+base;ULONG val=0;if(n&&stride==4)CP(&val,v,4);
 if((s->linked||s->joining)&&io->oid!=OID_DOT11_PRIVACY_EXEMPTION_LIST&&io->oid!=OID_DOT11_EXCLUDED_MAC_ADDRESS_LIST)return NDIS_STATUS_INVALID_STATE;
 switch(io->oid){case OID_DOT11_DESIRED_SSID_LIST:{DOT11_SSID id={0};if(n)CP(&id,v,sizeof(id));if(id.uSSIDLength>32)return NDIS_STATUS_INVALID_DATA;c->ssid.length=id.uSSIDLength;CP(c->ssid.bytes,id.ucSSID,id.uSSIDLength);break;}
 case OID_DOT11_DESIRED_BSSID_LIST:if(n&&!EQ(v,StaBroadcast,6)&&((v[0]&1)||EQ(v,StaZero,6)))return NDIS_STATUS_INVALID_DATA;CP(c->target,n?v:StaBroadcast,6);break;
 case OID_DOT11_EXCLUDED_MAC_ADDRESS_LIST:CP(c->excluded,v,n*6);c->excludedN=n;if(s->linked){for(unsigned i=0;i<n;i++)if(EQ(c->excluded[i],s->peer.mac,6)||EQ(c->excluded[i],StaBroadcast,6)){s->disconnecting=TRUE;return StaStatus(mw_disconnect(s->fm));}}break;
 case OID_DOT11_DESIRED_PHY_LIST:if(n!=1||(val!=DOT11_PHY_ID_ANY&&val>=STA_PHY_COUNT))return NDIS_STATUS_INVALID_DATA;c->desiredPhy=val;break;
 case OID_DOT11_ENABLED_AUTHENTICATION_ALGORITHM:if(n!=1||(val!=DOT11_AUTH_ALGO_80211_OPEN&&val!=DOT11_AUTH_ALGO_RSNA_PSK))return NDIS_STATUS_INVALID_DATA;c->auth=val;break;
 case OID_DOT11_ENABLED_UNICAST_CIPHER_ALGORITHM:case OID_DOT11_ENABLED_MULTICAST_CIPHER_ALGORITHM:if(n!=1||(val!=DOT11_CIPHER_ALGO_NONE&&val!=DOT11_CIPHER_ALGO_CCMP))return NDIS_STATUS_INVALID_DATA;if(io->oid==OID_DOT11_ENABLED_UNICAST_CIPHER_ALGORITHM)c->uc=val;else c->mc=val;break;
 case OID_DOT11_PRIVACY_EXEMPTION_LIST:{for(ULONG i=0;i<n;i++){DOT11_PRIVACY_EXEMPTION e;CP(&e,v+i*stride,sizeof(e));if(e.usEtherType!=0x888e&&e.usEtherType!=0x8e88)return NDIS_STATUS_NOT_SUPPORTED;if(e.usExemptionActionType>DOT11_EXEMPT_ON_KEY_MAPPING_KEY_UNAVAILABLE||e.usExemptionPacketType<1||e.usExemptionPacketType>3)return NDIS_STATUS_INVALID_DATA;}CP(c->exempt,v,n*stride);c->exemptN=n;break;}
 default:return NDIS_STATUS_NOT_SUPPORTED;}return NDIS_STATUS_SUCCESS;}
static NDIS_STATUS set(STA *s,IO *io){STA_CONFIG *c=&s->cfg;ULONG val=0;if(io->in>=4)CP(&val,io->buf,4);BOOLEAN b=io->in?io->buf[0]:FALSE;
 switch(io->oid){case OID_DOT11_SCAN_REQUEST:return scan_request(s,io);case OID_DOT11_FLUSH_BSS_LIST:s->bssN=s->visibleN=s->observedN=0;return NDIS_STATUS_SUCCESS;
 case OID_DOT11_CONNECT_REQUEST:if(!s->hw||!s->swOn)return NDIS_STATUS_DOT11_POWER_STATE_INVALID;if(s->scanning||s->joining||s->linked)return NDIS_STATUS_INVALID_STATE;if(!c->ssid.length||c->uc!=c->mc||!((c->auth==DOT11_AUTH_ALGO_80211_OPEN&&c->uc==DOT11_CIPHER_ALGO_NONE)||(c->auth==DOT11_AUTH_ALGO_RSNA_PSK&&c->uc==DOT11_CIPHER_ALGO_CCMP)))return NDIS_STATUS_INVALID_DATA;s->joining=TRUE;s->joinCmd=1;return NDIS_STATUS_SUCCESS;
 case OID_DOT11_DISCONNECT_REQUEST:if(!s->hw)return NDIS_STATUS_ADAPTER_NOT_READY;if(!s->linked&&!s->joining)return NDIS_STATUS_INVALID_STATE;s->disconnecting=TRUE;{NDIS_STATUS st=StaStatus(mw_disconnect(s->fm));if(st!=NDIS_STATUS_SUCCESS)s->disconnecting=FALSE;return st;}
 case OID_DOT11_CIPHER_DEFAULT_KEY:case OID_DOT11_CIPHER_KEY_MAPPING_KEY:return set_key(s,io);
 case OID_DOT11_PORT_STATE_NOTIFICATION:{if(io->in<sizeof(DOT11_PORT_STATE_NOTIFICATION))return need(io,sizeof(DOT11_PORT_STATE_NOTIFICATION));DOT11_PORT_STATE_NOTIFICATION p;CP(&p,io->buf,sizeof(p));if(!header(io,sizeof(p))||!s->linked||!EQ(p.PeerMac,s->peer.mac,6)||p.bOpen>1)return NDIS_STATUS_INVALID_DATA;if(p.bOpen&&c->auth==DOT11_AUTH_ALGO_RSNA_PSK&&!s->pairKey)return NDIS_STATUS_INVALID_STATE;NDIS_STATUS st=StaStatus(mw_set_port(s->fm,p.bOpen));if(st==NDIS_STATUS_SUCCESS)s->authorized=p.bOpen;io->read=sizeof(p);return st;}
 case OID_DOT11_DESIRED_SSID_LIST:case OID_DOT11_DESIRED_BSSID_LIST:case OID_DOT11_EXCLUDED_MAC_ADDRESS_LIST:case OID_DOT11_ENABLED_AUTHENTICATION_ALGORITHM:case OID_DOT11_ENABLED_UNICAST_CIPHER_ALGORITHM:case OID_DOT11_ENABLED_MULTICAST_CIPHER_ALGORITHM:case OID_DOT11_DESIRED_PHY_LIST:case OID_DOT11_PRIVACY_EXEMPTION_LIST:return set_list(s,io);
 case OID_DOT11_ASSOCIATION_PARAMS:{if(io->in<sizeof(DOT11_ASSOCIATION_PARAMS))return need(io,sizeof(DOT11_ASSOCIATION_PARAMS));DOT11_ASSOCIATION_PARAMS p;CP(&p,io->buf,sizeof(p));if(!header(io,sizeof(p))||p.uAssocRequestIEsLength>sizeof(c->ie)||!extent(io->in,p.uAssocRequestIEsOffset,p.uAssocRequestIEsLength,1)||(p.uAssocRequestIEsLength&&p.uAssocRequestIEsOffset<sizeof(p))||!sta_ies(io->buf+p.uAssocRequestIEsOffset,p.uAssocRequestIEsLength))return NDIS_STATUS_INVALID_DATA;if(s->joining||s->linked)return NDIS_STATUS_INVALID_STATE;CP(c->assocTarget,p.BSSID,6);c->ieLen=p.uAssocRequestIEsLength;CP(c->ie,io->buf+p.uAssocRequestIEsOffset,c->ieLen);io->read=io->in;return NDIS_STATUS_SUCCESS;}
 case OID_DOT11_MULTICAST_LIST:if(io->in%6||io->in>sizeof(s->mcast))return NDIS_STATUS_MULTICAST_FULL;for(ULONG i=0;i<io->in;i+=6)if(!(io->buf[i]&1))return NDIS_STATUS_INVALID_DATA;CP(s->mcast,io->buf,io->in);s->mcastN=io->in/6;io->read=io->in;return NDIS_STATUS_SUCCESS;
 case OID_DOT11_NIC_POWER_STATE:case OID_DOT11_SAFE_MODE_ENABLED:case OID_DOT11_HIDDEN_NETWORK_ENABLED:case OID_DOT11_EXCLUDE_UNENCRYPTED:case OID_DOT11_UNICAST_USE_GROUP_ENABLED:case OID_DOT11_MEDIA_STREAMING_ENABLED:
  if(!io->in)return need(io,1);if(b>1)return NDIS_STATUS_INVALID_DATA;io->read=1;if(io->oid==OID_DOT11_NIC_POWER_STATE){if(s->swOn==b&&(!b||s->hw||s->power!=NdisDeviceStateD0))return NDIS_STATUS_SUCCESS;NDIS_STATUS st=StaPower(s,b&&s->power==NdisDeviceStateD0);if(st==NDIS_STATUS_ADAPTER_NOT_READY&&s->retryStart)st=NDIS_STATUS_SUCCESS;if(st==NDIS_STATUS_SUCCESS){s->swOn=b;StaRadioState(s);}return st;}
  if(io->oid==OID_DOT11_EXCLUDE_UNENCRYPTED){c->excludeUnenc=b;return NDIS_STATUS_SUCCESS;}if(io->oid==OID_DOT11_HIDDEN_NETWORK_ENABLED){c->hidden=b;return NDIS_STATUS_SUCCESS;}if(io->oid==OID_DOT11_MEDIA_STREAMING_ENABLED){if(b)return NDIS_STATUS_NOT_SUPPORTED;c->stream=b;return NDIS_STATUS_SUCCESS;}return b?NDIS_STATUS_NOT_SUPPORTED:NDIS_STATUS_SUCCESS;
 case OID_DOT11_CURRENT_OPERATION_MODE:{DOT11_CURRENT_OPERATION_MODE p;if(io->in<sizeof(p))return need(io,sizeof(p));CP(&p,io->buf,sizeof(p));io->read=sizeof(p);return p.uCurrentOpMode==DOT11_OPERATION_MODE_EXTENSIBLE_STATION?NDIS_STATUS_SUCCESS:NDIS_STATUS_NOT_SUPPORTED;}
 case OID_DOT11_IBSS_PARAMS:return NDIS_STATUS_NOT_SUPPORTED;
 default:break;}
 if(io->in<4)return need(io,4);io->read=4;switch(io->oid){
 case OID_DOT11_CURRENT_PACKET_FILTER:if(val&~STA_DOT_FILTERS)return NDIS_STATUS_NOT_SUPPORTED;s->filter=ndis_filter(val);break;
 case OID_GEN_CURRENT_PACKET_FILTER:if(val&~STA_FILTERS)return NDIS_STATUS_NOT_SUPPORTED;s->filter=val;break;
 case OID_GEN_CURRENT_LOOKAHEAD:if(val>1500)return NDIS_STATUS_INVALID_DATA;s->lookahead=val;break;
 case OID_DOT11_AUTO_CONFIG_ENABLED:if(val&~3u)return NDIS_STATUS_INVALID_DATA;c->autoconfig=val;break;
 case OID_DOT11_DESIRED_BSS_TYPE:if(val!=dot11_BSS_type_infrastructure&&val!=dot11_BSS_type_any)return NDIS_STATUS_NOT_SUPPORTED;c->bssType=val;break;
 case OID_DOT11_CIPHER_DEFAULT_KEY_ID:if(val>=4)return NDIS_STATUS_INVALID_DATA;c->keyIndex=val;break;
 case OID_DOT11_CURRENT_PHY_ID:if(val>=STA_PHY_COUNT)return NDIS_STATUS_INVALID_DATA;c->phy=val;break;
 case OID_DOT11_UNREACHABLE_DETECTION_THRESHOLD:if(val!=2000)return NDIS_STATUS_NOT_SUPPORTED;break;
 case OID_DOT11_POWER_MGMT_REQUEST:if(val!=DOT11_POWER_SAVING_NO_POWER_SAVING)return NDIS_STATUS_NOT_SUPPORTED;break;
 case OID_PNP_SET_POWER:if(val<NdisDeviceStateD0||val>NdisDeviceStateD3)return NDIS_STATUS_INVALID_DATA;{
  BOOLEAN wasPresent = s->radioPresent;
  NDIS_STATUS st = StaPower(s, val == NdisDeviceStateD0 && s->swOn);
  if (st == NDIS_STATUS_ADAPTER_NOT_READY && s->retryStart) st = NDIS_STATUS_SUCCESS;
  if (st == NDIS_STATUS_SUCCESS) s->power = val;
  if (s->radioPresent != wasPresent) StaRadioState(s);
  return st;
 }
 default:return NDIS_STATUS_NOT_SUPPORTED;}return NDIS_STATUS_SUCCESS;}
static NDIS_STATUS method(STA *s,IO *io){if(io->oid==OID_DOT11_ENUM_BSS_LIST)return enum_bss(s,io);if(io->oid!=OID_DOT11_RESET_REQUEST)return NDIS_STATUS_NOT_SUPPORTED;
 DOT11_RESET_REQUEST p;if(io->in<sizeof(p))return need(io,sizeof(p));if(io->out<sizeof(DOT11_STATUS_INDICATION)){io->needed=sizeof(DOT11_STATUS_INDICATION);return NDIS_STATUS_BUFFER_TOO_SHORT;}CP(&p,io->buf,sizeof(p));if(p.dot11ResetType<dot11_reset_type_phy||p.dot11ResetType>dot11_reset_type_phy_and_mac||(!EQ(p.dot11MacAddress,StaZero,6)&&!EQ(p.dot11MacAddress,s->mac,6)))return NDIS_STATUS_INVALID_DATA;
 /* A reset flushes pending firmware operations and keys before restoring the requested power state. */
 StaStopOps(s,DOT11_ASSOC_STATUS_DISASSOCIATED_BY_RESET);StaPower(s,FALSE);if(p.bSetDefaultMIB&&p.dot11ResetType!=dot11_reset_type_phy)StaConfigReset(s);s->bssN=s->visibleN=s->observedN=0;DOT11_STATUS_INDICATION confirmation={DOT11_STATUS_RESET_CONFIRM,NDIS_STATUS_SUCCESS};if(s->swOn&&s->power==NdisDeviceStateD0)confirmation.ndisStatus=StaPower(s,TRUE);io->read=sizeof(p);return put(io,&confirmation,sizeof(confirmation));}
NDIS_STATUS StaOidWork(STA *s,PNDIS_OID_REQUEST r){IO io={0};NDIS_STATUS st;io.id=r->RequestId;switch(r->RequestType){
 case NdisRequestQueryInformation:case NdisRequestQueryStatistics:io.oid=r->DATA.QUERY_INFORMATION.Oid;io.buf=r->DATA.QUERY_INFORMATION.InformationBuffer;io.out=r->DATA.QUERY_INFORMATION.InformationBufferLength;st=query(s,&io);r->DATA.QUERY_INFORMATION.BytesWritten=io.written;r->DATA.QUERY_INFORMATION.BytesNeeded=io.needed;return st;
 case NdisRequestSetInformation:io.oid=r->DATA.SET_INFORMATION.Oid;io.buf=r->DATA.SET_INFORMATION.InformationBuffer;io.in=r->DATA.SET_INFORMATION.InformationBufferLength;st=set(s,&io);r->DATA.SET_INFORMATION.BytesRead=io.read;r->DATA.SET_INFORMATION.BytesNeeded=io.needed;return st;
 case NdisRequestMethod:io.oid=r->DATA.METHOD_INFORMATION.Oid;io.buf=r->DATA.METHOD_INFORMATION.InformationBuffer;io.in=r->DATA.METHOD_INFORMATION.InputBufferLength;io.out=r->DATA.METHOD_INFORMATION.OutputBufferLength;st=method(s,&io);r->DATA.METHOD_INFORMATION.BytesRead=io.read;r->DATA.METHOD_INFORMATION.BytesWritten=io.written;r->DATA.METHOD_INFORMATION.BytesNeeded=io.needed;return st;
 default:return NDIS_STATUS_NOT_SUPPORTED;}}

