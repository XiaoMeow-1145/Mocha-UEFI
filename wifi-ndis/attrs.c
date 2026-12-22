#include "sta.h"
DOT11_AUTH_CIPHER_PAIR StaPairs[2]={{DOT11_AUTH_ALGO_80211_OPEN,DOT11_CIPHER_ALGO_NONE},{DOT11_AUTH_ALGO_RSNA_PSK,DOT11_CIPHER_ALGO_CCMP}};
const UCHAR StaRates[12]={2,4,11,22,12,18,24,36,48,72,96,108};
const UCHAR StaZero[6]={0}, StaBroadcast[6]={255,255,255,255,255,255};
void StaConfigReset(STA *s){
 STA_CONFIG *c=&s->cfg; Z(c);c->autoconfig=DOT11_PHY_AUTO_CONFIG_ENABLED_FLAG|DOT11_MAC_AUTO_CONFIG_ENABLED_FLAG;
 c->desiredPhy=DOT11_PHY_ID_ANY;c->bssType=dot11_BSS_type_infrastructure;c->auth=StaPairs[0].AuthAlgoId;
 c->uc=c->mc=DOT11_CIPHER_ALGO_NONE;c->unreachable=2000;CP(c->target,StaBroadcast,6);CP(c->assocTarget,StaBroadcast,6);
}
void StaCaps(DOT11_EXTSTA_CAPABILITY *p){Z(p);DOT_HDR(p);p->uScanSSIDListSize=p->uDesiredBSSIDListSize=p->uDesiredSSIDListSize=1;
 p->uExcludedMacAddressListSize=STA_MAX_EXCLUDE;p->uPrivacyExemptionListSize=STA_MAX_EXEMPT;p->uKeyMappingTableSize=1;p->uDefaultKeyTableSize=4;}
void StaPhy(DOT11_PHY_ATTRIBUTES *p,ULONG index){
 Z(p);DOT_HDR(p);p->PhyType=index?dot11_phy_type_ofdm:dot11_phy_type_erp;p->bHardwarePhyState=p->bSoftwarePhyState=TRUE;
 p->uMPDUMaxLength=STA_WIFI_MAX;p->TempType=dot11_temp_type_unknown;p->DiversitySupport=dot11_diversity_support_unknown;
 if(index)p->OFDMAttributes.uFrequencyBandsSupported=DOT11_FREQUENCY_BANDS_LOWER|DOT11_FREQUENCY_BANDS_MIDDLE|DOT11_FREQUENCY_BANDS_UPPER;
 else {p->ERPAttributes.bShortSlotTimeOptionImplemented=TRUE;p->ERPAttributes.bShortPreambleOptionImplemented=TRUE;}
 for(ULONG i=index?4:0;i<NUM(StaRates);i++){ULONG j=p->uNumDataRateMappingEntries++;UCHAR rate=StaRates[i];p->DataRateMappingEntries[j].ucDataRateIndex=rate;p->DataRateMappingEntries[j].usDataRateValue=rate;p->SupportedDataRatesValue.ucSupportedRxDataRatesValue[j]=rate;p->SupportedDataRatesValue.ucSupportedTxDataRatesValue[j]=rate;}
}
NDIS_STATUS StaAttributes(STA *s){
 NDIS_MINIPORT_ADAPTER_GENERAL_ATTRIBUTES g={0};NDIS_PM_CAPABILITIES pm={0};NDIS_MINIPORT_ADAPTER_NATIVE_802_11_ATTRIBUTES n={0};DOT11_EXTSTA_ATTRIBUTES e={0};
 DOT11_PHY_ATTRIBUTES *phys=ExAllocatePoolWithTag(NonPagedPoolNx,STA_PHY_COUNT*sizeof(*phys),STA_TAG);NDIS_STATUS status;
 if(!phys)return NDIS_STATUS_RESOURCES;
 HDR(&g,NDIS_OBJECT_TYPE_MINIPORT_ADAPTER_GENERAL_ATTRIBUTES,2,NDIS_SIZEOF_MINIPORT_ADAPTER_GENERAL_ATTRIBUTES_REVISION_2);
 HDR(&pm,NDIS_OBJECT_TYPE_DEFAULT,2,NDIS_SIZEOF_NDIS_PM_CAPABILITIES_REVISION_2);g.PowerManagementCapabilitiesEx=&pm;
 g.MediaType=NdisMediumNative802_11;g.PhysicalMediumType=NdisPhysicalMediumNative802_11;g.MtuSize=1500;
 g.MaxXmitLinkSpeed=g.MaxRcvLinkSpeed=54000000;g.XmitLinkSpeed=g.RcvLinkSpeed=NDIS_LINK_SPEED_UNKNOWN;
 g.MediaConnectState=MediaConnectStateDisconnected;g.MediaDuplexState=MediaDuplexStateHalf;g.LookaheadSize=1500;
 g.MacOptions=NDIS_MAC_OPTION_COPY_LOOKAHEAD_DATA|NDIS_MAC_OPTION_NO_LOOPBACK;g.SupportedPacketFilters=STA_FILTERS;
 g.MaxMulticastListSize=STA_MAX_MCAST;g.MacAddressLength=6;CP(g.CurrentMacAddress,s->mac,6);CP(g.PermanentMacAddress,s->mac,6);
 g.AccessType=NET_IF_ACCESS_BROADCAST;g.DirectionType=NET_IF_DIRECTION_SENDRECEIVE;g.ConnectionType=NET_IF_CONNECTION_DEDICATED;
 g.IfType=IF_TYPE_IEEE80211;g.IfConnectorPresent=TRUE;g.SupportedStatistics=NDIS_STATISTICS_XMIT_OK_SUPPORTED|NDIS_STATISTICS_RCV_OK_SUPPORTED|NDIS_STATISTICS_XMIT_ERROR_SUPPORTED|NDIS_STATISTICS_RCV_DISCARDS_SUPPORTED;
 g.SupportedOidList=(PNDIS_OID)StaOids;g.SupportedOidListLength=StaOidBytes;g.SupportedPauseFunctions=NdisPauseFunctionsUnsupported;
 status=NdisMSetMiniportAttributes(s->handle,(PNDIS_MINIPORT_ADAPTER_ATTRIBUTES)&g);
 if(status==NDIS_STATUS_SUCCESS){
  for(ULONG i=0;i<STA_PHY_COUNT;i++){StaPhy(phys+i,i);phys[i].bHardwarePhyState=s->radioPresent;phys[i].bSoftwarePhyState=s->swOn;}
  HDR(&n,NDIS_OBJECT_TYPE_MINIPORT_ADAPTER_NATIVE_802_11_ATTRIBUTES,3,NDIS_SIZEOF_MINIPORT_ADAPTER_NATIVE_802_11_ATTRIBUTES_REVISION_3);
  n.OpModeCapability=DOT11_OPERATION_MODE_EXTENSIBLE_STATION;n.NumOfTXBuffers=STA_MAX_TX;n.NumOfRXBuffers=1;n.NumSupportedPhys=STA_PHY_COUNT;n.SupportedPhyAttributes=phys;n.ExtSTAAttributes=&e;
  HDR(&e,NDIS_OBJECT_TYPE_DEFAULT,3,RTL_SIZEOF_THROUGH_FIELD(DOT11_EXTSTA_ATTRIBUTES,pInfraSupportedMcastMgmtAlgoPairs));
  e.uDesiredBSSIDListSize=e.uScanSSIDListSize=e.uDesiredSSIDListSize=1;e.uExcludedMacAddressListSize=STA_MAX_EXCLUDE;e.uPrivacyExemptionListSize=STA_MAX_EXEMPT;e.uKeyMappingTableSize=1;e.uDefaultKeyTableSize=4;
  e.uInfraNumSupportedUcastAlgoPairs=e.uInfraNumSupportedMcastAlgoPairs=NUM(StaPairs);e.pInfraSupportedUcastAlgoPairs=e.pInfraSupportedMcastAlgoPairs=StaPairs;
  status=NdisMSetMiniportAttributes(s->handle,(PNDIS_MINIPORT_ADAPTER_ATTRIBUTES)&n);
 }
 ExFreePoolWithTag(phys,STA_TAG);return status;
}
