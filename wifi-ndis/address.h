#ifndef MOCHA_WIFI_NDIS_ADDRESS_H
#define MOCHA_WIFI_NDIS_ADDRESS_H

#include <ndis.h>

_IRQL_requires_(PASSIVE_LEVEL)
NDIS_STATUS StaReadAddress(NDIS_HANDLE miniport, UCHAR address[6]);

#endif
