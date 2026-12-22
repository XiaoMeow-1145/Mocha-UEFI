#ifndef MOCHA_STA_FRAMES_H
#define MOCHA_STA_FRAMES_H
/* The only wire format outside FullMAC is a managed, infrastructure STA MSDU. */
#define STA_WIFI_MAX 1560u
#define STA_ETH_MAX 1518u
int sta_ies(const unsigned char *p,unsigned n);
unsigned sta_frequency(unsigned channel); /* kHz, not MHz */
unsigned sta_to_eth(unsigned char *out,const unsigned char *wifi,unsigned n,const unsigned char mac[6],const unsigned char ap[6]);
unsigned sta_from_eth(unsigned char *out,const unsigned char *eth,unsigned n,const unsigned char ap[6],unsigned seq);
int sta_eapol(const unsigned char *eth,unsigned n);
int sta_rsn_ccmp(const unsigned char *ies,unsigned n);
#endif
