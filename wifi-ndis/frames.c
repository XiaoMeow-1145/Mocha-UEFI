#include "frames.h"
static void cp(unsigned char *d,const unsigned char *s,unsigned n){while(n--)*d++=*s++;}
static int eq(const unsigned char *a,const unsigned char *b,unsigned n){while(n--)if(*a++!=*b++)return 0;return 1;}
int sta_ies(const unsigned char *p,unsigned n){while(n){if(!p||n<2||(unsigned)p[1]+2>n)return 0; unsigned k=p[1]+2;p+=k;n-=k;}return 1;}
unsigned sta_frequency(unsigned c){if(c>=1&&c<=13)return 2407000+5000*c;if(c==14)return 2484000;if(c>=32&&c<=177)return 5000000+5000*c;return 0;}
int sta_eapol(const unsigned char *eth,unsigned n){return n>=14 && eth[12]==0x88 && eth[13]==0x8e;}
static unsigned le(const unsigned char *p){return p[0]+256u*p[1];}
int sta_rsn_ccmp(const unsigned char *p,unsigned n){static const unsigned char ccmp[]={0,15,172,4},psk[]={0,15,172,2};if(!sta_ies(p,n))return 0;while(n){unsigned k=p[1];if(p[0]==48){const unsigned char *v=p+2;unsigned m,count,i;int pair=0,auth=0;if(k<8||le(v)!=1||!eq(v+2,ccmp,4))return 0;count=le(v+6);v+=8;m=k-8;if(count>m/4)return 0;for(i=0;i<count;i++,v+=4,m-=4)if(eq(v,ccmp,4))pair=1;if(m<2)return 0;count=le(v);v+=2;m-=2;if(count>m/4)return 0;for(i=0;i<count;i++,v+=4,m-=4)if(eq(v,psk,4))auth=1;return pair&&auth;}p+=k+2;n-=k+2;}return 0;}
/* Reject management/control, DS-to-DS, fragmented, A-MSDU, HTC and spoofed SA/BSSID. */
unsigned sta_to_eth(unsigned char *out,const unsigned char *w,unsigned n,const unsigned char mac[6],const unsigned char ap[6]){
 if(n<32||n>STA_WIFI_MAX||(w[0]!=0x08&&w[0]!=0x88)||(w[1]&0x87)!=1||(w[22]&15)||!eq(w+4,ap,6)||!eq(w+10,mac,6))return 0;
 unsigned h=(w[0]&0x80)?26:24;if(n<h+8||(h==26&&(w[24]&0x80)))return 0;
 const unsigned char *p=w+h;if(p[0]!=0xaa||p[1]!=0xaa||p[2]!=3||p[3]||p[4]||(p[5]!=0&&p[5]!=0xf8)||n-h-8>STA_ETH_MAX-14||(p[6]*256u+p[7])<1536)return 0;
 cp(out,w+16,6);cp(out+6,w+10,6);cp(out+12,p+6,n-h-6);return n-h+6;
}
unsigned sta_from_eth(unsigned char *out,const unsigned char *e,unsigned n,const unsigned char ap[6],unsigned seq){if(n<14||n>STA_ETH_MAX||(e[12]*256u+e[13])<1536)return 0;out[0]=8;out[1]=2;out[2]=out[3]=0;cp(out+4,e,6);cp(out+10,ap,6);cp(out+16,e+6,6);out[22]=(unsigned char)(seq<<4);out[23]=(unsigned char)(seq>>4);const unsigned char snap[]={0xaa,0xaa,3,0,0,0};cp(out+24,snap,6);if((e[12]==0x81&&e[13]==0x37)||(e[12]==0x80&&e[13]==0xf3))out[29]=0xf8;cp(out+30,e+12,n-12);return n+18;}
