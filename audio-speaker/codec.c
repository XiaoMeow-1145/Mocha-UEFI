#include "mocha_speaker.h"
#include "profiles.h"

#define RT 0x1c
static const UCHAR amp[2] = {0x34, 0x37};

/* Codec and amplifier registers are 16-bit big endian; CF_MEM uses 24-bit words. */
static NTSTATUS Get16(MOCHA_BOARD *b, UCHAR addr, UCHAR reg, USHORT *value)
{
    UCHAR data[2];
    TRY_IO(MochaBusGet(b, addr, reg, data, 2));
    *value = (USHORT)((data[0] << 8) | data[1]);
    return STATUS_SUCCESS;
}
static NTSTATUS Put16(MOCHA_BOARD *b, UCHAR addr, UCHAR reg, USHORT value)
{
    UCHAR data[2] = {(UCHAR)(value >> 8), (UCHAR)value};
    return MochaBusPut(b, addr, reg, data, 2);
}
static NTSTATUS Change16(MOCHA_BOARD *b, UCHAR addr, UCHAR reg, USHORT mask, USHORT value)
{
    USHORT prev;
    TRY_IO(Get16(b, addr, reg, &prev));
    return Put16(b, addr, reg, (USHORT)((prev & ~mask) | (value & mask)));
}
static NTSTATUS Wait16(MOCHA_BOARD *b, UCHAR addr, UCHAR reg, USHORT mask, USHORT value, ULONG ms)
{
    ULONG i;
    USHORT word;
    for (i = 0; i <= ms; ++i) {
        TRY_IO(Get16(b, addr, reg, &word));
        if ((word & mask) == value) return STATUS_SUCCESS;
        if (i < ms) DelayMs(1);
    }
    return STATUS_IO_TIMEOUT;
}

/* 0.5 dB/step. Immutable -48 dB DSP ceiling even with full-scale PCM. */
#define TFA_LEVEL 0x6000u
#define TFA_MUTE 0x0020u
#define TFA_ON   0x0018u /* AMPE and DCA */
#define TFA_SWS  0x1000u
#define TFA_READY_MASK 0xad7eu /* AREFS WDS ACS SPKS MTPB CLKS OCDS UVDS OVDS OTDS PLLS */
#define TFA_READY      0x805eu

static NTSTATUS Expect(MOCHA_BOARD *b, UCHAR addr, UCHAR reg, USHORT mask, USHORT value)
{
    USHORT word;
    TRY_IO(Get16(b,addr,reg,&word));
    return word!=0xffff && (word&mask)==value ? STATUS_SUCCESS : STATUS_DEVICE_PROTOCOL_ERROR;
}

typedef struct { UCHAR reg; USHORT value; } REG_VALUE;
static NTSTATUS RealtekOn(MOCHA_BOARD *b)
{
    /* Xiaomi rt5671.c init_list plus the active DAPM path from audio.mocha.xml. */
    static const REG_VALUE init[] = {
        {0xfc,0x0084},{0xdb,0},{0xdc,0x10},{0xdd,0x14},
        {0x6a,0x14},{0x6c,0x9a8a},{0x6a,0x3d},{0x6c,0x3e40},
        {0x6a,0x38},{0x6c,0x1fe1},{0x79,0x0101},{0x91,0x0c00},
        {0xc1,0x8000},{0xc2,0x0d00},{0x1c,0xafaf},{0x8a,0x8020}
    };
    ULONG i;
    USHORT pll1, pll2;
    switch (b->mclk) {
    case 12000000: pll1=0x4082; pll2=0xe000; break;
    case 13000000: pll1=0x3b82; pll2=0xe000; break;
    case 16800000: pll1=0x2502; pll2=0xb000; break;
    case 19200000: pll1=0x2a82; pll2=0xf000; break;
    default: return STATUS_DEVICE_CONFIGURATION_ERROR;
    }
    TRY_IO(Put16(b, RT, 0, 0));
    TRY_IO(Change16(b, RT, 0x63, 0x00d0, 0x0010)); /* probe: HP L/R off, VREF2 on */
    DelayMs(100);
    TRY_IO(Put16(b, RT, 0, 0));
    TRY_IO(Change16(b, RT, 0x63, 0xa810, 0xa810)); /* VREF1/2, MB, BG */
    DelayMs(10);
    TRY_IO(Change16(b, RT, 0x63, 0x4008, 0x4008));
    for (i=0; i<RTL_NUMBER_OF(init); i++) TRY_IO(Put16(b,RT,init[i].reg,init[i].value));
    TRY_IO(Change16(b, RT, 0x63, 7, 1)); /* probe LDO selection, not 5 */
    TRY_IO(Change16(b, RT, 0xfa, 1, 1));
    TRY_IO(Change16(b, RT, 0x80, 0xf800, 0)); /* select MCLK as PLL input */
    TRY_IO(Put16(b, RT, 0x81, pll1));
    TRY_IO(Put16(b, RT, 0x82, pll2));
    TRY_IO(Change16(b, RT, 0x64, 0x200, 0x200));
    DelayMs(10);
    TRY_IO(Change16(b, RT, 0x80, 0xc000, 0x4000)); /* PLL1 to SYSCLK, nominal 24.576 MHz */
    TRY_IO(Change16(b, RT, 0x70, 0x808f, 0)); /* AIF1 I2S master, NB/NF, 16-bit */
    TRY_IO(Change16(b, RT, 0x71, 0x808f, 0)); /* AIF2 I2S master to TFA */
    TRY_IO(Change16(b, RT, 0x73, 0x7f00, 0x1100)); /* 512fs sysclk, /2 each, AIF2 32fs */
    TRY_IO(Change16(b, RT, 0x2d, 0xf801, 0));
    TRY_IO(Change16(b, RT, 0x7f, 15, 0));
    TRY_IO(Change16(b, RT, 0x84, 0x0ff0, 0));
    TRY_IO(Change16(b, RT, 0x85, 0x00ff, 0));
    TRY_IO(Change16(b, RT, 0x1b, 0x77, 0)); /* IF1 DAC2 stereo -> DAC2 L/R */
    TRY_IO(Put16(b, RT, 0x1a, 0xafaf));
    TRY_IO(Change16(b, RT, 0x2b, 0x1050, 0x0040));
    TRY_IO(Change16(b, RT, 0x28, 0x5050, 0)); /* mono DAC mixers -> mono ADC1 L/R */
    TRY_IO(Change16(b, RT, 0x2f, 0x7300, 0x1000)); /* IF_ADC2 stereo -> IF2 */
    TRY_IO(Change16(b, RT, 0x83, 0x1800, 0x1800));
    TRY_IO(Change16(b, RT, 0x62, 0x6600, 0x6600));
    TRY_IO(Change16(b, RT, 0x61, 0xc0c0, 0xc0c0));
    TRY_IO(Change16(b, RT, 0x1d, 0x8080, 0));
    TRY_IO(Expect(b,RT,0x80,0xf800,0x4000));
    TRY_IO(Expect(b,RT,0x81,0xffff,pll1));
    TRY_IO(Expect(b,RT,0x82,0xf800,pll2));
    TRY_IO(Expect(b,RT,0x70,0x808f,0));
    TRY_IO(Expect(b,RT,0x71,0x808f,0));
    return Expect(b,RT,0x73,0x7f00,0x1100);
}

static NTSTATUS Patch(MOCHA_BOARD *b, UCHAR addr, const UCHAR *file, ULONG bytes)
{
    ULONG pos, count;
    UCHAR version[3];
    if (bytes < 6) return STATUS_INVALID_IMAGE_FORMAT;
    if (file[0] != 0xff) {
        /* OEM .patch header: chip revision, XMEM address and expected 24-bit word. */
        TRY_IO(Put16(b, addr, 0x70, 2));
        TRY_IO(Put16(b, addr, 0x71, (USHORT)((file[1]<<8) | file[2])));
        TRY_IO(MochaBusGet(b, addr, 0x72, version, 3));
        if (RtlCompareMemory(version, file+3, 3) != 3) return STATUS_REVISION_MISMATCH;
    }
    for (pos=6; pos<bytes; pos+=count) {
        if (bytes-pos < 2) return STATUS_INVALID_IMAGE_FORMAT;
        count = file[pos] | ((ULONG)file[pos+1]<<8);
        pos+=2;
        if (count < 2 || count > bytes-pos) return STATUS_INVALID_IMAGE_FORMAT;
        TRY_IO(MochaBusPut(b, addr, file[pos], file+pos+1, count-1));
    }
    return STATUS_SUCCESS;
}

static NTSTATUS Rpc(MOCHA_BOARD *b, UCHAR addr, UCHAR module, UCHAR param,
                    const UCHAR *data, ULONG bytes, PUCHAR readback)
{
    UCHAR header[7]={0,2,0,1,0,module,param}, status[3];
    TRY_IO(MochaBusPut(b,addr,0x70,header,sizeof(header)));
    if (!readback) TRY_IO(MochaBusPut(b,addr,0x72,data,bytes));
    TRY_IO(Put16(b,addr,0x70,0x0112));
    TRY_IO(Wait16(b,addr,0x73,0xff00,0x0100,15));
    header[3]=0;
    TRY_IO(MochaBusPut(b,addr,0x70,header,4));
    TRY_IO(MochaBusGet(b,addr,0x72,status,3));
    if (status[0] || status[1] || status[2]) return STATUS_DEVICE_PROTOCOL_ERROR;
    if (readback) {
        TRY_IO(Put16(b,addr,0x71,2));
        TRY_IO(MochaBusGet(b,addr,0x72,readback,bytes));
    }
    return STATUS_SUCCESS;
}
static NTSTATUS Profile(MOCHA_BOARD *b, UCHAR addr, UCHAR module, UCHAR param,
                        const UCHAR *data, ULONG bytes)
{
    UCHAR compare[sizeof(leftSpeaker)];
    if (bytes > sizeof(compare) || bytes % 3) return STATUS_INVALID_BUFFER_SIZE;
    TRY_IO(Rpc(b,addr,module,param,data,bytes,NULL));
    TRY_IO(Rpc(b,addr,module,param,data,bytes,compare));
    return RtlCompareMemory(data,compare,bytes)==bytes ? STATUS_SUCCESS : STATUS_DATA_ERROR;
}
static NTSTATUS PrepareAmp(MOCHA_BOARD *b, ULONG side)
{
    UCHAR addr=amp[side];
    USHORT sense;
    NTSTATUS status, restore;
    TRY_IO(Put16(b,addr,9,2)); /* reset I2C registers */
    TRY_IO(Put16(b,addr,9,0x8245)); /* DSP on, outputs off, PWDN */
    TRY_IO(Put16(b,addr,4,(USHORT)(side ? 0x8893 : 0x88ab)));
    TRY_IO(Put16(b,addr,5,0x13a2));       /* BSS threshold index 16, bypass clear */
    TRY_IO(Put16(b,addr,6,TFA_LEVEL|0x002f)); /* DSP muted and attenuated */
    TRY_IO(Put16(b,addr,7,0x8fdd));       /* 8.5 V, 1.9 A */
    TRY_IO(Put16(b,addr,8,0x3800));
    TRY_IO(Put16(b,addr,0x0a,(USHORT)(side ? 0x38c8 : 0x38d1)));
    TRY_IO(Put16(b,addr,0x0f,0x0040));
    TRY_IO(Put16(b,addr,0x49,0xad93));
    TRY_IO(Put16(b,addr,0x40,0x5a6b)); /* board mixer hidden register sequence; excludes MTP writes */
    status=Put16(b,addr,0x59,0x05cf);
    restore=Put16(b,addr,0x40,0);
    if (!NT_SUCCESS(status)) return status;
    if (!NT_SUCCESS(restore)) return restore;
    TRY_IO(Expect(b,addr,9,0x7d,0x45)); /* PWDN, CFE and AMPC, outputs off */
    TRY_IO(Expect(b,addr,6,0xffa0,TFA_LEVEL|TFA_MUTE));
    DelayMs(5);
    TRY_IO(Change16(b,addr,9,1,0));
    TRY_IO(Wait16(b,addr,0,0x8142,0x8042,25)); /* AREFS, CLKS, PLLS; MTP idle */
    TRY_IO(Expect(b,addr,0x80,3,3)); /* require factory OTC + MTPEX; read only */
    TRY_IO(Get16(b,addr,0x49,&sense));
    TRY_IO(Put16(b,addr,0x49,(USHORT)(sense|4)));
    status=Change16(b,addr,0x70,1,1);
    restore=Put16(b,addr,0x49,sense);
    if (!NT_SUCCESS(status)) return status;
    if (!NT_SUCCESS(restore)) return restore;
    TRY_IO(Wait16(b,addr,0,0x8142,0x8042,25));
    TRY_IO(Patch(b,addr,bootPatch,sizeof(bootPatch)));
    TRY_IO(Patch(b,addr,romPatch,sizeof(romPatch)));
    TRY_IO(Change16(b,addr,6,0xffa0,TFA_LEVEL|TFA_MUTE)); /* ROM wrote AUDIO_CTR while AMPE was off */
    TRY_IO(Profile(b,addr,0x81,6,side?rightSpeaker:leftSpeaker,sizeof(leftSpeaker)));
    TRY_IO(Profile(b,addr,0x81,0x0e,config,sizeof(config)));
    TRY_IO(Profile(b,addr,0x81,0x0d,side?rightPreset:leftPreset,sizeof(leftPreset)));
    TRY_IO(Profile(b,addr,0x82,0,musicEq,sizeof(musicEq)));
    TRY_IO(Change16(b,addr,9,0x20,0x20)); /* latch settings, use factory Re */
    return STATUS_SUCCESS;
}

static NTSTATUS CheckSide(MOCHA_BOARD *b, ULONG side, BOOLEAN active)
{
    UCHAR addr=amp[side], dsp[3];
    TRY_IO(Expect(b,addr,0,TFA_READY_MASK,TFA_READY));
    /* Pinned tfa98xx_check_error: DSP crash sentinel at memory word 0x666. */
    TRY_IO(Put16(b,addr,0x70,0));
    TRY_IO(Put16(b,addr,0x71,0x666));
    TRY_IO(MochaBusGet(b,addr,0x72,dsp,3));
    if ((dsp[0]==0x7f || dsp[0]==0xff) && dsp[1]==0xff && dsp[2]==0xff) return STATUS_IO_DEVICE_ERROR;
    TRY_IO(Expect(b,addr,0x80,3,3));
    /* DSP enabled/configured, DSP controls amplifier, no bypass, correct
     * stereo input/outputs and OEM battery/boost limits, fixed gain. */
    TRY_IO(Expect(b,addr,9,0x7d,(USHORT)(0x64 | (active ? TFA_ON : 0))));
    TRY_IO(Expect(b,addr,4,0xffff,(USHORT)(side ? 0x8893 : 0x88ab)));
    TRY_IO(Expect(b,addr,0x0a,0xffff,(USHORT)(side ? 0x38c8 : 0x38d1)));
    TRY_IO(Expect(b,addr,5,0xffff,0x13a2));
    TRY_IO(Expect(b,addr,7,0xffff,0x8fdd));
    return Expect(b,addr,6,0xffa0,(USHORT)(TFA_LEVEL | (active ? 0 : TFA_MUTE)));
}

NTSTATUS MochaAmpsCheck(MOCHA_BOARD *b)
{
    if (b->validAmps!=3) return STATUS_DEVICE_NOT_READY;
    TRY_IO(CheckSide(b,0,TRUE));
    return CheckSide(b,1,TRUE);
}

static NTSTATUS EnablePair(MOCHA_BOARD *b)
{
    ULONG i;
    if (b->validAmps!=3) return STATUS_DEVICE_NOT_READY;
    for (i=0;i<2;++i) TRY_IO(CheckSide(b,i,FALSE));
    /* Both soft mutes remain asserted until BOTH stages acknowledge enable. */
    for (i=0;i<2;++i) {
        TRY_IO(Change16(b,amp[i],9,TFA_ON,TFA_ON));
        TRY_IO(Expect(b,amp[i],9,0x7d,0x7c));
    }
    for (i=0;i<2;++i) TRY_IO(Expect(b,amp[i],0,TFA_READY_MASK,TFA_READY));
    for (i=0;i<2;++i) TRY_IO(Change16(b,amp[i],6,TFA_MUTE,0));
    return MochaAmpsCheck(b);
}

NTSTATUS MochaAmpsMute(MOCHA_BOARD *b, BOOLEAN mute)
{
    ULONG i;
    NTSTATUS status=STATUS_SUCCESS, s;
    if (!mute) {
        status=EnablePair(b);
        if (NT_SUCCESS(status)) return status;
        /* A bus error on the second side must also park the first. */
    }
    for (i=0;i<2;++i) if (b->touchedAmps&(1u<<i)) {
        s=Change16(b,amp[i],6,0xffa0,TFA_LEVEL|TFA_MUTE);
        if (!NT_SUCCESS(s)) status=s;
    }
    for (i=0;i<2;++i) if (b->touchedAmps&(1u<<i)) {
        s=Change16(b,amp[i],9,TFA_ON,0);
        if (!NT_SUCCESS(s)) status=s;
    }
    for (i=0;i<2;++i) if (b->touchedAmps&(1u<<i)) {
        s=Expect(b,amp[i],9,TFA_ON,0);
        if (NT_SUCCESS(s)) s=Wait16(b,amp[i],0,TFA_SWS,0,100);
        if (!NT_SUCCESS(s)) status=s;
    }
    return status;
}

NTSTATUS MochaAmpsOff(MOCHA_BOARD *b)
{
    ULONG i;
    NTSTATUS status, s;
    if (!b->touchedAmps) return STATUS_SUCCESS;
    status=MochaAmpsMute(b,TRUE);
    b->validAmps=0;
    for (i=0;i<2;++i) if (b->touchedAmps&(1u<<i)) {
        s=Change16(b,amp[i],9,TFA_ON|1,1);
        if (NT_SUCCESS(s)) s=Expect(b,amp[i],9,TFA_ON|1,1);
        if (NT_SUCCESS(s)) s=Wait16(b,amp[i],0,TFA_SWS,0,100);
        if (NT_SUCCESS(s)) b->touchedAmps&=(UCHAR)~(1u<<i);
        else status=s;
    }
    DelayMs(5); /* keep serial clocks up after the last PWDN request */
    return status;
}

NTSTATUS MochaParkPair(MOCHA_BOARD *b)
{
    ULONG i;
    for (i=0;i<2;++i) TRY_IO(Expect(b,amp[i],3,0xff,romPatch[0]));
    b->touchedAmps=3;
    return MochaAmpsOff(b); /* standby registers need no serial clock */
}

NTSTATUS MochaCodecOn(MOCHA_BOARD *b)
{
    ULONG i;
    USHORT vendor, device;
    TRY_IO(Get16(b,RT,0xfe,&vendor));
    TRY_IO(Get16(b,RT,0xff,&device));
    if (vendor!=0x10ec || !device || device==0xffff) return STATUS_NO_SUCH_DEVICE;
    b->codecOn=TRUE;
    TRY_IO(RealtekOn(b));
    for (i=0;i<2;++i) {
        b->touchedAmps|=(UCHAR)(1u<<i);
        TRY_IO(PrepareAmp(b,i));
        b->validAmps|=(UCHAR)(1u<<i);
    }
    return STATUS_SUCCESS;
}

NTSTATUS MochaCodecOff(MOCHA_BOARD *b)
{
    if (b->touchedAmps) return STATUS_DEVICE_BUSY;
    if (!b->codecOn) return STATUS_SUCCESS;
    /* rt5671_set_bias_level(OFF): switch to RC before dropping PLL/digital power. */
    TRY_IO(Change16(b,RT,0x80,0xc000,0x8000));
    TRY_IO(Put16(b,RT,0x73,0x7770));
    TRY_IO(Change16(b,RT,0x93,0x30,0x30));
    TRY_IO(Change16(b,RT,0xfa,1,0));
    TRY_IO(Put16(b,RT,0x61,0));
    TRY_IO(Put16(b,RT,0x62,1));
    TRY_IO(Put16(b,RT,0x66,0));
    TRY_IO(Put16(b,RT,0x65,1));
    TRY_IO(Put16(b,RT,0x63,0x2001));
    TRY_IO(Put16(b,RT,0x64,4));
    b->codecOn=FALSE;
    return STATUS_SUCCESS;
}
