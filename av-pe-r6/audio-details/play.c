#include "spk.h"
#include "tone.h"
#include <audioclient.h>
#include <ks.h>
#include <ksmedia.h>
#include <string.h>

/* Only native shared-mode L/R PCM16 or the normal float32 mixer representation.
 * No default-device fallback, format conversion flags, effects, volume/gain changes or replay. */
static int mix_kind(const WAVEFORMATEX *fmt) {
    if (!fmt || fmt->nChannels!=2 || fmt->nSamplesPerSec!=SPK_RATE) return 0;
    WORD tag=fmt->wFormatTag,bits=fmt->wBitsPerSample;
    if (tag==WAVE_FORMAT_EXTENSIBLE) {
        if (fmt->cbSize!=sizeof(WAVEFORMATEXTENSIBLE)-sizeof(*fmt)) return 0;
        const WAVEFORMATEXTENSIBLE *x=(const WAVEFORMATEXTENSIBLE*)fmt;
        if (x->dwChannelMask!=3 || x->Samples.wValidBitsPerSample!=bits || x->SubFormat.Data1>0xffff) return 0;
        GUID expect={x->SubFormat.Data1,0,0x10,{0x80,0,0,0xaa,0,0x38,0x9b,0x71}};
        if (memcmp(&expect,&x->SubFormat,sizeof(expect))) return 0;
        tag=(WORD)x->SubFormat.Data1;
    }
    if (fmt->nBlockAlign!=2*(bits/8) || fmt->nAvgBytesPerSec!=SPK_RATE*fmt->nBlockAlign) return 0;
    if (tag==WAVE_FORMAT_PCM && bits==16) return 2;
    if (tag==WAVE_FORMAT_IEEE_FLOAT && bits==32) return 4;
    return 0;
}
static HRESULT queue(IAudioRenderClient *writer,int kind,UINT32 offset,UINT32 n) {
    BYTE *p=NULL; HRESULT hr=IAudioRenderClient_GetBuffer(writer,n,&p);
    if (FAILED(hr)) return hr;
    if (!p) { IAudioRenderClient_ReleaseBuffer(writer,0,0); return E_POINTER; }
    for (UINT32 i=0;i<n;i++) for (unsigned ch=0;ch<2;ch++) {
        int16_t s=tone_sample(offset+i,ch);
        if (kind==2) { memcpy(p,&s,2); p+=2; }
        else { float v=(float)s*(1.0f/32768.0f); memcpy(p,&v,4); p+=4; }
    }
    return IAudioRenderClient_ReleaseBuffer(writer,n,0);
}
#define AUDIO_STEP(label,op) do { hr=(op); if (FAILED(hr)) {r=audio_failure(label,hr,SPK_PLAY_FAILED); goto done;} } while(0)
int play_sequence(void *context) {
    struct spk *ctx=context; IAudioClient *client=NULL; IAudioRenderClient *writer=NULL; IAudioClock *clock=NULL;
    WAVEFORMATEX *fmt=NULL; HRESULT hr; UINT32 capacity=0,sent=0,pad=0; UINT64 before=0,now=0;
    int r=SPK_PLAY_FAILED,started=0,kind; DWORD t;
    AUDIO_STEP("open bound WASAPI client",IMMDevice_Activate(ctx->endpoint,&IID_IAudioClient,CLSCTX_INPROC_SERVER,NULL,(void **)&client));
    AUDIO_STEP("GetMixFormat",IAudioClient_GetMixFormat(client,&fmt));
    if (!(kind=mix_kind(fmt))) { note("no supported 48000 Hz stereo mix; no audio submitted"); goto done; }
    AUDIO_STEP("Initialize shared",IAudioClient_Initialize(client,AUDCLNT_SHAREMODE_SHARED,AUDCLNT_STREAMFLAGS_NOPERSIST,2500000,0,fmt,NULL));
    AUDIO_STEP("GetBufferSize",IAudioClient_GetBufferSize(client,&capacity));
    if (!capacity || capacity>2*SPK_RATE) { note("unusable audio buffer"); goto done; }
    AUDIO_STEP("render service",IAudioClient_GetService(client,&IID_IAudioRenderClient,(void **)&writer));
    AUDIO_STEP("clock service",IAudioClient_GetService(client,&IID_IAudioClock,(void **)&clock));
    sent=capacity<SPK_FRAMES?capacity:SPK_FRAMES;
    AUDIO_STEP("prefill",queue(writer,kind,0,sent));
    AUDIO_STEP("initial padding",IAudioClient_GetCurrentPadding(client,&pad));
    if (pad!=sent) { note("initial padding mismatch"); goto done; }
    AUDIO_STEP("initial clock",IAudioClock_GetPosition(clock,&before,NULL));
    AUDIO_STEP("Start",IAudioClient_Start(client)); started=1; t=GetTickCount();
    while (GetTickCount()-t<6000) {
        Sleep(3);
        AUDIO_STEP("padding",IAudioClient_GetCurrentPadding(client,&pad));
        if (pad>capacity || (!pad && sent<SPK_FRAMES)) { note("invalid padding or underrun"); goto done; }
        if (sent<SPK_FRAMES && pad<capacity) {
            UINT32 n=capacity-pad; if (n>SPK_FRAMES-sent) n=SPK_FRAMES-sent;
            AUDIO_STEP("submit",queue(writer,kind,sent,n)); sent+=n;
        } else if (sent==SPK_FRAMES && !pad) {
            AUDIO_STEP("played clock",IAudioClock_GetPosition(clock,&now,NULL));
            if (hr==S_OK && now>before) { r=SPK_OK; break; }
        }
    }
    if (r!=SPK_OK) { note("audio did not drain with advancing clock"); r=SPK_TIMEOUT; }
done:
    if (started && FAILED(hr=IAudioClient_Stop(client))) r=audio_failure("Stop",hr,SPK_PLAY_FAILED);
    if (clock) IAudioClock_Release(clock);
    if (writer) IAudioRenderClient_Release(writer);
    CoTaskMemFree(fmt);
    if (client) IAudioClient_Release(client);
    if (r==SPK_OK) note("played_frames=%u peak=512/32768 stopped=1; listening evidence still required",sent);
    return r;
}
