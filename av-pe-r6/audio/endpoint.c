#include <initguid.h>
#include "spk.h"
#include <audioclient.h>
#include <devicetopology.h>

static const PROPERTYKEY instance_key={{0x78c34fc8,0x104a,0x4aca,{0x9e,0xa4,0x52,0x4d,0x52,0x99,0x6e,0x57}},256};
int audio_failure(const char *where,HRESULT hr,int fallback) {
    note("%s hr=0x%08lx",where,(DWORD)hr);
    if (hr==AUDCLNT_E_SERVICE_NOT_RUNNING || hr==REGDB_E_CLASSNOTREG || hr==HRESULT_FROM_WIN32(RPC_S_SERVER_UNAVAILABLE) ||
        hr==HRESULT_FROM_WIN32(ERROR_MOD_NOT_FOUND) || hr==CO_E_SERVER_EXEC_FAILURE) return SPK_STACK;
    return fallback;
}
/* Never infer a controller from a friendly name, default device or endpoint ID syntax. */
static int speaker_on(IMMDeviceEnumerator *en,IMMDevice *ep,const WCHAR *board) {
    IPropertyStore *store=NULL,*adapter_props=NULL; IDeviceTopology *top=NULL; IConnector *con=NULL,*peer=NULL;
    IMMDevice *adapter=NULL; IPart *part=NULL; IKsJackDescription *jack=NULL;
    PROPVARIANT form={0},instance={0}; LPWSTR id=NULL; UINT n=0; KSJACK_DESCRIPTION desc={0}; int pass=0;
    if (FAILED(IMMDevice_OpenPropertyStore(ep,STGM_READ,&store)) ||
        FAILED(IPropertyStore_GetValue(store,&PKEY_AudioEndpoint_FormFactor,&form)) || form.vt!=VT_UI4 || form.ulVal!=Speakers) goto done;
    if (FAILED(IMMDevice_Activate(ep,&IID_IDeviceTopology,CLSCTX_INPROC_SERVER,NULL,(void **)&top)) ||
        FAILED(IDeviceTopology_GetConnectorCount(top,&n)) || n!=1 || FAILED(IDeviceTopology_GetConnector(top,0,&con)) ||
        FAILED(IConnector_GetDeviceIdConnectedTo(con,&id)) || !id || FAILED(IMMDeviceEnumerator_GetDevice(en,id,&adapter)) ||
        FAILED(IMMDevice_OpenPropertyStore(adapter,STGM_READ,&adapter_props)) ||
        FAILED(IPropertyStore_GetValue(adapter_props,&instance_key,&instance)) || instance.vt!=VT_LPWSTR ||
        !instance.pwszVal || lstrcmpiW(instance.pwszVal,board)) goto done;
    /* Frozen driver's outward-facing pin advertises one connected integrated stereo jack. */
    if (FAILED(IConnector_GetConnectedTo(con,&peer)) || FAILED(IConnector_QueryInterface(peer,&IID_IPart,(void **)&part)) ||
        FAILED(IPart_Activate(part,CLSCTX_INPROC_SERVER,&IID_IKsJackDescription,(void **)&jack)) ||
        FAILED(IKsJackDescription_GetJackCount(jack,&n)) || n!=1 || FAILED(IKsJackDescription_GetJackDescription(jack,0,&desc))) {
        note("board endpoint lacks verifiable jack metadata"); goto done;
    }
    pass=desc.IsConnected && desc.GenLocation==eGenLocInternal && desc.PortConnection==ePortConnIntegratedDevice &&
         desc.ChannelMapping==(SPEAKER_FRONT_LEFT|SPEAKER_FRONT_RIGHT);
    if (!pass) note("board jack is not connected internal L/R");
done:
    if (jack) IKsJackDescription_Release(jack);
    if (part) IPart_Release(part);
    if (peer) IConnector_Release(peer);
    PropVariantClear(&instance); PropVariantClear(&form);
    if (adapter_props) IPropertyStore_Release(adapter_props);
    if (adapter) IMMDevice_Release(adapter);
    CoTaskMemFree(id);
    if (con) IConnector_Release(con);
    if (top) IDeviceTopology_Release(top);
    if (store) IPropertyStore_Release(store);
    return pass;
}
int bind_speaker(void *context,int repeat) {
    struct spk *ctx=context; WCHAR board[SPK_INST_CAP]={0};
    int r=board_id(board); if (r) return r;
    if (repeat && lstrcmpiW(ctx->instance,board)) { note("board instance changed"); return SPK_NO_ENDPOINT; }
    if ((r=stack_running())!=SPK_OK) return r;
    HRESULT hr;
    if (!ctx->enumerator && FAILED(hr=CoCreateInstance(&CLSID_MMDeviceEnumerator,NULL,CLSCTX_INPROC_SERVER,&IID_IMMDeviceEnumerator,(void **)&ctx->enumerator)))
        return audio_failure("MMDeviceEnumerator",hr,SPK_STACK);
    IMMDeviceCollection *list=NULL; IMMDevice *candidate=NULL,*item=NULL; LPWSTR id=NULL;
    UINT count=0,matched=0;
    if (FAILED(hr=IMMDeviceEnumerator_EnumAudioEndpoints(ctx->enumerator,eRender,DEVICE_STATE_ACTIVE,&list))) return audio_failure("EnumAudioEndpoints",hr,SPK_STACK);
    if (FAILED(hr=IMMDeviceCollection_GetCount(list,&count)) || count>256) { r=audio_failure("endpoint inventory",hr,SPK_STACK); goto done; }
    for (UINT i=0;i<count;i++) {
        if (FAILED(hr=IMMDeviceCollection_Item(list,i,&item))) { r=audio_failure("endpoint disappeared",hr,SPK_NO_ENDPOINT); goto done; }
        if (speaker_on(ctx->enumerator,item,board)) {
            if (++matched>1) { r=SPK_AMBIGUOUS; goto done; }
            candidate=item; item=NULL;
        }
        if (item) { IMMDevice_Release(item); item=NULL; }
    }
    note("active_render=%u bound_integrated_speaker=%u",count,matched);
    if (!candidate || FAILED(IMMDevice_GetId(candidate,&id)) || !id || !*id) { r=SPK_NO_ENDPOINT; goto done; }
    if (repeat && lstrcmpW(ctx->endpoint_id,id)) { note("speaker endpoint changed"); r=SPK_NO_ENDPOINT; goto done; }
    if (!repeat) {
        wide_note("speaker.endpoint",id); lstrcpynW(ctx->instance,board,SPK_INST_CAP);
        ctx->endpoint_id=id; id=NULL;
    }
    if (ctx->endpoint) IMMDevice_Release(ctx->endpoint);
    ctx->endpoint=candidate; candidate=NULL; r=SPK_OK;
done:
    CoTaskMemFree(id);
    if (item) IMMDevice_Release(item);
    if (candidate) IMMDevice_Release(candidate);
    IMMDeviceCollection_Release(list);
    return r;
}
