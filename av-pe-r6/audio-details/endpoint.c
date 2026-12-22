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
/* Step names are literal format fragments. No candidate-supplied string enters EPCHK. */
#define EP_ERR(i,step,hr) note("EPCHK index=%u step=" #step " hr=0x%08lx",(UINT)(i),(DWORD)(hr))
#define EP_NA(i,step)     note("EPCHK index=%u step=" #step " hr=NA",(UINT)(i))
#define TRY(step,call,label) do { if (FAILED(hr=(call))) { EP_ERR(i,step,hr); goto label; } } while (0)
#define NEED(step,predicate,label) do { if (!(predicate)) { EP_NA(i,step); goto label; } } while (0)

/* Never infer a controller from a friendly name, default device or endpoint ID syntax. */
static int speaker_on(IMMDeviceEnumerator *en,IMMDevice *ep,const WCHAR *board,UINT i) {
    IPropertyStore *store=NULL,*adapter_props=NULL; IDeviceTopology *top=NULL; IConnector *con=NULL,*peer=NULL;
    IMMDevice *adapter=NULL; IPart *part=NULL; IKsJackDescription *jack=NULL;
    PROPVARIANT form={0},instance={0}; LPWSTR id=NULL; UINT n=0; KSJACK_DESCRIPTION desc={0}; int pass=0;
    HRESULT hr;
    TRY(FORM_STORE,IMMDevice_OpenPropertyStore(ep,STGM_READ,&store),done);
    TRY(FORM_READ,IPropertyStore_GetValue(store,&PKEY_AudioEndpoint_FormFactor,&form),done);
    NEED(FORM_TYPE,form.vt==VT_UI4,done);
    NEED(FORM_VALUE,form.ulVal==Speakers,done);
    TRY(TOPOLOGY_ACTIVATE,IMMDevice_Activate(ep,&IID_IDeviceTopology,CLSCTX_INPROC_SERVER,NULL,(void **)&top),done);
    TRY(CONNECTOR_COUNT_READ,IDeviceTopology_GetConnectorCount(top,&n),done);
    NEED(CONNECTOR_COUNT,n==1,done);
    TRY(CONNECTOR_GET,IDeviceTopology_GetConnector(top,0,&con),done);
    TRY(ADAPTER_ID_READ,IConnector_GetDeviceIdConnectedTo(con,&id),done);
    NEED(ADAPTER_ID_NULL,id!=NULL,done);
    TRY(ADAPTER_GET,IMMDeviceEnumerator_GetDevice(en,id,&adapter),done);
    TRY(ADAPTER_STORE,IMMDevice_OpenPropertyStore(adapter,STGM_READ,&adapter_props),done);
    TRY(INSTANCE_READ,IPropertyStore_GetValue(adapter_props,&instance_key,&instance),done);
    NEED(INSTANCE_TYPE,instance.vt==VT_LPWSTR,done);
    NEED(INSTANCE_NULL,instance.pwszVal!=NULL,done);
    NEED(INSTANCE_MISMATCH,!lstrcmpiW(instance.pwszVal,board),done);
    TRY(PEER_GET,IConnector_GetConnectedTo(con,&peer),jack_missing);
    TRY(PART_QUERY,IConnector_QueryInterface(peer,&IID_IPart,(void **)&part),jack_missing);
    TRY(JACK_ACTIVATE,IPart_Activate(part,CLSCTX_INPROC_SERVER,&IID_IKsJackDescription,(void **)&jack),jack_missing);
    TRY(JACK_COUNT_READ,IKsJackDescription_GetJackCount(jack,&n),jack_missing);
    NEED(JACK_COUNT,n==1,jack_missing);
    TRY(JACK_READ,IKsJackDescription_GetJackDescription(jack,0,&desc),jack_missing);
    NEED(JACK_DISCONNECTED,desc.IsConnected,jack_bad);
    NEED(JACK_LOCATION,desc.GenLocation==eGenLocInternal,jack_bad);
    NEED(JACK_PORT,desc.PortConnection==ePortConnIntegratedDevice,jack_bad);
    NEED(JACK_CHANNELS,desc.ChannelMapping==(SPEAKER_FRONT_LEFT|SPEAKER_FRONT_RIGHT),jack_bad);
    pass=1; goto done;
jack_missing:
    note("board endpoint lacks verifiable jack metadata"); goto done;
jack_bad:
    note("board jack is not connected internal L/R");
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
    if (repeat && lstrcmpiW(ctx->instance,board)) { EP_NA(0,REBIND_BOARD); note("board instance changed"); return SPK_NO_ENDPOINT; }
    if ((r=stack_running())!=SPK_OK) return r;
    HRESULT hr;
    if (!ctx->enumerator && FAILED(hr=CoCreateInstance(&CLSID_MMDeviceEnumerator,NULL,CLSCTX_INPROC_SERVER,&IID_IMMDeviceEnumerator,(void **)&ctx->enumerator))) {
        EP_ERR(0,ENUMERATOR_CREATE,hr); return audio_failure("MMDeviceEnumerator",hr,SPK_STACK);
    }
    IMMDeviceCollection *list=NULL; IMMDevice *candidate=NULL,*item=NULL; LPWSTR id=NULL;
    UINT count=0,matched=0,candidate_index=0; int pending=0;
    if (FAILED(hr=IMMDeviceEnumerator_EnumAudioEndpoints(ctx->enumerator,eRender,DEVICE_STATE_ACTIVE,&list))) {
        EP_ERR(0,ENUM_ACTIVE,hr); return audio_failure("EnumAudioEndpoints",hr,SPK_STACK);
    }
    if (FAILED(hr=IMMDeviceCollection_GetCount(list,&count))) { EP_ERR(0,ACTIVE_COUNT,hr); r=audio_failure("endpoint inventory",hr,SPK_STACK); goto done; }
    if (count>256) { EP_NA(0,ACTIVE_LIMIT); r=audio_failure("endpoint inventory",hr,SPK_STACK); goto done; }
    if (!count) EP_NA(0,NO_ACTIVE);
    for (UINT i=0;i<count;i++) {
        if (FAILED(hr=IMMDeviceCollection_Item(list,i,&item))) { EP_ERR(i,ITEM,hr); r=audio_failure("endpoint disappeared",hr,SPK_NO_ENDPOINT); goto done; }
        if (speaker_on(ctx->enumerator,item,board,i)) {
            if (++matched>1) { EP_NA(i,MATCH); r=SPK_AMBIGUOUS; goto done; }
            candidate=item; item=NULL; candidate_index=i; pending=1;
        }
        if (item) { IMMDevice_Release(item); item=NULL; }
    }
    note("active_render=%u bound_integrated_speaker=%u",count,matched);
    if (!candidate) { r=SPK_NO_ENDPOINT; goto done; }
    /* Delay this candidate's single row until the final ID tests, preserving COM call order. */
    pending=0;
    if (FAILED(hr=IMMDevice_GetId(candidate,&id))) { EP_ERR(candidate_index,ENDPOINT_ID_READ,hr); r=SPK_NO_ENDPOINT; goto done; }
    if (!id || !*id) { EP_NA(candidate_index,ENDPOINT_ID_EMPTY); r=SPK_NO_ENDPOINT; goto done; }
    if (repeat && lstrcmpW(ctx->endpoint_id,id)) { EP_NA(candidate_index,REBIND_ENDPOINT); note("speaker endpoint changed"); r=SPK_NO_ENDPOINT; goto done; }
    EP_NA(candidate_index,MATCH);
    if (!repeat) {
        wide_note("speaker.endpoint",id); lstrcpynW(ctx->instance,board,SPK_INST_CAP);
        ctx->endpoint_id=id; id=NULL;
    }
    if (ctx->endpoint) IMMDevice_Release(ctx->endpoint);
    ctx->endpoint=candidate; candidate=NULL; r=SPK_OK;
done:
    if (pending) EP_NA(candidate_index,MATCH); /* Route matched; scan aborted on another item. */
    CoTaskMemFree(id);
    if (item) IMMDevice_Release(item);
    if (candidate) IMMDevice_Release(candidate);
    IMMDeviceCollection_Release(list);
    return r;
}
