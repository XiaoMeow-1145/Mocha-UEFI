/* Standalone path query; reuse the unmodified board, environment and ownership reader. */
#define mainCRTStartup hp_unused_original_entry
#include "../endpoint-owner/win_reader.c"
#undef mainCRTStartup
#include <mmsystem.h>
#include <mmreg.h>
#include <ksmedia.h>
#include "walk.h"

#define G_(a,b,c,...) {a,b,c,{__VA_ARGS__}}
#define G(n) G_(n)
static const GUID hp_speaker = G(STATIC_KSNODETYPE_SPEAKER), hp_audio = G(STATIC_KSCATEGORY_AUDIO);
#define FORMAT(n,s) {.FormatSize=(n), .SampleSize=(s), .MajorFormat=G(STATIC_KSDATAFORMAT_TYPE_AUDIO), \
                     .SubFormat=G(STATIC_KSDATAFORMAT_SUBTYPE_PCM), .Specifier=G(STATIC_KSDATAFORMAT_SPECIFIER_WAVEFORMATEX)}
struct hp_full_format { KSDATAFORMAT header; WAVEFORMATEXTENSIBLE wave; };
static const KSDATAFORMAT hp_header = FORMAT(64,0);
static const struct hp_full_format hp_stereo = {FORMAT(104,4), {
    .Format={WAVE_FORMAT_EXTENSIBLE,2,48000,192000,4,16,22}, .Samples={.wValidBitsPerSample=16},
    .dwChannelMask=SPEAKER_FRONT_LEFT|SPEAKER_FRONT_RIGHT, .SubFormat=G(STATIC_KSDATAFORMAT_SUBTYPE_PCM)}};
_Static_assert(sizeof(KSDATAFORMAT)==64 && offsetof(struct hp_full_format,wave)==64 &&
               sizeof(WAVEFORMATEXTENSIBLE)==40 && sizeof(struct hp_full_format)==104, "KS PCM ABI");
_Static_assert(Software_IO==3 && In==0 && Out==1 && Connector==0 && Subunit==1, "Topology ABI");

struct hp_context {
    struct reader *r;
    IPart *parts[HP_LIMIT];
    WCHAR *ids[HP_LIMIT];
    unsigned num_ids;
};
static int hp_ran;
static int result(const char *step, HRESULT hr, int has_output) {
    if (hr == S_OK && has_output) return 1;
    note("  step=%s HR=0x%08lx output=%s", step, (DWORD)hr, has_output ? "returned" : "NA");
    return 0;
}
static int bounded(const WCHAR *s) {
    if (!s) return 0;
    for (unsigned i=0;i<1024;++i) if (!s[i]) return i!=0;
    return 0;
}
/* Resolve each part's own opaque topology ID; never use an ID substring or just its local ID. */
static unsigned hp_board(struct hp_context *x, IPart *p) {
    IDeviceTopology *top=NULL; WCHAR *id=NULL; IMMDevice *dev=NULL; eo_id inst={0}; struct eo_node node={0};
    unsigned token=0; HRESULT hr=IPart_GetTopologyObjects(p,&top);
    if (!result("PART_TOPOLOGY",hr,top!=NULL)) goto out;
    hr=IDeviceTopology_GetDeviceId(top,&id);
    if (!result("PART_TOPOLOGY_ID",hr,id!=NULL)) goto out;
    if (!bounded(id)) { note("  step=TOPOLOGY_ID_LENGTH"); goto out; }
    hr=IMMDeviceEnumerator_GetDevice(x->r->en,id,&dev);
    if (!result("RESOLVE_TOPOLOGY_ID",hr,dev!=NULL)) goto out;
    struct eo_status s=instance_prop(dev,inst);
    if (s.step) { print_status("part-instance",s); goto out; }
    s=lookup(NULL,inst,&node);
    if (s.step) { print_status("part-devnode",s); goto out; }
    if (node.cls!=EO_MEDIA || lstrcmpiW(inst,node.canonical) || lstrcmpiW(node.canonical,EO_TARGET)) {
        note("  step=PART_NOT_VERIFIED_BOARD_MEDIA"); goto out;
    }
    for (unsigned i=0;i<x->num_ids;++i) if (!lstrcmpW(id,x->ids[i])) { token=i+1; goto out; }
    if (x->num_ids==HP_LIMIT) { note("  step=TOPOLOGY_ID_LIMIT"); goto out; }
    x->ids[x->num_ids++]=id; id=NULL; token=x->num_ids;
out:
    if (dev) IMMDevice_Release(dev);
    CoTaskMemFree(id);
    if (top) IDeviceTopology_Release(top);
    return token;
}
static int hp_describe(void *ctx, unsigned i, struct hp_part *q) {
    struct hp_context *x=ctx; IPart *p=x->parts[i]; IConnector *c=NULL; GUID subtype={0};
    PartType kind=(PartType)-1; ConnectorType t=(ConnectorType)-1; DataFlow flow=(DataFlow)-1;
    q->topology=hp_board(x,p);
    if (!q->topology) return 0;
    HRESULT hr=IPart_GetLocalId(p,&q->local);
    if (!result("LOCAL_ID",hr,1)) return 0;
    hr=IPart_GetPartType(p,&kind);
    if (!result("PART_TYPE",hr,1) || (kind!=Connector && kind!=Subunit)) return 0;
    q->connector=kind==Connector;
    if (q->connector) {
        hr=IPart_QueryInterface(p,&IID_IConnector,(void**)&c);
        if (!result("PART_CONNECTOR",hr,c!=NULL)) goto bad;
        hr=IConnector_GetType(c,&t);
        if (!result("CONNECTOR_TYPE",hr,1)) goto bad;
        hr=IConnector_GetDataFlow(c,&flow);
        if (!result("CONNECTOR_FLOW",hr,1) || (flow!=In && flow!=Out)) goto bad;
        hr=IPart_GetSubType(p,&subtype);
        if (!result("CONNECTOR_SUBTYPE",hr,1)) goto bad;
        q->input=flow==In; q->software_io=t==Software_IO;
        q->speaker=IsEqualGUID(&subtype,&hp_speaker); q->audio=IsEqualGUID(&subtype,&hp_audio);
        IConnector_Release(c);
    }
    note("  part=%u topology=%u local=0x%08x kind=%d connector=%d flow=%d subtype=%s",i,q->topology,
         q->local,(int)kind,(int)t,(int)flow,q->speaker?"speaker":q->audio?"audio":q->connector?"other":"NA");
    return 1;
bad:
    if (c) IConnector_Release(c);
    return 0;
}
static enum hp_next hp_other_side(IConnector *from, IPart **out) {
    IConnector *peer=NULL; BOOL yes=-1; enum hp_next e=HP_ERROR;
    HRESULT hr=IConnector_IsConnected(from,&yes);
    if (!result("IS_CONNECTED",hr,1)) goto done;
    if (yes==FALSE) { note("  edge=disconnected"); e=HP_NO_PEER; goto done; }
    if (yes!=TRUE) { note("  step=UNEXPECTED_CONNECTED_BOOL"); goto done; }
    hr=IConnector_GetConnectedTo(from,&peer);
    if (!result("CONNECTED_PEER",hr,peer!=NULL)) goto done;
    hr=IConnector_QueryInterface(peer,&IID_IPart,(void**)out);
    if (result("PEER_PART",hr,*out!=NULL)) e=HP_OK;
done:
    if (peer) IConnector_Release(peer);
    return e;
}
static enum hp_next hp_peer(void *ctx,unsigned i) {
    struct hp_context *x=ctx; IConnector *c=NULL; enum hp_next e=HP_ERROR;
    HRESULT hr=IPart_QueryInterface(x->parts[i],&IID_IConnector,(void**)&c);
    if (result("BRIDGE_CONNECTOR",hr,c!=NULL)) e=hp_other_side(c,&x->parts[i+1]);
    if (c) IConnector_Release(c);
    return e;
}
static int hp_incoming(void *ctx,unsigned i,unsigned *n) {
    struct hp_context *x=ctx; IPartsList *l=NULL; int ok=0;
    HRESULT hr=IPart_EnumPartsIncoming(x->parts[i],&l);
    if (!result("INCOMING_LIST",hr,l!=NULL)) goto done;
    hr=IPartsList_GetCount(l,n);
    if (!result("INCOMING_COUNT",hr,1)) goto done;
    note("  incoming=%u",*n);
    if (*n==1) {
        hr=IPartsList_GetPart(l,0,&x->parts[i+1]);
        if (!result("INCOMING_ITEM",hr,x->parts[i+1]!=NULL)) goto done;
    }
    ok=1;
done:
    if (l) IPartsList_Release(l);
    return ok;
}
static int hp_query(IKsFormatSupport *s,const char *label,KSDATAFORMAT *fmt) {
    BOOL yes=-1;
    HRESULT hr=IKsFormatSupport_IsFormatSupported(s,fmt,fmt->FormatSize,&yes);
    if (hr!=S_OK || (yes!=FALSE && yes!=TRUE)) {
        note("  %s HR=0x%08lx supported=NA",label,(DWORD)hr); return 0;
    }
    note("  %s HR=0x00000000 supported=%s",label,yes?"TRUE":"FALSE"); return 1;
}
static int hp_sample(void *ctx,unsigned i) {
    struct hp_context *x=ctx; IKsFormatSupport *s=NULL; int ok=0;
    HRESULT hr=IPart_Activate(x->parts[i],CLSCTX_INPROC_SERVER,&IID_IKsFormatSupport,(void**)&s);
    if (result("FORMAT_SUPPORT",hr,s!=NULL)) {
        KSDATAFORMAT header=hp_header; struct hp_full_format full=hp_stereo;
        ok=hp_query(s,"PCM-capability-64",&header);
        int other=hp_query(s,"PCM-stereo-48000-104",&full.header); ok=ok && other;
    }
    if (s) IKsFormatSupport_Release(s);
    return ok;
}
static const struct hp_api hp_ops={hp_describe,hp_peer,hp_incoming,hp_sample};
static struct eo_status hp_begin(void *ctx,uint32_t mask,unsigned *count) {
    struct eo_status s=begin_render(ctx,mask,count);
    if (!s.step && *count!=1) return EO_ERROR("EXPECTED_SINGLE_RENDER","COUNT",*count);
    return s;
}
static void hp_row(void *ctx,const struct eo_row *row) {
    struct reader *r=ctx; struct hp_context x={.r=r}; IDeviceTopology *top=NULL; IConnector *c=NULL;
    show_row(ctx,row);
    if (!r->ep || row->owner!=EO_BOARD || row->topology.status.step || row->state_read.step ||
        (row->state!=EO_NOTPRESENT && row->state!=EO_ACTIVE)) {
        note("  step=ENDPOINT_NOT_ELIGIBLE"); return;
    }
    UINT n=0; HRESULT hr=IMMDevice_Activate(r->ep,&IID_IDeviceTopology,CLSCTX_INPROC_SERVER,NULL,(void**)&top);
    if (!result("ENDPOINT_TOPOLOGY",hr,top!=NULL)) goto done;
    hr=IDeviceTopology_GetConnectorCount(top,&n);
    if (!result("ENDPOINT_CONNECTOR_COUNT",hr,1)) goto done;
    if (n!=1) { note("  step=EXPECTED_SINGLE_CONNECTOR count=%u",n); goto done; }
    hr=IDeviceTopology_GetConnector(top,0,&c);
    if (!result("ENDPOINT_CONNECTOR",hr,c!=NULL)) goto done;
    if (hp_other_side(c,&x.parts[0])!=HP_OK) goto done;
    enum hp_result res=hp_walk(&hp_ops,&x);
    note("  path_result=%s",hp_result_names[res]);
    hp_ran=res==HP_SAMPLED;
done:
    for (unsigned i=0;i<HP_LIMIT;++i) {
        if (x.parts[i]) IPart_Release(x.parts[i]);
        CoTaskMemFree(x.ids[i]);
    }
    if (c) IConnector_Release(c);
    if (top) IDeviceTopology_Release(top);
    DWORD after=0; hr=IMMDevice_GetState(r->ep,&after);
    if (hr!=S_OK || after!=row->raw_state) {
        used=0; clipped=0; hp_ran=0;
        note("Endpoint state changed or unreadable; sample discarded. HR=0x%08lx",(DWORD)hr);
    }
}
static DWORD WINAPI hp_collect(void *unused) {
    (void)unused; WCHAR board[EO_CAP]={0},after[EO_CAP]={0}; struct reader r={0}; struct eo_summary sum;
    if (!ram_pe()) { note("Refused: expected X: RAM WinPE ARM32 build 15035."); return EO_REFUSED; }
    struct eo_api ops=api; ops.begin_render=hp_begin; ops.row=hp_row;
    int guard=board_id(board); int rc=eo_scan(&ops,&r,guard,board,&sum);
    if (r.list) IMMDeviceCollection_Release(r.list);
    if (r.en) IMMDeviceEnumerator_Release(r.en);
    if (r.co) CoUninitialize();
    if (sum.stop.step) print_status("collection",sum.stop);
    if (!guard && (board_id(after) || lstrcmpW(board,after))) {
        used=0; clipped=0; note("Board guard changed; sample discarded."); return EO_REFUSED;
    }
    return rc==EO_SNAPSHOT && (!hp_ran || clipped) ? EO_INCOMPLETE : (DWORD)rc;
}
void mainCRTStartup(void) {
    DWORD rc=EO_INCOMPLETE; const char *msg="Worker unavailable; no snapshot.\r\n";
    HANDLE t=CreateThread(NULL,0,hp_collect,NULL,0,NULL);
    if (t) {
        DWORD w=WaitForSingleObject(t,20000);
        if (w==WAIT_OBJECT_0 && GetExitCodeThread(t,&rc)) msg=report;
        else if (w==WAIT_TIMEOUT) { rc=EO_TIMEOUT; msg="20 s timeout; snapshot discarded.\r\n"; }
        CloseHandle(t);
    }
    int wrote=emit(msg);
    if (!wrote && rc==EO_SNAPSHOT) rc=EO_INCOMPLETE;
    const char *status=rc==EO_SNAPSHOT?"AUPATH FORMAT_PAIR_SAMPLED rc=20\r\n":rc==EO_REFUSED?
        "AUPATH REFUSED rc=22\r\n":rc==EO_TIMEOUT?"AUPATH TIMEOUT rc=23\r\n":"AUPATH INCOMPLETE rc=21\r\n";
    if (!emit(status) && rc==EO_SNAPSHOT) rc=EO_INCOMPLETE;
    TerminateProcess(GetCurrentProcess(),rc); ExitProcess(rc);
}
