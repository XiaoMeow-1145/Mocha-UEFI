/* ARM32 15035 console reader. No pin, audio client, default endpoint or property writes. */
#include <initguid.h>
#include "../../av-pe-r6/audio-details/spk.h"
#include <cfgmgr32.h>
#include <devguid.h>
#include <devpkey.h>
#include <devicetopology.h>
#include <winternl.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>
#include "owner.h"
NTSYSAPI NTSTATUS NTAPI RtlGetVersion(PRTL_OSVERSIONINFOW);

#define LEN(a) (sizeof(a) / sizeof((a)[0]))
_Static_assert(EO_CAP == MAX_DEVICE_ID_LEN && EO_CAP == SPK_INST_CAP, "PnP ID size");
_Static_assert(DEVICE_STATEMASK_ALL == EO_ALL && DEVICE_STATE_ACTIVE == 1 && DEVICE_STATE_DISABLED == 2 &&
               DEVICE_STATE_NOTPRESENT == 4 && DEVICE_STATE_UNPLUGGED == 8, "MMDevice states");
_Static_assert(sizeof(WCHAR) == 2 && sizeof(DEVINST) == sizeof(uint32_t), "ARM32 reader ABI");
/* SDK devguid.h does not declare the Win8+ AudioEndpoint setup class. */
static const GUID endpoint_class = {0xc166523c,0xfe0c,0x4a94,{0xa5,0x86,0xf1,0xa8,0x0c,0xfb,0xbf,0x3e}};

struct reader { IMMDeviceEnumerator *en; IMMDeviceCollection *list; IMMDevice *ep; int co; };
/* Only the worker writes this buffer; do not publish a partial snapshot on timeout/guard loss. */
static char report[384 * 1024];
static unsigned used;
static int clipped;

void note(const char *fmt, ...) {
    if (clipped || used >= sizeof(report) - 2) { clipped = 1; return; }
    size_t room = sizeof(report) - used - 2;
    va_list args; va_start(args, fmt);
    int n = _vsnprintf(report + used, room, fmt, args);
    va_end(args);
    if (n < 0 || (size_t)n >= room) { report[used] = 0; clipped = 1; return; }
    used += (unsigned)n;
    report[used++] = '\r'; report[used++] = '\n'; report[used] = 0;
}
static void print_id(const char *label, const wchar_t *id) {
    char text[EO_CAP]; eo_id safe;
    if (!eo_copy_id(safe, id)) { note("  %s=NA (display limit/type)", label); return; }
    unsigned i = 0;
    while (safe[i]) { text[i] = (char)safe[i]; ++i; }
    text[i] = 0;
    note("  %s=%s", label, text);
}
void wide_note(const char *key, const WCHAR *value) { print_id(key, value); }
static void print_status(const char *where, struct eo_status s) {
    if (s.domain) note("  %s step=%s %s=0x%08lx", where, s.step, s.domain, (DWORD)s.code);
    else note("  %s step=%s code=NA", where, s.step);
}

static int ram_pe(void) {
    SYSTEM_INFO si; RTL_OSVERSIONINFOW v = {0}; WCHAR dir[512]; HKEY key = NULL;
    v.dwOSVersionInfoSize = sizeof(v); GetNativeSystemInfo(&si);
    if (si.wProcessorArchitecture != PROCESSOR_ARCHITECTURE_ARM || RtlGetVersion(&v) ||
        v.dwMajorVersion != 10 || v.dwMinorVersion != 0 || v.dwBuildNumber != 15035) return 0;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\MiniNT", 0,
                      KEY_QUERY_VALUE, &key) != ERROR_SUCCESS) return 0;
    RegCloseKey(key);
    UINT n = GetSystemWindowsDirectoryW(dir, LEN(dir));
    if (!n || n >= LEN(dir) || lstrcmpiW(dir, L"X:\\Windows")) return 0;
    return GetDriveTypeW(L"X:\\") == DRIVE_RAMDISK ||
           (QueryDosDeviceW(L"X:", dir, LEN(dir)) && !_wcsnicmp(dir, L"\\Device\\Ramdisk", 15));
}

#ifdef HAVE_AUDIO_PRESENCE
#include "../audio-presence/presence.h"
#include "../audio-presence-field/row.h"
#endif

static struct eo_status begin_render(void *opaque, uint32_t mask, unsigned *count) {
    struct reader *r = opaque;
    int rc = stack_running();
    if (rc) return EO_ERROR("AUDIO_SERVICES", "RC", rc);
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    if (FAILED(hr)) return EO_ERROR("COM_INIT", "HR", hr);
    r->co = 1;
    hr = CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_INPROC_SERVER,
                          &IID_IMMDeviceEnumerator, (void **)&r->en);
    if (hr != S_OK || !r->en) return EO_ERROR("MM_CREATE", "HR", hr);
    hr = IMMDeviceEnumerator_EnumAudioEndpoints(r->en, eRender, mask, &r->list);
    if (hr != S_OK || !r->list) return EO_ERROR("ENUM_RENDER_ALL", "HR", hr);
    hr = IMMDeviceCollection_GetCount(r->list, count);
#ifdef HAVE_AUDIO_PRESENCE
    if (hr == S_OK && *count != 1) return EO_ERROR("EXPECTED_SINGLE_RENDER", "COUNT", *count);
#endif
    return hr == S_OK ? EO_OK : EO_ERROR("COLLECTION_COUNT", "HR", hr);
}
static struct eo_status item(void *opaque, unsigned index) {
    struct reader *r = opaque;
    HRESULT hr = IMMDeviceCollection_Item(r->list, index, &r->ep);
    return hr == S_OK && r->ep ? EO_OK : EO_ERROR("COLLECTION_ITEM", "HR", hr);
}
static void release_item(void *opaque) {
    struct reader *r = opaque;
    if (r->ep) { IMMDevice_Release(r->ep); r->ep = NULL; }
}
static struct eo_status read_state(void *opaque, uint32_t *state) {
    struct reader *r = opaque; DWORD value = 0;
    HRESULT hr = IMMDevice_GetState(r->ep, &value);
    if (hr != S_OK) return EO_ERROR("GET_STATE", "HR", hr);
    *state = value;
    return EO_OK;
}

static struct eo_status instance_prop(IMMDevice *device, eo_id out) {
    IPropertyStore *store = NULL; PROPVARIANT v = {0}; struct eo_status s;
    PROPERTYKEY key = {DEVPKEY_Device_InstanceId.fmtid, DEVPKEY_Device_InstanceId.pid};
    HRESULT hr = IMMDevice_OpenPropertyStore(device, STGM_READ, &store);
    if (hr != S_OK || !store) { s = EO_ERROR("INSTANCE_STORE", "HR", hr); goto done; }
    hr = IPropertyStore_GetValue(store, &key, &v);
    if (hr != S_OK) s = EO_ERROR("INSTANCE_PROPERTY", "HR", hr);
    else if (v.vt != VT_LPWSTR) s = EO_ERROR("INSTANCE_TYPE", "VT", v.vt);
    else if (!eo_copy_id(out, v.pwszVal)) s = EO_STOP("INSTANCE_EMPTY_OR_UNSUPPORTED");
    else s = EO_OK;
done:
    PropVariantClear(&v);
    if (store) IPropertyStore_Release(store);
    return s;
}
static struct eo_status endpoint_instance(void *opaque, eo_id out) {
    return instance_prop(((struct reader *)opaque)->ep, out);
}
static struct eo_status topology_adapter(void *opaque, eo_id out) {
    struct reader *r = opaque;
    IDeviceTopology *top = NULL; IConnector *con = NULL; IMMDevice *adapter = NULL;
    WCHAR *peer_id = NULL; UINT n = 0; struct eo_status s;
    HRESULT hr = IMMDevice_Activate(r->ep, &IID_IDeviceTopology, CLSCTX_INPROC_SERVER, NULL, (void **)&top);
    if (hr != S_OK || !top) { s = EO_ERROR("ACTIVATE_TOPOLOGY", "HR", hr); goto done; }
    hr = IDeviceTopology_GetConnectorCount(top, &n);
    if (hr != S_OK) { s = EO_ERROR("CONNECTOR_COUNT", "HR", hr); goto done; }
    if (n != 1) { s = EO_ERROR("NOT_ONE_CONNECTOR", "COUNT", n); goto done; }
    hr = IDeviceTopology_GetConnector(top, 0, &con);
    if (hr != S_OK || !con) { s = EO_ERROR("GET_CONNECTOR", "HR", hr); goto done; }
    hr = IConnector_GetDeviceIdConnectedTo(con, &peer_id);
    if (hr != S_OK || !peer_id || !*peer_id) { s = EO_ERROR("CONNECTED_DEVICE_ID", "HR", hr); goto done; }
    /* This opaque MMDevice ID is passed back unchanged, not inspected as a path. */
    hr = IMMDeviceEnumerator_GetDevice(r->en, peer_id, &adapter);
    if (hr != S_OK || !adapter) { s = EO_ERROR("GET_CONNECTED_DEVICE", "HR", hr); goto done; }
    s = instance_prop(adapter, out);
done:
    if (adapter) IMMDevice_Release(adapter);
    CoTaskMemFree(peer_id);
    if (con) IConnector_Release(con);
    if (top) IDeviceTopology_Release(top);
    return s;
}

static struct eo_status lookup(void *unused, const wchar_t *id, struct eo_node *node) {
    (void)unused;
    DEVINST dev = 0; GUID cls = {0}; DEVPROPTYPE type = 0; ULONG bytes = sizeof(cls);
    /* PHANTOM also permits an installed but non-present devnode. Never use CANCELREMOVE. */
    CONFIGRET cr = CM_Locate_DevNodeW(&dev, (DEVINSTID_W)id, CM_LOCATE_DEVNODE_PHANTOM);
    if (cr != CR_SUCCESS) return EO_ERROR("CM_LOCATE", "CR", cr);
    WCHAR actual[EO_CAP]; memset(actual, 0xff, sizeof(actual));
    cr = CM_Get_Device_IDW(dev, actual, EO_CAP, 0);
    if (cr != CR_SUCCESS) return EO_ERROR("CM_CANONICAL_ID", "CR", cr);
    if (!eo_copy_id(node->canonical, actual)) return EO_STOP("CM_INVALID_ID");
    cr = CM_Get_DevNode_PropertyW(dev, &DEVPKEY_Device_ClassGuid, &type, (BYTE *)&cls, &bytes, 0);
    if (cr != CR_SUCCESS) return EO_ERROR("CM_CLASS", "CR", cr);
    if (type != DEVPROP_TYPE_GUID || bytes != sizeof(cls)) return EO_STOP("CM_BAD_CLASS_PROPERTY");
    node->devinst = dev;
    node->cls = IsEqualGUID(&cls, &GUID_DEVCLASS_MEDIA) ? EO_MEDIA :
                IsEqualGUID(&cls, &endpoint_class) ? EO_AUDIOENDPOINT : EO_OTHER_CLASS;
    return EO_OK;
}
static struct eo_status parent_id(void *unused, uint32_t devinst, eo_id out) {
    (void)unused;
    WCHAR value[EO_CAP]; DEVPROPTYPE type = 0; ULONG bytes = sizeof(value);
    memset(value, 0xff, sizeof(value));
    CONFIGRET cr = CM_Get_DevNode_PropertyW(devinst, &DEVPKEY_Device_Parent, &type, (BYTE *)value, &bytes, 0);
    if (cr != CR_SUCCESS) return EO_ERROR("CM_PARENT", "CR", cr);
    if (type != DEVPROP_TYPE_STRING || bytes % sizeof(WCHAR) ||
        !eo_sized_id(out, value, bytes / sizeof(WCHAR))) return EO_STOP("CM_BAD_PARENT_PROPERTY");
    return EO_OK;
}

static void show_row(void *opaque, const struct eo_row *row) {
    struct reader *r = opaque;
    note("EP index=%u state=%s owner=%s basis=%s", row->index, eo_state_names[row->state],
         eo_owner_names[row->owner], row->basis);
    if (row->state_read.step) print_status("state", row->state_read);
    if (r->ep && strcmp(row->basis, "NO_ITEM")) {
        WCHAR *id = NULL; HRESULT hr = IMMDevice_GetId(r->ep, &id);
        if (hr == S_OK && id) print_id("opaque_endpoint_id", id); /* display only */
        else print_status("opaque_endpoint_id", EO_ERROR("GET_ID", "HR", hr));
        CoTaskMemFree(id);
    }
    if (row->topology.status.step) print_status("topology", row->topology.status);
    else print_id("topology.verified_media", row->topology.adapter);
    if (row->parent.status.step) print_status("pnp_parent", row->parent.status);
    else print_id("pnp_parent.verified_media", row->parent.adapter);
#ifdef HAVE_AUDIO_PRESENCE
    ap_measure_row(row, r->ep);
#endif
}
static const struct eo_api api = { begin_render, item, read_state, topology_adapter, endpoint_instance,
                                   lookup, parent_id, show_row, release_item };
static DWORD WINAPI collect(void *unused) {
    (void)unused;
    if (!ram_pe()) { note("Refused: expected ARM32 WinPE 10.0.15035 in X:\\Windows on RAM."); return EO_REFUSED; }
    WCHAR board[SPK_INST_CAP] = {0}; struct reader r = {0}; struct eo_summary sum;
    int guard = board_id(board);
    note("board_guard_rc=%d", guard);
    int rc = eo_scan(&api, &r, guard, board, &sum);
    if (r.list) IMMDeviceCollection_Release(r.list);
    if (r.en) IMMDeviceEnumerator_Release(r.en);
    if (r.co) CoUninitialize();
    if (sum.count_known) {
        WCHAR after[SPK_INST_CAP] = {0}; int again = board_id(after);
        if (again || lstrcmpW(board, after)) {
            used = 0; clipped = 0; note("Board guard changed during collection (rc=%d); snapshot discarded.", again);
            return EO_REFUSED;
        }
    }
    if (sum.stop.step) {
        print_status("collection", sum.stop);
        if (sum.count_known) note("reported_total=%u; breakdown=NA", sum.total);
        else note("reported_total=NA; breakdown=NA");
    } else {
        note("system_render total=%u active=%u disabled=%u not-present=%u unplugged=%u unknown-state=%u",
             sum.total, sum.states[EO_ACTIVE], sum.states[EO_DISABLED], sum.states[EO_NOTPRESENT],
             sum.states[EO_UNPLUGGED], sum.states[EO_UNKNOWN_STATE]);
        note("render_owner board=%u foreign=%u unknown=%u", sum.owners[EO_BOARD], sum.owners[EO_FOREIGN], sum.owners[EO_UNKNOWN_OWNER]);
    }
#ifdef HAVE_AUDIO_PRESENCE
    if (rc == EO_SNAPSHOT && !ap_sampled) return EO_INCOMPLETE;
#endif
    return clipped ? EO_INCOMPLETE : (DWORD)rc;
}
static int emit(const char *msg) {
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD n = (DWORD)strlen(msg);
    while (n) {
        DWORD written = 0;
        if (!WriteFile(h, msg, n, &written, NULL) || !written || written > n) return 0;
        msg += written; n -= written;
    }
    return 1;
}
void mainCRTStartup(void) {
    DWORD rc = EO_INCOMPLETE;
    const char *body = "Worker unavailable; counts=NA.\r\n";
    HANDLE thread = CreateThread(NULL, 0, collect, NULL, 0, NULL);
    if (thread) {
        DWORD wait = WaitForSingleObject(thread, 20000);
        if (wait == WAIT_OBJECT_0 && GetExitCodeThread(thread, &rc)) body = report;
        else if (wait == WAIT_TIMEOUT) { rc = EO_TIMEOUT; body = "20 s timeout; snapshot discarded; counts=NA.\r\n"; }
        CloseHandle(thread);
    }
    int wrote = emit(body);
    if (body == report && clipped) wrote &= emit("Report truncated.\r\n");
    if (!wrote && rc == EO_SNAPSHOT) rc = EO_INCOMPLETE;
#ifdef HAVE_AUDIO_PRESENCE
    const char *status = rc == EO_SNAPSHOT ? "AUPRES status=SNAPSHOT_ONLY rc=20\r\n" :
                         rc == EO_REFUSED ? "AUPRES status=REFUSED rc=22\r\n" :
                         rc == EO_TIMEOUT ? "AUPRES status=TIMEOUT rc=23\r\n" : "AUPRES status=INCOMPLETE rc=21\r\n";
#else
    const char *status = rc == EO_SNAPSHOT ? "EPOWNER status=SNAPSHOT_ONLY rc=20\r\n" :
                         rc == EO_REFUSED ? "EPOWNER status=REFUSED rc=22\r\n" :
                         rc == EO_TIMEOUT ? "EPOWNER status=TIMEOUT rc=23\r\n" : "EPOWNER status=INCOMPLETE rc=21\r\n";
#endif
    wrote &= emit(status);
    if (!wrote && rc == EO_SNAPSHOT) rc = EO_INCOMPLETE;
    TerminateProcess(GetCurrentProcess(), rc); ExitProcess(rc);
}
