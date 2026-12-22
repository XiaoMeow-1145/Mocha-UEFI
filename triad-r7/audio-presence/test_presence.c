/* Native fixture. No registry, Windows binaries, devices or audio streams. */
#include <assert.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>
#define AP_HOST_FIXTURE 1
#include "presence.h"

typedef uint32_t DWORD;
typedef int32_t LONG, HRESULT;
typedef uint8_t BYTE;
typedef void *HKEY;
#define HKEY_LOCAL_MACHINE ((HKEY)(uintptr_t)1)
#define KEY_QUERY_VALUE 1
#define REG_DWORD 4
#define ERROR_SUCCESS 0
#define STGM_READ 0
#define S_OK 0
#define VT_EMPTY 0
#define VT_UI4 19
#define VT_LPWSTR 31
struct IMMDevice { int unused; };
typedef struct { int unused; } IPropertyStore;
typedef struct { uint32_t a; uint16_t b, c; uint8_t d[8]; } GUID;
typedef struct { GUID fmtid; DWORD pid; } PROPERTYKEY;
typedef struct { uint16_t vt; union { DWORD ulVal; wchar_t *pwszVal; }; } PROPVARIANT;
static LONG RegOpenKeyExW(HKEY, const wchar_t *, DWORD, DWORD, HKEY *);
static LONG RegQueryValueExW(HKEY, const wchar_t *, DWORD *, DWORD *, BYTE *, DWORD *);
static LONG RegCloseKey(HKEY);
static HRESULT IMMDevice_GetId(IMMDevice *, wchar_t **);
static HRESULT IMMDevice_GetState(IMMDevice *, DWORD *);
static HRESULT IMMDevice_OpenPropertyStore(IMMDevice *, DWORD, IPropertyStore **);
static HRESULT IPropertyStore_GetValue(IPropertyStore *, const PROPERTYKEY *, PROPVARIANT *);
static void PropVariantClear(PROPVARIANT *);
static void IPropertyStore_Release(IPropertyStore *);
static void CoTaskMemFree(void *);
#include "presence.c"

#define GUID_TEXT L"{aBCDef01-2345-6789-aBcD-Ef0123456789}"
#define FULL_ID L"{0.0.0.00000000}." GUID_TEXT
static IMMDevice ep;
static IPropertyStore store;
static int key;
static struct fixture {
    LONG open_rc, info_rc, data_rc;
    DWORD t1, n1, t2, n2, value, state;
    HRESULT state_hr, id_hr, store_hr, local_hr, dev_hr;
    int null_store;
    wchar_t *id;
    PROPVARIANT lp, dp;
    char events[64], text[1024];
} v;
static void event(char c) {
    size_t n = strlen(v.events); assert(n + 2 <= sizeof(v.events));
    v.events[n] = c; v.events[n+1] = 0;
}
static void reset(void) {
    v = (struct fixture){.t1=4, .n1=4, .t2=4, .n2=4, .value=1, .state=1,
        .id=FULL_ID, .lp={.vt=VT_UI4, .ulVal=0}, .dp={.vt=VT_LPWSTR, .pwszVal=L"topology-device"}};
}
void note(const char *fmt, ...) {
    size_t n = strlen(v.text); va_list ap; va_start(ap, fmt);
    int r = vsnprintf(v.text+n, sizeof(v.text)-n, fmt, ap); va_end(ap);
    assert(r >= 0 && (size_t)r + 2 <= sizeof(v.text)-n);
    strcat(v.text, "\n");
}
static LONG RegOpenKeyExW(HKEY root, const wchar_t *path, DWORD opt, DWORD access, HKEY *out) {
    assert(root == HKEY_LOCAL_MACHINE && !opt && access == KEY_QUERY_VALUE);
    assert(!wcscmp(path, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\MMDevices\\Audio\\Render\\" GUID_TEXT));
    event('O'); if (!v.open_rc) *out = &key; return v.open_rc;
}
static LONG RegQueryValueExW(HKEY h, const wchar_t *name, DWORD *reserved, DWORD *type, BYTE *data, DWORD *bytes) {
    assert(h == &key && !wcscmp(name,L"DeviceState") && !reserved);
    if (!data) { event('Q'); *type=v.t1; *bytes=v.n1; return v.info_rc; }
    event('D'); assert(*bytes == 4); *type=v.t2; *bytes=v.n2;
    /* Seed even on failure to catch accidental reporting of unsuccessful data. */
    memcpy(data,&v.value,sizeof(v.value)); return v.data_rc;
}
static LONG RegCloseKey(HKEY h) { assert(h == &key); event('C'); return 0; }
static HRESULT IMMDevice_GetState(IMMDevice *d, DWORD *s) { assert(d == &ep); event('S'); *s=v.state; return v.state_hr; }
static HRESULT IMMDevice_GetId(IMMDevice *d, wchar_t **out) { assert(d == &ep); event('I'); *out=v.id; return v.id_hr; }
static HRESULT IMMDevice_OpenPropertyStore(IMMDevice *d, DWORD mode, IPropertyStore **s) {
    assert(d == &ep && mode == STGM_READ); event('P'); *s = v.null_store ? NULL : &store; return v.store_hr;
}
static HRESULT IPropertyStore_GetValue(IPropertyStore *s, const PROPERTYKEY *k, PROPVARIANT *pv) {
    assert(s == &store && !pv->vt && k->pid == 1);
    if (k == &pcm_part) { event('L'); *pv=v.lp; return v.local_hr; }
    assert(k == &pcm_device); event('T'); *pv=v.dp; return v.dev_hr;
}
static void PropVariantClear(PROPVARIANT *pv) { assert(pv); event('V'); }
static void IPropertyStore_Release(IPropertyStore *s) { assert(s == &store); event('R'); }
static void CoTaskMemFree(void *mem) { assert(mem == v.id); event('F'); }

static void bad_id(const wchar_t *id) {
    ap_result r; reset(); ap_read_render_state(id, &r);
    assert(r.status == AP_BAD_ID && !*v.events && !r.raw && !r.public_state);
}
static void result(enum ap_status want, DWORD rc, DWORD type, DWORD bytes, DWORD mapped, const char *events) {
    ap_result r; ap_read_render_state(FULL_ID, &r);
    assert(r.status == want && r.win32 == rc && r.type == type && r.bytes == bytes);
    assert(r.raw == (want == AP_OK ? v.value : 0) && r.public_state == mapped);
    assert(!strcmp(v.events, events));
}
static void contains(const char *s) { if (!strstr(v.text,s)) { fputs(v.text, stderr); assert(!"missing output"); } }
static void report(const char *events) { ap_report_presence(&ep); assert(!strcmp(v.events,events)); }
int main(void) {
    wchar_t buf[64];
    bad_id(NULL); bad_id(L""); bad_id(L"{0.0.1.00000000}." GUID_TEXT);
    bad_id(L"{0.0.0.00000000}.{" GUID_TEXT); bad_id(FULL_ID L"\\ignored");
    for (size_t i=0; i<wcslen(FULL_ID); ++i) { wcscpy(buf,FULL_ID); buf[i]=0; bad_id(buf); }
    for (size_t i=0; i<wcslen(FULL_ID); ++i) { wcscpy(buf,FULL_ID); buf[i]=L'?'; bad_id(buf); }
    static const DWORD states[][2] = {{0,0},{1,1},{2,2},{4,4},{8,8},{0x11,0x11},
        {0x20000001,4},{0x40000008,4},{0x10000004,4},{0x10000001,2},
        {0x10000008,2},{0x70000001,4},{0x80000001,0x80000001}};
    for (size_t i=0;i<AP_COUNT(states);++i) { reset(); v.value=states[i][0]; result(AP_OK,0,4,4,states[i][1],"OQDC"); }
    reset(); ap_read_render_state(FULL_ID,NULL); assert(!*v.events);
    reset(); v.open_rc=5; result(AP_OPEN_ERROR,5,0,0,0,"O");
    reset(); v.info_rc=2; result(AP_QUERY_INFO_ERROR,2,0,0,0,"OQC");
    reset(); v.t1=1; result(AP_NOT_DWORD,0,1,4,0,"OQC");
    reset(); v.n1=3; result(AP_WRONG_SIZE,0,4,3,0,"OQC");
    reset(); v.n1=8; result(AP_WRONG_SIZE,0,4,8,0,"OQC");
    reset(); v.data_rc=234; v.n2=8; result(AP_READ_ERROR,234,4,4,0,"OQDC");
    reset(); v.t2=3; result(AP_CHANGED,0,3,4,0,"OQDC");
    reset(); v.n2=1; result(AP_CHANGED,0,4,1,0,"OQDC");

    const char *all="SPLTVVRIOQDCF";
    reset(); report(all); contains("part=0x00000000"); contains("PCM-device OK vt=31 chars=15");
    contains("pair=TYPED"); contains("mapped=0x00000001 vs_GetState=match"); assert(!strstr(v.text,"topology-device"));
    reset(); v.state=4; report(all); contains("vs_GetState=differ");
    reset(); v.state_hr=-1; report(all); contains("state=NA"); contains("vs_GetState=NA");
    reset(); v.id_hr=1; report("SPLTVVRIF"); contains("GET_ID hr=0x00000001 id=returned raw=NA");
    reset(); v.id=NULL; report("SPLTVVRIF"); contains("id=null raw=NA");
    reset(); v.id=L"other"; report("SPLTVVRIF"); contains("ID_NOT_LOCAL_RENDER_15035 raw=NA");
    reset(); v.store_hr=-1; report("SPRIOQDCF"); contains("store=returned pair=NA"); contains("vs_GetState=match");
    reset(); v.null_store=1; report("SPIOQDCF"); contains("store=null pair=NA");
    reset(); v.local_hr=-1; v.dev_hr=1; report(all); contains("PCM-local READ"); contains("PCM-device READ"); contains("NOT_ESTABLISHED");
    reset(); v.lp.vt=VT_EMPTY; v.dp.vt=VT_EMPTY; report(all); contains("PCM-local EMPTY"); contains("PCM-device EMPTY");
    reset(); v.lp.vt=7; v.dp.vt=7; report(all); contains("PCM-local WRONG_TYPE"); contains("PCM-device WRONG_TYPE");
    reset(); v.dp.pwszVal=NULL; report(all); contains("NULL_STRING");
    reset(); v.dp.pwszVal=L""; report(all); contains("EMPTY_STRING");
    wchar_t longid[512]; for(size_t i=0;i<AP_COUNT(longid);++i) longid[i]=L'x';
    reset(); v.dp.pwszVal=longid; report(all); contains("OVER_LIMIT"); contains("NOT_ESTABLISHED");
    reset(); longid[511]=0; v.dp.pwszVal=longid; report(all); contains("chars=511"); contains("pair=TYPED");
    reset(); v.data_rc=2; report(all); contains("READ_VALUE win32=2 type=4 bytes=4 raw=NA");
    reset(); ap_report_presence(NULL); contains("NO_VERIFIED_RENDER_ROW"); assert(!*v.events);
    puts("PASS: exact local render ID, registry shape/errors, state map, independent COM ordering, cleanup, bounded records");
    return 0;
}
