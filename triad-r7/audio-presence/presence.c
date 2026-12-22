/* 10.0.15035 ARMNT only. No enumeration, registry/property writes or activation. */
#if defined(_WIN32)
#ifndef COBJMACROS
#define COBJMACROS
#endif
#include <windows.h>
#include <objbase.h>
#include <mmdeviceapi.h>
#include <propsys.h>
#elif !defined(AP_HOST_FIXTURE)
#error "Windows reader; host tests must supply a compile-time fixture"
#endif
#include "presence.h"

extern void note(const char *fmt, ...);
#define AP_COUNT(a) (sizeof(a) / sizeof((a)[0]))
_Static_assert(sizeof(DWORD) == 4, "expected DWORD width");

static const wchar_t render_root[] = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\MMDevices\\Audio\\Render\\";
static const wchar_t render_prefix[] = L"{0.0.0.00000000}.";
static const PROPERTYKEY pcm_part = {{0x9a82a7db,0x3ebb,0x41b4,{0x83,0xba,0x18,0xb7,0x31,0x17,0x18,0xfc}},1};
static const PROPERTYKEY pcm_device = {{0x233164c8,0x1b2c,0x4c7d,{0xbc,0x68,0xb6,0x71,0x68,0x7a,0x25,0x67}},1};

static int hex_digit(wchar_t c) {
    return (c >= L'0' && c <= L'9') || (c >= L'A' && c <= L'F') || (c >= L'a' && c <= L'f');
}
/* Refuse every other spelling, including capture and suffixes. Never derive
 * ownership from this ID. Keep the provider's GUID characters unchanged. */
static const wchar_t *render_guid(const wchar_t *id) {
    if (!id) return NULL;
    for (size_t i = 0; i < AP_COUNT(render_prefix)-1; ++i)
        if (*id++ != render_prefix[i]) return NULL;
    if (id[0] != L'{') return NULL;
    for (size_t i = 1; i <= 36; ++i) {
        if (i == 9 || i == 14 || i == 19 || i == 24) {
            if (id[i] != L'-') return NULL;
        } else if (!hex_digit(id[i])) return NULL;
    }
    return id[37] == L'}' && id[38] == 0 ? id : NULL;
}

static uint32_t public_from_raw(uint32_t raw) {
    if (raw & 0x60000000u) return 4;
    if (raw & 0x10000000u) return (raw & 15u) == 4 ? 4 : 2;
    return raw;
}

const char *ap_status_name(enum ap_status s) {
    switch (s) {
    case AP_BAD_ID: return "ID_NOT_LOCAL_RENDER_15035";
    case AP_OPEN_ERROR: return "OPEN_KEY";
    case AP_QUERY_INFO_ERROR: return "QUERY_VALUE_INFO";
    case AP_NOT_DWORD: return "WRONG_TYPE";
    case AP_WRONG_SIZE: return "WRONG_SIZE";
    case AP_READ_ERROR: return "READ_VALUE";
    case AP_CHANGED: return "METADATA_CHANGED";
    case AP_OK: return "OK";
    default: return "UNKNOWN";
    }
}

void ap_read_render_state(const wchar_t *id, ap_result *out) {
    if (!out) return;
    *out = (ap_result){.status = AP_BAD_ID};
    const wchar_t *guid = render_guid(id);
    if (!guid) return;
    wchar_t path[AP_COUNT(render_root)-1 + 39];
    size_t i = 0;
    for (; i < AP_COUNT(render_root)-1; ++i) path[i] = render_root[i];
    for (size_t j = 0; j < 39; ++j) path[i+j] = guid[j];
    HKEY key = NULL;
    LONG rc = RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0, KEY_QUERY_VALUE, &key);
    if (rc != ERROR_SUCCESS) {
        out->status = AP_OPEN_ERROR; out->win32 = (uint32_t)rc; return;
    }
    DWORD type = 0, bytes = 0, raw = 0;
    rc = RegQueryValueExW(key, L"DeviceState", NULL, &type, NULL, &bytes);
    if (rc != ERROR_SUCCESS) { out->status = AP_QUERY_INFO_ERROR; goto done; }
    out->type = type; out->bytes = bytes;
    if (type != REG_DWORD) { out->status = AP_NOT_DWORD; goto done; }
    if (bytes != sizeof(raw)) { out->status = AP_WRONG_SIZE; goto done; }
    rc = RegQueryValueExW(key, L"DeviceState", NULL, &type, (BYTE *)&raw, &bytes);
    if (rc != ERROR_SUCCESS) { out->status = AP_READ_ERROR; goto done; }
    out->type = type; out->bytes = bytes;
    if (type != REG_DWORD || bytes != sizeof(raw)) { out->status = AP_CHANGED; goto done; }
    out->status = AP_OK; out->raw = raw; out->public_state = public_from_raw(raw);
done:
    out->win32 = (uint32_t)rc;
    RegCloseKey(key);
}

static void report_raw(IMMDevice *ep, HRESULT state_hr, DWORD state) {
    wchar_t *id = NULL;
    HRESULT hr = IMMDevice_GetId(ep, &id);
    if (hr != S_OK || !id) {
        note("  RawState GET_ID hr=0x%08lx id=%s raw=NA", (unsigned long)(uint32_t)hr, id ? "returned" : "null");
    } else {
        ap_result r;
        ap_read_render_state(id, &r);
        if (r.status == AP_OK) {
            note("  RawState DWORD=0x%08lx mapped=0x%08lx vs_GetState=%s", (unsigned long)r.raw,
                 (unsigned long)r.public_state, state_hr != S_OK ? "NA" : (r.public_state == state ? "match" : "differ"));
        } else if (r.status == AP_BAD_ID) {
            note("  RawState %s raw=NA", ap_status_name(r.status));
        } else if (r.status == AP_OPEN_ERROR || r.status == AP_QUERY_INFO_ERROR) {
            note("  RawState %s win32=%lu type=NA bytes=NA raw=NA", ap_status_name(r.status), (unsigned long)r.win32);
        } else {
            note("  RawState %s win32=%lu type=%lu bytes=%lu raw=NA", ap_status_name(r.status), (unsigned long)r.win32,
                 (unsigned long)r.type, (unsigned long)r.bytes);
        }
    }
    CoTaskMemFree(id);
}

static void report_cache(IMMDevice *ep) {
    IPropertyStore *store = NULL;
    HRESULT hr = IMMDevice_OpenPropertyStore(ep, STGM_READ, &store);
    if (hr != S_OK || !store) {
        note("  PCM-cache OPEN_STORE hr=0x%08lx store=%s pair=NA", (unsigned long)(uint32_t)hr, store ? "returned" : "null");
        if (store) IPropertyStore_Release(store);
        return;
    }
    PROPVARIANT local = {0}, device = {0};
    HRESULT lh = IPropertyStore_GetValue(store, &pcm_part, &local);
    HRESULT dh = IPropertyStore_GetValue(store, &pcm_device, &device);
    int local_ok = lh == S_OK && local.vt == VT_UI4;
    int device_ok = 0;
    if (lh != S_OK) note("  PCM-local READ hr=0x%08lx vt=NA", (unsigned long)(uint32_t)lh);
    else if (!local_ok) note("  PCM-local %s vt=%u", local.vt == VT_EMPTY ? "EMPTY" : "WRONG_TYPE", (unsigned)local.vt);
    else note("  PCM-local OK vt=%u part=0x%08lx", (unsigned)local.vt, (unsigned long)local.ulVal);
    if (dh != S_OK) note("  PCM-device READ hr=0x%08lx vt=NA", (unsigned long)(uint32_t)dh);
    else if (device.vt != VT_LPWSTR) note("  PCM-device %s vt=%u", device.vt == VT_EMPTY ? "EMPTY" : "WRONG_TYPE", (unsigned)device.vt);
    else {
        const wchar_t *s = device.pwszVal;
        size_t n = 0;
        if (s) while (n < 512 && s[n]) ++n;
        device_ok = n > 0 && n < 512;
        if (device_ok) note("  PCM-device OK vt=%u chars=%u", (unsigned)device.vt, (unsigned)n);
        else note("  PCM-device %s vt=%u", !s ? "NULL_STRING" : (n ? "OVER_LIMIT" : "EMPTY_STRING"), (unsigned)device.vt);
    }
    note("  PCM-cache pair=%s", local_ok && device_ok ? "TYPED" : "NOT_ESTABLISHED");
    PropVariantClear(&device); PropVariantClear(&local);
    IPropertyStore_Release(store);
}

void ap_report_presence(IMMDevice *ep) {
    if (!ep) { note("  Presence NO_VERIFIED_RENDER_ROW"); return; }
    DWORD state = 0;
    HRESULT hr = IMMDevice_GetState(ep, &state);
    if (hr == S_OK) note("  GetState=0x%08lx", (unsigned long)state);
    else note("  GetState hr=0x%08lx state=NA", (unsigned long)(uint32_t)hr);
    report_cache(ep);
    report_raw(ep, hr, state);
}
