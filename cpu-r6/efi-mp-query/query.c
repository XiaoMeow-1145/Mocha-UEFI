/* Freestanding EFI application. Only the loader supplies pointers to this entry. */
#include "efi_abi.h"

#define MAX_PROCESSORS 16u
#define NELEM(a) (sizeof(a) / sizeof((a)[0]))
#define CHECK_PRINT(expr) do { EFI_STATUS rc_ = (expr); if (rc_ != EFI_SUCCESS) return failure(rc_); } while (0)

/* Preserve method statuses on the console; a nonzero warning is not a usable result. */
static EFI_STATUS failure(EFI_STATUS status)
{
    return (status & 0x80000000u) ? status : EFI_DEVICE_ERROR;
}

typedef struct {
    TEXT_OUT *out;
    UINTN used;
    CHAR16 buf[240];
} LINE;

static void put(LINE *l, CHAR16 c)
{
    if (l->used < NELEM(l->buf)) l->buf[l->used++] = c;
}

static void text(LINE *l, const char *p)
{
    while (*p) put(l, (unsigned char)*p++);
}

static void digits(LINE *l, UINT32 value)
{
    for (int shift = 28; shift >= 0; shift -= 4) {
        UINT32 d = (value >> shift) & 15u;
        put(l, (CHAR16)(d < 10 ? '0' + d : 'a' + d - 10));
    }
}

static void field(LINE *l, const char *name, UINT32 value)
{
    text(l, name);
    text(l, "0x");
    digits(l, value);
}

static EFI_STATUS flush(LINE *l)
{
    if (l->used + 3 > NELEM(l->buf)) return (EFI_STATUS)0x80000005u;
    put(l, '\r'); put(l, '\n'); put(l, 0);
    l->used = 0;
    return l->out->OutputString(l->out, l->buf);
}

static EFI_STATUS finish(LINE *l, const char *result, EFI_STATUS rc)
{
    text(l, "end result="); text(l, result); field(l, " rc=", rc);
    CHECK_PRINT(flush(l));
    return rc;
}

static EFI_STATUS locate(LINE *l, LOCATE_PROTOCOL locate_fn, EFI_GUID *id,
                         const char *name, void **iface, EFI_STATUS *status)
{
    *iface = 0;
    *status = locate_fn(id, 0, iface);
    text(l, "locate name="); text(l, name); field(l, " status=", *status);
    text(l, " interface=");
    if (*status != EFI_SUCCESS) {
        *iface = 0;                 /* Outputs are undefined on error. */
        text(l, "unknown");
    } else text(l, *iface ? "present" : "null");
    return flush(l);
}

static EFI_STATUS who_am_i(LINE *l, MP *mp, UINTN total, UINTN *caller, int *known)
{
    *known = 0;
    if (!mp->WhoAmI) {
        text(l, "who method=unavailable");
    } else {
        EFI_STATUS s = mp->WhoAmI(mp, caller);
        field(l, "who status=", s);
        if (s == EFI_SUCCESS) {
            field(l, " handle=", *caller);
            text(l, *caller < total ? " range=valid" : " range=invalid");
            *known = 1;
        }
    }
    return flush(l);
}

static EFI_STATUS enumerate(LINE *l, MP *mp, UINTN total, UINTN enabled, int control)
{
    UINTN caller = ~(UINTN)0, ok = 0, enabled_seen = 0, bsp = 0;
    UINTN limit = total < MAX_PROCESSORS ? total : MAX_PROCESSORS;
    UINT64 ids[MAX_PROCESSORS];
    int known, inconsistent = 0, match = -1;
    CHECK_PRINT(who_am_i(l, mp, total, &caller, &known));
    if (known && caller >= total) inconsistent = 1;
    if (!mp->GetProcessorInfo) return finish(l, "info_method_missing", EFI_UNSUPPORTED);
    for (UINTN i = 0; i < limit; ++i) {
        EFI_PROCESSOR_INFORMATION pi;
        /* Older providers need only fill the legacy prefix. Never print stale bytes. */
        volatile unsigned char *p = (volatile unsigned char *)&pi;
        for (UINTN n = 0; n < sizeof(pi); ++n) p[n] = 0;
        EFI_STATUS s = mp->GetProcessorInfo(mp, i, &pi); /* No extended-topology flag. */
        field(l, "info handle=", i); field(l, " status=", s);
        if (s == EFI_SUCCESS) {
            UINT32 f = pi.StatusFlag;
            int b = !!(f & AS_BSP), e = !!(f & ENABLED);
            if ((f & ~(AS_BSP | ENABLED | HEALTHY)) || (b && !e)) inconsistent = 1;
            for (UINTN j = 0; j < ok; ++j)
                if (ids[j] == pi.ProcessorId) inconsistent = 1;
            ids[ok++] = pi.ProcessorId;
            enabled_seen += e; bsp += b;
            if (known && caller == i) match = b;
            text(l, " id=0x"); digits(l, (UINT32)(pi.ProcessorId >> 32)); digits(l, (UINT32)pi.ProcessorId);
            field(l, " flags=", f);
            text(l, b ? " bsp=1" : " bsp=0"); text(l, e ? " enabled=1" : " enabled=0");
            text(l, (f & HEALTHY) ? " healthy=1" : " healthy=0");
            field(l, " package=", pi.Location.Package); field(l, " core=", pi.Location.Core);
            field(l, " thread=", pi.Location.Thread);
        }
        CHECK_PRINT(flush(l));
    }
    if (match == 0 || bsp > 1 || enabled_seen > enabled ||
        enabled - enabled_seen > total - ok || (ok == total && bsp != 1)) inconsistent = 1;
    field(l, "summary queried=", limit); field(l, " read=", ok);
    field(l, " enabled_seen=", enabled_seen); field(l, " bsp_seen=", bsp);
    text(l, total > limit ? " truncated=1" : " truncated=0");
    text(l, match == 1 ? " caller_bsp=yes" : match == 0 ? " caller_bsp=no" : " caller_bsp=unknown");
    CHECK_PRINT(flush(l));
    if (inconsistent) return finish(l, "inconsistent", EFI_DEVICE_ERROR);
    if (ok != total || !control || !known) return finish(l, "partial", EFI_DEVICE_ERROR);
    return finish(l, "complete", EFI_SUCCESS);
}

EFI_STATUS EFIAPI efi_main(EFI_HANDLE image_handle, EFI_SYSTEM_TABLE *st)
{
    (void)image_handle; /* No loaded-image, file, variable or external digest input. */
    if (!st || st->Hdr.Signature != EFI_SYSTEM_TABLE_SIGNATURE ||
        st->Hdr.HeaderSize < OFF(EFI_SYSTEM_TABLE, BootServices) + sizeof(void *))
        return EFI_INVALID_PARAMETER;
    BS_PREFIX *bs = st->BootServices;
    if (!bs || bs->Hdr.Signature != EFI_BOOT_SERVICES_SIGNATURE ||
        bs->Hdr.HeaderSize < OFF(BS_PREFIX, LocateProtocol) + sizeof(LOCATE_PROTOCOL) || !bs->LocateProtocol)
        return EFI_UNSUPPORTED; /* Do not touch ConOut without usable Boot Services. */
    if (!st->ConOut || !st->ConOut->OutputString) return EFI_UNSUPPORTED;
    LINE line;
    line.out = st->ConOut; line.used = 0;
    text(&line, "begin schema=mp-query/1 phase=pre-ebs r6_binding=none");
    CHECK_PRINT(flush(&line));
    EFI_GUID gop = GOP_GUID, mp_guid = MP_GUID;
    void *iface;
    EFI_STATUS s;
    CHECK_PRINT(locate(&line, bs->LocateProtocol, &gop, "GOP", &iface, &s));
    int control = s == EFI_SUCCESS && iface != 0; /* Do not dereference GOP. */
    CHECK_PRINT(locate(&line, bs->LocateProtocol, &mp_guid, "MP", &iface, &s));
    if (s == EFI_NOT_FOUND) return finish(&line, control ? "mp_not_found" : "mp_not_found_no_control", s);
    if (s != EFI_SUCCESS) return finish(&line, "mp_locate_failed", failure(s));
    if (!iface) return finish(&line, "mp_null_interface", EFI_DEVICE_ERROR);
    MP *mp = iface;
    if (!mp->GetNumberOfProcessors) return finish(&line, "count_method_missing", EFI_UNSUPPORTED);
    UINTN total = 0, enabled = 0;
    s = mp->GetNumberOfProcessors(mp, &total, &enabled);
    field(&line, "count status=", s);
    if (s == EFI_SUCCESS) { field(&line, " total=", total); field(&line, " enabled=", enabled); }
    CHECK_PRINT(flush(&line));
    if (s != EFI_SUCCESS) return finish(&line, "count_failed", failure(s));
    if (!total || !enabled || enabled > total) return finish(&line, "invalid_counts", EFI_DEVICE_ERROR);
    return enumerate(&line, mp, total, enabled, control);
}
