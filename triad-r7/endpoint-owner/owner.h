#ifndef MOCHA_ENDPOINT_OWNER_H
#define MOCHA_ENDPOINT_OWNER_H
#include <stdint.h>
#include <stddef.h>

#define EO_CAP 200u /* MAX_DEVICE_ID_LEN, including NUL */
#define EO_ALL 0x0fu
#define EO_TARGET L"ACPI\\MOCH0002\\0"
typedef wchar_t eo_id[EO_CAP];

enum eo_class { EO_OTHER_CLASS, EO_MEDIA, EO_AUDIOENDPOINT };
enum eo_state { EO_UNKNOWN_STATE, EO_ACTIVE, EO_DISABLED, EO_NOTPRESENT, EO_UNPLUGGED, EO_STATES };
enum eo_owner { EO_UNKNOWN_OWNER, EO_BOARD, EO_FOREIGN, EO_OWNERS };
enum eo_rc { EO_SNAPSHOT=20, EO_INCOMPLETE=21, EO_REFUSED=22, EO_TIMEOUT=23 };

/* A NULL step means success. A non-NULL step and NULL domain means no error code exists. */
struct eo_status { const char *step, *domain; uint32_t code; };
#define EO_OK ((struct eo_status){0})
#define EO_STOP(s) ((struct eo_status){s, NULL, 0})
#define EO_ERROR(s,d,c) ((struct eo_status){s, d, (uint32_t)(c)})

struct eo_node { uint32_t devinst; enum eo_class cls; eo_id canonical; };
struct eo_proof { struct eo_status status; eo_id adapter; };
struct eo_row {
    unsigned index;
    uint32_t raw_state;
    enum eo_state state;
    enum eo_owner owner;
    const char *basis;
    struct eo_status state_read;
    struct eo_proof topology, parent;
};
struct eo_summary {
    unsigned total, states[EO_STATES], owners[EO_OWNERS];
    int count_known;
    struct eo_status stop;
};
struct eo_api {
    struct eo_status (*begin_render)(void *, uint32_t mask, unsigned *count);
    struct eo_status (*item)(void *, unsigned index);
    struct eo_status (*state)(void *, uint32_t *);
    struct eo_status (*topology_adapter)(void *, eo_id);
    struct eo_status (*endpoint_instance)(void *, eo_id);
    struct eo_status (*lookup)(void *, const wchar_t *, struct eo_node *);
    struct eo_status (*parent_id)(void *, uint32_t devinst, eo_id);
    void (*row)(void *, const struct eo_row *);
    void (*release_item)(void *);
};
/* Strings supplied by COM must be NUL terminated; CM length-counted properties must
   have exactly one terminal NUL. Never truncate an ID and then compare it. */
int eo_copy_id(eo_id out, const wchar_t *in);
int eo_sized_id(eo_id out, const wchar_t *in, size_t chars);
int eo_scan(const struct eo_api *, void *, int guard_rc, const wchar_t *guard_id, struct eo_summary *);
extern const char *const eo_state_names[EO_STATES], *const eo_owner_names[EO_OWNERS];
#endif
