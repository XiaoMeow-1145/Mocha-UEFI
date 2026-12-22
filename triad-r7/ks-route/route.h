#ifndef MOCHA_KS_ROUTE_H
#define MOCHA_KS_ROUTE_H
#include <stddef.h>
#include <stdint.h>
#define KR_PATH 512u
#define KR_LIMIT 8192u
#define KR_ALIAS 3u
/* All wire integers, including UTF-16 characters, are little endian. */
enum kr { KR_UNKNOWN=-1, KR_DIFFERENT=0, KR_MATCH=1 };
struct names { uint16_t path[KR_ALIAS][KR_PATH]; unsigned count; };
uint32_t kr_u32(const uint8_t *p);
size_t kr_link_chars(const uint8_t *p, size_t n);
int kr_peer(const uint8_t *p, size_t n, uint32_t pin, const struct names *expected);
int kr_edges(const uint8_t *p, size_t n, const uint32_t (*want)[4], unsigned count);
int kr_pcm(const uint8_t *p, size_t n);
enum kr_item {
    KR_WAVE_PEER, KR_TOPO_PEER, KR_SPEAKER_PEER,
    KR_HOST_CATEGORY, KR_HOST_FLOW, KR_HOST_COMM,
    KR_SPEAKER_CATEGORY, KR_SPEAKER_FLOW, KR_SPEAKER_COMM,
    KR_WAVE_EDGES, KR_TOPO_EDGES, KR_INTERSECTION, KR_COUNT
};
#define KR_ITEM_NOT_FOUND 1168u /* Win32 ERROR_NOT_FOUND, not ERROR_SET_NOT_FOUND. */
struct kr_answer { const uint8_t *data; size_t bytes; uint32_t error; int ok; };
int kr_check(enum kr_item item, struct kr_answer a, const struct names roles[2], int topo_peer);
int kr_result(const int items[KR_COUNT]);

#define KR_LOG_CAP 32768u
void note(const char *fmt, ...);
const char *kr_log(void);
int kr_log_clipped(void);
void kr_log_reset(void);
#endif
