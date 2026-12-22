#ifndef MOCHA_15035_AUDIO_PRESENCE_H
#define MOCHA_15035_AUDIO_PRESENCE_H
#include <stddef.h>
#include <stdint.h>

typedef struct IMMDevice IMMDevice;

enum ap_status {
    AP_BAD_ID, AP_OPEN_ERROR, AP_QUERY_INFO_ERROR, AP_NOT_DWORD, AP_WRONG_SIZE,
    AP_READ_ERROR, AP_CHANGED, AP_OK
};
typedef struct ap_result {
    enum ap_status status;
    uint32_t win32, type, bytes, raw, public_state;
} ap_result;

/* A build-specific diagnostic, never an ownership or playback test. The caller
 * must supply the same board-attributed render row in the guarded ARM32 RAM PE.
 * raw and public_state (a prediction, not a second GetState) require AP_OK. */
const char *ap_status_name(enum ap_status status);
void ap_read_render_state(const wchar_t *verified_board_render_id, ap_result *out);
/* Sends bounded numeric/status fields to the caller's existing note() only. */
void ap_report_presence(IMMDevice *verified_board_render);
#endif
