#ifndef MOCHA_SPK_H
#define MOCHA_SPK_H
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0a00
#endif
#include <windows.h>
#include <mmdeviceapi.h>
#include "gate.h"
#define SPK_INST_CAP 200
#define SPK_VERSION L"0.2.0.0"
struct spk { WCHAR instance[SPK_INST_CAP]; LPWSTR endpoint_id; IMMDevice *endpoint; IMMDeviceEnumerator *enumerator; };
void note(const char *fmt, ...);
void wide_note(const char *key,const WCHAR *value);
int board_id(WCHAR out[SPK_INST_CAP]);
int stack_running(void);
int bind_speaker(void *ctx,int repeat);
int ask_listener(void *ctx,int heard);
int play_sequence(void *ctx);
int audio_failure(const char *where,HRESULT hr,int fallback);
#endif
