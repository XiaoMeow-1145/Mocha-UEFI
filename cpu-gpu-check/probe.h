#ifndef MOCHA_PROBE_H
#define MOCHA_PROBE_H
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0a00
#include <windows.h>
#include "inspect.h"
void report(const char *fmt,...);
void wide(const char *key,const WCHAR *s);
int inspect_cpu(int exercise);
int inspect_display(int draw);
#endif
