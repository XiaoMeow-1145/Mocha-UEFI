#include "route.h"
#include <stdarg.h>
#include <stdio.h>

static char logbuf[KR_LOG_CAP];
static size_t used;
static int clipped;

void note(const char *fmt, ...) {
    if (clipped) return;
    if (used >= sizeof(logbuf)-2) { clipped=1; return; }
    size_t room=sizeof(logbuf)-used-2;
    va_list ap;
    va_start(ap,fmt);
#ifdef _WIN32
    int n=_vsnprintf(logbuf+used,room,fmt,ap);
#else
    int n=vsnprintf(logbuf+used,room,fmt,ap);
#endif
    va_end(ap);
    if (n<0 || (size_t)n>=room) { clipped=1; logbuf[used]=0; return; }
    used+=(size_t)n;
    logbuf[used++]='\r'; logbuf[used++]='\n'; logbuf[used]=0;
}

const char *kr_log(void) { return logbuf; }
int kr_log_clipped(void) { return clipped; }
void kr_log_reset(void) { used=0; clipped=0; logbuf[0]=0; }
