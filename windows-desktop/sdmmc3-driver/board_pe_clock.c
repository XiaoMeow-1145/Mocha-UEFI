/* Read the WinPE system clock in UTC. Build with build_exe(work, source=...).
 * Exit 0 after one complete ASCII/CRLF record, or 3 on invalid time or I/O.
 */
#if !defined(_WIN32) || !defined(_M_ARM) || defined(_WIN64)
#error This utility requires native 32-bit Windows ARM.
#endif

typedef unsigned long DWORD;
typedef unsigned short WORD;
typedef void *HANDLE;
typedef struct { WORD year, month, weekday, day, hour, minute, second, ms; } SYSTEMTIME;
_Static_assert(sizeof(DWORD)==4 && sizeof(HANDLE)==4 && sizeof(SYSTEMTIME)==16, "ARM32 ABI");
#define API __stdcall
#define IMP __declspec(dllimport)
IMP void API GetSystemTime(SYSTEMTIME *);
IMP HANDLE API GetStdHandle(DWORD);
IMP int API WriteFile(HANDLE, const void *, DWORD, DWORD *, void *);
IMP __declspec(noreturn) void API ExitProcess(DWORD);

static int valid(const SYSTEMTIME *t) {
    static const unsigned char days[]={31,28,31,30,31,30,31,31,30,31,30,31};
    /* The Windows epoch and the four-digit output format bound the year. */
    if (t->year<1601 || t->year>9999 || t->month<1 || t->month>12) return 0;
    unsigned limit=days[t->month-1];
    if (t->month==2 && t->year%4==0 && (t->year%100!=0 || t->year%400==0)) ++limit;
    return t->day>=1 && t->day<=limit && t->weekday<=6 && t->hour<24 &&
           t->minute<60 && t->second<60 && t->ms<1000;
}

static void digits(char *dst, unsigned width, unsigned value) {
    while (width) {
        dst[--width]=(char)('0'+value%10);
        value/=10;
    }
}

void mainCRTStartup(void) {
    static char line[]="CLOCK_UTC=0000-00-00T00:00:00.000Z\r\n";
    char *stamp=line+sizeof("CLOCK_UTC=")-1;
    SYSTEMTIME t={0};
    GetSystemTime(&t);
    if (!valid(&t)) ExitProcess(3);
    digits(stamp,4,t.year);
    digits(stamp+5,2,t.month);
    digits(stamp+8,2,t.day);
    digits(stamp+11,2,t.hour);
    digits(stamp+14,2,t.minute);
    digits(stamp+17,2,t.second);
    digits(stamp+20,3,t.ms);

    HANDLE out=GetStdHandle((DWORD)-11); /* STD_OUTPUT_HANDLE */
    if (!out || out==(HANDLE)-1) ExitProcess(3);
    DWORD offset=0;
    while (offset<sizeof(line)-1) {
        DWORD remaining=(DWORD)(sizeof(line)-1)-offset, written=0;
        if (!WriteFile(out,line+offset,remaining,&written,0) || !written || written>remaining)
            ExitProcess(3);
        offset+=written;
    }
    ExitProcess(0);
}
