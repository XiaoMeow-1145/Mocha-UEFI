#include "../poll.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

typedef struct {
    MtAction actions[32];
    MtPoint points[32];
    unsigned int delivered, failed, refuse;
} Sink;

static int emit(void *context, MtAction action, MtPoint point, MtScreen screen)
{
    Sink *s = context;
    assert(screen.left == 0 && screen.top == 0 && screen.width == 32767 && screen.height == 32767);
    if (s->refuse) { --s->refuse; ++s->failed; return MT_EMIT_FAILED; }
    assert(s->delivered < 32);
    s->points[s->delivered] = point;
    s->actions[s->delivered++] = action;
    return MT_EMIT_DELIVERED;
}

static void sample(MochaPoll *p, Sink *s, unsigned int seq, unsigned int x, unsigned int flags, unsigned int now)
{
    uint8_t bytes[MT_SIZE] = { 'M','T','C','H', 1, MT_SIZE, MT_MAXTOUCH, 0, 0,0,0,0, 0,0, 0,0, 200,0,200,0 };
    bytes[7] = (uint8_t)flags;
    bytes[8] = (uint8_t)seq;
    bytes[9] = (uint8_t)(seq >> 8);
    bytes[10] = (uint8_t)(seq >> 16);
    bytes[11] = (uint8_t)(seq >> 24);
    bytes[12] = (uint8_t)x;
    assert(!p->work); /* The kernel must drain a staged sample before the next read. */
    mocha_read_result(p, 0, bytes, sizeof(bytes), now);
    mocha_deliver(p, now, emit, s);
}

static void status(MochaPoll *p, Sink *s, unsigned int code, unsigned int now)
{
    assert(!p->work);
    mocha_read_result(p, code, NULL, MT_SIZE, now);
    mocha_deliver(p, now, emit, s);
}

static void retries(void)
{
    MochaPoll p = {0};
    Sink s = {0};
    s.refuse = 2;
    sample(&p, &s, 0xffffffffu, 100, 3, 0);
    assert(p.work == MOCHA_SAMPLE && p.stats.pending == MOCHA_SAMPLE && !p.contact.active);
    mocha_deliver(&p, 20, emit, &s);
    mocha_deliver(&p, 40, emit, &s);
    assert(s.delivered == 1 && s.failed == 2 && s.actions[0] == MT_DOWN);
    assert(p.contact.active && !p.work && !p.stats.pending && p.stats.fresh == 1);
    s.refuse = 1;
    sample(&p, &s, 0, 200, 3, 60); /* sequence wrap */
    assert(p.work && p.contact.last_sample.x == 100);
    mocha_deliver(&p, 80, emit, &s);
    assert(s.actions[1] == MT_UPDATE && s.points[1].x == 32766);
    /* Fresh coordinates and HID keepalives are separate counters. */
    sample(&p, &s, 0, 200, 3, 120);
    assert(s.delivered == 2);
    sample(&p, &s, 0, 200, 3, 140);
    assert(s.delivered == 3 && s.actions[2] == MT_UPDATE && p.stats.fresh == 2);
    s.refuse = 1;
    sample(&p, &s, 1, 0, 1, 160);
    assert(p.work && p.contact.active);
    mocha_deliver(&p, 180, emit, &s);
    assert(!p.work && !p.contact.active && s.delivered == 4 && s.actions[3] == MT_UP);
    assert(s.points[3].x == s.points[1].x && s.points[3].y == s.points[1].y);
    assert(p.stats.valid == 5 && p.stats.fresh == 3 && p.stats.sample_down == 1 && p.stats.sample_up == 1);
}

static void read_statuses(void)
{
    MochaPoll p = {0};
    Sink s = {0};
    sample(&p, &s, 7, 5, 3, 10);
    status(&p, &s, MOCHA_DEVICE_NOT_READY, 30);
    status(&p, &s, MOCHA_NT_NOT_FOUND, 50);
    sample(&p, &s, 8, 5, 0, 70); /* valid envelope, sample not ready */
    assert(s.delivered == 1 && p.contact.active && p.stats.not_ready == 3 && !p.stats.errors);
    sample(&p, &s, 8, 10, 3, 81);
    assert(s.delivered == 2 && s.actions[1] == MT_UPDATE);
    status(&p, &s, MOCHA_DEVICE_NOT_READY, 160);
    assert(s.delivered == 2);
    s.refuse = 1;
    status(&p, &s, MOCHA_DEVICE_NOT_READY, 161);
    assert(p.work == MOCHA_CANCEL && p.contact.active);
    mocha_deliver(&p, 180, emit, &s);
    assert(s.delivered == 3 && s.actions[2] == MT_CANCEL && !p.work);
    sample(&p, &s, 9, 10, 3, 200);
    assert(s.delivered == 3 && p.contact.wait_for_lift);
    sample(&p, &s, 10, 0, 1, 220);
    sample(&p, &s, 11, 10, 3, 240);
    assert(s.delivered == 4 && s.actions[3] == MT_DOWN);
    status(&p, &s, 0x102, 250); /* EFI_TIMEOUT on alternate 15035 converter: positive NTSTATUS */
    assert(p.stats.decode == MOCHA_NO_DECODE && p.stats.errors == 1 && s.actions[4] == MT_CANCEL);
    status(&p, &s, MOCHA_VARIABLE_NOT_FOUND, 260);
    assert(p.stats.errors == 2 && p.stats.read_status == MOCHA_VARIABLE_NOT_FOUND);
    uint8_t fixture[MT_SIZE] = { 'M','T','C','H',1,MT_SIZE,MT_FIXTURE,3 };
    mocha_read_result(&p, 0, fixture, sizeof(fixture), 280);
    mocha_deliver(&p, 280, emit, &s);
    assert(p.stats.rejected == 1 && p.stats.decode == MT_FIXTURE_DISABLED && s.delivered == 5);
    mocha_read_result(&p, 0, fixture, MT_SIZE - 1, 300);
    mocha_deliver(&p, 300, emit, &s);
    assert(p.stats.decode == MT_BAD_SIZE && p.stats.errors == 4);
}

static void power_cycle(void)
{
    MochaPoll p = {0};
    Sink s = {0};
    sample(&p, &s, 200, 20, 3, 0);
    s.refuse = 2;
    sample(&p, &s, 201, 40, 3, 20);
    mocha_stop(&p, 22, emit, &s);
    assert(p.work == MOCHA_CANCEL && p.contact.active && !p.contact.have_sample);
    mocha_deliver(&p, 30, emit, &s);
    assert(!p.work && !p.contact.active && p.contact.wait_for_lift);
    assert(s.delivered == 2 && s.actions[1] == MT_CANCEL && s.points[1].x == s.points[0].x);
    sample(&p, &s, 1, 40, 3, 40); /* finger remained down, epoch restarted */
    sample(&p, &s, 2, 0, 1, 60);
    sample(&p, &s, 3, 40, 3, 80);
    assert(s.delivered == 3 && s.actions[2] == MT_DOWN);
    mocha_stop(&p, 100, emit, &s);
    mocha_stop(&p, 120, emit, &s);
    assert(s.delivered == 4 && s.actions[3] == MT_CANCEL);

    memset(&p, 0, sizeof(p));
    memset(&s, 0, sizeof(s));
    s.refuse = 1;
    sample(&p, &s, 7, 100, 3, 0);
    mocha_stop(&p, 4, emit, &s); /* undelivered press must not become a tap after D0 resumes */
    sample(&p, &s, 1, 100, 3, 20);
    assert(!s.delivered && p.contact.wait_for_lift);
    sample(&p, &s, 2, 100, 1, 40);
    sample(&p, &s, 3, 100, 3, 60);
    assert(s.delivered == 1 && s.actions[0] == MT_DOWN);
}

int main(void)
{
    retries();
    read_statuses();
    power_cycle();
    assert(mocha_next_delay(100, 100, 20) == 20 && mocha_next_delay(100, 117, 20) == 3);
    assert(mocha_next_delay(100, 120, 20) == 1 && mocha_next_delay(100, 180, 20) == 1);
    assert(mocha_next_delay(0xfffffff8u, 3, 20) == 9 && mocha_next_delay(100, 105, 500) == 495);
    puts("VHF read status, retry, contact, power and scheduling tests passed");
    return 0;
}
