#include "../report.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

typedef struct {
    uint8_t reports[16][MOCHA_INPUT_REPORT_SIZE];
    unsigned int count;
    int fail_next;
} Reports;

static int emit(void *context, MtAction action, MtPoint point, MtScreen screen)
{
    Reports *out = (Reports *)context;
    (void)screen;
    if (out->fail_next) {
        out->fail_next = 0;
        return 0;
    }
    assert(out->count < 16);
    mocha_make_report(out->reports[out->count++], action, point, 0x1234);
    return 1;
}

static void descriptor_test(void)
{
    unsigned int offset = 0, page = 0, usage = 0, id = 0, size = 0, count = 0;
    unsigned int physical_max = 0, unit = 0, exponent = 0, found = 0;
    unsigned int input_bits = 0, feature_bits = 0;
    while (offset < mocha_report_descriptor_size) {
        unsigned int prefix = mocha_report_descriptor[offset++];
        unsigned int bytes = prefix & 3u;
        unsigned int type = (prefix >> 2) & 3u;
        unsigned int tag = prefix >> 4;
        unsigned int value = 0, i;
        if (bytes == 3) bytes = 4;
        assert(offset + bytes <= mocha_report_descriptor_size);
        for (i = 0; i < bytes; ++i) value |= (unsigned int)mocha_report_descriptor[offset++] << (8 * i);
        if (type == 1) {
            switch (tag) {
            case 0: page = value; break;
            case 4: physical_max = value; break;
            case 5: exponent = value; break;
            case 6: unit = value; break;
            case 7: size = value; break;
            case 8: id = value; break;
            case 9: count = value; break;
            default: break;
            }
        } else if (type == 2 && tag == 0) {
            usage = value;
        } else if (type == 0) {
            if (tag == 8) {
                assert(id == MOCHA_INPUT_REPORT_ID);
                input_bits += size * count;
                if (!(value & 1)) {
                    if (page == 0x0d && usage == 0x42) { assert(size == 1); found |= 1u; }
                    if (page == 0x0d && usage == 0x51) { assert(size == 8); found |= 2u; }
                    if (page == 1 && usage == 0x30) {
                        assert(size == 16 && physical_max == 120 && unit == 0x11 && exponent == 15);
                        found |= 4u;
                    }
                    if (page == 1 && usage == 0x31) {
                        assert(size == 16 && physical_max == 160 && unit == 0x11 && exponent == 15);
                        found |= 8u;
                    }
                    if (page == 0x0d && usage == 0x56) {
                        assert(size == 16 && unit == 0x1001 && exponent == 12);
                        found |= 16u;
                    }
                    if (page == 0x0d && usage == 0x54) { assert(size == 8); found |= 32u; }
                }
            } else if (tag == 11) {
                assert(id == MOCHA_FEATURE_REPORT_ID && page == 0x0d && usage == 0x55);
                feature_bits += size * count;
                found |= 64u;
            }
            usage = 0;
        }
    }
    assert(found == 127 && input_bits == 72 && feature_bits == 8);
}

static MtSample sample_from_wire(uint8_t *wire)
{
    MtSample sample;
    assert(mt_decode(wire, MT_SIZE, 0, &sample) == MT_VALID);
    return sample;
}

static void input_test(void)
{
    uint8_t wire[MT_SIZE] = { 'M','T','C','H', 1, MT_SIZE, MT_RMI4, 3,
        1,0,0,0, 0xe8,0x03, 0,0, 0xe8,0x03, 0xe8,0x03, 0,0,0,0 };
    uint8_t feature[2] = {0, 0};
    const MtScreen screen = { 0, 0, 32767, 32767 };
    MtContact contact = {0};
    Reports reports = {0};
    MtSample sample = sample_from_wire(wire);
    const uint8_t down[] = {1,1,0,0xfe,0x7f,0,0,0x34,0x12,1};
    const uint8_t moved[] = {1,1,0,0xff,0x3f,0,0,0x34,0x12,1};
    const uint8_t up[] = {1,0,0,0xff,0x3f,0,0,0x34,0x12,1};

    assert(mocha_get_feature(2, feature, sizeof(feature)) && feature[0] == 2 && feature[1] == 1);
    assert(!mocha_get_feature(1, feature, sizeof(feature)));
    assert(!mocha_get_feature(2, feature, 1));
    assert(!mocha_get_feature(2, NULL, 2));
    assert(mt_observe(&contact, &sample, screen, 0, 1, emit, &reports) == MT_OK);
    assert(reports.count == 1 && !memcmp(reports.reports[0], down, sizeof(down)));
    wire[8] = 2; wire[12] = 0xf4; wire[13] = 1;
    sample = sample_from_wire(wire);
    assert(mt_observe(&contact, &sample, screen, 20, 1, emit, &reports) == MT_OK);
    assert(reports.count == 2 && !memcmp(reports.reports[1], moved, sizeof(moved)));
    wire[8] = 3; wire[7] = 1; wire[12] = 0;
    sample = sample_from_wire(wire);
    assert(mt_observe(&contact, &sample, screen, 40, 1, emit, &reports) == MT_OK);
    assert(reports.count == 3 && !memcmp(reports.reports[2], up, sizeof(up)));

    wire[8] = 4; wire[7] = 3; wire[12] = 0xf4;
    sample = sample_from_wire(wire);
    assert(mt_observe(&contact, &sample, screen, 60, 1, emit, &reports) == MT_OK);
    assert(reports.count == 4 && reports.reports[3][1] == 1);
    wire[6] = MT_FIXTURE;
    assert(mt_decode(wire, sizeof(wire), 0, &sample) == MT_FIXTURE_DISABLED);
    assert(mt_interrupt(&contact, emit, &reports) == MT_OK);
    assert(reports.count == 5 && reports.reports[4][1] == 0);
    wire[6] = MT_RMI4; wire[8] = 5;
    sample = sample_from_wire(wire);
    assert(mt_observe(&contact, &sample, screen, 80, 1, emit, &reports) == MT_OK);
    assert(reports.count == 5); /* Wait for a real lift after an error. */
    wire[7] = 1; wire[8] = 6;
    sample = sample_from_wire(wire);
    assert(mt_observe(&contact, &sample, screen, 100, 1, emit, &reports) == MT_OK);
    wire[7] = 3; wire[8] = 7;
    sample = sample_from_wire(wire);
    assert(mt_observe(&contact, &sample, screen, 120, 1, emit, &reports) == MT_OK);
    assert(reports.count == 6 && reports.reports[5][1] == 1);

    wire[8] = 8; wire[12] = 0;
    sample = sample_from_wire(wire);
    reports.fail_next = 1;
    assert(mt_observe(&contact, &sample, screen, 140, 1, emit, &reports) == MT_OUTPUT_FAILED);
    assert(mt_observe(&contact, &sample, screen, 160, 1, emit, &reports) == MT_OK);
    assert(reports.count == 7 && reports.reports[6][1] == 0);
}

static void suspend_test(void)
{
    const MtScreen screen = { 0, 0, 32767, 32767 };
    MtSample sample = { 1000, 300, 700, 1000, 1000, MT_MAXTOUCH, 1 };
    MtContact contact = {0};
    Reports reports = {0};

    assert(mt_observe(&contact, &sample, screen, 0, 1, emit, &reports) == MT_OK);
    assert(reports.count == 1 && reports.reports[0][1] == 1);
    reports.fail_next = 1;
    mocha_suspend_contact(&contact, emit, &reports);
    assert(contact.release_pending && contact.wait_for_lift && !contact.have_sample);
    assert(reports.count == 1);

    /* Firmware restarts its serial counter, with the old finger still down. */
    sample.sequence = 0;
    sample.x = 900;
    assert(mt_observe(&contact, &sample, screen, 20, 1, emit, &reports) == MT_OK);
    assert(reports.count == 2 && reports.reports[1][1] == 0);
    assert(!memcmp(reports.reports[0] + 3, reports.reports[1] + 3, 4));
    assert(!contact.release_pending && !contact.active && contact.wait_for_lift);
    assert(mt_observe(&contact, &sample, screen, 80, 1, emit, &reports) == MT_OK);
    assert(reports.count == 2);
    sample.sequence++;
    sample.down = 0;
    assert(mt_observe(&contact, &sample, screen, 100, 1, emit, &reports) == MT_OK);
    assert(!contact.wait_for_lift && reports.count == 2);
    sample.sequence++;
    sample.down = 1;
    assert(mt_observe(&contact, &sample, screen, 120, 1, emit, &reports) == MT_OK);
    assert(reports.count == 3 && reports.reports[2][1] == 1);

    mocha_suspend_contact(&contact, emit, &reports);
    mocha_suspend_contact(&contact, emit, &reports);
    assert(reports.count == 4 && reports.reports[3][1] == 0);
    assert(!contact.active && !contact.release_pending && contact.wait_for_lift);
}

int main(void)
{
    descriptor_test();
    input_test();
    suspend_test();
    puts("VHF descriptor and contact tests passed");
    return 0;
}
