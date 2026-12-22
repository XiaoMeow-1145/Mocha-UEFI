#ifndef MOCHA_AUDIO_HOST_PATH_H
#define MOCHA_AUDIO_HOST_PATH_H

#define HP_LIMIT 12u
struct hp_part {
    unsigned topology, local; /* topology is an interned, board-verified opaque ID */
    int connector, input, software_io, speaker, audio;
};
enum hp_next { HP_ERROR, HP_OK, HP_NO_PEER };
enum hp_result { HP_SAMPLED, HP_UNKNOWN, HP_WRONG_PART, HP_AMBIGUOUS, HP_NO_EDGE,
                 HP_CYCLE, HP_LIMIT_HIT };
struct hp_api {
    int (*describe)(void *, unsigned, struct hp_part *);
    enum hp_next (*peer)(void *, unsigned);
    int (*incoming)(void *, unsigned, unsigned *);
    int (*sample)(void *, unsigned);
};
/* Slot 0 is the endpoint's connected adapter part. A successful edge installs
 * slot i+1. Its owner must be verified independently by describe. */
enum hp_result hp_walk(const struct hp_api *, void *);
extern const char *const hp_result_names[];
#endif
