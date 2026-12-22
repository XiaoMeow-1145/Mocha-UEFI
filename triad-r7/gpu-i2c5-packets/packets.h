#ifndef MOCHA_I2C5_PACKETS_H
#define MOCHA_I2C5_PACKETS_H

/* Private controller callback data. Values are descriptions, not resource
 * grants. The owner pins the current SPBTARGET, D0 and request lifetime.
 * Never infer PacketTag from the bus name, ACPI UID, IRQ or clock number. */
typedef struct MOCHA_I2C5_ROUTE {
    void *Target;
    unsigned ControllerBase, ControllerBytes, SpeedHz, Address, AddressBits;
    unsigned TagKnown, PacketTag;
} MOCHA_I2C5_ROUTE;

typedef struct MOCHA_I2C5_PACKET_PAIR {
    unsigned Pointer[4];
    unsigned Read[3];
} MOCHA_I2C5_PACKET_PAIR;

int MochaI2c5RouteMatches(const MOCHA_I2C5_ROUTE *route);
/* Ordinary memory only; leave output unchanged on rejection. No aliases. */
int MochaI2c5PlanRegRead(const MOCHA_I2C5_ROUTE *route, unsigned reg,
                         MOCHA_I2C5_PACKET_PAIR *out);
/* Prepare inside a live EvtSpbIoSequence only; caller owns cancellation and
 * D0 serialization. Does not submit work or complete the request. */
int MochaI2c5PrepareSequence(const MOCHA_I2C5_ROUTE *route, void *request,
                             unsigned count, MOCHA_I2C5_PACKET_PAIR *out);
#endif
