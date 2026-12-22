#include "packets.h"
#include "../gpu-smps45-state/state.h"

_Static_assert(sizeof(unsigned) == 4, "Tegra FIFO words are 32 bits");
enum { ProtocolI2c = 1u << 4, PacketIdOne = 1u << 16, ControllerTagShift = 12,
       RepeatStart = 1u << 16, InterruptEnable = 1u << 17, ReadData = 1u << 19 };

int MochaI2c5RouteMatches(const MOCHA_I2C5_ROUTE *route)
{
    return route && route->Target && route->ControllerBase == SmpsBusBase &&
           route->ControllerBytes == 0x100 && route->SpeedHz == 400000 &&
           route->Address == SmpsAddress && route->AddressBits == SmpsAddressBits &&
           route->TagKnown == 1 && route->PacketTag <= 15;
}

int MochaI2c5PlanRegRead(const MOCHA_I2C5_ROUTE *route, unsigned reg,
                         MOCHA_I2C5_PACKET_PAIR *out)
{
    unsigned header, address;
    if (!out || !MochaI2c5RouteMatches(route) ||
        (reg != SmpsTopologyReg && reg != SmpsCtrlReg && reg != SmpsVoltageReg)) return 0;
    header = PacketIdOne | (route->PacketTag << ControllerTagShift) | ProtocolI2c;
    address = route->Address << 1;
    /* OEM short write + queued read: IE on the final packet only. Direction
     * is a header flag, not bit 0 of this 7-bit address encoding. */
    out->Pointer[0] = header;
    out->Pointer[1] = 0; /* size minus one */
    out->Pointer[2] = RepeatStart | address;
    out->Pointer[3] = reg; /* unused FIFO byte lanes are canonical zero */
    out->Read[0] = header;
    out->Read[1] = 0;
    out->Read[2] = InterruptEnable | ReadData | address;
    return 1;
}
