/* Replay-only ABI witness. No kernel entry point, objects or callbacks. */
#include <ntddk.h>
#include "packets.h"

const ULONG MochaI2c5PrepareTestAbi[] = {
    sizeof(MDL), sizeof(PFN_NUMBER), PAGE_SIZE,
    FIELD_OFFSET(MDL, Next), FIELD_OFFSET(MDL, Size), FIELD_OFFSET(MDL, MdlFlags),
    FIELD_OFFSET(MDL, Process), FIELD_OFFSET(MDL, MappedSystemVa), FIELD_OFFSET(MDL, StartVa),
    FIELD_OFFSET(MDL, ByteCount), FIELD_OFFSET(MDL, ByteOffset),
    MDL_MAPPED_TO_SYSTEM_VA, MDL_PAGES_LOCKED, MDL_SOURCE_IS_NONPAGED_POOL,
    KernelMode, MmCached, NormalPagePriority, MdlMappingNoExecute,
    sizeof(MOCHA_I2C5_ROUTE), FIELD_OFFSET(MOCHA_I2C5_ROUTE, Target),
    FIELD_OFFSET(MOCHA_I2C5_ROUTE, ControllerBase), FIELD_OFFSET(MOCHA_I2C5_ROUTE, ControllerBytes),
    FIELD_OFFSET(MOCHA_I2C5_ROUTE, SpeedHz), FIELD_OFFSET(MOCHA_I2C5_ROUTE, Address),
    FIELD_OFFSET(MOCHA_I2C5_ROUTE, AddressBits), FIELD_OFFSET(MOCHA_I2C5_ROUTE, TagKnown),
    FIELD_OFFSET(MOCHA_I2C5_ROUTE, PacketTag),
    sizeof(MOCHA_I2C5_PACKET_PAIR), FIELD_OFFSET(MOCHA_I2C5_PACKET_PAIR, Pointer),
    FIELD_OFFSET(MOCHA_I2C5_PACKET_PAIR, Read)
};
