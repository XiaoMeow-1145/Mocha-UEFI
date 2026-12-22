// Freestanding Thumb test ABI: only fields used by BasicSupport and JackProperty.
// Mirrors portcls.h (PCPROPERTY_*), ks.h (KSPROPERTY_DESCRIPTION), ksmedia.h (KSJACK_*).
using ULONG = unsigned int;
using PULONG = ULONG*;
using NTSTATUS = int;
struct PCPROPERTY_ITEM { const void* Set; ULONG Id, Flags; const void* Handler; };
struct PCPROPERTY_REQUEST {
    void *MajorTarget, *MinorTarget; ULONG Node; const PCPROPERTY_ITEM* PropertyItem;
    ULONG Verb, InstanceSize; void* Instance; ULONG ValueSize; void *Value, *Irp;
};
using PPCPROPERTY_REQUEST = PCPROPERTY_REQUEST*;
struct KSMULTIPLE_ITEM { ULONG Size, Count; };
using PKSMULTIPLE_ITEM = KSMULTIPLE_ITEM*;
struct KSPROPERTY_DESCRIPTION {
    ULONG AccessFlags, DescriptionSize; alignas(8) ULONG PropTypeSet[6]; ULONG MembersListCount, Reserved;
};
using PKSPROPERTY_DESCRIPTION = KSPROPERTY_DESCRIPTION*;
struct KSJACK_DESCRIPTION {
    ULONG ChannelMapping, Color, ConnectionType, GeoLocation, GenLocation, PortConnection, IsConnected;
};
using PKSJACK_DESCRIPTION = KSJACK_DESCRIPTION*;
struct KSJACK_DESCRIPTION2 { ULONG DeviceStateInfo, JackCapabilities; };
static_assert(sizeof(void*) == 4 && sizeof(PCPROPERTY_ITEM) == 16 && sizeof(PCPROPERTY_REQUEST) == 40, "ARM32 PortCls ABI");
static_assert(__builtin_offsetof(PCPROPERTY_REQUEST, PropertyItem) == 12 && __builtin_offsetof(PCPROPERTY_REQUEST, Value) == 32, "ARM32 request layout");
static_assert(sizeof(KSPROPERTY_DESCRIPTION) == 40 && sizeof(KSMULTIPLE_ITEM) == 8 && sizeof(KSJACK_DESCRIPTION) == 28 && sizeof(KSJACK_DESCRIPTION2) == 8, "KS data layout");
constexpr NTSTATUS STATUS_SUCCESS = 0, STATUS_INVALID_PARAMETER = NTSTATUS(0xc000000dU),
    STATUS_INVALID_DEVICE_REQUEST = NTSTATUS(0xc0000010U), STATUS_BUFFER_TOO_SMALL = NTSTATUS(0xc0000023U),
    STATUS_BUFFER_OVERFLOW = NTSTATUS(0x80000005U);
constexpr ULONG KSPROPERTY_TYPE_BASICSUPPORT = 0x200, KSPROPERTY_JACK_DESCRIPTION = 1,
    KSAUDIO_SPEAKER_STEREO = 3, eConnTypeOtherAnalog = 7, eGeoLocNotApplicable = 14,
    eGenLocInternal = 1, ePortConnIntegratedDevice = 1, TRUE = 1;
static inline void RtlZeroMemory(void* dest, ULONG size) {
    auto out = static_cast<volatile unsigned char*>(dest);
    while (size--) *out++ = 0;
}
