/* AArch32-only UEFI 2.x / PI MP Services ABI. See README for normative sources. */
#ifndef EFI_ABI_H
#define EFI_ABI_H
#if !defined(__arm__) || defined(__ARM_PCS_VFP) || __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error "Use little-endian AArch32 base AAPCS (not the VFP argument convention)"
#endif
#define EFIAPI __attribute__((pcs("aapcs")))
typedef __UINT16_TYPE__ UINT16;
typedef __UINT32_TYPE__ UINT32;
typedef __UINT64_TYPE__ UINT64;
typedef __UINTPTR_TYPE__ UINTN;
typedef UINTN EFI_STATUS;
typedef UINT16 CHAR16;
typedef void *EFI_HANDLE;
#define EFI_SUCCESS ((EFI_STATUS)0)
#define EFI_INVALID_PARAMETER ((EFI_STATUS)0x80000002u)
#define EFI_UNSUPPORTED ((EFI_STATUS)0x80000003u)
#define EFI_DEVICE_ERROR ((EFI_STATUS)0x80000007u)
#define EFI_NOT_FOUND ((EFI_STATUS)0x8000000eu)

typedef struct {
    UINT32 Data1;
    UINT16 Data2, Data3;
    unsigned char Data4[8];
} EFI_GUID;
#define GOP_GUID {0x9042a9de,0x23dc,0x4a38,{0x96,0xfb,0x7a,0xde,0xd0,0x80,0x51,0x6a}}
#define MP_GUID  {0x3fdda605,0xa76e,0x4f46,{0xad,0x29,0x12,0xf4,0x53,0x1b,0x3d,0x08}}

typedef struct {
    UINT64 Signature;
    UINT32 Revision, HeaderSize, CRC32, Reserved;
} EFI_TABLE_HEADER;
#define EFI_SYSTEM_TABLE_SIGNATURE 0x5453595320494249ull
#define EFI_BOOT_SERVICES_SIGNATURE 0x56524553544f4f42ull

typedef struct text_out TEXT_OUT;
typedef EFI_STATUS (EFIAPI *OUTPUT_STRING)(TEXT_OUT *, CHAR16 *);
/* Prefix views: unused slots deliberately have no callable type. */
struct text_out { UINTN unused_reset; OUTPUT_STRING OutputString; };
typedef EFI_STATUS (EFIAPI *LOCATE_PROTOCOL)(EFI_GUID *, void *, void **);
typedef struct {
    EFI_TABLE_HEADER Hdr;
    UINTN unused_before_locate[37];
    LOCATE_PROTOCOL LocateProtocol;
} BS_PREFIX;
typedef struct {
    EFI_TABLE_HEADER Hdr;
    CHAR16 *FirmwareVendor;
    UINT32 FirmwareRevision;
    EFI_HANDLE ConsoleInHandle;
    void *ConIn;
    EFI_HANDLE ConsoleOutHandle;
    TEXT_OUT *ConOut;
    EFI_HANDLE StandardErrorHandle;
    void *StdErr, *RuntimeServices;
    BS_PREFIX *BootServices;
    UINTN NumberOfTableEntries;
    void *ConfigurationTable;
} EFI_SYSTEM_TABLE;

typedef struct { UINT32 Package, Core, Thread; } EFI_CPU_PHYSICAL_LOCATION;
typedef struct { UINT32 Package, Module, Tile, Die, Core, Thread; } EFI_CPU_PHYSICAL_LOCATION2;
typedef union { EFI_CPU_PHYSICAL_LOCATION2 Location2; } EXTENDED_PROCESSOR_INFORMATION;
typedef struct {
    UINT64 ProcessorId;
    UINT32 StatusFlag;
    EFI_CPU_PHYSICAL_LOCATION Location;
    EXTENDED_PROCESSOR_INFORMATION ExtendedInformation;
} EFI_PROCESSOR_INFORMATION;
#define AS_BSP 1u
#define ENABLED 2u
#define HEALTHY 4u

typedef struct mp_services MP;
struct mp_services {
    EFI_STATUS (EFIAPI *GetNumberOfProcessors)(MP *, UINTN *, UINTN *);
    EFI_STATUS (EFIAPI *GetProcessorInfo)(MP *, UINTN, EFI_PROCESSOR_INFORMATION *);
    /* StartupAllAPs, StartupThisAP, SwitchBSP, EnableDisableAP: never callable. */
    UINTN unused_mutators[4];
    EFI_STATUS (EFIAPI *WhoAmI)(MP *, UINTN *);
};

#define OFF(T, f) __builtin_offsetof(T, f)
_Static_assert(sizeof(UINTN)==4 && sizeof(EFI_STATUS)==4 && sizeof(CHAR16)==2, "EFI scalar ABI");
_Static_assert(sizeof(EFI_GUID)==16 && OFF(EFI_GUID,Data4)==8 && sizeof(EFI_TABLE_HEADER)==24, "EFI table ABI");
_Static_assert(OFF(EFI_SYSTEM_TABLE,ConOut)==44 && OFF(EFI_SYSTEM_TABLE,BootServices)==60 && sizeof(EFI_SYSTEM_TABLE)==72, "system table");
_Static_assert(OFF(TEXT_OUT,OutputString)==4 && OFF(BS_PREFIX,LocateProtocol)==0xac, "boot services slots");
_Static_assert(sizeof(MP)==28 && OFF(MP,GetNumberOfProcessors)==0 && OFF(MP,GetProcessorInfo)==4 && OFF(MP,WhoAmI)==24, "PI method slots");
_Static_assert(sizeof(EFI_PROCESSOR_INFORMATION)==48 && _Alignof(EFI_PROCESSOR_INFORMATION)==8 && OFF(EFI_PROCESSOR_INFORMATION,StatusFlag)==8 && OFF(EFI_PROCESSOR_INFORMATION,Location)==12 && OFF(EFI_PROCESSOR_INFORMATION,ExtendedInformation)==24, "PI processor info");
#endif
