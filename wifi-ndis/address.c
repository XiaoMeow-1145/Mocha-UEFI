#include "address.h"

static int hexDigit(WCHAR c)
{
    if (c >= L'0' && c <= L'9') return c - L'0';
    if (c >= L'A' && c <= L'F') return c - L'A' + 10;
    if (c >= L'a' && c <= L'f') return c - L'a' + 10;
    return -1;
}

static int hexByte(const WCHAR *text)
{
    int high = hexDigit(text[0]);
    int low = hexDigit(text[1]);
    if (high < 0 || low < 0) return -1;
    return (high << 4) | low;
}

static unsigned stringLength(const NDIS_STRING *text)
{
    unsigned count;
    if (!text->Buffer || text->Length > text->MaximumLength ||
        text->Length % sizeof(WCHAR)) return 0;
    count = text->Length / sizeof(WCHAR);
    if (count && text->Buffer[count - 1] == 0) --count;
    return count;
}

static BOOLEAN factoryAddress(const NDIS_STRING *value, UCHAR address[6])
{
    static const UCHAR templateMac[6] = {0x00, 0x90, 0x4c, 0x16, 0x70, 0x01};
    const WCHAR *text = value->Buffer;
    unsigned length = stringLength(value), i, pos = 0;
    WCHAR separator = 0;
    UCHAR parsed[6], nonzero = 0;
    if (length == 17) {
        separator = text[2];
        if (separator != L':' && separator != L'-') return FALSE;
    } else if (length != 12) {
        return FALSE;
    }
    for (i = 0; i < 6; ++i) {
        int byte;
        if (i && separator && text[pos++] != separator) return FALSE;
        byte = hexByte(text + pos);
        if (byte < 0) return FALSE;
        parsed[i] = (UCHAR)byte;
        nonzero |= parsed[i];
        pos += 2;
    }
    if (!nonzero || (parsed[0] & 1) ||
        RtlCompareMemory(parsed, templateMac, sizeof(parsed)) == sizeof(parsed))
        return FALSE;
    RtlCopyMemory(address, parsed, sizeof(parsed));
    return TRUE;
}

/* Hash all 16 bytes of NetCfgInstanceId in their canonical printed order.
 * Reopening the same adapter yields the same locally administered address. */
static BOOLEAN instanceAddress(const NDIS_STRING *value, UCHAR address[6])
{
    const WCHAR *text = value->Buffer;
    unsigned length = stringLength(value), i, pos = 0;
    ULONGLONG hash = 14695981039346656037ULL;
    int nonzero = 0;
    if (length == 38 && text[0] == L'{' && text[37] == L'}') ++text;
    else if (length != 36) return FALSE;
    for (i = 0; i < 16; ++i) {
        int byte;
        if ((i == 4 || i == 6 || i == 8 || i == 10) && text[pos++] != L'-')
            return FALSE;
        byte = hexByte(text + pos);
        if (byte < 0) return FALSE;
        nonzero |= byte;
        hash = (hash ^ (UCHAR)byte) * 1099511628211ULL;
        pos += 2;
    }
    if (!nonzero) return FALSE;
    for (i = 0; i < 6; ++i) {
        address[5 - i] = (UCHAR)hash;
        hash >>= 8;
    }
    address[0] = (address[0] & 0xfc) | 0x02;
    return TRUE;
}

NDIS_STATUS StaReadAddress(NDIS_HANDLE miniport, UCHAR address[6])
{
    NDIS_STRING factoryKey = RTL_CONSTANT_STRING(L"MochaFactoryMac");
    NDIS_STRING instanceKey = RTL_CONSTANT_STRING(L"NetCfgInstanceId");
    NDIS_CONFIGURATION_OBJECT object = {0};
    PNDIS_CONFIGURATION_PARAMETER parameter = NULL;
    NDIS_HANDLE config = NULL;
    NDIS_STATUS status;
    BOOLEAN factory = TRUE;
    object.Header.Type = NDIS_OBJECT_TYPE_CONFIGURATION_OBJECT;
    object.Header.Revision = NDIS_CONFIGURATION_OBJECT_REVISION_1;
    object.Header.Size = NDIS_SIZEOF_CONFIGURATION_OBJECT_REVISION_1;
    object.NdisHandle = miniport;
    status = NdisOpenConfigurationEx(&object, &config);
    if (status != NDIS_STATUS_SUCCESS) return status;
    NdisReadConfiguration(&status, &parameter, config, &factoryKey, NdisParameterString);
    if (status == NDIS_STATUS_FAILURE || status == STATUS_OBJECT_NAME_NOT_FOUND ||
        status == STATUS_NOT_FOUND) {
        factory = FALSE;
        NdisReadConfiguration(&status, &parameter, config, &instanceKey, NdisParameterString);
    }
    if (status == NDIS_STATUS_SUCCESS) {
        if (!parameter || parameter->ParameterType != NdisParameterString) {
            status = NDIS_STATUS_INVALID_DATA;
        } else {
            const NDIS_STRING *text = &parameter->ParameterData.StringData;
            BOOLEAN valid = factory ? factoryAddress(text, address) : instanceAddress(text, address);
            if (!valid) status = NDIS_STATUS_INVALID_DATA;
        }
    }
    NdisCloseConfiguration(config);
    return status;
}
