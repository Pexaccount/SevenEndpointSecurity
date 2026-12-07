#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <windows.h>
#if defined(__TINYC__)
/*
 * TCC 0.9.27 ships a deliberately small Win32 header/lib set: no winsock2.h,
 * no ws2_32 import library and no service-control declarations. Declare the
 * exact ABI surface used here and link the system DLLs directly. This branch is
 * local-only; MinGW/MSVC keep using the real SDK headers.
 */
#ifndef FILE_DEVICE_UNKNOWN
#define FILE_DEVICE_UNKNOWN 0x00000022UL
#endif
#ifndef METHOD_BUFFERED
#define METHOD_BUFFERED 0
#endif
#ifndef FILE_READ_DATA
#define FILE_READ_DATA 0x0001
#endif
#ifndef FILE_WRITE_DATA
#define FILE_WRITE_DATA 0x0002
#endif
#ifndef CTL_CODE
#define CTL_CODE(DeviceType, Function, Method, Access) \
    (((DeviceType) << 16) | ((Access) << 14) | ((Function) << 2) | (Method))
#endif
#ifndef AF_INET
#define AF_INET 2
#endif
#ifndef SOCK_STREAM
#define SOCK_STREAM 1
#endif
#ifndef IPPROTO_TCP
#define IPPROTO_TCP 6
#endif
#ifndef SOL_SOCKET
#define SOL_SOCKET 0xffff
#endif
#ifndef SO_REUSEADDR
#define SO_REUSEADDR 4
#endif
#ifndef FIONBIO
#define FIONBIO 0x8004667e
#endif
#ifndef INADDR_LOOPBACK
#define INADDR_LOOPBACK 0x7f000001UL
#endif
#ifndef INADDR_NONE
#define INADDR_NONE 0xffffffffUL
#endif
#ifndef SOCKET_ERROR
#define SOCKET_ERROR (-1)
#endif
#ifndef INVALID_SOCKET
#define INVALID_SOCKET ((SOCKET)(~(SOCKET)0))
#endif
#ifndef WSAEINTR
#define WSAEINTR 10004
#endif
#ifndef WSAEWOULDBLOCK
#define WSAEWOULDBLOCK 10035
#endif
#ifndef WSAENOTSOCK
#define WSAENOTSOCK 10038
#endif
typedef UINT_PTR SOCKET;
typedef struct _TCC_WSADATA {
    WORD wVersion;
    WORD wHighVersion;
    char szDescription[257];
    char szSystemStatus[129];
    unsigned short iMaxSockets;
    unsigned short iMaxUdpDg;
    char* lpVendorInfo;
} WSADATA;
typedef struct _TCC_IN_ADDR {
    unsigned long s_addr;
} tcc_in_addr;
typedef struct sockaddr_in {
    short sin_family;
    unsigned short sin_port;
    tcc_in_addr sin_addr;
    char sin_zero[8];
} sockaddr_in;
int __stdcall WSAStartup(WORD, WSADATA*);
int __stdcall WSACleanup(void);
int __stdcall WSAGetLastError(void);
SOCKET __stdcall socket(int, int, int);
int __stdcall closesocket(SOCKET);
int __stdcall bind(SOCKET, const void*, int);
int __stdcall listen(SOCKET, int);
SOCKET __stdcall accept(SOCKET, void*, int*);
int __stdcall send(SOCKET, const char*, int, int);
int __stdcall setsockopt(SOCKET, int, int, const char*, int);
int __stdcall ioctlsocket(SOCKET, long, unsigned long*);
unsigned long __stdcall inet_addr(const char*);
unsigned short __stdcall htons(unsigned short);
unsigned long __stdcall htonl(unsigned long);

typedef void* SC_HANDLE;
typedef struct _TCC_SERVICE_STATUS {
    DWORD dwServiceType;
    DWORD dwCurrentState;
    DWORD dwControlsAccepted;
    DWORD dwWin32ExitCode;
    DWORD dwServiceSpecificExitCode;
    DWORD dwCheckPoint;
    DWORD dwWaitHint;
} SERVICE_STATUS;
typedef struct _TCC_SERVICE_STATUS_PROCESS {
    DWORD dwServiceType;
    DWORD dwCurrentState;
    DWORD dwControlsAccepted;
    DWORD dwWin32ExitCode;
    DWORD dwServiceSpecificExitCode;
    DWORD dwCheckPoint;
    DWORD dwWaitHint;
    DWORD dwProcessId;
    DWORD dwServiceFlags;
} SERVICE_STATUS_PROCESS;
#define SC_MANAGER_CONNECT 0x0001
#define SC_MANAGER_CREATE_SERVICE 0x0002
#define SERVICE_QUERY_CONFIG 0x0001
#define SERVICE_CHANGE_CONFIG 0x0002
#define SERVICE_QUERY_STATUS 0x0004
#define SERVICE_START 0x0010
#define SERVICE_STOP 0x0020
#define SERVICE_DELETE 0x00010000
#define SERVICE_KERNEL_DRIVER 0x00000001
#define SERVICE_DEMAND_START 0x00000003
#define SERVICE_ERROR_NORMAL 0x00000001
#define SERVICE_CONTROL_STOP 0x00000001
#define SERVICE_STOPPED 0x00000001
#define SERVICE_RUNNING 0x00000004
#define SC_STATUS_PROCESS_INFO 0
SC_HANDLE __stdcall OpenSCManagerW(const WCHAR*, const WCHAR*, DWORD);
SC_HANDLE __stdcall OpenServiceW(SC_HANDLE, const WCHAR*, DWORD);
SC_HANDLE __stdcall CreateServiceW(SC_HANDLE, const WCHAR*, const WCHAR*, DWORD,
                                   DWORD, DWORD, DWORD, const WCHAR*, const WCHAR*,
                                   DWORD*, const WCHAR*, const WCHAR*, const WCHAR*);
BOOL __stdcall StartServiceW(SC_HANDLE, DWORD, const WCHAR* const*);
BOOL __stdcall ControlService(SC_HANDLE, DWORD, SERVICE_STATUS*);
BOOL __stdcall QueryServiceStatus(SC_HANDLE, SERVICE_STATUS*);
BOOL __stdcall QueryServiceStatusEx(SC_HANDLE, DWORD, LPBYTE, DWORD, LPDWORD);
BOOL __stdcall DeleteService(SC_HANDLE);
BOOL __stdcall ChangeServiceConfigW(SC_HANDLE, DWORD, DWORD, DWORD, const WCHAR*,
                                    const WCHAR*, DWORD*, const WCHAR*, const WCHAR*,
                                    const WCHAR*, const WCHAR*);
BOOL __stdcall CloseServiceHandle(SC_HANDLE);
#ifndef CP_UTF8
#define CP_UTF8 65001
#endif
int __stdcall WideCharToMultiByte(unsigned int, DWORD, const WCHAR*, int, LPSTR,
                                  int, const char*, LPBOOL);
#else
#include <winsock2.h>
#include <ws2tcpip.h>
#endif
#if !defined(__TINYC__)
#include <winioctl.h>
#endif
#include <winreg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../shared/seven_edr_protocol.h"

#define AGENT_MAX_CLIENTS 16
#define AGENT_TCP_BUFFER 16384
#define AGENT_TRUSTED_MAX 64

typedef struct _AGENT_CONFIG {
    WCHAR DriverPath[MAX_PATH];
    WCHAR Host[128];
    USHORT Port;
    ULONG TrustedCount;
    ULONG TrustedPids[AGENT_TRUSTED_MAX];
    int NoAutoLoad;
    int Help;
    int AllowRemote;
} AGENT_CONFIG, *PAGENT_CONFIG;

typedef struct _AGENT_SOCKET {
    SOCKET Socket;
    struct sockaddr_in Peer;
} AGENT_SOCKET, *PAGENT_SOCKET;

static HANDLE g_StopEvent = NULL;
static SOCKET g_ListenSocket = INVALID_SOCKET;
static AGENT_SOCKET g_Clients[AGENT_MAX_CLIENTS];

static void PrintUsage(void)
{
    printf("SevenDriverAgent 1.0\n");
    printf("Usage:\n");
    printf("  SevenDriverAgent.exe load [driver.sys]\n");
    printf("  SevenDriverAgent.exe unload\n");
    printf("  SevenDriverAgent.exe status\n");
    printf("  SevenDriverAgent.exe trust <pid> [pid...]\n");
    printf("  SevenDriverAgent.exe worker [--driver driver.sys] [--host 127.0.0.1] [--port 47652]\n");
    printf("                              [--trust pid,pid...] [--no-auto-load] [--allow-remote]\n");
}

static WCHAR* LastSlash(WCHAR* Text)
{
    WCHAR* result = NULL;
    size_t i;
    if (Text == NULL) {
        return NULL;
    }
    for (i = 0; Text[i] != L'\0'; i++) {
        if (Text[i] == L'\\' || Text[i] == L'/') {
            result = &Text[i];
        }
    }
    return result;
}

static int AgentGetModulePath(WCHAR* Buffer, size_t Chars)
{
    DWORD length = GetModuleFileNameW(NULL, Buffer, (DWORD)Chars);
    if (length == 0 || length >= Chars) {
        return 0;
    }
    return 1;
}

static void AgentDefaultDriverPath(WCHAR* Buffer, size_t Chars)
{
    WCHAR module[MAX_PATH];
    WCHAR* slash;
    if (!AgentGetModulePath(module, sizeof(module) / sizeof(module[0]))) {
        _snwprintf(Buffer, Chars - 1, L"SevenEDRDriver.sys");
        Buffer[Chars - 1] = L'\0';
        return;
    }
    slash = LastSlash(module);
    if (slash != NULL) {
        slash[1] = L'\0';
    }
    _snwprintf(Buffer, Chars - 1, L"%lsSevenEDRDriver.sys", module);
    Buffer[Chars - 1] = L'\0';
}

static DWORD AgentGetFileAttributesChecked(const WCHAR* Path)
{
    if (Path == NULL || Path[0] == L'\0') {
        return INVALID_FILE_ATTRIBUTES;
    }
    return GetFileAttributesW(Path);
}

static int AgentWriteRegDword(HKEY Parent, const WCHAR* Name, DWORD Value)
{
    return RegSetValueExW(Parent, Name, 0, REG_DWORD, (const BYTE*)&Value, sizeof(Value)) == ERROR_SUCCESS;
}

static int AgentWriteRegString(HKEY Parent, const WCHAR* Name, const WCHAR* Value)
{
    size_t length = (wcslen(Value) + 1) * sizeof(WCHAR);
    return RegSetValueExW(Parent, Name, 0, REG_SZ, (const BYTE*)Value, (DWORD)length) == ERROR_SUCCESS;
}

static int AgentRegisterFilterInstances(void)
{
    HKEY serviceKey = NULL;
    HKEY instancesKey = NULL;
    HKEY instanceKey = NULL;
    LONG status;
    int ok = 0;
    status = RegCreateKeyExW(HKEY_LOCAL_MACHINE,
                             L"SYSTEM\\CurrentControlSet\\Services\\" SEVEN_EDR_SERVICE_NAME,
                             0, NULL, REG_OPTION_NON_VOLATILE, KEY_SET_VALUE, NULL, &serviceKey, NULL);
    if (status != ERROR_SUCCESS) {
        return 0;
    }
    AgentWriteRegString(serviceKey, L"Group", L"FSFilter Activity Monitor");
    AgentWriteRegDword(serviceKey, L"ErrorControl", SERVICE_ERROR_NORMAL);
    RegCloseKey(serviceKey);

    status = RegCreateKeyExW(HKEY_LOCAL_MACHINE,
                             L"SYSTEM\\CurrentControlSet\\Services\\" SEVEN_EDR_SERVICE_NAME L"\\Instances",
                             0, NULL, REG_OPTION_NON_VOLATILE, KEY_SET_VALUE, NULL, &instancesKey, NULL);
    if (status != ERROR_SUCCESS) {
        return 0;
    }
    if (!AgentWriteRegString(instancesKey, L"DefaultInstance", L"SevenEDRDriver Instance")) {
        goto Exit;
    }
    status = RegCreateKeyExW(instancesKey, L"SevenEDRDriver Instance", 0, NULL,
                             REG_OPTION_NON_VOLATILE, KEY_SET_VALUE, NULL, &instanceKey, NULL);
    if (status != ERROR_SUCCESS) {
        goto Exit;
    }
    if (!AgentWriteRegString(instanceKey, L"Altitude", SEVEN_EDR_ALTITUDE)) {
        goto Exit;
    }
    if (!AgentWriteRegDword(instanceKey, L"Flags", 0)) {
        goto Exit;
    }
    ok = 1;
Exit:
    if (instanceKey != NULL) {
        RegCloseKey(instanceKey);
    }
    if (instancesKey != NULL) {
        RegCloseKey(instancesKey);
    }
    return ok;
}

static int AgentLoadService(const WCHAR* DriverPath)
{
    SC_HANDLE manager = NULL;
    SC_HANDLE service = NULL;
    DWORD attributes = AgentGetFileAttributesChecked(DriverPath);
    DWORD serviceState = 0;
    SERVICE_STATUS status;
    int ticks;
    int ok = 0;

    if (attributes == INVALID_FILE_ATTRIBUTES || (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
        fprintf(stderr, "[FAIL] Driver file not found: %ls\n", DriverPath);
        return 0;
    }
    if (!AgentRegisterFilterInstances()) {
        fprintf(stderr, "[FAIL] Cannot write minifilter instance configuration.\n");
        return 0;
    }
    manager = OpenSCManagerW(NULL, NULL, SC_MANAGER_CREATE_SERVICE | SC_MANAGER_CONNECT);
    if (manager == NULL) {
        fprintf(stderr, "[FAIL] OpenSCManagerW failed: %lu\n", GetLastError());
        return 0;
    }
    service = OpenServiceW(manager, SEVEN_EDR_SERVICE_NAME, SERVICE_QUERY_STATUS | SERVICE_START | SERVICE_STOP | DELETE | SERVICE_CHANGE_CONFIG);
    if (service == NULL) {
        service = CreateServiceW(manager, SEVEN_EDR_SERVICE_NAME, L"Seven EDR Driver",
                                 SERVICE_QUERY_STATUS | SERVICE_START | SERVICE_STOP | DELETE | SERVICE_CHANGE_CONFIG,
                                 SERVICE_KERNEL_DRIVER, SERVICE_DEMAND_START,
                                 SERVICE_ERROR_NORMAL, DriverPath, NULL, NULL, NULL, NULL, NULL);
        if (service == NULL) {
            fprintf(stderr, "[FAIL] CreateServiceW failed: %lu\n", GetLastError());
            goto Exit;
        }
    } else {
        if (!ChangeServiceConfigW(service, SERVICE_KERNEL_DRIVER, SERVICE_DEMAND_START,
                                  SERVICE_ERROR_NORMAL, DriverPath, NULL, NULL, NULL, NULL, NULL, NULL)) {
            fprintf(stderr, "[FAIL] ChangeServiceConfigW failed: %lu\n", GetLastError());
            goto Exit;
        }
    }
    if (!StartServiceW(service, 0, NULL)) {
        DWORD error = GetLastError();
        if (error != ERROR_SERVICE_ALREADY_RUNNING) {
            fprintf(stderr, "[FAIL] StartServiceW failed: %lu\n", error);
            goto Exit;
        }
    }
    for (ticks = 0; ticks < 100; ticks++) {
        if (!QueryServiceStatus(service, &status)) {
            break;
        }
        serviceState = status.dwCurrentState;
        if (serviceState == SERVICE_RUNNING) {
            break;
        }
        Sleep(100);
    }
    if (serviceState == SERVICE_RUNNING) {
        ok = 1;
    } else {
        fprintf(stderr, "[FAIL] Driver did not reach SERVICE_RUNNING (state=%lu).\n", serviceState);
    }
Exit:
    if (service != NULL) {
        CloseServiceHandle(service);
    }
    if (manager != NULL) {
        CloseServiceHandle(manager);
    }
    return ok;
}

static int AgentUnloadService(void)
{
    SC_HANDLE manager = NULL;
    SC_HANDLE service = NULL;
    SERVICE_STATUS status;
    int ticks;
    int ok = 0;
    manager = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    if (manager == NULL) {
        fprintf(stderr, "[FAIL] OpenSCManagerW failed: %lu\n", GetLastError());
        return 0;
    }
    service = OpenServiceW(manager, SEVEN_EDR_SERVICE_NAME, SERVICE_QUERY_STATUS | SERVICE_STOP | DELETE);
    if (service == NULL) {
        fprintf(stderr, "[FAIL] Service is not installed: %lu\n", GetLastError());
        goto Exit;
    }
    if (ControlService(service, SERVICE_CONTROL_STOP, &status)) {
        for (ticks = 0; ticks < 100; ticks++) {
            if (!QueryServiceStatus(service, &status)) {
                break;
            }
            if (status.dwCurrentState == SERVICE_STOPPED) {
                break;
            }
            Sleep(100);
        }
    }
    if (!DeleteService(service)) {
        DWORD error = GetLastError();
        if (error != ERROR_SERVICE_MARKED_FOR_DELETE) {
            fprintf(stderr, "[FAIL] DeleteService failed: %lu\n", error);
            goto Exit;
        }
    }
    ok = 1;
Exit:
    if (service != NULL) {
        CloseServiceHandle(service);
    }
    if (manager != NULL) {
        CloseServiceHandle(manager);
    }
    if (ok) {
        RegDeleteKeyW(HKEY_LOCAL_MACHINE,
                      L"SYSTEM\\CurrentControlSet\\Services\\" SEVEN_EDR_SERVICE_NAME L"\\Instances\\SevenEDRDriver Instance");
        RegDeleteKeyW(HKEY_LOCAL_MACHINE,
                      L"SYSTEM\\CurrentControlSet\\Services\\" SEVEN_EDR_SERVICE_NAME L"\\Instances");
    }
    return ok;
}

static int AgentCheckStatus(void)
{
    SC_HANDLE manager = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    SC_HANDLE service;
    SERVICE_STATUS_PROCESS status;
    DWORD needed = 0;
    DWORD processId = 0;
    int ok = 0;
    if (manager == NULL) {
        return 0;
    }
    service = OpenServiceW(manager, SEVEN_EDR_SERVICE_NAME, SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG);
    if (service != NULL &&
        QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO, (LPBYTE)&status, sizeof(status), &needed)) {
        processId = status.dwProcessId;
        printf("SevenEDRDriver service state=%lu pid=%lu\n", status.dwCurrentState, processId);
        ok = status.dwCurrentState == SERVICE_RUNNING;
    }
    if (service != NULL) {
        CloseServiceHandle(service);
    }
    CloseServiceHandle(manager);
    return ok;
}

static const char* CategoryName(ULONG Category)
{
    switch (Category) {
    case SEVEN_CATEGORY_PROCESS: return "process";
    case SEVEN_CATEGORY_REGISTRY: return "registry";
    case SEVEN_CATEGORY_FILE: return "file";
    case SEVEN_CATEGORY_OBJECT: return "object";
    case SEVEN_CATEGORY_IMAGE: return "image";
    case SEVEN_CATEGORY_HEALTH: return "health";
    default: return "unknown";
    }
}

static const char* ActionName(ULONG Action)
{
    switch (Action) {
    case SEVEN_ACTION_LOG: return "log";
    case SEVEN_ACTION_BLOCK: return "block";
    case SEVEN_ACTION_STRIP: return "strip";
    case SEVEN_ACTION_DROP: return "drop";
    default: return "unknown";
    }
}

static const char* BehaviorName(ULONG Behavior)
{
    switch (Behavior) {
    case SEVEN_BEHAVIOR_PROCESS_CREATE: return "process_create";
    case SEVEN_BEHAVIOR_PROCESS_ACCESS: return "process_access";
    case SEVEN_BEHAVIOR_REGISTRY_SET: return "registry_set";
    case SEVEN_BEHAVIOR_REGISTRY_DELETE: return "registry_delete";
    case SEVEN_BEHAVIOR_REGISTRY_RENAME: return "registry_rename";
    case SEVEN_BEHAVIOR_FILE_CREATE: return "file_create";
    case SEVEN_BEHAVIOR_FILE_WRITE: return "file_write";
    case SEVEN_BEHAVIOR_FILE_DELETE: return "file_delete";
    case SEVEN_BEHAVIOR_FILE_RENAME: return "file_rename";
    case SEVEN_BEHAVIOR_FILE_READ: return "file_read";
    case SEVEN_BEHAVIOR_IMAGE_LOAD: return "image_load";
    default: return "unknown";
    }
}

static void AgentAppendUtf8(char* Output, size_t Chars, size_t* Length, const char* Text)
{
    size_t textLength;
    size_t available;
    if (Output == NULL || Length == NULL || Text == NULL) {
        return;
    }
    textLength = strlen(Text);
    available = (*Length < Chars) ? Chars - *Length - 1 : 0;
    if (textLength > available) {
        textLength = available;
    }
    memcpy(Output + *Length, Text, textLength);
    *Length += textLength;
    Output[*Length] = '\0';
}

static void AgentAppendJsonString(char* Output, size_t Chars, size_t* Length, const char* Text)
{
    static const char hex[] = "0123456789ABCDEF";
    const unsigned char* cursor = (const unsigned char*)Text;
    AgentAppendUtf8(Output, Chars, Length, "\"");
    if (cursor != NULL) {
        while (*cursor != 0) {
            unsigned char ch = *cursor++;
            char escape[8];
            if (ch == '"' || ch == '\\') {
                escape[0] = '\\';
                escape[1] = (char)ch;
                escape[2] = '\0';
                AgentAppendUtf8(Output, Chars, Length, escape);
            } else if (ch == '\b') {
                AgentAppendUtf8(Output, Chars, Length, "\\b");
            } else if (ch == '\f') {
                AgentAppendUtf8(Output, Chars, Length, "\\f");
            } else if (ch == '\n') {
                AgentAppendUtf8(Output, Chars, Length, "\\n");
            } else if (ch == '\r') {
                AgentAppendUtf8(Output, Chars, Length, "\\r");
            } else if (ch == '\t') {
                AgentAppendUtf8(Output, Chars, Length, "\\t");
            } else if (ch < 0x20) {
                escape[0] = '\\';
                escape[1] = 'u';
                escape[2] = '0';
                escape[3] = '0';
                escape[4] = hex[(ch >> 4) & 0x0F];
                escape[5] = hex[ch & 0x0F];
                escape[6] = '\0';
                AgentAppendUtf8(Output, Chars, Length, escape);
            } else {
                escape[0] = (char)ch;
                escape[1] = '\0';
                AgentAppendUtf8(Output, Chars, Length, escape);
            }
        }
    }
    AgentAppendUtf8(Output, Chars, Length, "\"");
}

static void AgentAppendJsonWide(char* Output, size_t Chars, size_t* Length, const WCHAR* Text)
{
    char buffer[4096];
    int converted;
    if (Text == NULL || Text[0] == L'\0') {
        AgentAppendUtf8(Output, Chars, Length, "null");
        return;
    }
    converted = WideCharToMultiByte(CP_UTF8, 0, Text, -1, buffer, sizeof(buffer) - 1, NULL, NULL);
    if (converted <= 0) {
        AgentAppendUtf8(Output, Chars, Length, "null");
        return;
    }
    buffer[converted] = '\0';
    AgentAppendJsonString(Output, Chars, Length, buffer);
}

static void AgentFormatEventJson(const SEVEN_EDR_EVENT* Event, char* Output, size_t Chars)
{
    size_t length = 0;
    char number[96];
    AgentAppendUtf8(Output, Chars, &length, "{\"type\":\"event\",\"sequence\":");
    _snprintf(number, sizeof(number), "%llu", (unsigned long long)Event->Sequence);
    AgentAppendUtf8(Output, Chars, &length, number);
    AgentAppendUtf8(Output, Chars, &length, ",\"timestamp\":");
    _snprintf(number, sizeof(number), "%llu", (unsigned long long)Event->Timestamp);
    AgentAppendUtf8(Output, Chars, &length, number);
    AgentAppendUtf8(Output, Chars, &length, ",\"pid\":");
    _snprintf(number, sizeof(number), "%lu", Event->ProcessId);
    AgentAppendUtf8(Output, Chars, &length, number);
    AgentAppendUtf8(Output, Chars, &length, ",\"parent_pid\":");
    _snprintf(number, sizeof(number), "%lu", Event->ParentProcessId);
    AgentAppendUtf8(Output, Chars, &length, number);
    AgentAppendUtf8(Output, Chars, &length, ",\"category\":\"");
    AgentAppendUtf8(Output, Chars, &length, CategoryName(Event->Category));
    AgentAppendUtf8(Output, Chars, &length, "\",\"behavior\":\"");
    AgentAppendUtf8(Output, Chars, &length, BehaviorName(Event->Behavior));
    AgentAppendUtf8(Output, Chars, &length, "\",\"action\":\"");
    AgentAppendUtf8(Output, Chars, &length, ActionName(Event->Action));
    AgentAppendUtf8(Output, Chars, &length, "\",\"score\":");
    _snprintf(number, sizeof(number), "%lu", Event->Score);
    AgentAppendUtf8(Output, Chars, &length, number);
    AgentAppendUtf8(Output, Chars, &length, ",\"access_mask\":");
    _snprintf(number, sizeof(number), "0x%llX", (unsigned long long)Event->AccessMask);
    AgentAppendUtf8(Output, Chars, &length, number);
    AgentAppendUtf8(Output, Chars, &length, ",\"process_name\":");
    AgentAppendJsonWide(Output, Chars, &length, Event->ProcessName);
    AgentAppendUtf8(Output, Chars, &length, ",\"process_path\":");
    AgentAppendJsonWide(Output, Chars, &length, Event->ProcessPath);
    AgentAppendUtf8(Output, Chars, &length, ",\"object_path\":");
    AgentAppendJsonWide(Output, Chars, &length, Event->ObjectPath);
    AgentAppendUtf8(Output, Chars, &length, ",\"rule_class\":");
    AgentAppendJsonWide(Output, Chars, &length, Event->RuleName);
    AgentAppendUtf8(Output, Chars, &length, ",\"rule_id\":");
    AgentAppendJsonWide(Output, Chars, &length, Event->RuleId);
    AgentAppendUtf8(Output, Chars, &length, ",\"behavior_name\":\"");
    AgentAppendUtf8(Output, Chars, &length, BehaviorName(Event->Behavior));
    AgentAppendUtf8(Output, Chars, &length, "\",\"detail\":");
    AgentAppendJsonWide(Output, Chars, &length, Event->Detail);
    AgentAppendUtf8(Output, Chars, &length, "}\n");
}

static BOOL WINAPI AgentConsoleHandler(DWORD ControlType)
{
    if (ControlType == CTRL_C_EVENT || ControlType == CTRL_BREAK_EVENT ||
        ControlType == CTRL_CLOSE_EVENT || ControlType == CTRL_LOGOFF_EVENT ||
        ControlType == CTRL_SHUTDOWN_EVENT) {
        if (g_StopEvent != NULL) {
            SetEvent(g_StopEvent);
        }
        return TRUE;
    }
    return FALSE;
}

static void AgentClientsInit(void)
{
    int index;
    for (index = 0; index < AGENT_MAX_CLIENTS; index++) {
        g_Clients[index].Socket = INVALID_SOCKET;
    }
}

static void AgentClientsCloseAll(void)
{
    int index;
    for (index = 0; index < AGENT_MAX_CLIENTS; index++) {
        if (g_Clients[index].Socket != INVALID_SOCKET) {
            closesocket(g_Clients[index].Socket);
            g_Clients[index].Socket = INVALID_SOCKET;
        }
    }
}

static int AgentSocketInitialize(USHORT Port, const WCHAR* Host, int AllowRemote)
{
    struct sockaddr_in address;
    unsigned long nonblocking = 1;
    DWORD numericAddress;
    WCHAR* cursor;
    wchar_t hostCopy[128];
    char asciiHost[128];
    size_t hostLength;

    if (Port == 0) {
        Port = SEVEN_EDR_DEFAULT_TCP_PORT;
    }
    ZeroMemory(&address, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_port = htons(Port);
    if (Host == NULL || Host[0] == L'\0') {
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    } else {
        wcsncpy(hostCopy, Host, sizeof(hostCopy) / sizeof(hostCopy[0]) - 1);
        hostCopy[sizeof(hostCopy) / sizeof(hostCopy[0]) - 1] = L'\0';
        for (cursor = hostCopy; *cursor != L'\0'; cursor++) {
            if (*cursor == L'L' || *cursor == L'l') {
                *cursor = L'1';
            } else if (*cursor == L'O' || *cursor == L'o') {
                *cursor = L'0';
            }
        }
        hostLength = wcslen(hostCopy);
        if (hostLength >= sizeof(asciiHost)) {
            hostLength = sizeof(asciiHost) - 1;
        }
        for (size_t i = 0; i < hostLength; i++) {
            asciiHost[i] = (char)hostCopy[i];
        }
        asciiHost[hostLength] = '\0';
        numericAddress = inet_addr(asciiHost);
        if (numericAddress == INADDR_NONE) {
            fprintf(stderr, "[FAIL] Only numeric IPv4 hosts are supported.\n");
            return 0;
        }
        address.sin_addr.s_addr = numericAddress;
        if (!AllowRemote && address.sin_addr.s_addr != htonl(INADDR_LOOPBACK)) {
            fprintf(stderr, "[FAIL] Refusing non-loopback host without --allow-remote.\n");
            return 0;
        }
    }

    g_ListenSocket = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (g_ListenSocket == INVALID_SOCKET) {
        fprintf(stderr, "[FAIL] socket failed: %d\n", WSAGetLastError());
        return 0;
    }
    {
        int reuse = 1;
        setsockopt(g_ListenSocket, SOL_SOCKET, SO_REUSEADDR, (const char*)&reuse, sizeof(reuse));
    }
    if (bind(g_ListenSocket, (struct sockaddr*)&address, sizeof(address)) != 0) {
        fprintf(stderr, "[FAIL] bind failed: %d\n", WSAGetLastError());
        closesocket(g_ListenSocket);
        g_ListenSocket = INVALID_SOCKET;
        return 0;
    }
    if (listen(g_ListenSocket, AGENT_MAX_CLIENTS) != 0) {
        fprintf(stderr, "[FAIL] listen failed: %d\n", WSAGetLastError());
        closesocket(g_ListenSocket);
        g_ListenSocket = INVALID_SOCKET;
        return 0;
    }
    ioctlsocket(g_ListenSocket, FIONBIO, &nonblocking);
    printf("[TCP] Listening on %lu.%lu.%lu.%lu:%lu\n",
           (unsigned long)(address.sin_addr.s_addr & 0xFF),
           (unsigned long)((address.sin_addr.s_addr >> 8) & 0xFF),
           (unsigned long)((address.sin_addr.s_addr >> 16) & 0xFF),
           (unsigned long)((address.sin_addr.s_addr >> 24) & 0xFF),
           (unsigned long)Port);
    return 1;
}

static void AgentSocketAcceptClients(void)
{
    SOCKET client;
    int index;
    while (g_ListenSocket != INVALID_SOCKET) {
        client = accept(g_ListenSocket, NULL, NULL);
        if (client == INVALID_SOCKET) {
            int error = WSAGetLastError();
            if (error == WSAEWOULDBLOCK) {
                break;
            }
            if (error == WSAEINTR || error == WSAENOTSOCK) {
                break;
            }
            Sleep(0);
            continue;
        }
        for (index = 0; index < AGENT_MAX_CLIENTS; index++) {
            if (g_Clients[index].Socket == INVALID_SOCKET) {
                g_Clients[index].Socket = client;
                printf("[TCP] Client connected (%d/%d)\n", index + 1, AGENT_MAX_CLIENTS);
                return;
            }
        }
        fprintf(stderr, "[TCP] Client rejected: limit reached.\n");
        closesocket(client);
    }
}

static void AgentSocketBroadcast(const char* Text)
{
    int index;
    size_t length = strlen(Text);
    for (index = 0; index < AGENT_MAX_CLIENTS; index++) {
        if (g_Clients[index].Socket == INVALID_SOCKET) {
            continue;
        }
        if (send(g_Clients[index].Socket, Text, (int)length, 0) == SOCKET_ERROR) {
            closesocket(g_Clients[index].Socket);
            g_Clients[index].Socket = INVALID_SOCKET;
            fprintf(stderr, "[TCP] Slow/disconnected client removed.\n");
        }
    }
}

static HANDLE AgentOpenDriverForWorker(void)
{
    return CreateFileW(SEVEN_EDR_WIN32_DEVICE_NAME,
                       GENERIC_READ | GENERIC_WRITE,
                       0,
                       NULL,
                       OPEN_EXISTING,
                       FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OVERLAPPED,
                       NULL);
}

static int AgentRegisterWithDriver(HANDLE Device, const AGENT_CONFIG* Config)
{
    SEVEN_EDR_REGISTER_REQUEST request;
    DWORD returned = 0;
    ZeroMemory(&request, sizeof(request));
    request.Size = sizeof(request);
    request.Version = SEVEN_EDR_PROTOCOL_VERSION;
    request.AgentProcessId = GetCurrentProcessId();
    request.TrustedCount = Config->TrustedCount;
    if (Config->TrustedCount > 0) {
        memcpy(request.TrustedProcessIds, Config->TrustedPids,
               Config->TrustedCount * sizeof(ULONG));
    }
    AgentGetModulePath(request.AgentPath, sizeof(request.AgentPath) / sizeof(request.AgentPath[0]));
    if (!DeviceIoControl(Device, SEVEN_IOCTL_REGISTER, &request, sizeof(request),
                         NULL, 0, &returned, NULL)) {
        fprintf(stderr, "[FAIL] Driver registration failed: %lu\n", GetLastError());
        return 0;
    }
    printf("[OK] Registered agent pid=%lu trusted=%lu\n",
           request.AgentProcessId, request.TrustedCount);
    return 1;
}

static void AgentPrintStats(HANDLE Device)
{
    SEVEN_EDR_STATS stats;
    DWORD returned = 0;
    if (!DeviceIoControl(Device, SEVEN_IOCTL_GET_STATS, NULL, 0,
                         &stats, sizeof(stats), &returned, NULL)) {
        fprintf(stderr, "[FAIL] Stats query failed: %lu\n", GetLastError());
        return;
    }
    printf("events=%llu dropped=%llu blocked=%llu queued=%llu last_sequence=%llu\n",
           (unsigned long long)stats.TotalEvents,
           (unsigned long long)stats.DroppedEvents,
           (unsigned long long)stats.BlockedOperations,
           (unsigned long long)stats.QueuedEvents,
           (unsigned long long)stats.LastSequence);
}

static int AgentRunWorker(const AGENT_CONFIG* Config)
{
    WSADATA wsaData;
    HANDLE device = INVALID_HANDLE_VALUE;
    OVERLAPPED overlap;
    SEVEN_EDR_EVENT event;
    DWORD returned = 0;
    BOOL pendingIo = FALSE;
    int running = 1;
    int error = 0;

    memset(&overlap, 0, sizeof(overlap));
    memset(&event, 0, sizeof(event));
    if (!Config->NoAutoLoad && !AgentLoadService(Config->DriverPath)) {
        return 1;
    }
    if (WSAStartup(MAKEWORD(2, 2), &wsaData) != 0) {
        fprintf(stderr, "[FAIL] WSAStartup failed: %d\n", WSAGetLastError());
        return 1;
    }
    if (!AgentSocketInitialize(Config->Port, Config->Host, Config->AllowRemote)) {
        WSACleanup();
        return 1;
    }
    device = AgentOpenDriverForWorker();
    if (device == INVALID_HANDLE_VALUE) {
        fprintf(stderr, "[FAIL] Cannot open SevenEDRDriver: %lu\n", GetLastError());
        goto Exit;
    }
    if (!AgentRegisterWithDriver(device, Config)) {
        goto Exit;
    }
    AgentPrintStats(device);

    g_StopEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    overlap.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (g_StopEvent == NULL || overlap.hEvent == NULL) {
        fprintf(stderr, "[FAIL] Cannot create worker events.\n");
        goto Exit;
    }
    SetConsoleCtrlHandler(AgentConsoleHandler, TRUE);
    printf("[Worker] Listening. Press Ctrl+C to stop.\n");
    while (running) {
        DWORD waitResult;
        DWORD bytesTransferred = 0;
        AgentSocketAcceptClients();
        if (!pendingIo) {
            memset(&event, 0, sizeof(event));
            memset(&overlap, 0, sizeof(overlap));
            overlap.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
            if (overlap.hEvent == NULL) {
                error = 1;
                break;
            }
            pendingIo = DeviceIoControl(device, SEVEN_IOCTL_GET_EVENT,
                                        NULL, 0, &event, sizeof(event),
                                        &returned, &overlap);
            if (!pendingIo && GetLastError() != ERROR_IO_PENDING) {
                fprintf(stderr, "[FAIL] Event read failed: %lu\n", GetLastError());
                CloseHandle(overlap.hEvent);
                overlap.hEvent = NULL;
                error = 1;
                break;
            }
        }
        waitResult = WaitForMultipleObjects(2, (HANDLE[]){g_StopEvent, overlap.hEvent}, FALSE, 100);
        if (waitResult == WAIT_OBJECT_0) {
            running = 0;
            if (pendingIo) {
                CancelIo(device);
            }
        } else if (waitResult == WAIT_OBJECT_0 + 1 && pendingIo) {
            if (GetOverlappedResult(device, &overlap, &bytesTransferred, FALSE) &&
                bytesTransferred >= sizeof(event)) {
                char json[AGENT_TCP_BUFFER];
                AgentFormatEventJson(&event, json, sizeof(json));
                fputs(json, stdout);
                fflush(stdout);
                AgentSocketBroadcast(json);
            }
            CloseHandle(overlap.hEvent);
            overlap.hEvent = NULL;
            pendingIo = FALSE;
        } else if (waitResult == WAIT_FAILED) {
            fprintf(stderr, "[FAIL] Wait failed: %lu\n", GetLastError());
            error = 1;
            break;
        }
    }
    if (pendingIo && overlap.hEvent != NULL) {
        CancelIo(device);
        WaitForSingleObject(overlap.hEvent, 1000);
        CloseHandle(overlap.hEvent);
        overlap.hEvent = NULL;
    }
Exit:
    if (overlap.hEvent != NULL) {
        CloseHandle(overlap.hEvent);
    }
    if (g_StopEvent != NULL) {
        CloseHandle(g_StopEvent);
        g_StopEvent = NULL;
    }
    if (device != INVALID_HANDLE_VALUE) {
        CloseHandle(device);
    }
    AgentClientsCloseAll();
    if (g_ListenSocket != INVALID_SOCKET) {
        closesocket(g_ListenSocket);
        g_ListenSocket = INVALID_SOCKET;
    }
    WSACleanup();
    if (!Config->NoAutoLoad) {
        AgentUnloadService();
    }
    return error;
}

static void AgentConfigDefaults(PAGENT_CONFIG Config)
{
    ZeroMemory(Config, sizeof(*Config));
    AgentDefaultDriverPath(Config->DriverPath, sizeof(Config->DriverPath) / sizeof(Config->DriverPath[0]));
    wcscpy(Config->Host, L"127.0.0.1");
    Config->Port = SEVEN_EDR_DEFAULT_TCP_PORT;
    AgentClientsInit();
}

static int AgentParsePidList(const WCHAR* Text, PAGENT_CONFIG Config)
{
    WCHAR* end = NULL;
    unsigned long value;
    if (Text == NULL || Text[0] == L'\0' || Config->TrustedCount >= AGENT_TRUSTED_MAX) {
        return 0;
    }
    value = wcstoul(Text, &end, 10);
    if (end == Text || value == 0 || value > 0xFFFFFFFEUL) {
        return 0;
    }
    Config->TrustedPids[Config->TrustedCount++] = (ULONG)value;
    while (end != NULL && *end == L',') {
        WCHAR* next;
        value = wcstoul(end + 1, &next, 10);
        if (next == end + 1 || value == 0 || Config->TrustedCount >= AGENT_TRUSTED_MAX) {
            return 0;
        }
        Config->TrustedPids[Config->TrustedCount++] = (ULONG)value;
        end = next;
    }
    return 1;
}

static int AgentParseArguments(int argc, wchar_t* argv[], const WCHAR** Command, PAGENT_CONFIG Config)
{
    int index;
    AgentConfigDefaults(Config);
    if (argc < 2) {
        Config->Help = 1;
        *Command = L"help";
        return 1;
    }
    *Command = argv[1];
    if (wcscmp(*Command, L"help") == 0 || wcscmp(*Command, L"--help") == 0 ||
        wcscmp(*Command, L"-h") == 0) {
        Config->Help = 1;
        return 1;
    }
    if (wcscmp(*Command, L"load") == 0 || wcscmp(*Command, L"unload") == 0 ||
        wcscmp(*Command, L"status") == 0) {
        if (argc > 2 && wcscmp(*Command, L"load") == 0) {
            wcsncpy(Config->DriverPath, argv[2], sizeof(Config->DriverPath) / sizeof(Config->DriverPath[0]) - 1);
        }
        return 1;
    }
    if (wcscmp(*Command, L"trust") == 0) {
        if (argc < 3) {
            return 0;
        }
        for (index = 2; index < argc; index++) {
            if (!AgentParsePidList(argv[index], Config)) {
                return 0;
            }
        }
        return 1;
    }
    if (wcscmp(*Command, L"worker") != 0) {
        return 0;
    }
    for (index = 2; index < argc; index++) {
        if (wcscmp(argv[index], L"--driver") == 0 && index + 1 < argc) {
            wcsncpy(Config->DriverPath, argv[++index], sizeof(Config->DriverPath) / sizeof(Config->DriverPath[0]) - 1);
        } else if (wcscmp(argv[index], L"--host") == 0 && index + 1 < argc) {
            wcsncpy(Config->Host, argv[++index], sizeof(Config->Host) / sizeof(Config->Host[0]) - 1);
        } else if (wcscmp(argv[index], L"--port") == 0 && index + 1 < argc) {
            Config->Port = (USHORT)wcstoul(argv[++index], NULL, 10);
        } else if (wcscmp(argv[index], L"--trust") == 0 && index + 1 < argc) {
            if (!AgentParsePidList(argv[++index], Config)) {
                return 0;
            }
        } else if (wcscmp(argv[index], L"--no-auto-load") == 0) {
            Config->NoAutoLoad = 1;
        } else if (wcscmp(argv[index], L"--allow-remote") == 0) {
            Config->AllowRemote = 1;
        } else {
            fprintf(stderr, "[FAIL] Unknown worker argument: %ls\n", argv[index]);
            return 0;
        }
    }
    return 1;
}

int wmain(int argc, wchar_t* argv[])
{
    const WCHAR* command = NULL;
    AGENT_CONFIG config;
    int result = 0;
    if (!AgentParseArguments(argc, argv, &command, &config)) {
        PrintUsage();
        return 2;
    }
    if (config.Help) {
        PrintUsage();
        return 0;
    }
    if (wcscmp(command, L"load") == 0) {
        result = AgentLoadService(config.DriverPath) ? 0 : 1;
    } else if (wcscmp(command, L"unload") == 0) {
        result = AgentUnloadService() ? 0 : 1;
    } else if (wcscmp(command, L"status") == 0) {
        result = AgentCheckStatus() ? 0 : 1;
    } else if (wcscmp(command, L"trust") == 0) {
        printf("Use these PIDs with worker --trust %lu", config.TrustedCount > 0 ? config.TrustedPids[0] : 0);
        for (ULONG i = 1; i < config.TrustedCount; i++) {
            printf(",%lu", config.TrustedPids[i]);
        }
        printf("\n");
    } else if (wcscmp(command, L"worker") == 0) {
        result = AgentRunWorker(&config);
    } else {
        PrintUsage();
        result = 2;
    }
    return result;
}
