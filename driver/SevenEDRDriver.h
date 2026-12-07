#ifndef SEVEN_EDR_DRIVER_H
#define SEVEN_EDR_DRIVER_H

#include <fltKernel.h>
#include <ntddk.h>
#include <Ntstrsafe.h>
#include <wdmsec.h>
#include "../shared/seven_edr_protocol.h"

/* The WDK kernel headers used above do not pull in the ntifs.h declarations
 * for these process helpers, so declare the ones we need explicitly. */
#ifndef PROCESS_TERMINATE
#define PROCESS_TERMINATE 0x0001
#endif
#ifndef PROCESS_CREATE_THREAD
#define PROCESS_CREATE_THREAD 0x0002
#endif
#ifndef PROCESS_VM_OPERATION
#define PROCESS_VM_OPERATION 0x0008
#endif
#ifndef PROCESS_VM_READ
#define PROCESS_VM_READ 0x0010
#endif
#ifndef PROCESS_VM_WRITE
#define PROCESS_VM_WRITE 0x0020
#endif
#ifndef PROCESS_SUSPEND_RESUME
#define PROCESS_SUSPEND_RESUME 0x0800
#endif

PUCHAR NTAPI PsGetProcessImageFileName(PEPROCESS Process);
NTSTATUS NTAPI ZwQuerySystemInformation(
    ULONG SystemInformationClass,
    PVOID SystemInformation,
    ULONG SystemInformationLength,
    PULONG ReturnLength);

#define SEVEN_POOL_TAG 'vdeS'
#define SEVEN_PROCESS_SLOTS 512
#define SEVEN_MAX_QUEUED_EVENTS 256UL
#define SEVEN_MAX_RULE_MATCHES 12UL
#define SEVEN_DEDUP_INTERVAL_MS 2000UL

typedef struct _SEVEN_PROCESS_INFO {
    HANDLE ProcessId;
    HANDLE ParentProcessId;
    LARGE_INTEGER CreationTime;
    BOOLEAN InUse;
    BOOLEAN Exited;
    BOOLEAN Trusted;
    BOOLEAN Reserved;
    WCHAR Name[SEVEN_EDR_MAX_PROCESS_NAME];
    WCHAR Path[SEVEN_EDR_MAX_PROCESS_PATH];
} SEVEN_PROCESS_INFO, *PSEVEN_PROCESS_INFO;

typedef struct _SEVEN_PENDING_CONTEXT {
    IO_CSQ_IRP_CONTEXT CsqContext;
    PIRP Irp;
} SEVEN_PENDING_CONTEXT, *PSEVEN_PENDING_CONTEXT;

typedef struct _SEVEN_EVENT_NODE {
    LIST_ENTRY Link;
    SEVEN_EDR_EVENT Event;
} SEVEN_EVENT_NODE, *PSEVEN_EVENT_NODE;

typedef struct _SEVEN_DEDUP_ENTRY {
    HANDLE ProcessId;
    ULONG RuleHash;
    ULONG Category;
    LARGE_INTEGER LastTime;
} SEVEN_DEDUP_ENTRY, *PSEVEN_DEDUP_ENTRY;

extern PDEVICE_OBJECT g_SevenDeviceObject;
extern PFLT_FILTER g_SevenFilter;
extern IO_CSQ g_SevenCsq;
extern KSPIN_LOCK g_SevenQueueLock;
extern LIST_ENTRY g_SevenEventList;
extern KSEMAPHORE g_SevenEventSemaphore;
extern EX_RUNDOWN_REF g_SevenRundown;
extern volatile LONG g_SevenAccepting;
extern volatile LONG g_SevenClientActive;
extern HANDLE g_SevenClientProcessId;
extern SEVEN_PROCESS_INFO g_SevenProcesses[SEVEN_PROCESS_SLOTS];
extern KSPIN_LOCK g_SevenProcessLock;
extern volatile LONG64 g_SevenTotalEvents;
extern volatile LONG64 g_SevenDroppedEvents;
extern volatile LONG64 g_SevenBlockedOperations;
extern volatile LONG64 g_SevenSequence;

NTSTATUS SevenQueueInitialize(VOID);
VOID SevenQueueShutdown(VOID);
NTSTATUS SevenQueueDispatch(PDEVICE_OBJECT DeviceObject, PIRP Irp);
VOID SevenQueueCancelPending(VOID);
VOID SevenEmitEvent(
    HANDLE ProcessId,
    ULONG Category,
    ULONG Behavior,
    ULONG Action,
    ULONG Score,
    UINT64 AccessMask,
    PCWSTR RuleId,
    PCWSTR RuleName,
    PCWSTR ObjectPath,
    PCWSTR Detail);
UINT64 SevenGetQueuedCount(VOID);

VOID SevenProcessInitialize(VOID);
VOID SevenProcessShutdown(VOID);
VOID SevenTrackProcess(
    HANDLE ProcessId,
    HANDLE ParentProcessId,
    PCUNICODE_STRING ImagePath,
    PCWSTR ProcessName,
    PLARGE_INTEGER CreationTime,
    BOOLEAN Trusted);
VOID SevenMarkProcessExit(HANDLE ProcessId);
BOOLEAN SevenIsTrustedProcess(HANDLE ProcessId);
BOOLEAN SevenIsCriticalSystemProcess(HANDLE ProcessId);
BOOLEAN SevenIsWindowsServicingProcess(HANDLE ProcessId);
BOOLEAN SevenIsSevenOwnProcess(HANDLE ProcessId);
VOID SevenGetProcessInfo(
    HANDLE ProcessId,
    PWSTR Name,
    SIZE_T NameChars,
    PWSTR Path,
    SIZE_T PathChars,
    PHANDLE ParentProcessId);
BOOLEAN SevenRegisterTrustChain(const SEVEN_EDR_REGISTER_REQUEST* Request);

BOOLEAN SevenPathContains(PCWSTR Text, PCWSTR Needle);
BOOLEAN SevenPathEndsWith(PCWSTR Text, PCWSTR Suffix);
BOOLEAN SevenPathStartsWith(PCWSTR Text, PCWSTR Prefix);
BOOLEAN SevenPathEquals(PCWSTR Left, PCWSTR Right);
BOOLEAN SevenIsUserWritablePath(PCWSTR Path);
BOOLEAN SevenIsWindowsPath(PCWSTR Path);
BOOLEAN SevenIsSystemEfiPath(PCWSTR Path, BOOLEAN MicrosoftBoot);
ULONG SevenHashText(PCWSTR Text);
VOID SevenCopyUnicodeToWide(PWSTR Destination, SIZE_T DestinationChars, PCUNICODE_STRING Source);
VOID SevenCopyString(PWSTR Destination, SIZE_T DestinationChars, PCWSTR Source);

VOID SevenEvaluateProcessRules(
    HANDLE ProcessId,
    HANDLE ParentProcessId,
    PCUNICODE_STRING ImagePath,
    PCUNICODE_STRING CommandLine,
    PBOOLEAN ShouldBlock);
VOID SevenEvaluateRegistryRules(
    HANDLE ProcessId,
    ULONG Behavior,
    PCWSTR ObjectPath,
    PBOOLEAN ShouldBlock);
VOID SevenEvaluateFileRules(
    HANDLE ProcessId,
    ULONG Behavior,
    UINT64 AccessMask,
    PCWSTR ObjectPath,
    PBOOLEAN ShouldBlock);

NTSTATUS SevenCallbacksInitialize(VOID);
VOID SevenCallbacksShutdown(VOID);
NTSTATUS SevenFilterInitialize(PDRIVER_OBJECT DriverObject);
VOID SevenFilterShutdown(VOID);

#endif
