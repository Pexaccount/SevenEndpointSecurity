#include "SevenEDRDriver.h"

SEVEN_PROCESS_INFO g_SevenProcesses[SEVEN_PROCESS_SLOTS];
KSPIN_LOCK g_SevenProcessLock;

static WCHAR SevenUpper(WCHAR ch)
{
    if (ch >= L'a' && ch <= L'z') {
        return (WCHAR)(ch - L'a' + L'A');
    }
    return ch;
}

static SIZE_T SevenLength(PCWSTR Text)
{
    SIZE_T length = 0;
    if (Text == NULL) {
        return 0;
    }
    while (Text[length] != UNICODE_NULL && length < 32768) {
        length++;
    }
    return length;
}

VOID SevenCopyString(PWSTR Destination, SIZE_T DestinationChars, PCWSTR Source)
{
    SIZE_T index = 0;
    if (Destination == NULL || DestinationChars == 0) {
        return;
    }
    Destination[0] = UNICODE_NULL;
    if (Source == NULL) {
        return;
    }
    while (index + 1 < DestinationChars && Source[index] != UNICODE_NULL) {
        Destination[index] = Source[index];
        index++;
    }
    Destination[index] = UNICODE_NULL;
}

VOID SevenCopyUnicodeToWide(PWSTR Destination, SIZE_T DestinationChars, PCUNICODE_STRING Source)
{
    SIZE_T count;
    if (Destination == NULL || DestinationChars == 0) {
        return;
    }
    Destination[0] = UNICODE_NULL;
    if (Source == NULL || Source->Buffer == NULL || Source->Length == 0) {
        return;
    }
    count = Source->Length / sizeof(WCHAR);
    if (count >= DestinationChars) {
        count = DestinationChars - 1;
    }
    if (count > 0) {
        RtlCopyMemory(Destination, Source->Buffer, count * sizeof(WCHAR));
    }
    Destination[count] = UNICODE_NULL;
}

BOOLEAN SevenPathContains(PCWSTR Text, PCWSTR Needle)
{
    SIZE_T textLength;
    SIZE_T needleLength;
    SIZE_T i;
    SIZE_T j;
    if (Text == NULL || Needle == NULL) {
        return FALSE;
    }
    textLength = SevenLength(Text);
    needleLength = SevenLength(Needle);
    if (needleLength == 0) {
        return TRUE;
    }
    if (needleLength > textLength) {
        return FALSE;
    }
    for (i = 0; i + needleLength <= textLength; i++) {
        for (j = 0; j < needleLength; j++) {
            if (SevenUpper(Text[i + j]) != SevenUpper(Needle[j])) {
                break;
            }
        }
        if (j == needleLength) {
            return TRUE;
        }
    }
    return FALSE;
}

BOOLEAN SevenPathEndsWith(PCWSTR Text, PCWSTR Suffix)
{
    SIZE_T textLength = SevenLength(Text);
    SIZE_T suffixLength = SevenLength(Suffix);
    SIZE_T i;
    if (suffixLength == 0 || suffixLength > textLength) {
        return FALSE;
    }
    for (i = 0; i < suffixLength; i++) {
        if (SevenUpper(Text[textLength - suffixLength + i]) != SevenUpper(Suffix[i])) {
            return FALSE;
        }
    }
    return TRUE;
}

BOOLEAN SevenPathStartsWith(PCWSTR Text, PCWSTR Prefix)
{
    SIZE_T i = 0;
    if (Text == NULL || Prefix == NULL) {
        return FALSE;
    }
    while (Prefix[i] != UNICODE_NULL) {
        if (Text[i] == UNICODE_NULL || SevenUpper(Text[i]) != SevenUpper(Prefix[i])) {
            return FALSE;
        }
        i++;
    }
    return TRUE;
}

BOOLEAN SevenPathEquals(PCWSTR Left, PCWSTR Right)
{
    SIZE_T i = 0;
    if (Left == NULL || Right == NULL) {
        return FALSE;
    }
    while (Left[i] != UNICODE_NULL && Right[i] != UNICODE_NULL && i < 32768) {
        if (SevenUpper(Left[i]) != SevenUpper(Right[i])) {
            return FALSE;
        }
        i++;
    }
    return Left[i] == Right[i];
}

BOOLEAN SevenIsUserWritablePath(PCWSTR Path)
{
    if (Path == NULL) {
        return FALSE;
    }
    return SevenPathContains(Path, L"\\USERS\\") ||
           SevenPathContains(Path, L"\\APPDATA\\") ||
           SevenPathContains(Path, L"\\TEMP\\") ||
           SevenPathContains(Path, L"\\TMP\\") ||
           SevenPathContains(Path, L"\\DOWNLOADS\\") ||
           SevenPathContains(Path, L"\\PROGRAMDATA\\") ||
           SevenPathContains(Path, L"\\RECYCLE.BIN\\");
}

/*
 * Match a path whose first component after the volume device is Relative,
 * e.g. "\Device\HarddiskVolume3" + "\Windows\System32\".
 * A bare "contains \Windows\System32" also hits
 * C:\Users\foo\Windows\System32\lsass.exe, which would let a user process
 * impersonate a system image, so anchor the match at the volume root.
 */
static BOOLEAN SevenIsVolumeRelativePath(PCWSTR Path, PCWSTR Relative)
{
    static const WCHAR volumePrefix[] = L"\\DEVICE\\HARDDISKVOLUME";
    SIZE_T index = RTL_NUMBER_OF(volumePrefix) - 1;

    if (Path == NULL || !SevenPathStartsWith(Path, volumePrefix)) {
        return FALSE;
    }
    if (Path[index] < L'0' || Path[index] > L'9') {
        return FALSE;
    }
    while (Path[index] >= L'0' && Path[index] <= L'9') {
        index++;
    }
    if (Path[index] != L'\\') {
        return FALSE;
    }
    return SevenPathStartsWith(Path + index, Relative);
}

BOOLEAN SevenIsWindowsPath(PCWSTR Path)
{
    return SevenIsVolumeRelativePath(Path, L"\\WINDOWS\\SYSTEM32\\") ||
           SevenIsVolumeRelativePath(Path, L"\\WINDOWS\\SYSWOW64\\") ||
           SevenIsVolumeRelativePath(Path, L"\\WINDOWS\\WINSXS\\") ||
           SevenIsVolumeRelativePath(Path, L"\\WINDOWS\\SERVICING\\");
}

/*
 * EFI system partition paths always look like
 *   \Device\HarddiskVolume<N>\EFI\Boot\...              (fallback loader)
 *   \Device\HarddiskVolume<N>\EFI\Microsoft\Boot\...    (Windows boot manager)
 * A plain "contains \EFI\BOOT\" match also hits user files such as
 * C:\Users\foo\efi\boot\test.txt, so require the EFI directory to sit directly
 * at the root of a volume device path.
 */
BOOLEAN SevenIsSystemEfiPath(PCWSTR Path, BOOLEAN MicrosoftBoot)
{
    if (MicrosoftBoot) {
        return SevenIsVolumeRelativePath(Path, L"\\EFI\\MICROSOFT\\BOOT\\");
    }
    return SevenIsVolumeRelativePath(Path, L"\\EFI\\BOOT\\");
}

ULONG SevenHashText(PCWSTR Text)
{
    ULONG hash = 2166136261UL;
    SIZE_T i;
    if (Text == NULL) {
        return hash;
    }
    for (i = 0; Text[i] != UNICODE_NULL && i < 32768; i++) {
        WCHAR upper = SevenUpper(Text[i]);
        hash ^= (upper & 0xFF);
        hash *= 16777619UL;
        hash ^= (upper >> 8);
        hash *= 16777619UL;
    }
    return hash;
}

static ULONG SevenProcessSlot(HANDLE ProcessId)
{
    return (ULONG)(((ULONG_PTR)ProcessId >> 2) & (SEVEN_PROCESS_SLOTS - 1));
}

static VOID SevenBaseName(PCWSTR Path, PWSTR Name, SIZE_T NameChars)
{
    SIZE_T length = SevenLength(Path);
    SIZE_T start = 0;
    SIZE_T i;
    if (Name == NULL || NameChars == 0) {
        return;
    }
    Name[0] = UNICODE_NULL;
    for (i = 0; i < length; i++) {
        if (Path[i] == L'\\' || Path[i] == L'/') {
            start = i + 1;
        }
    }
    SevenCopyString(Name, NameChars, Path + start);
}

/*
 * SYSTEM_PROCESS_INFORMATION.ImageName and PsGetProcessImageFileName only
 * return the base name (svchost.exe). Resolve the real image path through the
 * process object so path-based exemptions keep working for processes that were
 * already running when the driver loaded.
 */
static BOOLEAN SevenResolveProcessImagePath(HANDLE ProcessId, PWSTR Path, SIZE_T PathChars)
{
    PEPROCESS process = NULL;
    PUNICODE_STRING imageName = NULL;
    NTSTATUS status;

    if (ProcessId == NULL || Path == NULL || PathChars == 0) {
        return FALSE;
    }
    Path[0] = UNICODE_NULL;
    if (!NT_SUCCESS(PsLookupProcessByProcessId(ProcessId, &process)) || process == NULL) {
        return FALSE;
    }
    status = SeLocateProcessImageName(process, &imageName);
    ObDereferenceObject(process);
    if (!NT_SUCCESS(status) || imageName == NULL || imageName->Buffer == NULL) {
        if (imageName != NULL) {
            ExFreePool(imageName);
        }
        return FALSE;
    }
    SevenCopyUnicodeToWide(Path, PathChars, imageName);
    /*
     * SeLocateProcessImageName allocates ONE pool block that holds both the
     * UNICODE_STRING header and its Buffer. Freeing Buffer separately frees
     * an interior pointer and corrupts the pool (bugcheck 0x13A). One release
     * only, as documented.
     */
    ExFreePool(imageName);
    return Path[0] != UNICODE_NULL;
}

static VOID SevenEnsureProcessPath(HANDLE ProcessId, PWSTR Path, SIZE_T PathChars)
{
    WCHAR resolved[SEVEN_EDR_MAX_PROCESS_PATH];
    if (ProcessId == NULL || Path == NULL || PathChars == 0 ||
        KeGetCurrentIrql() != PASSIVE_LEVEL) {
        return;
    }
    /* A path without a separator is a bare image name, not a real path. */
    if (Path[0] != UNICODE_NULL && SevenPathContains(Path, L"\\")) {
        return;
    }
    resolved[0] = UNICODE_NULL;
    if (SevenResolveProcessImagePath(ProcessId, resolved, RTL_NUMBER_OF(resolved))) {
        SevenCopyString(Path, PathChars, resolved);
    }
}

VOID SevenTrackProcess(
    HANDLE ProcessId,
    HANDLE ParentProcessId,
    PCUNICODE_STRING ImagePath,
    PCWSTR ProcessName,
    PLARGE_INTEGER CreationTime,
    BOOLEAN Trusted)
{
    WCHAR path[SEVEN_EDR_MAX_PROCESS_PATH];
    WCHAR name[SEVEN_EDR_MAX_PROCESS_NAME];
    ULONG start;
    ULONG index;
    KIRQL irql;
    BOOLEAN parentTrusted = FALSE;

    path[0] = UNICODE_NULL;
    name[0] = UNICODE_NULL;
    SevenCopyUnicodeToWide(path, RTL_NUMBER_OF(path), ImagePath);
    if (ProcessName != NULL) {
        SevenCopyString(name, RTL_NUMBER_OF(name), ProcessName);
    } else if (path[0] != UNICODE_NULL) {
        SevenBaseName(path, name, RTL_NUMBER_OF(name));
    }

    KeAcquireSpinLock(&g_SevenProcessLock, &irql);
    if (!Trusted && ParentProcessId != NULL) {
        for (index = 0; index < SEVEN_PROCESS_SLOTS; index++) {
            if (g_SevenProcesses[index].InUse && !g_SevenProcesses[index].Exited &&
                g_SevenProcesses[index].ProcessId == ParentProcessId &&
                g_SevenProcesses[index].Trusted) {
                parentTrusted = TRUE;
                break;
            }
        }
    }
    start = SevenProcessSlot(ProcessId);
    for (index = 0; index < SEVEN_PROCESS_SLOTS; index++) {
        ULONG slot = (start + index) & (SEVEN_PROCESS_SLOTS - 1);
        if (!g_SevenProcesses[slot].InUse || g_SevenProcesses[slot].Exited ||
            g_SevenProcesses[slot].ProcessId == ProcessId) {
            RtlZeroMemory(&g_SevenProcesses[slot], sizeof(g_SevenProcesses[slot]));
            g_SevenProcesses[slot].InUse = TRUE;
            g_SevenProcesses[slot].ProcessId = ProcessId;
            g_SevenProcesses[slot].ParentProcessId = ParentProcessId;
            g_SevenProcesses[slot].Trusted = Trusted || parentTrusted;
            if (CreationTime != NULL) {
                g_SevenProcesses[slot].CreationTime = *CreationTime;
            }
            SevenCopyString(g_SevenProcesses[slot].Name,
                            RTL_NUMBER_OF(g_SevenProcesses[slot].Name), name);
            SevenCopyString(g_SevenProcesses[slot].Path,
                            RTL_NUMBER_OF(g_SevenProcesses[slot].Path), path);
            break;
        }
    }
    KeReleaseSpinLock(&g_SevenProcessLock, irql);
}

VOID SevenMarkProcessExit(HANDLE ProcessId)
{
    ULONG index;
    KIRQL irql;
    KeAcquireSpinLock(&g_SevenProcessLock, &irql);
    for (index = 0; index < SEVEN_PROCESS_SLOTS; index++) {
        if (g_SevenProcesses[index].InUse && g_SevenProcesses[index].ProcessId == ProcessId) {
            g_SevenProcesses[index].Exited = TRUE;
        }
    }
    KeReleaseSpinLock(&g_SevenProcessLock, irql);
}

BOOLEAN SevenIsTrustedProcess(HANDLE ProcessId)
{
    ULONG index;
    KIRQL irql;
    BOOLEAN trusted = FALSE;
    if (ProcessId == NULL) {
        return TRUE;
    }
    KeAcquireSpinLock(&g_SevenProcessLock, &irql);
    for (index = 0; index < SEVEN_PROCESS_SLOTS; index++) {
        if (g_SevenProcesses[index].InUse && !g_SevenProcesses[index].Exited &&
            g_SevenProcesses[index].ProcessId == ProcessId) {
            trusted = g_SevenProcesses[index].Trusted;
            break;
        }
    }
    KeReleaseSpinLock(&g_SevenProcessLock, irql);
    return trusted;
}

VOID SevenGetProcessInfo(
    HANDLE ProcessId,
    PWSTR Name,
    SIZE_T NameChars,
    PWSTR Path,
    SIZE_T PathChars,
    PHANDLE ParentProcessId)
{
    ULONG index;
    KIRQL irql;
    BOOLEAN found = FALSE;
    if (Name != NULL && NameChars > 0) {
        Name[0] = UNICODE_NULL;
    }
    if (Path != NULL && PathChars > 0) {
        Path[0] = UNICODE_NULL;
    }
    if (ParentProcessId != NULL) {
        *ParentProcessId = NULL;
    }
    KeAcquireSpinLock(&g_SevenProcessLock, &irql);
    for (index = 0; index < SEVEN_PROCESS_SLOTS; index++) {
        if (g_SevenProcesses[index].InUse && !g_SevenProcesses[index].Exited &&
            g_SevenProcesses[index].ProcessId == ProcessId) {
            if (Name != NULL && NameChars > 0) {
                SevenCopyString(Name, NameChars, g_SevenProcesses[index].Name);
            }
            if (Path != NULL && PathChars > 0) {
                SevenCopyString(Path, PathChars, g_SevenProcesses[index].Path);
            }
            if (ParentProcessId != NULL) {
                *ParentProcessId = g_SevenProcesses[index].ParentProcessId;
            }
            found = TRUE;
            break;
        }
    }
    KeReleaseSpinLock(&g_SevenProcessLock, irql);

    /*
     * The PsLookupProcessByProcessId fallback requires IRQL <= APC_LEVEL.
     * Load-image and object callbacks can run at DISPATCH_LEVEL; falling
     * back there bugchecks 0xA inside ntoskrnl (the crash the machine hit
     * after loading). Leave the name empty instead -- the event is telemetry,
     * a missing process name must never cost a blue screen.
     */
    if (!found && Name != NULL && NameChars > 0 && ProcessId != NULL &&
        KeGetCurrentIrql() <= APC_LEVEL) {
        PEPROCESS process = NULL;
        if (NT_SUCCESS(PsLookupProcessByProcessId(ProcessId, &process))) {
            PUCHAR imageName = PsGetProcessImageFileName(process);
            SIZE_T i = 0;
            while (imageName != NULL && imageName[i] != 0 && i + 1 < NameChars && i < 63) {
                Name[i] = (WCHAR)imageName[i];
                i++;
            }
            Name[i] = UNICODE_NULL;
            ObDereferenceObject(process);
        }
    }
}

BOOLEAN SevenIsCriticalSystemProcess(HANDLE ProcessId)
{
    WCHAR name[SEVEN_EDR_MAX_PROCESS_NAME];
    WCHAR path[SEVEN_EDR_MAX_PROCESS_PATH];
    if (ProcessId == NULL || HandleToUlong(ProcessId) == 4) {
        return TRUE;
    }
    SevenGetProcessInfo(ProcessId, name, RTL_NUMBER_OF(name), path, RTL_NUMBER_OF(path), NULL);
    if (!SevenPathEquals(name, L"CSRSS.EXE") &&
        !SevenPathEquals(name, L"SMSS.EXE") &&
        !SevenPathEquals(name, L"WININIT.EXE") &&
        !SevenPathEquals(name, L"SERVICES.EXE") &&
        !SevenPathEquals(name, L"LSASS.EXE") &&
        !SevenPathEquals(name, L"LSAISO.EXE") &&
        !SevenPathEquals(name, L"WINLOGON.EXE")) {
        return FALSE;
    }
    /*
     * Only pay for a path lookup when the image name actually belongs to the
     * critical set. A bare name (seeded process with an unresolved path) is
     * never trusted by itself; the path must confirm it is the system image.
     */
    SevenEnsureProcessPath(ProcessId, path, RTL_NUMBER_OF(path));
    return SevenIsWindowsPath(path);
}

BOOLEAN SevenIsWindowsServicingProcess(HANDLE ProcessId)
{
    WCHAR name[SEVEN_EDR_MAX_PROCESS_NAME];
    WCHAR path[SEVEN_EDR_MAX_PROCESS_PATH];
    SevenGetProcessInfo(ProcessId, name, RTL_NUMBER_OF(name), path, RTL_NUMBER_OF(path), NULL);
    if (!SevenPathEquals(name, L"TRUSTEDINSTALLER.EXE") &&
        !SevenPathEquals(name, L"TIWORKER.EXE") &&
        !SevenPathEquals(name, L"SVCHOST.EXE") &&
        !SevenPathEquals(name, L"BCDBOOT.EXE")) {
        return FALSE;
    }
    SevenEnsureProcessPath(ProcessId, path, RTL_NUMBER_OF(path));
    return SevenIsWindowsPath(path);
}

/*
 * Exempt the EDR's own install tree (//SevenEndpointSecurity/) from the HIPS
 * rules. The agent is normally in the trusted PID table, but that only covers
 * the agent process itself: its helper binaries, working copies and the
 * service path must not be blocked by our own rules before REGISTER arrives.
 */
BOOLEAN SevenIsSevenOwnProcess(HANDLE ProcessId)
{
    WCHAR name[SEVEN_EDR_MAX_PROCESS_NAME];
    WCHAR path[SEVEN_EDR_MAX_PROCESS_PATH];
    if (ProcessId == NULL) {
        return FALSE;
    }
    SevenGetProcessInfo(ProcessId, name, RTL_NUMBER_OF(name), path, RTL_NUMBER_OF(path), NULL);
    return SevenPathContains(name, L"SEVENDRIVERAGENT") ||
           SevenPathContains(name, L"SEVENENDPOINTSECURITY") ||
           SevenPathContains(path, L"\\SEVENENDPOINTSECURITY\\");
}

BOOLEAN SevenRegisterTrustChain(const SEVEN_EDR_REGISTER_REQUEST* Request)
{
    ULONG index;
    if (Request == NULL || Request->Size != sizeof(SEVEN_EDR_REGISTER_REQUEST) ||
        Request->Version != SEVEN_EDR_PROTOCOL_VERSION ||
        Request->AgentProcessId == 0 || Request->TrustedCount > SEVEN_EDR_MAX_TRUSTED_PIDS) {
        return FALSE;
    }
    {
        UNICODE_STRING agentPath;
        RtlInitUnicodeString(&agentPath, Request->AgentPath);
        SevenTrackProcess(UlongToHandle(Request->AgentProcessId), NULL, &agentPath,
                          L"SevenDriverAgent.exe", NULL, TRUE);
    }
    for (index = 0; index < Request->TrustedCount; index++) {
        if (Request->TrustedProcessIds[index] != 0) {
            SevenTrackProcess(UlongToHandle(Request->TrustedProcessIds[index]), NULL,
                              NULL, NULL, NULL, TRUE);
        }
    }
    /*
     * Do not touch g_SevenClientProcessId here. It belongs to the process that
     * opened the control device (IRP_MJ_CREATE); overwriting it with the
     * AgentProcessId field lets CLOSE miss the real opener and leaves
     * g_SevenClientActive stuck at 1 forever.
     */
    return TRUE;
}

typedef struct _SEVEN_SYSTEM_PROCESS_INFORMATION {
    ULONG NextEntryOffset;
    ULONG NumberOfThreads;
    LARGE_INTEGER WorkingSetPrivateSize;
    ULONG HardFaultCount;
    ULONG NumberOfThreadsHighWatermark;
    ULONGLONG CycleTime;
    LARGE_INTEGER CreateTime;
    LARGE_INTEGER UserTime;
    LARGE_INTEGER KernelTime;
    UNICODE_STRING ImageName;
    KPRIORITY BasePriority;
    HANDLE UniqueProcessId;
    HANDLE InheritedFromUniqueProcessId;
} SEVEN_SYSTEM_PROCESS_INFORMATION, *PSEVEN_SYSTEM_PROCESS_INFORMATION;

static VOID SevenSeedProcesses(VOID)
{
    ULONG bufferSize = 1024 * 1024;
    PVOID buffer = NULL;
    ULONG returnedLength = 0;
    NTSTATUS status;
    ULONG attempts;
    PSEVEN_SYSTEM_PROCESS_INFORMATION item;
    ULONG guard = 0;

    for (attempts = 0; attempts < 3; attempts++) {
        buffer = ExAllocatePool2(POOL_FLAG_NON_PAGED, bufferSize, SEVEN_POOL_TAG);
        if (buffer == NULL) {
            return;
        }
        status = ZwQuerySystemInformation(5, buffer, bufferSize, &returnedLength);
        if (status != STATUS_INFO_LENGTH_MISMATCH) {
            break;
        }
        ExFreePoolWithTag(buffer, SEVEN_POOL_TAG);
        buffer = NULL;
        bufferSize *= 2;
    }
    if (buffer == NULL || !NT_SUCCESS(status)) {
        if (buffer != NULL) {
            ExFreePoolWithTag(buffer, SEVEN_POOL_TAG);
        }
        return;
    }
    item = (PSEVEN_SYSTEM_PROCESS_INFORMATION)buffer;
    while (item != NULL && guard++ < 100000) {
        /* PID 4 is already tracked as the trusted System process. */
        if (item->UniqueProcessId != NULL && HandleToUlong(item->UniqueProcessId) != 4) {
            WCHAR imagePath[SEVEN_EDR_MAX_PROCESS_PATH];
            UNICODE_STRING imagePathString;
            PCUNICODE_STRING imagePathArgument = &item->ImageName;

            /*
             * ImageName here is only a base name. Persist the resolved image
             * path so SevenIsWindowsPath/SevenIsCriticalSystemProcess can do
             * real path matching for pre-existing system processes.
             */
            if (SevenResolveProcessImagePath(item->UniqueProcessId,
                                             imagePath, RTL_NUMBER_OF(imagePath))) {
                RtlInitUnicodeString(&imagePathString, imagePath);
                imagePathArgument = &imagePathString;
            }
            SevenTrackProcess(item->UniqueProcessId, item->InheritedFromUniqueProcessId,
                              imagePathArgument, NULL, &item->CreateTime, FALSE);
        }
        if (item->NextEntryOffset == 0) {
            break;
        }
        if (item->NextEntryOffset > bufferSize ||
            (PUCHAR)item + item->NextEntryOffset < (PUCHAR)buffer ||
            (PUCHAR)item + item->NextEntryOffset >= (PUCHAR)buffer + bufferSize) {
            break;
        }
        item = (PSEVEN_SYSTEM_PROCESS_INFORMATION)((PUCHAR)item + item->NextEntryOffset);
    }
    ExFreePoolWithTag(buffer, SEVEN_POOL_TAG);
}

VOID SevenProcessInitialize(VOID)
{
    KeInitializeSpinLock(&g_SevenProcessLock);
    RtlZeroMemory(g_SevenProcesses, sizeof(g_SevenProcesses));
    SevenTrackProcess(UlongToHandle(4), NULL, NULL, L"System", NULL, TRUE);
    SevenSeedProcesses();
}

VOID SevenProcessShutdown(VOID)
{
    KIRQL irql;
    KeAcquireSpinLock(&g_SevenProcessLock, &irql);
    RtlZeroMemory(g_SevenProcesses, sizeof(g_SevenProcesses));
    KeReleaseSpinLock(&g_SevenProcessLock, irql);
}
