#include "SevenEDRDriver.h"

static LARGE_INTEGER g_SevenCmCookie = {0};
static PVOID g_SevenObRegistration = NULL;
static BOOLEAN g_SevenProcessNotify = FALSE;
static BOOLEAN g_SevenImageNotify = FALSE;
static BOOLEAN g_SevenCmRegistered = FALSE;

static VOID SevenProcessNotify(
    PEPROCESS Process,
    HANDLE ProcessId,
    PPS_CREATE_NOTIFY_INFO CreateInfo)
{
    UNREFERENCED_PARAMETER(Process);
    if (!ExAcquireRundownProtection(&g_SevenRundown)) {
        return;
    }
    if (CreateInfo != NULL) {
        BOOLEAN shouldBlock = FALSE;
        SevenTrackProcess(ProcessId, CreateInfo->ParentProcessId, CreateInfo->ImageFileName,
                          NULL, NULL, FALSE);
        SevenEvaluateProcessRules(ProcessId, CreateInfo->ParentProcessId,
                                  CreateInfo->ImageFileName, CreateInfo->CommandLine,
                                  &shouldBlock);
        if (shouldBlock) {
            CreateInfo->CreationStatus = STATUS_ACCESS_DENIED;
        }
    } else {
        SevenMarkProcessExit(ProcessId);
    }
    ExReleaseRundownProtection(&g_SevenRundown);
}

static VOID SevenImageNotify(
    PUNICODE_STRING FullImageName,
    HANDLE ProcessId,
    PIMAGE_INFO ImageInfo)
{
    WCHAR path[SEVEN_EDR_MAX_PATH];
    if (!ExAcquireRundownProtection(&g_SevenRundown)) {
        return;
    }
    if (ImageInfo != NULL && ImageInfo->SystemModeImage == 0 &&
        FullImageName != NULL && FullImageName->Buffer != NULL &&
        !SevenIsTrustedProcess(ProcessId) && !SevenIsCriticalSystemProcess(ProcessId) &&
        !SevenIsSevenOwnProcess(ProcessId)) {
        SevenCopyUnicodeToWide(path, RTL_NUMBER_OF(path), FullImageName);
        if (SevenIsUserWritablePath(path)) {
            SevenEmitEvent(ProcessId, SEVEN_CATEGORY_IMAGE, SEVEN_BEHAVIOR_IMAGE_LOAD,
                           SEVEN_ACTION_LOG, 30, 0, L"G0035", L"Image loaded from user-writable path",
                           path, NULL);
        }
    }
    ExReleaseRundownProtection(&g_SevenRundown);
}

static OB_PREOP_CALLBACK_STATUS SevenObjectPreOperation(
    PVOID RegistrationContext,
    POB_PRE_OPERATION_INFORMATION OperationInformation)
{
    ULONG access = 0;
    ULONG dangerous;
    HANDLE requester;
    HANDLE target;
    WCHAR targetName[SEVEN_EDR_MAX_PROCESS_NAME];
    WCHAR targetPath[SEVEN_EDR_MAX_PROCESS_PATH];
    WCHAR requesterPath[SEVEN_EDR_MAX_PROCESS_PATH];
    BOOLEAN protectedTarget;
    BOOLEAN shouldStrip = FALSE;
    UNREFERENCED_PARAMETER(RegistrationContext);

    if (!ExAcquireRundownProtection(&g_SevenRundown)) {
        return OB_PREOP_SUCCESS;
    }
    if (OperationInformation == NULL || OperationInformation->ObjectType != *PsProcessType ||
        OperationInformation->Object == NULL ||
        (OperationInformation->Operation != OB_OPERATION_HANDLE_CREATE &&
         OperationInformation->Operation != OB_OPERATION_HANDLE_DUPLICATE)) {
        ExReleaseRundownProtection(&g_SevenRundown);
        return OB_PREOP_SUCCESS;
    }
    if (OperationInformation->Operation == OB_OPERATION_HANDLE_CREATE) {
        access = OperationInformation->Parameters->CreateHandleInformation.DesiredAccess;
    } else {
        access = OperationInformation->Parameters->DuplicateHandleInformation.DesiredAccess;
    }
    dangerous = PROCESS_TERMINATE | PROCESS_VM_READ | PROCESS_VM_WRITE |
                PROCESS_VM_OPERATION | PROCESS_CREATE_THREAD | PROCESS_SUSPEND_RESUME;
    if ((access & dangerous) == 0) {
        ExReleaseRundownProtection(&g_SevenRundown);
        return OB_PREOP_SUCCESS;
    }
    requester = PsGetCurrentProcessId();
    target = PsGetProcessId((PEPROCESS)OperationInformation->Object);
    if (requester == target || SevenIsTrustedProcess(requester) ||
        SevenIsCriticalSystemProcess(requester) || SevenIsSevenOwnProcess(requester)) {
        ExReleaseRundownProtection(&g_SevenRundown);
        return OB_PREOP_SUCCESS;
    }
    SevenGetProcessInfo(target, targetName, RTL_NUMBER_OF(targetName),
                        targetPath, RTL_NUMBER_OF(targetPath), NULL);
    SevenGetProcessInfo(requester, NULL, 0, requesterPath, RTL_NUMBER_OF(requesterPath), NULL);
    protectedTarget = SevenIsTrustedProcess(target) ||
                      SevenIsSevenOwnProcess(target) ||
                      SevenPathEquals(targetName, L"LSASS.EXE") ||
                      SevenPathEquals(targetName, L"MSMPENG.EXE") ||
                      SevenPathEquals(targetName, L"SECURITYHEALTHSERVICE.EXE") ||
                      SevenPathContains(targetName, L"SEVENENDPOINT") ||
                      SevenPathContains(targetName, L"SEVENDRIVERAGENT");
    if (!protectedTarget) {
        ExReleaseRundownProtection(&g_SevenRundown);
        return OB_PREOP_SUCCESS;
    }

    if (SevenIsTrustedProcess(target) || SevenIsSevenOwnProcess(target)) {
        shouldStrip = TRUE;
    } else if (SevenIsUserWritablePath(requesterPath)) {
        shouldStrip = TRUE;
    } else if (!SevenIsWindowsPath(requesterPath) && (access & PROCESS_TERMINATE) != 0) {
        shouldStrip = TRUE;
    }

    SevenEmitEvent(requester, SEVEN_CATEGORY_OBJECT, SEVEN_BEHAVIOR_PROCESS_ACCESS,
                   shouldStrip ? SEVEN_ACTION_STRIP : SEVEN_ACTION_LOG,
                   shouldStrip ? 100 : 50, access,
                   shouldStrip ? L"OB001" : L"OB002",
                   shouldStrip ? L"Block protected process access" : L"Audit protected process access",
                   targetPath[0] != UNICODE_NULL ? targetPath : targetName,
                   targetName);
    if (shouldStrip) {
        if (OperationInformation->Operation == OB_OPERATION_HANDLE_CREATE) {
            OperationInformation->Parameters->CreateHandleInformation.DesiredAccess = access & ~dangerous;
        } else {
            OperationInformation->Parameters->DuplicateHandleInformation.DesiredAccess = access & ~dangerous;
        }
    }
    ExReleaseRundownProtection(&g_SevenRundown);
    return OB_PREOP_SUCCESS;
}

static NTSTATUS SevenRegistryCallback(PVOID CallbackContext, PVOID Argument1, PVOID Argument2)
{
    REG_NOTIFY_CLASS operation = (REG_NOTIFY_CLASS)(ULONG_PTR)Argument1;
    ULONG behavior;
    PVOID keyObject = NULL;
    PCUNICODE_STRING valueName = NULL;
    PUNICODE_STRING keyName = NULL;
    NTSTATUS status;
    WCHAR objectPath[SEVEN_EDR_MAX_PATH];
    BOOLEAN shouldBlock = FALSE;
    UNREFERENCED_PARAMETER(CallbackContext);

    if (!ExAcquireRundownProtection(&g_SevenRundown)) {
        return STATUS_SUCCESS;
    }
    /*
     * Registry notifications may arrive at elevated IRQL (paging writes reach
     * RegNtPreSetValueKey with IRQL >= APC_LEVEL). Everything below (name query,
     * rule evaluation, event emission) assumes normal kernel context, so a
     * non-PASSIVE notification is deliberately skipped: a missed telemetry line
     * is much cheaper than a bugcheck.
     */
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) {
        ExReleaseRundownProtection(&g_SevenRundown);
        return STATUS_SUCCESS;
    }
    if (operation == RegNtPreSetValueKey) {
        PREG_SET_VALUE_KEY_INFORMATION info = (PREG_SET_VALUE_KEY_INFORMATION)Argument2;
        behavior = SEVEN_BEHAVIOR_REGISTRY_SET;
        keyObject = info->Object;
        valueName = info->ValueName;
    } else if (operation == RegNtPreDeleteValueKey) {
        PREG_DELETE_VALUE_KEY_INFORMATION info = (PREG_DELETE_VALUE_KEY_INFORMATION)Argument2;
        behavior = SEVEN_BEHAVIOR_REGISTRY_DELETE;
        keyObject = info->Object;
        valueName = info->ValueName;
    } else if (operation == RegNtPreDeleteKey) {
        PREG_DELETE_KEY_INFORMATION info = (PREG_DELETE_KEY_INFORMATION)Argument2;
        behavior = SEVEN_BEHAVIOR_REGISTRY_DELETE;
        keyObject = info->Object;
    } else if (operation == RegNtPreRenameKey) {
        PREG_RENAME_KEY_INFORMATION info = (PREG_RENAME_KEY_INFORMATION)Argument2;
        behavior = SEVEN_BEHAVIOR_REGISTRY_RENAME;
        keyObject = info->Object;
        valueName = info->NewName;
    } else {
        ExReleaseRundownProtection(&g_SevenRundown);
        return STATUS_SUCCESS;
    }
    if (keyObject == NULL) {
        ExReleaseRundownProtection(&g_SevenRundown);
        return STATUS_SUCCESS;
    }
    status = CmCallbackGetKeyObjectIDEx(&g_SevenCmCookie, keyObject, NULL, &keyName, 0);
    if (!NT_SUCCESS(status) || keyName == NULL || keyName->Buffer == NULL) {
        if (NT_SUCCESS(status) && keyName != NULL) {
            CmCallbackReleaseKeyObjectIDEx(keyName);
        }
        ExReleaseRundownProtection(&g_SevenRundown);
        return STATUS_SUCCESS; /* Fail open: never destabilize registry on telemetry failure. */
    }
    SevenCopyUnicodeToWide(objectPath, RTL_NUMBER_OF(objectPath), keyName);
    if (valueName != NULL && valueName->Buffer != NULL && valueName->Length > 0) {
        SIZE_T length = 0;
        while (objectPath[length] != UNICODE_NULL && length + 1 < RTL_NUMBER_OF(objectPath)) {
            length++;
        }
        if (length + 1 < RTL_NUMBER_OF(objectPath)) {
            objectPath[length++] = L'\\';
            objectPath[length] = UNICODE_NULL;
            {
                WCHAR valueBuffer[256];
                SevenCopyUnicodeToWide(valueBuffer, RTL_NUMBER_OF(valueBuffer), valueName);
                RtlStringCchCatW(objectPath, RTL_NUMBER_OF(objectPath), valueBuffer);
            }
        }
    }
    SevenEvaluateRegistryRules(PsGetCurrentProcessId(), behavior, objectPath, &shouldBlock);
    /*
     * Microsoft documents CmCallbackReleaseKeyObjectIDEx as the only valid
     * release for the ObjectName buffer from CmCallbackGetKeyObjectIDEx.
     * ExFreePool and CmCallbackFreeMemory are both wrong for this allocation
     * and corrupt the configuration-manager pool (0x3B / 0xC0000005).
     */
    CmCallbackReleaseKeyObjectIDEx(keyName);
    ExReleaseRundownProtection(&g_SevenRundown);
    return shouldBlock ? STATUS_ACCESS_DENIED : STATUS_SUCCESS;
}

NTSTATUS SevenCallbacksInitialize(VOID)
{
    NTSTATUS status;
    OB_CALLBACK_REGISTRATION callbackRegistration;
    OB_OPERATION_REGISTRATION operationRegistration;
    UNICODE_STRING altitude;

    /*
     * Every registration below is best effort.
     *
     * Windows refuses PsSetCreateProcessNotifyRoutineEx, CmRegisterCallbackEx and
     * ObRegisterCallbacks with STATUS_ACCESS_DENIED when the driver image is not
     * signed by Microsoft (a test signature is not sufficient on Windows 10
     * 1709+), and other policies can refuse them as well. Those callbacks are
     * optional: the minifilter part keeps working without them, so a refusal is
     * recorded and ignored instead of failing the load. Otherwise DriverEntry
     * aborts with STATUS_ACCESS_DENIED and StartServiceW reports error 5.
     */
    status = PsSetCreateProcessNotifyRoutineEx(SevenProcessNotify, FALSE);
    if (NT_SUCCESS(status)) {
        g_SevenProcessNotify = TRUE;
    } else {
        DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_WARNING_LEVEL,
                   "SevenEDR: PsSetCreateProcessNotifyRoutineEx refused (0x%08X)\n", status);
    }

    status = PsSetLoadImageNotifyRoutine(SevenImageNotify);
    if (NT_SUCCESS(status)) {
        g_SevenImageNotify = TRUE;
    } else {
        DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_WARNING_LEVEL,
                   "SevenEDR: PsSetLoadImageNotifyRoutine refused (0x%08X)\n", status);
    }

    RtlInitUnicodeString(&altitude, L"320100");
    status = CmRegisterCallbackEx(SevenRegistryCallback, &altitude, NULL, NULL,
                                  &g_SevenCmCookie, NULL);
    if (NT_SUCCESS(status)) {
        g_SevenCmRegistered = TRUE;
    } else {
        DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_WARNING_LEVEL,
                   "SevenEDR: CmRegisterCallbackEx refused (0x%08X)\n", status);
    }

    RtlZeroMemory(&operationRegistration, sizeof(operationRegistration));
    operationRegistration.ObjectType = PsProcessType;
    operationRegistration.Operations = OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE;
    operationRegistration.PreOperation = SevenObjectPreOperation;
    RtlZeroMemory(&callbackRegistration, sizeof(callbackRegistration));
    callbackRegistration.Version = OB_FLT_REGISTRATION_VERSION;
    callbackRegistration.OperationRegistrationCount = 1;
    callbackRegistration.RegistrationContext = NULL;
    callbackRegistration.OperationRegistration = &operationRegistration;
    RtlInitUnicodeString(&callbackRegistration.Altitude, L"320050");
    status = ObRegisterCallbacks(&callbackRegistration, &g_SevenObRegistration);
    if (!NT_SUCCESS(status)) {
        g_SevenObRegistration = NULL; /* Process/Registry/File remain active. */
        DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_WARNING_LEVEL,
                   "SevenEDR: ObRegisterCallbacks refused (0x%08X)\n", status);
    }
    return STATUS_SUCCESS;
}

VOID SevenCallbacksShutdown(VOID)
{
    if (g_SevenObRegistration != NULL) {
        ObUnRegisterCallbacks(g_SevenObRegistration);
        g_SevenObRegistration = NULL;
    }
    if (g_SevenCmRegistered) {
        CmUnRegisterCallback(g_SevenCmCookie);
        g_SevenCmRegistered = FALSE;
    }
    if (g_SevenImageNotify) {
        PsRemoveLoadImageNotifyRoutine(SevenImageNotify);
        g_SevenImageNotify = FALSE;
    }
    if (g_SevenProcessNotify) {
        PsSetCreateProcessNotifyRoutineEx(SevenProcessNotify, TRUE);
        g_SevenProcessNotify = FALSE;
    }
}
