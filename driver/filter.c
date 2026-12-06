#include "SevenEDRDriver.h"

static NTSTATUS SevenFilterUnload(FLT_FILTER_UNLOAD_FLAGS Flags)
{
    UNREFERENCED_PARAMETER(Flags);
    return STATUS_SUCCESS;
}

static NTSTATUS SevenInstanceSetup(
    PCFLT_RELATED_OBJECTS FltObjects,
    FLT_INSTANCE_SETUP_FLAGS Flags,
    DEVICE_TYPE VolumeDeviceType,
    FLT_FILESYSTEM_TYPE VolumeFilesystemType)
{
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(Flags);
    UNREFERENCED_PARAMETER(VolumeDeviceType);
    UNREFERENCED_PARAMETER(VolumeFilesystemType);
    return STATUS_SUCCESS;
}

static FLT_PREOP_CALLBACK_STATUS SevenPreCreate(
    PFLT_CALLBACK_DATA Data,
    PCFLT_RELATED_OBJECTS FltObjects,
    PVOID* CompletionContext)
{
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    NTSTATUS status;
    ACCESS_MASK desiredAccess = 0;
    ULONG behavior = SEVEN_BEHAVIOR_FILE_READ;
    BOOLEAN shouldBlock = FALSE;
    WCHAR objectPath[SEVEN_EDR_MAX_PATH];
    FLT_PREOP_CALLBACK_STATUS result = FLT_PREOP_SUCCESS_NO_CALLBACK;
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(CompletionContext);

    if (!ExAcquireRundownProtection(&g_SevenRundown)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    if (Data == NULL || Data->RequestorMode == KernelMode) {
        goto Exit;
    }
    if (Data->Iopb->Parameters.Create.SecurityContext != NULL) {
        desiredAccess = Data->Iopb->Parameters.Create.SecurityContext->DesiredAccess;
    }
    if ((desiredAccess & DELETE) != 0) {
        behavior = SEVEN_BEHAVIOR_FILE_DELETE;
    } else if ((desiredAccess & (FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_ATTRIBUTES |
                                 FILE_WRITE_EA | GENERIC_WRITE)) != 0) {
        behavior = SEVEN_BEHAVIOR_FILE_WRITE;
    } else if ((desiredAccess & (FILE_READ_DATA | GENERIC_READ)) == 0) {
        goto Exit;
    }
    status = FltGetFileNameInformation(Data,
                                       FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT,
                                       &nameInfo);
    if (!NT_SUCCESS(status) || nameInfo == NULL) {
        goto Exit; /* Fail open on name query failure. */
    }
    status = FltParseFileNameInformation(nameInfo);
    if (!NT_SUCCESS(status)) {
        goto Exit;
    }
    SevenCopyUnicodeToWide(objectPath, RTL_NUMBER_OF(objectPath), &nameInfo->Name);
    SevenEvaluateFileRules(PsGetCurrentProcessId(), behavior, desiredAccess,
                           objectPath, &shouldBlock);
    if (shouldBlock) {
        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
        result = FLT_PREOP_COMPLETE;
    }

Exit:
    if (nameInfo != NULL) {
        FltReleaseFileNameInformation(nameInfo);
    }
    ExReleaseRundownProtection(&g_SevenRundown);
    return result;
}

static FLT_PREOP_CALLBACK_STATUS SevenPreWrite(
    PFLT_CALLBACK_DATA Data,
    PCFLT_RELATED_OBJECTS FltObjects,
    PVOID* CompletionContext)
{
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    NTSTATUS status;
    BOOLEAN shouldBlock = FALSE;
    WCHAR objectPath[SEVEN_EDR_MAX_PATH];
    FLT_PREOP_CALLBACK_STATUS result = FLT_PREOP_SUCCESS_NO_CALLBACK;
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(CompletionContext);

    if (!ExAcquireRundownProtection(&g_SevenRundown)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    if (Data == NULL || Data->RequestorMode == KernelMode) {
        goto Exit;
    }
    status = FltGetFileNameInformation(Data,
                                       FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT,
                                       &nameInfo);
    if (!NT_SUCCESS(status) || nameInfo == NULL) {
        goto Exit;
    }
    status = FltParseFileNameInformation(nameInfo);
    if (!NT_SUCCESS(status)) {
        goto Exit;
    }
    SevenCopyUnicodeToWide(objectPath, RTL_NUMBER_OF(objectPath), &nameInfo->Name);
    SevenEvaluateFileRules(PsGetCurrentProcessId(), SEVEN_BEHAVIOR_FILE_WRITE,
                           FILE_WRITE_DATA, objectPath, &shouldBlock);
    if (shouldBlock) {
        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
        result = FLT_PREOP_COMPLETE;
    }
Exit:
    if (nameInfo != NULL) {
        FltReleaseFileNameInformation(nameInfo);
    }
    ExReleaseRundownProtection(&g_SevenRundown);
    return result;
}

static FLT_PREOP_CALLBACK_STATUS SevenPreSetInformation(
    PFLT_CALLBACK_DATA Data,
    PCFLT_RELATED_OBJECTS FltObjects,
    PVOID* CompletionContext)
{
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    NTSTATUS status;
    FILE_INFORMATION_CLASS informationClass;
    ULONG behavior;
    BOOLEAN shouldBlock = FALSE;
    WCHAR objectPath[SEVEN_EDR_MAX_PATH];
    FLT_PREOP_CALLBACK_STATUS result = FLT_PREOP_SUCCESS_NO_CALLBACK;
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(CompletionContext);

    if (!ExAcquireRundownProtection(&g_SevenRundown)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    if (Data == NULL || Data->RequestorMode == KernelMode) {
        goto Exit;
    }
    informationClass = Data->Iopb->Parameters.SetFileInformation.FileInformationClass;
    if (informationClass == FileDispositionInformation ||
        informationClass == FileDispositionInformationEx) {
        behavior = SEVEN_BEHAVIOR_FILE_DELETE;
    } else if (informationClass == FileRenameInformation ||
               informationClass == FileRenameInformationEx) {
        behavior = SEVEN_BEHAVIOR_FILE_RENAME;
    } else {
        goto Exit;
    }
    status = FltGetFileNameInformation(Data,
                                       FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT,
                                       &nameInfo);
    if (!NT_SUCCESS(status) || nameInfo == NULL) {
        goto Exit;
    }
    status = FltParseFileNameInformation(nameInfo);
    if (!NT_SUCCESS(status)) {
        goto Exit;
    }
    SevenCopyUnicodeToWide(objectPath, RTL_NUMBER_OF(objectPath), &nameInfo->Name);
    SevenEvaluateFileRules(PsGetCurrentProcessId(), behavior, DELETE,
                           objectPath, &shouldBlock);
    if (shouldBlock) {
        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
        result = FLT_PREOP_COMPLETE;
    }
Exit:
    if (nameInfo != NULL) {
        FltReleaseFileNameInformation(nameInfo);
    }
    ExReleaseRundownProtection(&g_SevenRundown);
    return result;
}

static const FLT_OPERATION_REGISTRATION g_SevenOperations[] = {
    {IRP_MJ_CREATE, 0, SevenPreCreate, NULL},
    {IRP_MJ_WRITE, 0, SevenPreWrite, NULL},
    {IRP_MJ_SET_INFORMATION, 0, SevenPreSetInformation, NULL},
    {IRP_MJ_OPERATION_END}
};

static const FLT_REGISTRATION g_SevenFilterRegistration = {
    sizeof(FLT_REGISTRATION),
    FLT_REGISTRATION_VERSION,
    0,
    NULL,
    g_SevenOperations,
    SevenFilterUnload,
    SevenInstanceSetup,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL
};

NTSTATUS SevenFilterInitialize(PDRIVER_OBJECT DriverObject)
{
    NTSTATUS status;
    status = FltRegisterFilter(DriverObject, &g_SevenFilterRegistration, &g_SevenFilter);
    if (!NT_SUCCESS(status)) {
        /*
         * Refusing the minifilter must not abort the load: the device object and
         * its IOCTL interface keep working, and the failure is visible in the
         * debug output (and as a missing filter in "fltmc filters").
         */
        g_SevenFilter = NULL;
        DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_WARNING_LEVEL,
                   "SevenEDR: FltRegisterFilter refused (0x%08X)\n", status);
        return STATUS_SUCCESS;
    }
    status = FltStartFiltering(g_SevenFilter);
    if (!NT_SUCCESS(status)) {
        DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_WARNING_LEVEL,
                   "SevenEDR: FltStartFiltering refused (0x%08X)\n", status);
        FltUnregisterFilter(g_SevenFilter);
        g_SevenFilter = NULL;
    }
    return STATUS_SUCCESS;
}

VOID SevenFilterShutdown(VOID)
{
    if (g_SevenFilter != NULL) {
        FltUnregisterFilter(g_SevenFilter);
        g_SevenFilter = NULL;
    }
}
