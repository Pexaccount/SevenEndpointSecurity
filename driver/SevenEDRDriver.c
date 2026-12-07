#include "SevenEDRDriver.h"

PDEVICE_OBJECT g_SevenDeviceObject = NULL;
PFLT_FILTER g_SevenFilter = NULL;
IO_CSQ g_SevenCsq;
KSPIN_LOCK g_SevenQueueLock;
LIST_ENTRY g_SevenEventList;
static LIST_ENTRY g_SevenIrpList;
KSEMAPHORE g_SevenEventSemaphore;
EX_RUNDOWN_REF g_SevenRundown;
volatile LONG g_SevenAccepting = 0;
volatile LONG g_SevenClientActive = 0;
HANDLE g_SevenClientProcessId = NULL;
static PFILE_OBJECT g_SevenClientFileObject = NULL;
volatile LONG64 g_SevenTotalEvents = 0;
volatile LONG64 g_SevenDroppedEvents = 0;
volatile LONG64 g_SevenBlockedOperations = 0;
volatile LONG64 g_SevenSequence = 0;
static ULONG g_SevenQueuedEvents = 0;
static SEVEN_DEDUP_ENTRY g_SevenDedup[SEVEN_PROCESS_SLOTS];

static VOID SevenCsqInsertIrp(PIO_CSQ Csq, PIRP Irp)
{
    UNREFERENCED_PARAMETER(Csq);
    InsertTailList(&g_SevenIrpList, &Irp->Tail.Overlay.ListEntry);
}

static VOID SevenCsqRemoveIrp(PIO_CSQ Csq, PIRP Irp)
{
    UNREFERENCED_PARAMETER(Csq);
    RemoveEntryList(&Irp->Tail.Overlay.ListEntry);
}

static PIRP SevenCsqPeekNextIrp(PIO_CSQ Csq, PIRP Irp, PVOID PeekContext)
{
    PLIST_ENTRY entry;
    UNREFERENCED_PARAMETER(Csq);
    if (IsListEmpty(&g_SevenIrpList)) {
        return NULL;
    }
    if (Irp == NULL) {
        entry = g_SevenIrpList.Flink;
    } else {
        entry = Irp->Tail.Overlay.ListEntry.Flink;
    }
    /*
     * IoCsqRemoveNextIrp passes PeekContext straight through and expects
     * PeekNextIrp to return the first IRP that MATCHES the context, not only
     * the head entry that happens to equal it. Walk the list until a match is
     * found; NULL means "any IRP".
     */
    while (entry != &g_SevenIrpList) {
        PIRP candidate = CONTAINING_RECORD(entry, IRP, Tail.Overlay.ListEntry);
        if (PeekContext == NULL || candidate == (PIRP)PeekContext) {
            return candidate;
        }
        entry = entry->Flink;
    }
    return NULL;
}

static VOID SevenCsqAcquireLock(PIO_CSQ Csq, PKIRQL Irql)
{
    UNREFERENCED_PARAMETER(Csq);
    KeAcquireSpinLock(&g_SevenQueueLock, Irql);
}

static VOID SevenCsqReleaseLock(PIO_CSQ Csq, KIRQL Irql)
{
    UNREFERENCED_PARAMETER(Csq);
    KeReleaseSpinLock(&g_SevenQueueLock, Irql);
}

static PSEVEN_PENDING_CONTEXT SevenDetachPendingContext(PIRP Irp)
{
    PSEVEN_PENDING_CONTEXT context;
    if (Irp == NULL) {
        return NULL;
    }
    context = (PSEVEN_PENDING_CONTEXT)Irp->Tail.Overlay.DriverContext[0];
    Irp->Tail.Overlay.DriverContext[0] = NULL;
    return context;
}

static VOID SevenFreePendingContext(PSEVEN_PENDING_CONTEXT Context)
{
    if (Context != NULL) {
        ExFreePoolWithTag(Context, SEVEN_POOL_TAG);
    }
}

static VOID SevenCsqCompleteCanceledIrp(PIO_CSQ Csq, PIRP Irp)
{
    PSEVEN_PENDING_CONTEXT context;
    UNREFERENCED_PARAMETER(Csq);
    context = SevenDetachPendingContext(Irp);
    Irp->IoStatus.Status = STATUS_CANCELLED;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    SevenFreePendingContext(context);
}

UINT64 SevenGetQueuedCount(VOID)
{
    KIRQL irql;
    ULONG count;
    KeAcquireSpinLock(&g_SevenQueueLock, &irql);
    count = g_SevenQueuedEvents;
    KeReleaseSpinLock(&g_SevenQueueLock, irql);
    return count;
}

static BOOLEAN SevenDequeueEvent(PSEVEN_EDR_EVENT Event)
{
    KIRQL irql;
    PLIST_ENTRY entry = NULL;
    PSEVEN_EVENT_NODE node;

    KeAcquireSpinLock(&g_SevenQueueLock, &irql);
    if (!IsListEmpty(&g_SevenEventList)) {
        entry = RemoveHeadList(&g_SevenEventList);
        g_SevenQueuedEvents--;
    }
    KeReleaseSpinLock(&g_SevenQueueLock, irql);
    if (entry == NULL) {
        return FALSE;
    }
    node = CONTAINING_RECORD(entry, SEVEN_EVENT_NODE, Link);
    RtlCopyMemory(Event, &node->Event, sizeof(SEVEN_EDR_EVENT));
    ExFreePoolWithTag(node, SEVEN_POOL_TAG);
    return TRUE;
}

static VOID SevenCompleteEventIrp(PIRP Irp)
{
    SEVEN_EDR_EVENT event;
    PSEVEN_PENDING_CONTEXT context;
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(Irp);

    context = SevenDetachPendingContext(Irp);
    /*
     * Validate the output buffer BEFORE dequeuing. The dispatch entry point
     * already checks the size, but dequeue-then-fail would silently discard an
     * event if this helper is ever called from another path.
     */
    if (stack->Parameters.DeviceIoControl.OutputBufferLength < sizeof(SEVEN_EDR_EVENT)) {
        Irp->IoStatus.Status = STATUS_BUFFER_TOO_SMALL;
        Irp->IoStatus.Information = 0;
    } else if (!SevenDequeueEvent(&event)) {
        Irp->IoStatus.Status = STATUS_NO_MORE_ENTRIES;
        Irp->IoStatus.Information = 0;
    } else {
        RtlCopyMemory(Irp->AssociatedIrp.SystemBuffer, &event, sizeof(SEVEN_EDR_EVENT));
        Irp->IoStatus.Status = STATUS_SUCCESS;
        Irp->IoStatus.Information = sizeof(SEVEN_EDR_EVENT);
    }
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    SevenFreePendingContext(context);
}

NTSTATUS SevenQueueInitialize(VOID)
{
    KeInitializeSpinLock(&g_SevenQueueLock);
    InitializeListHead(&g_SevenEventList);
    InitializeListHead(&g_SevenIrpList);
    KeInitializeSemaphore(&g_SevenEventSemaphore, 0, MAXLONG);
    RtlZeroMemory(g_SevenDedup, sizeof(g_SevenDedup));
    return IoCsqInitialize(&g_SevenCsq,
                           SevenCsqInsertIrp,
                           SevenCsqRemoveIrp,
                           SevenCsqPeekNextIrp,
                           SevenCsqAcquireLock,
                           SevenCsqReleaseLock,
                           SevenCsqCompleteCanceledIrp);
}

VOID SevenQueueCancelPending(VOID)
{
    PIRP irp;
    while ((irp = IoCsqRemoveNextIrp(&g_SevenCsq, NULL)) != NULL) {
        SevenCsqCompleteCanceledIrp(&g_SevenCsq, irp);
    }
}

VOID SevenQueueShutdown(VOID)
{
    KIRQL irql;
    LIST_ENTRY freeList;
    PLIST_ENTRY entry;
    InitializeListHead(&freeList);
    SevenQueueCancelPending();

    KeAcquireSpinLock(&g_SevenQueueLock, &irql);
    while (!IsListEmpty(&g_SevenEventList)) {
        entry = RemoveHeadList(&g_SevenEventList);
        InsertTailList(&freeList, entry);
    }
    g_SevenQueuedEvents = 0;
    KeReleaseSpinLock(&g_SevenQueueLock, irql);
    while (!IsListEmpty(&freeList)) {
        PSEVEN_EVENT_NODE node;
        entry = RemoveHeadList(&freeList);
        node = CONTAINING_RECORD(entry, SEVEN_EVENT_NODE, Link);
        ExFreePoolWithTag(node, SEVEN_POOL_TAG);
    }
}

static BOOLEAN SevenShouldDedup(HANDLE ProcessId, ULONG Category, ULONG Action, PCWSTR RuleId)
{
    LARGE_INTEGER now;
    ULONG hash;
    ULONG slot;
    KIRQL irql;
    BOOLEAN duplicate = FALSE;
    if (Action != SEVEN_ACTION_LOG) {
        return FALSE;
    }
    KeQuerySystemTime(&now);
    hash = SevenHashText(RuleId);
    slot = ((((ULONG_PTR)ProcessId >> 2) & (SEVEN_PROCESS_SLOTS - 1)) ^ hash) & (SEVEN_PROCESS_SLOTS - 1);
    KeAcquireSpinLock(&g_SevenQueueLock, &irql);
    if (g_SevenDedup[slot].ProcessId == ProcessId &&
        g_SevenDedup[slot].RuleHash == hash &&
        g_SevenDedup[slot].Category == Category &&
        (now.QuadPart - g_SevenDedup[slot].LastTime.QuadPart) < ((LONGLONG)SEVEN_DEDUP_INTERVAL_MS * 10000)) {
        duplicate = TRUE;
    } else {
        g_SevenDedup[slot].ProcessId = ProcessId;
        g_SevenDedup[slot].RuleHash = hash;
        g_SevenDedup[slot].Category = Category;
        g_SevenDedup[slot].LastTime = now;
    }
    KeReleaseSpinLock(&g_SevenQueueLock, irql);
    return duplicate;
}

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
    PCWSTR Detail)
{
    PSEVEN_EVENT_NODE node;
    PIRP irp;
    KIRQL irql;
    HANDLE parentId = NULL;

    if (InterlockedCompareExchange(&g_SevenAccepting, 0, 0) == 0 ||
        SevenShouldDedup(ProcessId, Category, Action, RuleId)) {
        return;
    }
    node = (PSEVEN_EVENT_NODE)ExAllocatePool2(POOL_FLAG_NON_PAGED,
                                               sizeof(SEVEN_EVENT_NODE), SEVEN_POOL_TAG);
    if (node == NULL) {
        InterlockedIncrement64(&g_SevenDroppedEvents);
        return;
    }
    RtlZeroMemory(node, sizeof(*node));
    node->Event.Size = sizeof(SEVEN_EDR_EVENT);
    node->Event.Version = SEVEN_EDR_PROTOCOL_VERSION;
    node->Event.Sequence = (UINT64)InterlockedIncrement64(&g_SevenSequence);
    KeQuerySystemTime((PLARGE_INTEGER)&node->Event.Timestamp);
    node->Event.ProcessId = HandleToUlong(ProcessId);
    node->Event.Category = Category;
    node->Event.Behavior = Behavior;
    node->Event.Action = Action;
    node->Event.Score = Score;
    node->Event.AccessMask = AccessMask;
    SevenGetProcessInfo(ProcessId,
                        node->Event.ProcessName, RTL_NUMBER_OF(node->Event.ProcessName),
                        node->Event.ProcessPath, RTL_NUMBER_OF(node->Event.ProcessPath),
                        &parentId);
    node->Event.ParentProcessId = HandleToUlong(parentId);
    SevenCopyString(node->Event.RuleId, RTL_NUMBER_OF(node->Event.RuleId), RuleId);
    SevenCopyString(node->Event.RuleName, RTL_NUMBER_OF(node->Event.RuleName), RuleName);
    SevenCopyString(node->Event.ObjectPath, RTL_NUMBER_OF(node->Event.ObjectPath), ObjectPath);
    SevenCopyString(node->Event.Detail, RTL_NUMBER_OF(node->Event.Detail), Detail);

    KeAcquireSpinLock(&g_SevenQueueLock, &irql);
    if (g_SevenQueuedEvents >= SEVEN_MAX_QUEUED_EVENTS) {
        KeReleaseSpinLock(&g_SevenQueueLock, irql);
        ExFreePoolWithTag(node, SEVEN_POOL_TAG);
        InterlockedIncrement64(&g_SevenDroppedEvents);
        return;
    }
    InsertTailList(&g_SevenEventList, &node->Link);
    g_SevenQueuedEvents++;
    InterlockedIncrement64(&g_SevenTotalEvents);
    if (Action == SEVEN_ACTION_BLOCK || Action == SEVEN_ACTION_STRIP) {
        InterlockedIncrement64(&g_SevenBlockedOperations);
    }
    KeReleaseSpinLock(&g_SevenQueueLock, irql);
    KeReleaseSemaphore(&g_SevenEventSemaphore, IO_NO_INCREMENT, 1, FALSE);

    irp = IoCsqRemoveNextIrp(&g_SevenCsq, NULL);
    if (irp != NULL) {
        SevenCompleteEventIrp(irp);
    }
}

static NTSTATUS SevenCompleteIrp(PIRP Irp, NTSTATUS Status, ULONG_PTR Information)
{
    Irp->IoStatus.Status = Status;
    Irp->IoStatus.Information = Information;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return Status;
}

static NTSTATUS SevenCreateClose(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(Irp);
    UNREFERENCED_PARAMETER(DeviceObject);
    if (stack->MajorFunction == IRP_MJ_CREATE) {
        if (InterlockedCompareExchange(&g_SevenAccepting, 0, 0) == 0) {
            return SevenCompleteIrp(Irp, STATUS_DELETE_PENDING, 0);
        }
        if (InterlockedCompareExchange(&g_SevenClientActive, 1, 0) != 0) {
            return SevenCompleteIrp(Irp, STATUS_SHARING_VIOLATION, 0);
        }
        InterlockedExchangePointer((PVOID volatile*)&g_SevenClientFileObject,
                                   (PVOID)stack->FileObject);
        InterlockedExchangePointer((PVOID volatile*)&g_SevenClientProcessId,
                                   (PVOID)PsGetCurrentProcessId());
    } else {
        /*
         * Gate the release on the file object, not on the current process:
         * CLEANUP/CLOSE can run in a different process context (termination,
         * duplicated handles), and a failed CREATE can also produce cleanup
         * for its own file object. Only the one file object that passed CREATE
         * owns the active flag. Cancelling pending IRPs here is also what lets
         * CLOSE arrive at all when a GET_EVENT IRP is still outstanding.
         */
        PFILE_OBJECT fileObject = stack->FileObject;
        if (fileObject != NULL &&
            InterlockedCompareExchangePointer((PVOID volatile*)&g_SevenClientFileObject,
                                              NULL, (PVOID)fileObject) == (PVOID)fileObject) {
            SevenQueueCancelPending();
            InterlockedExchange(&g_SevenClientActive, 0);
            InterlockedExchangePointer((PVOID volatile*)&g_SevenClientProcessId, NULL);
        }
    }
    return SevenCompleteIrp(Irp, STATUS_SUCCESS, 0);
}

NTSTATUS SevenQueueDispatch(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(Irp);
    ULONG code = stack->Parameters.DeviceIoControl.IoControlCode;
    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
    ULONG_PTR information = 0;
    PIRP pending;
    UNREFERENCED_PARAMETER(DeviceObject);

    /*
     * The rundown reference closes the unload race: SevenDriverUnload clears
     * g_SevenAccepting, waits for every in-flight dispatch to release, and only
     * then cancels queued IRPs and deletes the device. Without it a dispatch
     * that observed "accepting" could insert an IRP after the queue was torn
     * down, leaving the IRP pending forever.
     */
    if (!ExAcquireRundownProtection(&g_SevenRundown)) {
        return SevenCompleteIrp(Irp, STATUS_DELETE_PENDING, 0);
    }
    if (InterlockedCompareExchange(&g_SevenAccepting, 0, 0) == 0) {
        ExReleaseRundownProtection(&g_SevenRundown);
        return SevenCompleteIrp(Irp, STATUS_DELETE_PENDING, 0);
    }

    if (code == SEVEN_IOCTL_GET_EVENT) {
        SEVEN_EDR_EVENT event;
        PSEVEN_PENDING_CONTEXT context;

        if (stack->Parameters.DeviceIoControl.OutputBufferLength < sizeof(SEVEN_EDR_EVENT)) {
            ExReleaseRundownProtection(&g_SevenRundown);
            return SevenCompleteIrp(Irp, STATUS_BUFFER_TOO_SMALL, 0);
        }
        /*
         * Fast path: copy an already queued event and complete in the dispatch
         * routine. This never leaves an IRP queued and avoids the
         * pending-then-immediately-complete race entirely.
         */
        if (SevenDequeueEvent(&event)) {
            RtlCopyMemory(Irp->AssociatedIrp.SystemBuffer, &event, sizeof(event));
            ExReleaseRundownProtection(&g_SevenRundown);
            return SevenCompleteIrp(Irp, STATUS_SUCCESS, sizeof(event));
        }

        /*
         * Slow path: the IO_CSQ_IRP_CONTEXT must live in nonpaged pool and stay
         * valid until the IRP is removed. A stack context is a use-after-return
         * and corrupts the queue/cancel path after the dispatch routine returns.
         */
        context = (PSEVEN_PENDING_CONTEXT)ExAllocatePool2(
            POOL_FLAG_NON_PAGED, sizeof(SEVEN_PENDING_CONTEXT), SEVEN_POOL_TAG);
        if (context == NULL) {
            ExReleaseRundownProtection(&g_SevenRundown);
            return SevenCompleteIrp(Irp, STATUS_INSUFFICIENT_RESOURCES, 0);
        }
        RtlZeroMemory(context, sizeof(*context));
        context->Irp = Irp;
        Irp->Tail.Overlay.DriverContext[0] = context;

        IoMarkIrpPending(Irp);
        IoCsqInsertIrp(&g_SevenCsq, Irp, &context->CsqContext);

        /*
         * An event can be produced between the fast-path check and insertion.
         * Re-check after insertion so that event cannot be stranded without a
         * pending IRP to wake. Completing after IoMarkIrpPending but before
         * returning is the documented I/O-manager-supported sequence.
         */
        if (SevenGetQueuedCount() != 0) {
            pending = IoCsqRemoveNextIrp(&g_SevenCsq, NULL);
            if (pending != NULL) {
                SevenCompleteEventIrp(pending);
            }
        }
        ExReleaseRundownProtection(&g_SevenRundown);
        return STATUS_PENDING;
    }

    if (code == SEVEN_IOCTL_REGISTER) {
        const SEVEN_EDR_REGISTER_REQUEST* request =
            (const SEVEN_EDR_REGISTER_REQUEST*)Irp->AssociatedIrp.SystemBuffer;
        if (stack->Parameters.DeviceIoControl.InputBufferLength != sizeof(SEVEN_EDR_REGISTER_REQUEST) ||
            !SevenRegisterTrustChain(request)) {
            status = STATUS_INVALID_PARAMETER;
        } else {
            status = STATUS_SUCCESS;
        }
    } else if (code == SEVEN_IOCTL_GET_STATS) {
        PSEVEN_EDR_STATS stats = (PSEVEN_EDR_STATS)Irp->AssociatedIrp.SystemBuffer;
        if (stack->Parameters.DeviceIoControl.OutputBufferLength < sizeof(SEVEN_EDR_STATS)) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            RtlZeroMemory(stats, sizeof(*stats));
            stats->Size = sizeof(*stats);
            stats->Version = SEVEN_EDR_PROTOCOL_VERSION;
            stats->TotalEvents = (UINT64)InterlockedCompareExchange64(&g_SevenTotalEvents, 0, 0);
            stats->DroppedEvents = (UINT64)InterlockedCompareExchange64(&g_SevenDroppedEvents, 0, 0);
            stats->BlockedOperations = (UINT64)InterlockedCompareExchange64(&g_SevenBlockedOperations, 0, 0);
            stats->QueuedEvents = SevenGetQueuedCount();
            stats->LastSequence = (UINT64)InterlockedCompareExchange64(&g_SevenSequence, 0, 0);
            information = sizeof(*stats);
            status = STATUS_SUCCESS;
        }
    }
    ExReleaseRundownProtection(&g_SevenRundown);
    return SevenCompleteIrp(Irp, status, information);
}

static VOID SevenDriverUnload(PDRIVER_OBJECT DriverObject)
{
    UNICODE_STRING dosName;

    /*
     * Stop producing events, then drain every producer (filter callbacks,
     * registry/object/process callbacks). Only after that is it safe to tear
     * the queues down: a dispatch that started before the rundown wait either
     * completes or has its queued IRP cancelled below, and any dispatch that
     * starts afterwards observes g_SevenAccepting == 0 and fails fast.
     */
    InterlockedExchange(&g_SevenAccepting, 0);
    SevenFilterShutdown();
    SevenCallbacksShutdown();
    ExWaitForRundownProtectionRelease(&g_SevenRundown);

    SevenQueueShutdown();
    SevenProcessShutdown();
    InterlockedExchange(&g_SevenClientActive, 0);
    InterlockedExchangePointer((PVOID volatile*)&g_SevenClientProcessId, NULL);
    InterlockedExchangePointer((PVOID volatile*)&g_SevenClientFileObject, NULL);

    RtlInitUnicodeString(&dosName, SEVEN_EDR_DOS_DEVICE_NAME);
    IoDeleteSymbolicLink(&dosName);
    if (g_SevenDeviceObject != NULL) {
        IoDeleteDevice(g_SevenDeviceObject);
        g_SevenDeviceObject = NULL;
    }
    UNREFERENCED_PARAMETER(DriverObject);
}

NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
    NTSTATUS status;
    UNICODE_STRING deviceName;
    UNICODE_STRING dosName;
    UNICODE_STRING sddl;
    GUID deviceGuid = {0x7ed70001, 0x4a11, 0x4f60, {0x91, 0x21, 0x53, 0x45, 0x56, 0x45, 0x44, 0x52}};
    UNREFERENCED_PARAMETER(RegistryPath);

    ExInitializeRundownProtection(&g_SevenRundown);
    SevenProcessInitialize();
    status = SevenQueueInitialize();
    if (!NT_SUCCESS(status)) {
        SevenProcessShutdown();
        return status;
    }

    RtlInitUnicodeString(&deviceName, SEVEN_EDR_DEVICE_NAME);
    RtlInitUnicodeString(&dosName, SEVEN_EDR_DOS_DEVICE_NAME);
    RtlInitUnicodeString(&sddl, L"D:P(A;;GA;;;SY)(A;;GA;;;BA)");
    status = IoCreateDeviceSecure(DriverObject, 0, &deviceName, FILE_DEVICE_UNKNOWN,
                                  FILE_DEVICE_SECURE_OPEN, FALSE, &sddl, &deviceGuid,
                                  &g_SevenDeviceObject);
    if (!NT_SUCCESS(status)) {
        SevenQueueShutdown();
        SevenProcessShutdown();
        return status;
    }
    status = IoCreateSymbolicLink(&dosName, &deviceName);
    if (!NT_SUCCESS(status)) {
        IoDeleteDevice(g_SevenDeviceObject);
        g_SevenDeviceObject = NULL;
        SevenQueueShutdown();
        SevenProcessShutdown();
        return status;
    }

    DriverObject->MajorFunction[IRP_MJ_CREATE] = SevenCreateClose;
    DriverObject->MajorFunction[IRP_MJ_CLEANUP] = SevenCreateClose;
    DriverObject->MajorFunction[IRP_MJ_CLOSE] = SevenCreateClose;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = SevenQueueDispatch;
    DriverObject->DriverUnload = SevenDriverUnload;

    status = SevenCallbacksInitialize();
    if (!NT_SUCCESS(status)) {
        SevenDriverUnload(DriverObject);
        return status;
    }
    status = SevenFilterInitialize(DriverObject);
    if (!NT_SUCCESS(status)) {
        SevenDriverUnload(DriverObject);
        return status;
    }
    InterlockedExchange(&g_SevenAccepting, 1);
    return STATUS_SUCCESS;
}
