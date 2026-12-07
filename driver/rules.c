#include "SevenEDRDriver.h"

typedef struct _SEVEN_COMMAND_RULE {
    PCWSTR First;
    PCWSTR Second;
    PCWSTR Third;
    PCWSTR Exclude;
    ULONG Action;
    ULONG Score;
    PCWSTR Id;
    PCWSTR Name;
} SEVEN_COMMAND_RULE;

/* Strong composite rules are blocked. Single weak signals remain audit-only. */
static const SEVEN_COMMAND_RULE g_CommandRules[] = {
    {L"NET STOP WINDEFEND", NULL, NULL, NULL, SEVEN_ACTION_BLOCK, 100, L"R0001", L"Stop Windows Defender service"},
    {L"SC STOP WINDEFEND", NULL, NULL, NULL, SEVEN_ACTION_BLOCK, 100, L"R0002", L"Stop Windows Defender service"},
    {L"SC DELETE WINDEFEND", NULL, NULL, NULL, SEVEN_ACTION_BLOCK, 100, L"R0005", L"Delete Windows Defender service"},
    {L"SC DELETE MSSECSVC", NULL, NULL, NULL, SEVEN_ACTION_BLOCK, 100, L"R0006", L"Delete Defender Security Center service"},
    {L"FLTMC UNLOAD SEVENEDRDRIVER", NULL, NULL, NULL, SEVEN_ACTION_BLOCK, 100, L"S001", L"Unload Seven EDR filter"},
    /*
     * /PID is a target selector and is mutually exclusive with /IM, so it can
     * never act as an exclusion here. Keep the rule keyed on the real signal:
     * taskkill by Defender image name.
     */
    {L"TASKKILL", L"/IM MSMPENG", NULL, NULL, SEVEN_ACTION_BLOCK, 100, L"R0010", L"Kill Defender engine"},
    {L"TASKKILL", L"/IM WINDEFEND", NULL, NULL, SEVEN_ACTION_BLOCK, 100, L"R0009", L"Kill Windows Defender process"},
    {L"VSSADMIN", L"DELETE SHADOWS", NULL, NULL, SEVEN_ACTION_BLOCK, 100, L"R0036", L"Delete volume shadow copies"},
    {L"VSSADMIN", L"DELETE SHADOW", NULL, NULL, SEVEN_ACTION_BLOCK, 100, L"R0037", L"Delete volume shadow copy"},
    {L"WMIC SHADOWCOPY", L"DELETE", NULL, NULL, SEVEN_ACTION_BLOCK, 100, L"R0039", L"Delete shadow copies through WMI"},
    {L"WBADMIN", L"DELETE SYSTEMSTATEBACKUP", NULL, NULL, SEVEN_ACTION_BLOCK, 100, L"R0044", L"Delete system state backup"},
    {L"WBADMIN", L"DELETE BACKUP", NULL, NULL, SEVEN_ACTION_BLOCK, 100, L"R0045", L"Delete backup catalog"},
    {L"BCDEDIT", L"RECOVERYENABLED NO", NULL, NULL, SEVEN_ACTION_BLOCK, 100, L"R0048", L"Disable Windows recovery"},
    {L"BCDEDIT", L"BOOTSTATUSPOLICY IGNOREALLFAILURES", NULL, NULL, SEVEN_ACTION_BLOCK, 100, L"R0049", L"Hide boot failures"},
    {L"REAGENTC", L"/DISABLE", NULL, NULL, SEVEN_ACTION_BLOCK, 100, L"R0051", L"Disable Windows Recovery Environment"},
    {L"FSUTIL", L"USN DELETEJOURNAL", NULL, NULL, SEVEN_ACTION_BLOCK, 100, L"R0057", L"Delete USN change journal"},
    {L"PROCDUMP", L"LSASS", NULL, NULL, SEVEN_ACTION_BLOCK, 100, L"R0065", L"Dump LSASS through ProcDump"},
    {L"COMSVCS.DLL", L"MINIDUMP", NULL, NULL, SEVEN_ACTION_BLOCK, 100, L"R0066", L"Dump process through comsvcs MiniDump"},
    {L"RUNDLL32", L"COMSVCS", NULL, NULL, SEVEN_ACTION_BLOCK, 100, L"R0067", L"Load comsvcs through rundll32"},
    {L"REG SAVE", L"HKLM\\SAM", NULL, NULL, SEVEN_ACTION_BLOCK, 100, L"R0068", L"Export SAM registry hive"},
    {L"REG SAVE", L"HKLM\\SYSTEM", NULL, NULL, SEVEN_ACTION_BLOCK, 100, L"R0069", L"Export SYSTEM registry hive"},
    {L"REG SAVE", L"HKLM\\SECURITY", NULL, NULL, SEVEN_ACTION_BLOCK, 100, L"R0070", L"Export SECURITY registry hive"},
    {L"SEKURLSA", NULL, NULL, NULL, SEVEN_ACTION_BLOCK, 100, L"R0074", L"Mimikatz credential module"},
    {L"REG ADD", L"WINDOWS DEFENDER\\EXCLUSIONS", NULL, NULL, SEVEN_ACTION_BLOCK, 100, L"R0116", L"Add Defender exclusion"},
    {L"ADD-MPPREFERENCE", L"EXCLUSION", NULL, NULL, SEVEN_ACTION_BLOCK, 100, L"R0127", L"Add Defender exclusion through PowerShell"},
    {L"SET-MPPREFERENCE", L"DISABLEREALTIMEMONITORING", NULL, NULL, SEVEN_ACTION_BLOCK, 100, L"S002", L"Disable Defender realtime monitoring"},
    {L"DISABLEREALTIMEMONITORING", NULL, NULL, NULL, SEVEN_ACTION_BLOCK, 100, L"R0121", L"Disable Defender realtime monitoring"},
    {L"DISABLEBEHAVIORMONITORING", NULL, NULL, NULL, SEVEN_ACTION_BLOCK, 100, L"R0122", L"Disable Defender behavior monitoring"},
    {L"NETSH ADVFIREWALL SET", L"OFF", NULL, NULL, SEVEN_ACTION_BLOCK, 90, L"R0129", L"Disable Windows firewall"},
    {L"NETSH FIREWALL SET OPMODE DISABLE", NULL, NULL, NULL, SEVEN_ACTION_BLOCK, 90, L"R0130", L"Disable Windows firewall"},
    {L"SC CREATE", L"\\TEMP\\", NULL, NULL, SEVEN_ACTION_BLOCK, 90, L"R0238", L"Create service from temporary directory"},
    {L"SC CREATE", L"\\APPDATA\\", NULL, NULL, SEVEN_ACTION_BLOCK, 90, L"R0239", L"Create service from AppData"},
    {L"SC CREATE", L"\\DOWNLOADS\\", NULL, NULL, SEVEN_ACTION_BLOCK, 90, L"R0240", L"Create service from Downloads"},

    {L"VSSADMIN", L"RESIZE SHADOWSTORAGE", NULL, NULL, SEVEN_ACTION_LOG, 60, L"R0038", L"Resize shadow storage"},
    {L"DISKSHADOW", NULL, NULL, NULL, SEVEN_ACTION_LOG, 60, L"R0043", L"DiskShadow script execution"},
    {L"WBADMIN", L"STOPJOB", NULL, NULL, SEVEN_ACTION_LOG, 60, L"R0046", L"Abort backup job"},
    {L"MANAGE-BDE", L"-OFF", NULL, NULL, SEVEN_ACTION_LOG, 80, L"R0054", L"Decrypt BitLocker volume"},
    {L"CIPHER", L"/W", NULL, NULL, SEVEN_ACTION_LOG, 60, L"R0056", L"Wipe free disk space"},
    {L"WEVTUTIL", L" CL ", NULL, NULL, SEVEN_ACTION_LOG, 60, L"R0062", L"Clear event log"},
    {L"CLEAR-EVENTLOG", NULL, NULL, NULL, SEVEN_ACTION_LOG, 60, L"R0064", L"Clear event log through PowerShell"},
    {L"NTDSUTIL", L"IFM", NULL, NULL, SEVEN_ACTION_LOG, 80, L"R0072", L"Create Active Directory installation media"},
    {L"MIMIKATZ", NULL, NULL, NULL, SEVEN_ACTION_LOG, 80, L"R0076", L"Mimikatz command line"},
    {L"PSEXEC", NULL, NULL, NULL, SEVEN_ACTION_LOG, 30, L"R0088", L"PsExec remote execution"},
    {L"WMIC /NODE:", NULL, NULL, NULL, SEVEN_ACTION_LOG, 40, L"R0093", L"WMI remote execution"},
    {L"NETSH INTERFACE PORTPROXY ADD", NULL, NULL, NULL, SEVEN_ACTION_LOG, 50, L"R0094", L"Add port proxy"},
    {L"CERTUTIL", L"-URLCACHE", NULL, NULL, SEVEN_ACTION_LOG, 40, L"R0158", L"Certutil URL download"},
    {L"BITSADMIN", L"/TRANSFER", NULL, NULL, SEVEN_ACTION_LOG, 40, L"R0161", L"BITS file transfer"},
    {L"MSHTA", L"HTTP", NULL, NULL, SEVEN_ACTION_LOG, 60, L"R0163", L"Mshta remote script"},
    {L"REGSVR32", L"/I:HTTP", NULL, NULL, SEVEN_ACTION_LOG, 60, L"R0166", L"Regsvr32 remote scriptlet"},
    {L"RUNDLL32", L"JAVASCRIPT:", NULL, NULL, SEVEN_ACTION_LOG, 60, L"R0168", L"Rundll32 JavaScript protocol"},
    {L"WMIC PROCESS CALL CREATE", NULL, NULL, NULL, SEVEN_ACTION_LOG, 30, L"R0169", L"WMI process creation"},
    {L"MSIEXEC", L"HTTP", NULL, NULL, SEVEN_ACTION_LOG, 40, L"R0171", L"MSI installation from URL"},
    {L"-EXECUTIONPOLICY", L"BYPASS", NULL, NULL, SEVEN_ACTION_LOG, 40, L"R0187", L"PowerShell execution policy bypass"},
    {L"DOWNLOADSTRING", NULL, NULL, NULL, SEVEN_ACTION_LOG, 60, L"R0190", L"PowerShell remote payload download"},
    {L"DOWNLOADFILE", NULL, NULL, NULL, SEVEN_ACTION_LOG, 60, L"R0191", L"PowerShell remote file download"},
    {L"INVOKE-WEBREQUEST", L"-URI", NULL, NULL, SEVEN_ACTION_LOG, 30, L"R0194", L"PowerShell web request"},
    {L"SCHTASKS", L"/CREATE", NULL, NULL, SEVEN_ACTION_LOG, 30, L"R0198", L"Scheduled task creation"},
    {L"SCHTASKS", L"/RU SYSTEM", NULL, NULL, SEVEN_ACTION_LOG, 50, L"R0199", L"Scheduled task as SYSTEM"},
    {L"REG ADD", L"CURRENTVERSION\\RUN", NULL, NULL, SEVEN_ACTION_LOG, 40, L"R0204", L"Add Run key persistence"},
    {L"REG ADD", L"IMAGE FILE EXECUTION OPTIONS", NULL, NULL, SEVEN_ACTION_LOG, 50, L"R0207", L"Modify IFEO"},
    {L"SC CREATE", NULL, NULL, NULL, SEVEN_ACTION_LOG, 30, L"R0210", L"Create Windows service"},
    {L"RUNDLL32", L"\\TEMP\\", NULL, NULL, SEVEN_ACTION_LOG, 40, L"R0225", L"Rundll32 from temporary directory"},
    {L"RUNDLL32", L"\\APPDATA\\", NULL, NULL, SEVEN_ACTION_LOG, 40, L"R0226", L"Rundll32 from AppData"},
    {L"MSHTA", L"\\APPDATA\\", NULL, NULL, SEVEN_ACTION_LOG, 40, L"R0234", L"Mshta from AppData"}
};

#define SEVEN_MATCH_CONTAINS 0UL
#define SEVEN_MATCH_SUFFIX 1UL
#define SEVEN_MATCH_EXACT 2UL
#define SEVEN_MATCH_EFI_BOOT 3UL
#define SEVEN_MATCH_EFI_MICROSOFT_BOOT 4UL

typedef struct _SEVEN_PATH_RULE {
    PCWSTR Pattern;
    ULONG MatchKind;
    ULONG Action;
    ULONG Score;
    PCWSTR Id;
    PCWSTR Name;
} SEVEN_PATH_RULE;

static const SEVEN_PATH_RULE g_RegistryRules[] = {
    {L"WINDOWS DEFENDER\\EXCLUSIONS", 0, SEVEN_ACTION_BLOCK, 100, L"R0253", L"Modify Defender exclusions"},
    {L"SERVICES\\WINDEFEND\\START", 0, SEVEN_ACTION_BLOCK, 100, L"RG001", L"Disable WinDefend service"},
    {L"SERVICES\\SECURITYHEALTHSERVICE\\START", 0, SEVEN_ACTION_BLOCK, 100, L"RG002", L"Disable Security Health service"},
    {L"SERVICES\\SENSE\\START", 0, SEVEN_ACTION_BLOCK, 100, L"RG003", L"Disable Microsoft Defender for Endpoint"},
    {L"SERVICES\\WDFILTER\\START", 0, SEVEN_ACTION_BLOCK, 100, L"RG004", L"Disable Defender filter"},
    {L"SERVICES\\WDNISDRV\\START", 0, SEVEN_ACTION_BLOCK, 100, L"RG005", L"Disable Defender network driver"},
    {L"DISABLEREALTIMEMONITORING", 0, SEVEN_ACTION_BLOCK, 100, L"R0255", L"Disable Defender realtime monitoring"},
    {L"DISABLEBEHAVIORMONITORING", 0, SEVEN_ACTION_BLOCK, 100, L"R0256", L"Disable Defender behavior monitoring"},
    {L"DISABLEIOAVPROTECTION", 0, SEVEN_ACTION_BLOCK, 100, L"R0257", L"Disable Defender IOAV protection"},
    {L"DISABLESCRIPTSCANNING", 0, SEVEN_ACTION_BLOCK, 100, L"R0258", L"Disable Defender script scanning"},
    {L"IMAGE FILE EXECUTION OPTIONS", 0, SEVEN_ACTION_LOG, 50, L"R0246", L"Modify IFEO"},
    {L"\\DEBUGGER", 1, SEVEN_ACTION_BLOCK, 90, L"RG006", L"Set IFEO debugger"},
    {L"SILENTPROCESEXIT\\LSASS", 0, SEVEN_ACTION_BLOCK, 100, L"Elastic.LSADumpviaSilentProcessExit", L"LSASS dump through SilentProcessExit"},
    {L"APPINIT_DLLS", 0, SEVEN_ACTION_BLOCK, 90, L"R0247", L"Modify AppInit DLLs"},
    {L"LOADAPPINIT_DLLS", 0, SEVEN_ACTION_BLOCK, 90, L"R0248", L"Enable AppInit DLLs"},
    {L"CONTROL\\SESSION MANAGER\\BOOTEXECUTE", 0, SEVEN_ACTION_BLOCK, 90, L"Elastic.SuspiciousBootExecuteRegistryModification", L"Modify BootExecute"},
    {L"CONTROL\\LSA\\AUTHENTICATION PACKAGES", 0, SEVEN_ACTION_BLOCK, 100, L"RG007", L"Modify LSA authentication packages"},
    {L"CONTROL\\LSA\\SECURITY PACKAGES", 0, SEVEN_ACTION_BLOCK, 100, L"RG008", L"Modify LSA security packages"},
    {L"LSA\\OSCONFIG\\SECURITY PACKAGES", 0, SEVEN_ACTION_BLOCK, 100, L"RG009", L"Modify LSA security packages"},
    {L"CI\\CONFIG\\VULNERABLEDRIVERBLOCKLISTENABLE", 0, SEVEN_ACTION_BLOCK, 100, L"Elastic.AttempttoDisableWindowsDriverBlocklistviaRegistry", L"Disable vulnerable driver blocklist"},
    {L"HYPERVISORENFORCEDCODEINTEGRITY", 0, SEVEN_ACTION_BLOCK, 90, L"R0265", L"Disable HVCI"},
    {L"CURRENTVERSION\\RUNONCE", 0, SEVEN_ACTION_LOG, 40, L"R0242", L"Modify RunOnce persistence"},
    {L"CURRENTVERSION\\RUN", 0, SEVEN_ACTION_LOG, 40, L"R0241", L"Modify Run persistence"},
    {L"POLICIES\\EXPLORER\\RUN", 0, SEVEN_ACTION_LOG, 40, L"R0244", L"Modify Explorer Run persistence"},
    {L"CURRENTVERSION\\WINLOGON\\SHELL", 0, SEVEN_ACTION_LOG, 60, L"RG010", L"Modify Winlogon shell"},
    {L"CURRENTVERSION\\WINLOGON\\USERINIT", 0, SEVEN_ACTION_LOG, 60, L"RG011", L"Modify Winlogon UserInit"},
    {L"TASKCACHE\\TASKS", 0, SEVEN_ACTION_LOG, 40, L"Elastic.SuspiciousScheduledTaskRegistryModification", L"Modify scheduled task registry"},
    {L"SERVICES\\", 0, SEVEN_ACTION_LOG, 30, L"R0269", L"Modify service configuration"},
    {L"DELEGATEEXECUTE", 0, SEVEN_ACTION_LOG, 50, L"Elastic.UACBypassviaDelegateExecuteRegistryModification", L"Modify DelegateExecute"},
    {L"\\SHELL\\OPEN\\COMMAND", 0, SEVEN_ACTION_LOG, 50, L"R0252", L"Modify file association command"},
    {L"POLICIES\\SYSTEM\\ENABLELUA", 0, SEVEN_ACTION_LOG, 60, L"Elastic.UserAccountControlDisabledviaRegistry", L"Modify UAC EnableLUA"},
    {L"DISABLETASKMGR", 0, SEVEN_ACTION_LOG, 60, L"R0262", L"Disable Task Manager"},
    {L"DISABLEREGISTRYTOOLS", 0, SEVEN_ACTION_LOG, 60, L"R0264", L"Disable registry tools"},
    {L"AUTOCONFIGURL", 0, SEVEN_ACTION_LOG, 40, L"Elastic.PotentialAutoConfigURLSettingsHijack", L"Modify proxy AutoConfigURL"},
    {L"FIREWALLPOLICY\\FIREWALLRULES", 0, SEVEN_ACTION_LOG, 50, L"Elastic.PotentialEndpointSecurityEvasionviaFirewallRules", L"Modify firewall rules"}
};

static const SEVEN_PATH_RULE g_FileBlockRules[] = {
    {L"\\DRIVERS\\ETC\\HOSTS", SEVEN_MATCH_CONTAINS, SEVEN_ACTION_BLOCK, 100, L"G0019", L"Modify hosts file"},
    {L"\\SYSTEM32\\CODEINTEGRITY\\", SEVEN_MATCH_CONTAINS, SEVEN_ACTION_BLOCK, 100, L"G0020", L"Modify code integrity policy"},
    {L"\\SYSWOW64\\CODEINTEGRITY\\", SEVEN_MATCH_CONTAINS, SEVEN_ACTION_BLOCK, 100, L"G0021", L"Modify code integrity policy"},
    {L"SIPOLICY.P7B", SEVEN_MATCH_SUFFIX, SEVEN_ACTION_BLOCK, 100, L"G0022", L"Modify WDAC policy"},
    {L"\\CIPOLICIES\\ACTIVE\\", SEVEN_MATCH_CONTAINS, SEVEN_ACTION_BLOCK, 100, L"G0023", L"Modify active CI policies"},
    {L"", SEVEN_MATCH_EFI_MICROSOFT_BOOT, SEVEN_ACTION_BLOCK, 100, L"G0024", L"Modify EFI Microsoft boot files"},
    {L"", SEVEN_MATCH_EFI_BOOT, SEVEN_ACTION_BLOCK, 100, L"G0025", L"Modify EFI fallback boot files"},
    {L"\\BOOT\\BCD", SEVEN_MATCH_SUFFIX, SEVEN_ACTION_BLOCK, 100, L"G0026", L"Modify boot configuration database"},
    {L"\\BOOTMGR", SEVEN_MATCH_SUFFIX, SEVEN_ACTION_BLOCK, 100, L"G0027", L"Modify boot manager"},
    {L"\\WINLOAD.EFI", SEVEN_MATCH_SUFFIX, SEVEN_ACTION_BLOCK, 100, L"G0028", L"Modify Windows loader"},
    {L"\\WINLOAD.EXE", SEVEN_MATCH_SUFFIX, SEVEN_ACTION_BLOCK, 100, L"G0029", L"Modify Windows loader"},
    {L"\\WINRESUME.EFI", SEVEN_MATCH_SUFFIX, SEVEN_ACTION_BLOCK, 100, L"G0030", L"Modify Windows resume loader"},
    {L"\\BOOTX64.EFI", SEVEN_MATCH_SUFFIX, SEVEN_ACTION_BLOCK, 100, L"G0031", L"Modify EFI boot loader"},
    {L"\\BOOTMGFW.EFI", SEVEN_MATCH_SUFFIX, SEVEN_ACTION_BLOCK, 100, L"G0032", L"Modify EFI boot manager"},
    /*
     * A bare "ends with \NTOSKRNL.EXE" also hits C:\Users\foo\ntoskrnl.exe.
     * Pin the rule to the real system32 image.
     */
    {L"\\WINDOWS\\SYSTEM32\\NTOSKRNL.EXE", SEVEN_MATCH_SUFFIX, SEVEN_ACTION_BLOCK, 100, L"S003", L"Modify Windows kernel image"},
    /*
     * Previously a bare "contains LSASS" blocked every user file whose name or
     * directory contained lsass (C:\test\lsass.log, D:\backup\lsass.dmp).
     * WER crash dumps live in a CrashDumps directory; the evaluation below also
     * requires the .DMP extension.
     */
    {L"\\CRASHDUMPS\\LSASS", SEVEN_MATCH_CONTAINS, SEVEN_ACTION_BLOCK, 100, L"Elastic.LSADumpviaWindowsErrorReporting", L"Create LSASS memory dump"}
};

static const SEVEN_PATH_RULE g_FileAuditRules[] = {
    {L"\\SYSTEM32\\TASKS\\", 0, SEVEN_ACTION_LOG, 50, L"G0033", L"Modify scheduled task file"},
    {L"\\SYSWOW64\\TASKS\\", 0, SEVEN_ACTION_LOG, 50, L"G0034", L"Modify scheduled task file"},
    {L"\\LOGIN DATA", 1, SEVEN_ACTION_LOG, 70, L"G0009", L"Access Chromium saved credentials"},
    {L"\\LOCAL STATE", 1, SEVEN_ACTION_LOG, 70, L"G0012", L"Access Chromium master key"},
    {L"\\LOGINS.JSON", 1, SEVEN_ACTION_LOG, 70, L"G0017", L"Access Firefox saved credentials"},
    {L"\\KEY4.DB", 1, SEVEN_ACTION_LOG, 70, L"G0015", L"Access Firefox key database"},
    {L"\\COOKIES", 1, SEVEN_ACTION_LOG, 40, L"G0011", L"Access browser cookies"},
    {L"\\NTDS.DIT", 1, SEVEN_ACTION_LOG, 90, L"Elastic.SuspiciousAccesstoActiveDirectoryDatabaseFile", L"Access Active Directory database"},
    {L"\\CONFIG\\REGBACK\\SECURITY", 1, SEVEN_ACTION_LOG, 90, L"Elastic.SensitiveHiveAccessviaRegistryBackup", L"Access SECURITY hive backup"},
    {L"\\CONFIG\\REGBACK\\SYSTEM", 1, SEVEN_ACTION_LOG, 90, L"Elastic.SensitiveHiveAccessviaRegistryBackup", L"Access SYSTEM hive backup"},
    {L"\\CREDHIST", 1, SEVEN_ACTION_LOG, 80, L"Elastic.PotentialCredentialAccessviaWindowsCredentialHistory", L"Access DPAPI credential history"},
    {L"\\UNATTEND.XML", 1, SEVEN_ACTION_LOG, 60, L"Elastic.SensitiveFileAccessUnattendedPanther", L"Access unattended setup credentials"},
    {L"\\NORMAL.DOTM", 1, SEVEN_ACTION_LOG, 60, L"Elastic.OfficeApplicationStartupviaTemplateFileModification", L"Modify Office global template"},
    {L"\\CONSOLEHOST_HISTORY.TXT", 1, SEVEN_ACTION_LOG, 40, L"Elastic.SuspiciousPowerShellConsoleHistoryDeletion", L"Modify PowerShell console history"},
    {L".PDF.LNK", 1, SEVEN_ACTION_LOG, 60, L"S004", L"Create double-extension shortcut"},
    {L".DOC.LNK", 1, SEVEN_ACTION_LOG, 60, L"S005", L"Create double-extension shortcut"},
    {L".DOCX.LNK", 1, SEVEN_ACTION_LOG, 60, L"S006", L"Create double-extension shortcut"},
    {L".XLS.LNK", 1, SEVEN_ACTION_LOG, 60, L"S007", L"Create double-extension shortcut"},
    {L".XLSX.LNK", 1, SEVEN_ACTION_LOG, 60, L"S008", L"Create double-extension shortcut"}
};

static BOOLEAN SevenMatchPathRule(PCWSTR Path, const SEVEN_PATH_RULE* Rule)
{
    if (Rule->MatchKind == SEVEN_MATCH_CONTAINS) {
        return SevenPathContains(Path, Rule->Pattern);
    }
    if (Rule->MatchKind == SEVEN_MATCH_SUFFIX) {
        return SevenPathEndsWith(Path, Rule->Pattern);
    }
    if (Rule->MatchKind == SEVEN_MATCH_EFI_BOOT) {
        return SevenIsSystemEfiPath(Path, FALSE);
    }
    if (Rule->MatchKind == SEVEN_MATCH_EFI_MICROSOFT_BOOT) {
        return SevenIsSystemEfiPath(Path, TRUE);
    }
    return SevenPathEquals(Path, Rule->Pattern);
}

static PWSTR SevenNormalizeCommand(PCUNICODE_STRING CommandLine)
{
    PWSTR buffer;
    SIZE_T capacity;
    SIZE_T sourceIndex;
    SIZE_T targetIndex = 0;
    BOOLEAN previousSpace = TRUE;

    if (CommandLine == NULL || CommandLine->Buffer == NULL || CommandLine->Length == 0) {
        return NULL;
    }
    capacity = (CommandLine->Length / sizeof(WCHAR)) + 2;
    if (capacity > 4096) {
        capacity = 4096;
    }
    buffer = (PWSTR)ExAllocatePool2(POOL_FLAG_NON_PAGED, capacity * sizeof(WCHAR), SEVEN_POOL_TAG);
    if (buffer == NULL) {
        return NULL;
    }
    for (sourceIndex = 0;
         sourceIndex < (CommandLine->Length / sizeof(WCHAR)) && targetIndex + 1 < capacity;
         sourceIndex++) {
        WCHAR ch = CommandLine->Buffer[sourceIndex];
        if (ch == L'\r' || ch == L'\n' || ch == L'\t' || ch == L' ') {
            if (!previousSpace) {
                buffer[targetIndex++] = L' ';
            }
            previousSpace = TRUE;
            continue;
        }
        if (ch == L'\"' || ch == L'\'') {
            continue;
        }
        if (ch >= L'a' && ch <= L'z') {
            ch = (WCHAR)(ch - L'a' + L'A');
        }
        buffer[targetIndex++] = ch;
        previousSpace = FALSE;
    }
    if (targetIndex > 0 && buffer[targetIndex - 1] == L' ') {
        targetIndex--;
    }
    buffer[targetIndex] = UNICODE_NULL;
    return buffer;
}

VOID SevenEvaluateProcessRules(
    HANDLE ProcessId,
    HANDLE ParentProcessId,
    PCUNICODE_STRING ImagePath,
    PCUNICODE_STRING CommandLine,
    PBOOLEAN ShouldBlock)
{
    PWSTR normalized;
    WCHAR imageBuffer[SEVEN_EDR_MAX_PROCESS_PATH];
    ULONG index;
    ULONG matches = 0;
    UNREFERENCED_PARAMETER(ParentProcessId);

    *ShouldBlock = FALSE;
    if (SevenIsTrustedProcess(ProcessId) || SevenIsCriticalSystemProcess(ProcessId) ||
        SevenIsSevenOwnProcess(ProcessId)) {
        return;
    }
    SevenCopyUnicodeToWide(imageBuffer, RTL_NUMBER_OF(imageBuffer), ImagePath);
    normalized = SevenNormalizeCommand(CommandLine);
    if (normalized == NULL) {
        return;
    }
    for (index = 0; index < RTL_NUMBER_OF(g_CommandRules) && matches < SEVEN_MAX_RULE_MATCHES; index++) {
        const SEVEN_COMMAND_RULE* rule = &g_CommandRules[index];
        if (!SevenPathContains(normalized, rule->First)) {
            continue;
        }
        if (rule->Second != NULL && !SevenPathContains(normalized, rule->Second)) {
            continue;
        }
        if (rule->Third != NULL && !SevenPathContains(normalized, rule->Third)) {
            continue;
        }
        if (rule->Exclude != NULL && SevenPathContains(normalized, rule->Exclude)) {
            continue;
        }
        SevenEmitEvent(ProcessId, SEVEN_CATEGORY_PROCESS, SEVEN_BEHAVIOR_PROCESS_CREATE,
                       rule->Action, rule->Score, 0, rule->Id, rule->Name,
                       imageBuffer, normalized);
        if (rule->Action == SEVEN_ACTION_BLOCK) {
            *ShouldBlock = TRUE;
        }
        matches++;
    }
    ExFreePoolWithTag(normalized, SEVEN_POOL_TAG);
}

VOID SevenEvaluateRegistryRules(
    HANDLE ProcessId,
    ULONG Behavior,
    PCWSTR ObjectPath,
    PBOOLEAN ShouldBlock)
{
    ULONG index;
    ULONG matches = 0;
    *ShouldBlock = FALSE;
    if (ObjectPath == NULL || SevenIsTrustedProcess(ProcessId) ||
        SevenIsCriticalSystemProcess(ProcessId) || SevenIsSevenOwnProcess(ProcessId)) {
        return;
    }
    if (SevenIsWindowsServicingProcess(ProcessId) &&
        (SevenPathContains(ObjectPath, L"TASKCACHE") || SevenPathContains(ObjectPath, L"CODEINTEGRITY"))) {
        return;
    }
    for (index = 0; index < RTL_NUMBER_OF(g_RegistryRules) && matches < SEVEN_MAX_RULE_MATCHES; index++) {
        const SEVEN_PATH_RULE* rule = &g_RegistryRules[index];
        if (!SevenMatchPathRule(ObjectPath, rule)) {
            continue;
        }
        SevenEmitEvent(ProcessId, SEVEN_CATEGORY_REGISTRY, Behavior, rule->Action,
                       rule->Score, 0, rule->Id, rule->Name, ObjectPath, NULL);
        if (rule->Action == SEVEN_ACTION_BLOCK) {
            *ShouldBlock = TRUE;
        }
        matches++;
    }
}

VOID SevenEvaluateFileRules(
    HANDLE ProcessId,
    ULONG Behavior,
    UINT64 AccessMask,
    PCWSTR ObjectPath,
    PBOOLEAN ShouldBlock)
{
    ULONG index;
    ULONG matches = 0;
    *ShouldBlock = FALSE;
    if (ObjectPath == NULL || SevenIsTrustedProcess(ProcessId) ||
        SevenIsCriticalSystemProcess(ProcessId) || SevenIsSevenOwnProcess(ProcessId)) {
        return;
    }
    if (SevenIsWindowsServicingProcess(ProcessId) &&
        (SevenPathContains(ObjectPath, L"\\SYSTEM32\\TASKS\\") ||
         SevenPathContains(ObjectPath, L"\\CODEINTEGRITY\\") ||
         SevenPathContains(ObjectPath, L"\\EFI\\"))) {
        return;
    }
    if (Behavior == SEVEN_BEHAVIOR_FILE_CREATE || Behavior == SEVEN_BEHAVIOR_FILE_WRITE ||
        Behavior == SEVEN_BEHAVIOR_FILE_DELETE || Behavior == SEVEN_BEHAVIOR_FILE_RENAME) {
        for (index = 0; index < RTL_NUMBER_OF(g_FileBlockRules) && matches < SEVEN_MAX_RULE_MATCHES; index++) {
            const SEVEN_PATH_RULE* rule = &g_FileBlockRules[index];
            if (rule->Id[0] == L'E' && Behavior == SEVEN_BEHAVIOR_FILE_READ) {
                continue;
            }
            if (!SevenMatchPathRule(ObjectPath, rule)) {
                continue;
            }
            if (SevenPathContains(rule->Id, L"LSADUMP") && !SevenPathEndsWith(ObjectPath, L".DMP")) {
                continue;
            }
            SevenEmitEvent(ProcessId, SEVEN_CATEGORY_FILE, Behavior, SEVEN_ACTION_BLOCK,
                           rule->Score, AccessMask, rule->Id, rule->Name, ObjectPath, NULL);
            *ShouldBlock = TRUE;
            matches++;
        }
    }
    for (index = 0; index < RTL_NUMBER_OF(g_FileAuditRules) && matches < SEVEN_MAX_RULE_MATCHES; index++) {
        const SEVEN_PATH_RULE* rule = &g_FileAuditRules[index];
        if (!SevenMatchPathRule(ObjectPath, rule)) {
            continue;
        }
        SevenEmitEvent(ProcessId, SEVEN_CATEGORY_FILE, Behavior, SEVEN_ACTION_LOG,
                       rule->Score, AccessMask, rule->Id, rule->Name, ObjectPath, NULL);
        matches++;
    }
}
