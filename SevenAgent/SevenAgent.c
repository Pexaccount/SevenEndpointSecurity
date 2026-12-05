#define _WIN32_WINNT 0x0601
#define UNICODE
#define _UNICODE
#include <windows.h>
#include <stdio.h>
#include <wchar.h>
#include <wctype.h>
#include <stdint.h>

typedef ULONGLONG TRACEHANDLE;
typedef struct { USHORT Id; UCHAR Version,Channel,Level,Opcode; USHORT Task; ULONGLONG Keyword; } EVENT_DESCRIPTOR_L;
typedef struct { USHORT Size,HeaderType,Flags,EventProperty; ULONG ThreadId,ProcessId; LARGE_INTEGER TimeStamp; GUID ProviderId; EVENT_DESCRIPTOR_L EventDescriptor; ULONG KernelTime,UserTime; GUID ActivityId; } EVENT_HEADER_L;
typedef struct { UCHAR ProcessorNumber,Alignment; USHORT LoggerId; } ETW_BUFFER_CONTEXT_L;
typedef struct { EVENT_HEADER_L EventHeader; ETW_BUFFER_CONTEXT_L BufferContext; USHORT ExtendedDataCount,UserDataLength; PVOID ExtendedData,UserData,UserContext; } EVENT_RECORD_L;
typedef struct { ULONG BufferSize,ProviderId; ULONGLONG HistoricalContext; LARGE_INTEGER TimeStamp; GUID Guid; ULONG ClientContext,Flags; } WNODE_HEADER_L;
typedef struct { WNODE_HEADER_L Wnode; ULONG BufferSize,MinimumBuffers,MaximumBuffers,MaximumFileSize,LogFileMode,FlushTimer,EnableFlags; LONG AgeLimit; ULONG NumberOfBuffers,FreeBuffers,EventsLost,BuffersWritten,LogBuffersLost,RealTimeBuffersLost; HANDLE LoggerThreadId; ULONG LogFileNameOffset,LoggerNameOffset; } EVENT_TRACE_PROPERTIES_L;
typedef struct { LONG Bias; WCHAR StandardName[32]; SYSTEMTIME StandardDate; LONG StandardBias; WCHAR DaylightName[32]; SYSTEMTIME DaylightDate; LONG DaylightBias; } TIME_ZONE_INFORMATION_L;
typedef struct { ULONG BufferSize,Version,ProviderVersion,NumberOfProcessors; LARGE_INTEGER EndTime; ULONG TimerResolution,MaximumFileSize,LogFileMode,BuffersWritten; GUID LogInstanceGuid; LPWSTR LoggerName,LogFileName; TIME_ZONE_INFORMATION_L TimeZone; LARGE_INTEGER BootTime,PerfFreq,StartTime; ULONG ReservedFlags,BuffersLost; } TRACE_LOGFILE_HEADER_L;
typedef VOID (WINAPI *PEVENT_RECORD_CB)(EVENT_RECORD_L*);
typedef ULONG (WINAPI *PBUFFER_CB)(PVOID);
/* EVENT_TRACE (x64) is 120 bytes and field-compatible with EVENT_TRACE_PROPERTIES */
typedef EVENT_TRACE_PROPERTIES_L EVENT_TRACE_L;
/* Official x64 SDK layout: size=480, EventRecordCallback offset=456, Context offset=472 */
typedef struct { LPWSTR LogFileName,LoggerName; LONGLONG CurrentTime; ULONG BuffersRead,ProcessTraceMode;
 EVENT_TRACE_L CurrentEvent; TRACE_LOGFILE_HEADER_L LogfileHeader;
 PBUFFER_CB BufferCallback; ULONG BufferSize,Filled,EventsLost;
 union { PVOID EventCallback; PEVENT_RECORD_CB EventRecordCallback; };
 ULONG IsKernelTrace; PVOID Context; } EVENT_TRACE_LOGFILE_L;
typedef struct { ULONG Flags,NameOffset; union { struct { USHORT InType,OutType; ULONG MapNameOffset; } T; struct { USHORT StructStartIndex,NumOfStructMembers; ULONG Padding; } S; }; USHORT Count,Length; ULONG Reserved; } EVENT_PROPERTY_INFO_L;
typedef struct { GUID ProviderGuid,EventGuid; EVENT_DESCRIPTOR_L EventDescriptor; ULONG DecodingSource,ProviderNameOffset,LevelNameOffset,ChannelNameOffset,KeywordsNameOffset,TaskNameOffset,OpcodeNameOffset,EventMessageOffset,ProviderMessageOffset,BinaryXMLOffset,BinaryXMLSize,ActivityIDNameOffset,RelatedActivityIDNameOffset,PropertyCount,TopLevelPropertyCount,Flags; EVENT_PROPERTY_INFO_L EventPropertyInfoArray[1]; } TRACE_EVENT_INFO_L;
typedef struct { ULONGLONG PropertyName; ULONG ArrayIndex,Reserved; } PROPERTY_DATA_DESCRIPTOR_L;
#define WNODE_FLAG_TRACED_GUID 0x00020000
#define EVENT_TRACE_REAL_TIME_MODE 0x00000100
#define EVENT_TRACE_CONTROL_STOP   1
#define EVENT_TRACE_CONTROL_QUERY  0
#define EVENT_TRACE_CONTROL_UPDATE 2
#define KERNEL_LOGGER_NAMEW       L"NT Kernel Logger"
#define EVENT_TRACE_SYSTEM_LOGGER_MODE 0x02000000
#define EVENT_TRACE_FLAG_PROCESS 0x00000001
#define EVENT_TRACE_FLAG_IMAGE_LOAD 0x00000004
#define PROCESS_TRACE_MODE_REAL_TIME 0x00000100
#define PROCESS_TRACE_MODE_EVENT_RECORD 0x10000000
/* ===== official private-session route: Microsoft-Windows-Kernel-Process provider ===== */
#define WINEVENT_KEYWORD_PROCESS 0x0000000000000010ULL
#define EVENT_CONTROL_CODE_DISABLE_PROVIDER 0
#define EVENT_CONTROL_CODE_ENABLE_PROVIDER  1
static const GUID KERNEL_PROCESS_GUID={0x22fb2cd6,0x0045,0x4c1e,{0x8b,0x13,0x8e,0x40,0x34,0x94,0x86,0xe4}};
/* Microsoft-Windows-Kernel-File: ETW 文件模式(v6 2026-12-02, 用户"HOOK改成ETW文件模式")
   同一私有会话双 provider —— 文件事件全盘实时收, 高危只认规则库, 释放先记录(只加数字) */
static const GUID KERNEL_FILE_GUID={0xedd08927,0x9cc4,0x4e65,{0xb9,0x70,0xc2,0x56,0x0f,0xb5,0xc2,0x89}};
static volatile LONG g_ret_events=0;   /* 敏感类别文件释放(放行记录)计数, 周期 batch 上报 */
static volatile LONG g_file_evt_n=0;   /* 文件回调收到的事件总数(零事件自愈判据) */
static volatile LONG g_file_hook_started=0;
typedef ULONG (WINAPI *PFN_ENABLE)(TRACEHANDLE,const GUID*,ULONG,UCHAR,ULONGLONG,ULONGLONG,ULONG,PVOID);
typedef ULONG (WINAPI *PFN_DISABLE)(TRACEHANDLE);
static PFN_ENABLE pEnable;static PFN_DISABLE pDisable;
#ifndef ERROR_ALREADY_EXISTS
#define ERROR_ALREADY_EXISTS 183
#endif
#define MAX_HITS 512
#define IMAGE_LOAD_EVENT 10
#ifndef PROCESS_QUERY_LIMITED_INFORMATION
#define PROCESS_QUERY_LIMITED_INFORMATION 0x1000
#endif

typedef ULONG (WINAPI *PFN_START)(TRACEHANDLE*,LPCWSTR,EVENT_TRACE_PROPERTIES_L*);
typedef ULONG (WINAPI *PFN_CONTROL)(TRACEHANDLE,LPCWSTR,EVENT_TRACE_PROPERTIES_L*,ULONG);
typedef TRACEHANDLE (WINAPI *PFN_OPEN)(EVENT_TRACE_LOGFILE_L*);
typedef ULONG (WINAPI *PFN_PROCESS)(TRACEHANDLE*,ULONG,LPFILETIME,LPFILETIME);
typedef ULONG (WINAPI *PFN_CLOSE)(TRACEHANDLE);
typedef ULONG (WINAPI *PFN_TDH_INFO)(EVENT_RECORD_L*,ULONG,PVOID,TRACE_EVENT_INFO_L*,ULONG*);
typedef ULONG (WINAPI *PFN_TDH_SIZE)(EVENT_RECORD_L*,ULONG,PVOID,ULONG,PROPERTY_DATA_DESCRIPTOR_L*,ULONG*);
typedef ULONG (WINAPI *PFN_TDH_GET)(EVENT_RECORD_L*,ULONG,PVOID,ULONG,PROPERTY_DATA_DESCRIPTOR_L*,ULONG,PBYTE);
typedef BOOL (WINAPI *PFN_QUERY_IMAGE)(HANDLE,DWORD,LPWSTR,PDWORD);
typedef BOOL (WINAPI *PFN_ENUM_PROCESSES)(DWORD*,DWORD,DWORD*);
static PFN_START pStart;static PFN_CONTROL pControl;static PFN_OPEN pOpen;static PFN_PROCESS pProcess;static PFN_CLOSE pClose;static PFN_ENUM_PROCESSES pEnumProcesses;static PFN_TDH_INFO pTdhInfo;static PFN_TDH_SIZE pTdhSize;static PFN_TDH_GET pTdhGet;static PFN_QUERY_IMAGE pQueryImage;
static WCHAR g_session[128]=L"SevenAgent-Process";static DWORD g_parent;static volatile LONG g_running=1;static LONG g_bad=0;static TRACEHANDLE g_session_handle;static EVENT_TRACE_PROPERTIES_L*g_props;static TRACEHANDLE g_session_handle;static EVENT_TRACE_PROPERTIES_L*g_props;
typedef struct {DWORD pid;ULONGLONG tick;WCHAR module[MAX_PATH];} HIT;static HIT g_hits[MAX_HITS];static LONG g_hit_count;static CRITICAL_SECTION g_lock;
static int has(const WCHAR*s,const WCHAR*q){WCHAR a[MAX_PATH*2],b[128];DWORD i;if(!s||!q)return 0;for(i=0;s[i]&&i<MAX_PATH*2-1;i++)a[i]=(WCHAR)towlower(s[i]);a[i]=0;for(i=0;q[i]&&i<127;i++)b[i]=(WCHAR)towlower(q[i]);b[i]=0;return wcsstr(a,b)!=0;}
/* ===== etwproc.cpp port: exact TDH property names + fixed payload offsets =====
   Kernel-Process id=1 real field names (case-sensitive!): ProcessID / ParentProcessID /
   ImageName. ArrayIndex must be ULONG_MAX (etwproc.cpp line 140). */
#define ETW_ARRAY_ALL 0xffffffff
static int tdh_u32_exact(EVENT_RECORD_L*r,const WCHAR*name,DWORD*out){
 PROPERTY_DATA_DESCRIPTOR_L d;ULONG sz=4;
 if(!r||!name||!out||!pTdhGet)return 0;
 ZeroMemory(&d,sizeof(d));d.PropertyName=(ULONGLONG)(ULONG_PTR)name;d.ArrayIndex=ETW_ARRAY_ALL;
 return pTdhGet(r,0,NULL,1,&d,sz,(PBYTE)out)==0;}
static int tdh_str_exact(EVENT_RECORD_L*r,const WCHAR*name,WCHAR*out,int cap){
 PROPERTY_DATA_DESCRIPTOR_L d;ULONG sz=0;BYTE*buf;
 if(!r||!name||!out||cap<2||!pTdhSize||!pTdhGet)return 0;
 out[0]=0;
 ZeroMemory(&d,sizeof(d));d.PropertyName=(ULONGLONG)(ULONG_PTR)name;d.ArrayIndex=ETW_ARRAY_ALL;
 if(pTdhSize(r,0,NULL,1,&d,&sz)!=0||sz<2||sz>8192||(sz&1))return 0;
 buf=(BYTE*)HeapAlloc(GetProcessHeap(),HEAP_ZERO_MEMORY,sz+2);
 if(!buf)return 0;
 if(pTdhGet(r,0,NULL,1,&d,sz,buf)!=0){HeapFree(GetProcessHeap(),0,buf);return 0;}
 {int wlen=(int)(sz/2);WCHAR*w=(WCHAR*)buf;
  while(wlen>0&&w[wlen-1]==0)wlen--;
  if(wlen<1){HeapFree(GetProcessHeap(),0,buf);return 0;}
  if(wlen>=cap)wlen=cap-1;
  memcpy(out,w,(size_t)wlen*2);out[wlen]=0;}
 HeapFree(GetProcessHeap(),0,buf);
 return 1;}
/* payload layout (Win10 1607+/Win11): [0]pid [4]ppid [8]session [12]flags
   [16]u16 ImageFileName byte length [18]UTF-16LE. Fill GAPS only. */
static int etw_payload_offset(EVENT_RECORD_L*r,DWORD*pid,DWORD*ppid,WCHAR*img,int cap){
 const BYTE*u;USHORT nlen;int wlen;
 if(!r||!r->UserData||r->UserDataLength<18)return 0;
 u=(const BYTE*)r->UserData;
 if(pid)*pid=*(DWORD*)u;
 if(ppid)*ppid=*(DWORD*)(u+4);
 if(!img||cap<2)return 1;
 nlen=*(USHORT*)(u+16);img[0]=0;
 if(nlen<2||(ULONG)(18+nlen)>r->UserDataLength)return 1;
 wlen=nlen/2;if(wlen>=cap)wlen=cap-1;
 {const WCHAR*w=(const WCHAR*)(u+18);
  while(wlen>0&&w[wlen-1]==0)wlen--;
  if(wlen>0){memcpy(img,w,(size_t)wlen*2);img[wlen]=0;}}
 return 1;}
/* selftest for the ported payload layout (no admin needed) */
static int etw_offset_selftest(void){
 BYTE u[128];EVENT_RECORD_L r;DWORD pid=0,ppid=0;WCHAR img[MAX_PATH];
 const WCHAR*sample=L"C:\\TEST\\SILVERFOX_SIM.EXE";int n=(int)(wcslen(sample)+1)*2;
 ZeroMemory(u,sizeof(u));ZeroMemory(&r,sizeof(r));
 *(DWORD*)u=1234;*(DWORD*)(u+4)=5678;*(USHORT*)(u+16)=(USHORT)n;
 memcpy(u+18,sample,(size_t)n);
 r.UserData=u;r.UserDataLength=(USHORT)(18+n);
 img[0]=0;
 if(!etw_payload_offset(&r,&pid,&ppid,img,MAX_PATH)||pid!=1234||ppid!=5678||_wcsicmp(img,sample)){
  fwprintf(stderr,L"[EtwLayoutTest] FAIL pid=%lu ppid=%lu img=[%s]
",(unsigned long)pid,(unsigned long)ppid,img);
  return 23;}
 fwprintf(stderr,L"[EtwLayoutTest] PASS pid=%lu ppid=%lu img=[%s]
",(unsigned long)pid,(unsigned long)ppid,img);
 return 0;}
static void wc_upper_ascii(const WCHAR*w,char*out,int cap){
 int t=0;
 if(!w||!out||cap<2){if(out)out[0]=0;return;}
 while(w[t]&&t<cap-1){unsigned wc=(unsigned)w[t++];
  out[t-1]=(wc>=128)?'?':(char)(wc>='a'&&wc<='z'?wc-32:wc);}
 out[t]=0;}
static int sensitive_dll(const WCHAR*p){return has(p,L"\\version.dll")||has(p,L"\\winmm.dll")||has(p,L"\\dbghelp.dll")||has(p,L"\\dxgi.dll")||has(p,L"\\d3d9.dll")||has(p,L"\\d3d11.dll")||has(p,L"\\winhttp.dll")||has(p,L"\\wintrust.dll")||has(p,L"\\usp10.dll");}
static int user_path(const WCHAR*p){return has(p,L"\\appdata\\")||has(p,L"\\temp\\")||has(p,L"\\downloads\\")||has(p,L"\\users\\public\\")||has(p,L"\\programdata\\");}
static int risky_host(const WCHAR*p){return has(p,L"\\rundll32.exe")||has(p,L"\\regsvr32.exe")||has(p,L"\\mshta.exe")||has(p,L"\\installutil.exe")||has(p,L"\\control.exe");}
static int exempt(const WCHAR*p){return has(p,L"\\sevenagent\\")||has(p,L"\\sevenendpointsecurity\\")||has(p,L"\\sevenendpoint.exe");}
#ifndef CP_UTF8
#define CP_UTF8 65001
#endif
static int WINAPI pMB2WC(unsigned int cp,DWORD fl,const char*src,int slen,WCHAR*dst,int dcap);
static WCHAR g_ex_dir[16][MAX_PATH];static int g_ex_dir_n=0;
static WCHAR g_ex_img[16][MAX_PATH];static int g_ex_img_n=0;
static WCHAR g_ex_pair_d[8][MAX_PATH];static WCHAR g_ex_pair_i[8][MAX_PATH];static int g_ex_pair_n=0;
static int WINAPI pMB2WC(unsigned int cp,DWORD fl,const char*src,int slen,WCHAR*dst,int dcap){return MultiByteToWideChar(cp,fl,src,slen,dst,dcap);}
static int ex_tail(const WCHAR*p,const WCHAR*suffix){int sl=lstrlenW(suffix),pl=lstrlenW(p);
 return sl>0&&pl>=sl&&!_wcsicmp(p+pl-sl,suffix);}
static int is_exempt_path(const WCHAR*p){int i;
 if(exempt(p))return 1;
 if(!p||!p[0])return 0;
 for(i=0;i<g_ex_pair_n;i++)if(has(p,g_ex_pair_d[i])&&ex_tail(p,g_ex_pair_i[i]))return 1;
 for(i=0;i<g_ex_dir_n;i++)if(has(p,g_ex_dir[i]))return 1;
 for(i=0;i<g_ex_img_n;i++)if(ex_tail(p,g_ex_img[i]))return 1;
 return 0;}
/* ===== v3 additive layer: localhost dual-channel delivery + pending-chain correlation =====
   Design contract (all existing detection/termination paths are preserved verbatim):
   - 127.0.0.1:47821 TCP is the PRIMARY delivery channel (v5 2026-12-01: named pipe
     dropped entirely per user directive -- pipe host blocked on ConnectNamedPipe
     after agent death, breaking the auto-restart path).
   - when a PID/image cannot be resolved, the signal is NOT dropped: it is silently
     recorded under a chain_key. A later behaviour on the same chain_key links the
     observations together and emits one terminate (user: "串起来终止").
   - PID-less first sighting is ALWAYS "observe" (report only, never terminate).
   ==================================================================================== */
#include <string.h>
#include <stdarg.h>
/* ===== v3 diagnostic layer: standalone agent_diag.log + ETW watchdog ===== */
static CRITICAL_SECTION g_diag_lock;
static FILE*g_diagf=NULL;
static FILE*g_alertf=NULL;
static TRACEHANDLE g_trace;
static int g_owns_session=0;  /* only 1 when we called StartTrace successfully */
static BYTE g_logbuf[1024]; /* static; sizeof(EVENT_TRACE_LOGFILE_L)=480, buffer oversized on purpose */
static void diag_open(void){
 char p[MAX_PATH],q[MAX_PATH];DWORD n=GetModuleFileNameA(NULL,p,MAX_PATH);char*s;
 if(!n||n>=MAX_PATH)return;
 s=strrchr(p,'\\');if(s)*(s+1)=0;else p[0]=0;
 strcpy(q,p);
 strncat(p,"agent_diag.log",MAX_PATH-strlen(p)-1);
 strncat(q,"agent_alerts.log",MAX_PATH-strlen(q)-1);
 g_diagf=fopen(p,"a");g_alertf=fopen(q,"a");
}
/* Deliberately FILE-ONLY: writing stderr here could block if the main guard's
   stderr pump died and the pipe filled up (that is one of the failure modes
   under investigation). */
static void diag(const char*fmt,...){
 char b[1200];va_list ap;va_start(ap,fmt);
 _vsnprintf(b,sizeof(b)-1,fmt,ap);b[sizeof(b)-1]=0;va_end(ap);
 EnterCriticalSection(&g_diag_lock);
 if(g_diagf){fprintf(g_diagf,"[%lu] %s\n",(unsigned long)GetTickCount(),b);fflush(g_diagf);}
 LeaveCriticalSection(&g_diag_lock);
}
/* Every alert is appended to a LOCAL file, one JSON object per line, and
   delivered to the main guard: 127.0.0.1:47821 TCP primary (v5, pipe dropped). */
static int g_alert_file_ok=0;
static void alert_log(const char*msg){
 size_t L=strlen(msg);
 EnterCriticalSection(&g_diag_lock);
 if(g_alertf){fwrite(msg,1,L,g_alertf);if(!L||msg[L-1]!='\n')fputc('\n',g_alertf);fflush(g_alertf);g_alert_file_ok=1;}
 LeaveCriticalSection(&g_diag_lock);
}
static DWORD WINAPI etw_worker(LPVOID x){(void)x;pProcess(&g_trace,1,NULL,NULL);diag("ETW worker exited");return 0;}
#define AGENT_TCP_PORT 47821
#define PENDING_MAX 64
#define PEND_WINDOW_MS 120000
#define PEND_SCORE_TH 50
typedef int (WINAPI *PFN_WSASTARTUP)(unsigned short,void*);
typedef unsigned long long (WINAPI *PFN_SOCKET)(int,int,int);
typedef int (WINAPI *PFN_CONNECT)(unsigned long long,const void*,int);
typedef int (WINAPI *PFN_SEND)(unsigned long long,const char*,int,int);
typedef int (WINAPI *PFN_CLOSESOCKET)(unsigned long long);
typedef unsigned short (WINAPI *PFN_HTONS)(unsigned short);
typedef struct {short f;unsigned short p;unsigned long a;char z[8];} SAIN_L;
typedef LONG (WINAPI *PFN_NTQIP)(HANDLE,int,PVOID,ULONG,PULONG);
typedef struct {LONG ExitStatus;PVOID PebBaseAddress;unsigned long long AffinityMask;LONG BasePriority;unsigned long long UniqueProcessId;unsigned long long InheritedFromUniqueProcessId;} PBI_L;
typedef struct {unsigned short Length,MaximumLength;PVOID Buffer;} US_L;
typedef struct {char key[40];WCHAR image[MAX_PATH];char rid[64],beh[96],detail[256],cmd[256];
 int sum,hits,ntypes;char types[8][32];DWORD last_pid;ULONGLONG tick;int fired;} PEND;
static PEND g_pend[PENDING_MAX];static int g_pend_n=0;
static DWORD g_diag_events=0,g_diag_proc=0,g_diag_cmdfail=0,g_diag_pebok=0,g_diag_drop=0,g_diag_alert=0,g_diag_tcp=0;
static PFN_WSASTARTUP pWsaStart;static PFN_SOCKET pSocket;static PFN_CONNECT pConnect;static PFN_SEND pSend;
static PFN_CLOSESOCKET pCloseSocket;static PFN_HTONS pHtons;static int g_ws=-1;
static int deliver(const char*msg);
static void esc_put(char*out,int cap,const char*s){int i=0,j=0;unsigned char c;if(cap<1)return;
 while(s&&s[i]&&j+7<cap){c=(unsigned char)s[i++];
  if(c==34||c==92){out[j++]=92;out[j++]=(char)c;}
  else if(c<0x20||c>0x7e){_snprintf(out+j,7,"\\u%04x",(unsigned)c);j+=6;}
  else out[j++]=(char)c;}
 out[j]=0;}
static void esc_put_w(char*out,int cap,const WCHAR*s){int i=0,j=0;WCHAR c;if(cap<1)return;
 while(s&&s[i]&&j+7<cap){c=s[i++];
  if(c==L'\\'||c==L'"'){out[j++]=92;out[j++]=(char)c;}
  else if(c<0x20||c>0x7e){_snprintf(out+j,7,"\\u%04x",(unsigned)c);j+=6;}
  else out[j++]=(char)c;}
 out[j]=0;}
static int tcp_send(const char*msg){char wsa[512];SAIN_L sa;unsigned long long s;DWORD n=0;
 int len=(int)strlen(msg),off=0,k,ok=0;
 if(g_ws<0){HMODULE m=LoadLibraryW(L"ws2_32.dll");g_ws=0;
  if(m){pWsaStart=(PFN_WSASTARTUP)GetProcAddress(m,"WSAStartup");
   pSocket=(PFN_SOCKET)GetProcAddress(m,"socket");pConnect=(PFN_CONNECT)GetProcAddress(m,"connect");
   pSend=(PFN_SEND)GetProcAddress(m,"send");pCloseSocket=(PFN_CLOSESOCKET)GetProcAddress(m,"closesocket");
   pHtons=(PFN_HTONS)GetProcAddress(m,"htons");
   if(pWsaStart&&pSocket&&pConnect&&pSend&&pCloseSocket&&pHtons){ZeroMemory(wsa,sizeof(wsa));
    if(pWsaStart(0x0202,wsa)==0)g_ws=1;}}}
 if(!g_ws)return 0;
 s=pSocket(2,1,6);if(s==(unsigned long long)-1||s==0)return 0;
 ZeroMemory(&sa,sizeof(sa));sa.f=2;sa.p=pHtons((unsigned short)AGENT_TCP_PORT);sa.a=0x0100007fUL;
 if(pConnect(s,&sa,sizeof(sa))==0){while(off<len){k=pSend(s,msg+off,len-off,0);if(k<=0)break;off+=k;}ok=(off==len);}
 pCloseSocket(s);return ok;}
/* v5 TCP-primary delivery (user directive 2026-12-01: pipe unstable, dropped):
   local file ALWAYS + 127.0.0.1:47821 TCP primary. */
static int deliver(const char*msg){
 int sent=0;size_t L;
 g_diag_alert++;
 EnterCriticalSection(&g_diag_lock);
 diag("ALERT %s",msg);
 alert_log(msg);
 L=strlen(msg);
 LeaveCriticalSection(&g_diag_lock);
 if(tcp_send(msg)){g_diag_tcp++;sent=1;}
 diag("DELIVER %s tcp=%lu",sent?"sent":"FAILED",(unsigned long)g_diag_tcp);
 return sent;}
static void diag_report(void){
 if(g_diag_events&&(g_diag_events%200)==0)
  fwprintf(stderr,L"[SevenAgent][DIAG] events=%lu proc=%lu cmdfail=%lu pebok=%lu drop=%lu alerts=%lu tcp=%lu pend=%d\n",
   (unsigned long)g_diag_events,(unsigned long)g_diag_proc,(unsigned long)g_diag_cmdfail,
   (unsigned long)g_diag_pebok,(unsigned long)g_diag_drop,(unsigned long)g_diag_alert,
   (unsigned long)g_diag_tcp,g_pend_n);}
static void make_key(const WCHAR*image,char*out,int cap){unsigned long long h=1469598103934665603ULL;
 int i;WCHAR b[MAX_PATH];const WCHAR*p=image,*s=wcsrchr(image,L'\\');
 if(s)s++;p=s?s:image;
 for(i=0;p[i]&&i<MAX_PATH-1;i++)b[i]=(WCHAR)towlower(p[i]);b[i]=0;
 for(i=0;b[i];i++){h^=(unsigned)(b[i]&0xff);h*=1099511628211ULL;h^=(unsigned)((b[i]>>8)&0xff);h*=1099511628211ULL;}
 _snprintf(out,cap-1,"%08x%08x",(unsigned)(h>>32),(unsigned)(h&0xffffffff));out[cap-1]=0;}
static int peb_cmdline(DWORD pid,char*out,int cap){HANDLE h;HMODULE m;PFN_NTQIP fn;
 PBI_L pbi;unsigned long long pp=0;US_L us;ULONG nt=0;unsigned long long nr=0;WCHAR w[2048];int i,j=0;
 if(!pid)return 0;m=GetModuleHandleW(L"ntdll.dll");if(!m)return 0;
 fn=(PFN_NTQIP)GetProcAddress(m,"NtQueryInformationProcess");if(!fn)return 0;
 h=OpenProcess(0x0410,FALSE,pid);if(!h)return 0;
 ZeroMemory(&pbi,sizeof(pbi));
 if(fn(h,0,&pbi,sizeof(pbi),&nt)!=0||!pbi.PebBaseAddress){CloseHandle(h);return 0;}
 if(!ReadProcessMemory(h,(BYTE*)pbi.PebBaseAddress+0x20,&pp,8,&nr)||!pp){CloseHandle(h);return 0;}
 ZeroMemory(&us,sizeof(us));
 if(!ReadProcessMemory(h,(BYTE*)pp+0x70,&us,sizeof(us),&nr)||!us.Buffer||us.Length<2||us.Length>sizeof(w)-2){CloseHandle(h);return 0;}
 ZeroMemory(w,sizeof(w));if(!ReadProcessMemory(h,us.Buffer,w,us.Length,&nr)){CloseHandle(h);return 0;}
 CloseHandle(h);
 for(i=0;i<(int)(us.Length/2)&&j+1<cap;i++){unsigned wc=(unsigned)w[i];if(!wc)break;
  out[j++]=(wc>=128)?'?':(char)(wc>='a'&&wc<='z'?wc-32:wc);}
 out[j]=0;if(j)g_diag_pebok++;return j>0;}
static PEND*pend_get(const char*key,const WCHAR*image,int create){int i;ULONGLONG now=(ULONGLONG)GetTickCount();
 for(i=0;i<g_pend_n;i++)if(now-g_pend[i].tick>PEND_WINDOW_MS){g_pend[i]=g_pend[g_pend_n-1];g_pend_n--;i--;}
 for(i=0;i<g_pend_n;i++)if(!strcmp(g_pend[i].key,key)){g_pend[i].tick=now;return &g_pend[i];}
 if(!create||g_pend_n>=PENDING_MAX)return NULL;
 {PEND*e=&g_pend[g_pend_n++];ZeroMemory(e,sizeof(PEND));strncpy(e->key,key,39);
  lstrcpynW(e->image,image,MAX_PATH);e->tick=now;return e;}}
static void pend_emit(PEND*e,DWORD use,const char*action,int linked){
 char msg[4096],im[1024],dt[512],cm[512],beh[256],rid[128];
 esc_put_w(im,sizeof(im),e->image);esc_put(dt,sizeof(dt),e->detail);
 esc_put(cm,sizeof(cm),e->cmd);esc_put(beh,sizeof(beh),e->beh);esc_put(rid,sizeof(rid),e->rid);
 _snprintf(msg,sizeof(msg)-1,
  "{\"pid\":%lu,\"rule\":\"%s\",\"behavior\":\"%s\",\"family\":\"PendingChain\",\"module\":\"%s\",\"detail\":\"%s\",\"score\":%d,\"action\":\"%s\",\"pid_unknown\":%d,\"chain_key\":\"%s\",\"linked\":%d,\"cmd\":\"%s\"}\n",
  (unsigned long)use,rid,beh,im,dt,e->sum,action,use?0:1,e->key,linked,cm);
 msg[sizeof(msg)-1]=0;deliver(msg);}
static void pend_score(PEND*e,const char*type,int score,DWORD pid){int i,dup=0;
 for(i=0;i<e->ntypes;i++)if(!strcmp(e->types[i],type)){dup=1;break;}
 if(!dup&&e->ntypes<8){strncpy(e->types[e->ntypes],type,31);e->types[e->ntypes][31]=0;
  e->ntypes++;e->sum+=score;}
 e->hits++;if(pid)e->last_pid=pid;}
static void pend_signal(const char*key,const WCHAR*image,DWORD pid,const char*rid,const char*beh,
 const char*type,const char*detail,int score,const char*cmd,int emit){
 PEND*e=pend_get(key,image,1);if(!e)return;
 if(!e->rid[0]){strncpy(e->rid,rid,63);strncpy(e->beh,beh,95);
  strncpy(e->detail,detail,255);strncpy(e->cmd,cmd?cmd:"",255);}
 pend_score(e,type,score,pid);
 if(!emit)return;
 {int weak=(!strncmp(rid,"Agent.Elastic.",14)||!strncmp(rid,"Agent.Hook.",11));
  int linked=e->hits>=2,score_hit=e->sum>=PEND_SCORE_TH,trigger=linked||score_hit;
  int can=(pid>0||e->last_pid>0);DWORD use=pid?pid:e->last_pid;
  /* weak migrated signals (missing EQL parent conditions) are observe-only:
     two hits of chrome cmdline must never escalate to a real terminate */
  if(trigger&&can&&!e->fired&&!weak){e->fired=1;pend_emit(e,use,"terminate",e->hits);}
  else if(!e->fired)pend_emit(e,use,"observe",e->hits);}}
static void pend_touch(const char*key,DWORD pid,const char*type,int score){
 PEND*e=pend_get(key,L"",0);if(!e)return;
 pend_score(e,type,score,pid);
 if((e->hits>=2||e->sum>=PEND_SCORE_TH)&&e->last_pid&&!e->fired){e->fired=1;pend_emit(e,e->last_pid,"terminate",e->hits);}}
/* ===== end v3 additive layer ===== */
static int process_path(DWORD pid,WCHAR*out,DWORD cap);
static DWORD find_controller(void){HMODULE m=LoadLibraryW(L"psapi.dll");PFN_ENUM_PROCESSES fn;DWORD ids[4096],need=0,i;WCHAR p[MAX_PATH];if(!m)return 0;fn=(PFN_ENUM_PROCESSES)GetProcAddress(m,"EnumProcesses");if(!fn||!fn(ids,sizeof(ids),&need))return 0;for(i=0;i<need/sizeof(DWORD);i++){if(ids[i]&&ids[i]!=GetCurrentProcessId()&&process_path(ids[i],p,MAX_PATH)){WCHAR*base=wcsrchr(p,L'\\');base=base?base+1:p;if(!_wcsicmp(base,L"SevenEndPoint.exe"))return ids[i];}}return 0;}
static int process_path(DWORD pid,WCHAR*out,DWORD cap){HANDLE h=OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION,FALSE,pid);DWORD n=cap;int ok=0;out[0]=0;if(h){ok=pQueryImage&&pQueryImage(h,0,out,&n);CloseHandle(h);}return ok;}

static void send_alert(DWORD pid,const WCHAR*module){char msg[4096],esc[2048];DWORD n,i=0,j=0;WCHAR c;while(module[i]&&j+6<sizeof(esc)){c=module[i++];if(c==L'\\'||c==L'"'){esc[j++]='\\';esc[j++]=(char)c;}else if(c<0x20||c>0x7e){_snprintf(esc+j,7,"\\u%04x",(unsigned)c);j+=6;}else esc[j++]=(char)c;}esc[j]=0;_snprintf(msg,sizeof(msg),"{\"pid\":%lu,\"rule\":\"Agent.HighConfidence.SideloadChain\",\"behavior\":\"ImageLoad.SuspiciousSideload\",\"family\":\"SilverFox\",\"module\":\"%s\"}\n",(unsigned long)pid,esc);deliver(msg);}
static int get_module(EVENT_RECORD_L*r,TRACE_EVENT_INFO_L*info,ULONG info_bytes,WCHAR*out,DWORD cap){ULONG i,sz,off;PROPERTY_DATA_DESCRIPTOR_L d;BYTE val[1024];WCHAR*name;for(i=0;i<info->TopLevelPropertyCount&&i<info->PropertyCount;i++){off=info->EventPropertyInfoArray[i].NameOffset;if(off>=info_bytes)continue;name=(WCHAR*)((BYTE*)info+off);if(!has(name,L"image")&&!has(name,L"file")&&!has(name,L"path"))continue;ZeroMemory(&d,sizeof(d));d.PropertyName=(ULONGLONG)(ULONG_PTR)name;d.ArrayIndex=0xffffffff;sz=0;if(pTdhSize(r,0,NULL,1,&d,&sz)!=0||sz<2||sz>sizeof(val)||(sz&1))continue;if(pTdhGet(r,0,NULL,1,&d,sz,val)!=0)continue;{DWORD c=sz/2;if(c>=cap)c=cap-1;memcpy(out,val,c*2);out[c]=0;if(out[0])return 1;}}return 0;}
#include <stdlib.h>
/* ===== v2 rules engine: external JSON rules, v1 SideloadChain logic untouched ===== */
#define V2_PAT_MAX 800
#define V2_RULES_MAX 80
#define V2_CB_MAX 256
typedef struct {char match[128];char context[128];char exclude[128];char type[32];char mitre[16];char note[160];}V2PAT;
typedef struct {char id[64];char behavior[96];char level[16];int score;int npat;V2PAT pats[V2_PAT_MAX];}RULE2;
static RULE2 g_v2[V2_RULES_MAX];static int g_v2_count=0;
static int g_combo_th=60,g_combo_types=3,g_susp_th=30,g_susp_types=2,g_mod_score=20,g_window_ms=120000;
static char g_combo_rule[64]="Agent.Combo.HighConfidence",g_combo_behavior[96]="ProcessCombo.SuspiciousChain";
static char g_susp_rule[64]="Agent.Combo.SuspectChain",g_susp_behavior[96]="ProcessCombo.SuspectChain";
static char g_rules_path[MAX_PATH];static int g_selftest=0;
typedef struct JV{int t;char*s;double n;struct JV**kids;char**keys;int nkid;}JV;
static HANDLE g_arena=NULL;
static void*ja(size_t n){return HeapAlloc(g_arena,HEAP_ZERO_MEMORY,n);}
static JV*jobj_new(void){JV*v=(JV*)ja(sizeof(JV));v->t=0;v->keys=(char**)ja(64*sizeof(char*));v->kids=(JV**)ja(64*sizeof(JV*));return v;}
static JV*jarr_new(void){JV*v=(JV*)ja(sizeof(JV));v->t=1;v->kids=(JV**)ja(512*sizeof(JV*));return v;}
static void jpush(JV*v,JV*k,const char*key){int cap=(v->t==1)?512:64;if(v->nkid>=cap)return;if(key)v->keys[v->nkid]=(char*)key;v->kids[v->nkid++]=k;}
static JV*jget(JV*v,const char*key){int i;if(!v||v->t!=0)return NULL;for(i=0;i<v->nkid;i++)if(v->keys[i]&&!strcmp(v->keys[i],key))return v->kids[i];return NULL;}
static const char*jstr(JV*v){return (v&&v->t==2)?v->s:"";}
static const char*jp_skip(const char*p){while(*p==' '||*p=='\t'||*p=='\r'||*p=='\n')p++;return p;}
static const char*jp_str(const char*p,char*out,int cap){int i=0;out[0]=0;if(*p!='"')return p;p++;while(*p&&*p!='"'&&i<cap-1){char c=*p;if(c=='\\'&&p[1]){p++;char e=*p;c=e;if(e=='n')c='\n';else if(e=='t')c='\t';else if(e=='r')c='\r';else if(e=='u'&&p[1]&&p[2]&&p[3]&&p[4]){unsigned v=0;int k;for(k=1;k<=4;k++){char h=p[k];v=(v<<4);if(h>='0'&&h<='9')v+=(unsigned)(h-'0');else if(h>='A'&&h<='F')v+=(unsigned)(h-'A'+10);else if(h>='a'&&h<='f')v+=(unsigned)(h-'a'+10);}p+=4;if(v<128)c=(char)v;else c='?';}}out[i++]=c;p++;}out[i]=0;if(*p=='"')p++;return p;}
static const char*jp_val(const char*p,JV**out);
static const char*jp_val(const char*p,JV**out){p=jp_skip(p);*out=NULL;
 if(*p=='{'){JV*o=jobj_new();p=jp_skip(p+1);while(*p&&*p!='}'){char*k;p=jp_skip(p);if(*p!='"')return p;k=(char*)ja(160);p=jp_str(p,k,160);p=jp_skip(p);if(*p==':')p++;{JV*cv;p=jp_val(p,&cv);if(!cv)return p;jpush(o,cv,k);}p=jp_skip(p);if(*p==',')p++;}if(*p=='}')p++;*out=o;return p;}
 if(*p=='['){JV*a=jarr_new();p=jp_skip(p+1);while(*p&&*p!=']'){JV*k;p=jp_val(p,&k);if(!k)return p;jpush(a,k,NULL);p=jp_skip(p);if(*p==',')p++;}if(*p==']')p++;*out=a;return p;}
 if(*p=='"'){char*s=(char*)ja(4096);p=jp_str(p,s,4096);{JV*v=(JV*)ja(sizeof(JV));v->t=2;v->s=s;*out=v;}return p;}
 if(!strncmp(p,"true",4)){JV*v=(JV*)ja(sizeof(JV));v->t=4;v->n=1;*out=v;p+=4;return p;}
 if(!strncmp(p,"false",5)){JV*v=(JV*)ja(sizeof(JV));v->t=4;v->n=0;*out=v;p+=5;return p;}
 if(!strncmp(p,"null",4)){JV*v=(JV*)ja(sizeof(JV));v->t=5;*out=v;p+=4;return p;}
 {char*end=NULL;double d=strtod(p,&end);if(end&&end>p){JV*v=(JV*)ja(sizeof(JV));v->t=3;v->n=d;*out=v;return end;}}
 return p;}
static void v2_load_extra(void);static void v2_sort_rules(void);
static void v2_load(void){JV*root=NULL,*rules,*combo;int i,k;
 g_arena=HeapCreate(0,0,0);if(!g_arena)return;
 {char*buf=(char*)ja(2097152);HANDLE f;DWORD n=0;
  f=CreateFileA(g_rules_path,GENERIC_READ,FILE_SHARE_READ,NULL,OPEN_EXISTING,0,NULL);
  if(f==INVALID_HANDLE_VALUE){fwprintf(stderr,L"[v2] open failed err=%lu
",(unsigned long)GetLastError());HeapDestroy(g_arena);g_arena=NULL;return;}
  ReadFile(f,buf,2097152,&n,NULL);CloseHandle(f);buf[n]=0;
  if(g_selftest)fwprintf(stderr,L"[v2] bytes=%lu
",(unsigned long)n);
  {const char*p=jp_val(buf,&root);if(!root||root->t!=0){int off=(int)(p-buf);fwprintf(stderr,L"[v2] parse failed root=%p t=%d off=%d ctx=[%.40S]
",root,root?root->t:-1,off,(root?(const wchar_t*)L"?" : (const wchar_t*)(buf+ (off>20?off-20:0))));HeapDestroy(g_arena);g_arena=NULL;return;}}
  if(g_selftest){JV*rl=jget(root,"rules");if(rl)fwprintf(stderr,L"[v2] rules nkid=%d
",rl->nkid);{int q;for(q=0;q<((rl&&rl->t==1)?rl->nkid:0);q++){JV*r2=rl->kids[q];JV*kd=jget(r2,"kind");fwprintf(stderr,L"  [%d] kind=%S id=%S
",q,kd?jstr(kd):"(null)",jget(r2,"id")?jstr(jget(r2,"id")):"(null)");}}}}
 rules=jget(root,"rules");
 if(rules&&rules->t==1)for(i=0;i<rules->nkid&&g_v2_count<V2_RULES_MAX;i++){JV*r=rules->kids[i];JV*kind=jget(r,"kind");
  if(!kind||strcmp(jstr(kind),"ProcessCmdline"))continue;
  {RULE2*d=&g_v2[g_v2_count];JV*ps=jget(r,"patterns");JV*t;
   t=jget(r,"id");if(t){strncpy(d->id,jstr(t),63);d->id[63]=0;}
   t=jget(r,"behavior");if(t){strncpy(d->behavior,jstr(t),95);d->behavior[95]=0;}
   t=jget(r,"level");if(t){strncpy(d->level,jstr(t),15);d->level[15]=0;}
   t=jget(r,"score");d->score=(t&&(t->t==3||t->t==4))?(int)t->n:0;
   if(ps&&ps->t==1){int j;for(j=0;j<ps->nkid&&d->npat<V2_PAT_MAX;j++){JV*po=ps->kids[j];V2PAT*dp=&d->pats[d->npat];JV*tv;
    tv=jget(po,"match");if(tv){strncpy(dp->match,jstr(tv),127);dp->match[127]=0;}
    tv=jget(po,"context");if(tv){strncpy(dp->context,jstr(tv),127);dp->context[127]=0;}
    tv=jget(po,"exclude");if(tv){strncpy(dp->exclude,jstr(tv),127);dp->exclude[127]=0;}
    tv=jget(po,"type");if(tv){strncpy(dp->type,jstr(tv),31);dp->type[31]=0;}
    tv=jget(po,"mitre");if(tv){strncpy(dp->mitre,jstr(tv),15);dp->mitre[15]=0;}
    tv=jget(po,"note");if(tv){strncpy(dp->note,jstr(tv),159);dp->note[159]=0;}
    d->npat++;}}
   g_v2_count++;}}
 combo=jget(root,"combo");
 if(combo&&combo->t==0){JV*t;
  t=jget(combo,"combo_threshold");if(t)g_combo_th=(int)t->n;
  t=jget(combo,"combo_min_types");if(t)g_combo_types=(int)t->n;
  t=jget(combo,"suspect_threshold");if(t)g_susp_th=(int)t->n;
  t=jget(combo,"suspect_min_types");if(t)g_susp_types=(int)t->n;
  t=jget(combo,"module_load_score");if(t)g_mod_score=(int)t->n;
  t=jget(combo,"window_seconds");if(t)g_window_ms=((int)t->n)*1000;
  t=jget(combo,"combo_rule");if(t){strncpy(g_combo_rule,jstr(t),63);g_combo_rule[63]=0;}
  t=jget(combo,"combo_behavior");if(t){strncpy(g_combo_behavior,jstr(t),95);g_combo_behavior[95]=0;}
  t=jget(combo,"suspect_rule");if(t){strncpy(g_susp_rule,jstr(t),63);g_susp_rule[63]=0;}
  t=jget(combo,"suspect_behavior");if(t){strncpy(g_susp_behavior,jstr(t),95);g_susp_behavior[95]=0;}}
 {JV*ex=jget(root,"exemptions");
  if(ex&&ex->t==1){int q;
   for(q=0;q<ex->nkid;q++){JV*eo=ex->kids[q];JV*tv;
    tv=jget(eo,"directory_suffix");
    if(tv&&jstr(tv)[0]&&g_ex_dir_n<16){wchar_t w[MAX_PATH];
     if(MultiByteToWideChar(CP_UTF8,0,jstr(tv),-1,w,MAX_PATH)>0){lstrcpynW(g_ex_dir[g_ex_dir_n++],w,MAX_PATH);}}
    tv=jget(eo,"image_suffix");
    if(tv&&jstr(tv)[0]&&g_ex_img_n<16){wchar_t w[MAX_PATH];
     if(MultiByteToWideChar(CP_UTF8,0,jstr(tv),-1,w,MAX_PATH)>0){lstrcpynW(g_ex_img[g_ex_img_n++],w,MAX_PATH);}}
    {JV*pr=jget(eo,"image_in_dir");
     if(pr&&pr->t==0&&g_ex_pair_n<8){JV*pd=jget(pr,"directory_suffix");JV*pi=jget(pr,"image_suffix");
      if(pd&&pi&&pd->t==2&&pi->t==2){wchar_t wd[MAX_PATH],wi[MAX_PATH];
       if(MultiByteToWideChar(CP_UTF8,0,jstr(pd),-1,wd,MAX_PATH)>0&&
          MultiByteToWideChar(CP_UTF8,0,jstr(pi),-1,wi,MAX_PATH)>0){
        lstrcpynW(g_ex_pair_d[g_ex_pair_n],wd,MAX_PATH);
        lstrcpynW(g_ex_pair_i[g_ex_pair_n],wi,MAX_PATH);g_ex_pair_n++;}}}}}}
  if(g_selftest)fwprintf(stderr,L"[v2] exemptions dir=%d img=%d pair=%d\n",g_ex_dir_n,g_ex_img_n,g_ex_pair_n);}
 v2_load_extra();v2_sort_rules();
}
static int v2_level_rank(const RULE2*r){return r->level[0]=='m'?3:r->level[0]=='s'?2:1;}
static void v2_sort_rules(void){static RULE2 tmp;int i,j;for(i=1;i<g_v2_count;i++){tmp=g_v2[i];j=i-1;while(j>=0&&v2_level_rank(&g_v2[j])<v2_level_rank(&tmp)){g_v2[j+1]=g_v2[j];j--;}g_v2[j+1]=tmp;}}
static void v2_load_extra(void){char path[MAX_PATH],*slash,*buf;DWORD n=0;HANDLE f;JV*root=NULL,*rules;int i;if(!g_arena)return;
 lstrcpynA(path,g_rules_path,MAX_PATH);slash=strrchr(path,'\\');if(!slash)return;slash[1]=0;lstrcatA(path,"Rules\\AgentRule-CommandLine.json");
 f=CreateFileA(path,GENERIC_READ,FILE_SHARE_READ,NULL,OPEN_EXISTING,0,NULL);if(f==INVALID_HANDLE_VALUE){diag("v2 extra rules open failed %s",path);return;}
 buf=(char*)ja(2097152);ReadFile(f,buf,2097151,&n,NULL);CloseHandle(f);buf[n]=0;jp_val(buf,&root);rules=root?jget(root,"rules"):NULL;
 if(rules&&rules->t==1)for(i=0;i<rules->nkid&&g_v2_count<V2_RULES_MAX;i++){JV*r=rules->kids[i];JV*kind=jget(r,"kind");if(!kind||strcmp(jstr(kind),"ProcessCmdline"))continue;
  {RULE2*d=&g_v2[g_v2_count];JV*ps=jget(r,"patterns"),*t;
   t=jget(r,"id");if(t){strncpy(d->id,jstr(t),63);d->id[63]=0;}
   t=jget(r,"behavior");if(t){strncpy(d->behavior,jstr(t),95);d->behavior[95]=0;}
   t=jget(r,"level");if(t){strncpy(d->level,jstr(t),15);d->level[15]=0;}
   t=jget(r,"score");d->score=(t&&(t->t==3||t->t==4))?(int)t->n:0;
   if(ps&&ps->t==1){int j;for(j=0;j<ps->nkid&&d->npat<V2_PAT_MAX;j++){JV*po=ps->kids[j];V2PAT*dp=&d->pats[d->npat];JV*tv;
    tv=jget(po,"match");if(tv){strncpy(dp->match,jstr(tv),127);dp->match[127]=0;}
    tv=jget(po,"context");if(tv){strncpy(dp->context,jstr(tv),127);dp->context[127]=0;}
    tv=jget(po,"exclude");if(tv){strncpy(dp->exclude,jstr(tv),127);dp->exclude[127]=0;}
    tv=jget(po,"type");if(tv){strncpy(dp->type,jstr(tv),31);dp->type[31]=0;}
    tv=jget(po,"mitre");if(tv){strncpy(dp->mitre,jstr(tv),15);dp->mitre[15]=0;}
    tv=jget(po,"note");if(tv){strncpy(dp->note,jstr(tv),159);dp->note[159]=0;}
    d->npat++;}}
   g_v2_count++;}}
 if(g_selftest)fwprintf(stderr,L"[v2] extra rules loaded total=%d path=%S\n",g_v2_count,path);
}
static int v2_pat_hit(const V2PAT*p,const char*up){return strstr(up,p->match)&&(!p->context[0]||strstr(up,p->context))&&(!p->exclude[0]||!strstr(up,p->exclude));}
static RULE2*v2_match(const char*up,RULE2**rr,V2PAT**pp){int i,j;
 for(i=0;i<g_v2_count;i++){RULE2*r=&g_v2[i];for(j=0;j<r->npat;j++){V2PAT*p=&r->pats[j];
  if(v2_pat_hit(p,up)){*rr=r;*pp=p;return r;}}}
 return NULL;}
typedef struct{DWORD pid;ULONGLONG tick;int ntypes;char types[8][32];int sum;int combo_done;int susp_done;}CBST;
static CBST g_cb[V2_CB_MAX];static int g_cb_n=0;
static void cb_purge(ULONGLONG now){int i;for(i=0;i<g_cb_n;i++)if(now-g_cb[i].tick>(ULONGLONG)g_window_ms){g_cb[i]=g_cb[g_cb_n-1];g_cb_n--;i--;}}
static CBST*cb_accum(DWORD pid,const char*type,int score,ULONGLONG now){int i;CBST*e=NULL;
 cb_purge(now);
 for(i=0;i<g_cb_n;i++)if(g_cb[i].pid==pid){e=&g_cb[i];break;}
 if(!e&&g_cb_n<V2_CB_MAX){e=&g_cb[g_cb_n++];e->pid=pid;e->tick=now;}
 if(!e)return NULL;
 e->tick=now;
 for(i=0;i<e->ntypes;i++)if(!strcmp(e->types[i],type))return e;
 if(e->ntypes<8){strncpy(e->types[e->ntypes],type,31);e->types[e->ntypes][31]=0;e->ntypes++;e->sum+=score;}
 return e;}
static void alert2(DWORD pid,const char*rid,const char*beh,const char*family,const WCHAR*module,const char*detail,int score,const char*action)
{char msg[4096],im[1024],dt[1024],er[128],eb[256],ef[64],ea[32];
 if(g_selftest){fwprintf(stderr,L"[SelfTest-ALERT] rule=%S pid=%lu score=%d action=%S detail=%S\n",rid,(unsigned long)pid,score,action,detail);return;}
 
 esc_put_w(im,sizeof(im),module);esc_put(dt,sizeof(dt),detail);esc_put(er,sizeof(er),rid);
 esc_put(eb,sizeof(eb),beh);esc_put(ef,sizeof(ef),family);esc_put(ea,sizeof(ea),action);
 _snprintf(msg,sizeof(msg),"{\"pid\":%lu,\"rule\":\"%s\",\"behavior\":\"%s\",\"family\":\"%s\",\"module\":\"%s\",\"detail\":\"%s\",\"score\":%d,\"action\":\"%s\"}\n",
  (unsigned long)pid,er,eb,ef,im,dt,score,ea);
 deliver(msg);}
static void combo_eval(DWORD pid,const WCHAR*module,ULONGLONG now){int i;CBST*e=NULL;
 for(i=0;i<g_cb_n;i++)if(g_cb[i].pid==pid){e=&g_cb[i];break;}
 if(!e)return;
 if(!e->combo_done&&e->ntypes>=g_combo_types&&e->sum>=g_combo_th){e->combo_done=1;
  alert2(pid,g_combo_rule,g_combo_behavior,"Combo",module,"behavior-chain combo threshold",e->sum,"terminate");return;}
 if(!e->susp_done&&e->ntypes>=g_susp_types&&e->sum>=g_susp_th){e->susp_done=1;
  alert2(pid,g_susp_rule,g_susp_behavior,"Combo",module,"behavior-chain suspect threshold",e->sum,"report");}}
/* ===== shared v2 decision core: called by ETW v2_proc_start AND WMI source =====
   Verbatim body moved from v2_proc_start (lines unchanged), plus:
   - one g_decide_lock (two event-source threads now feed the same state)
   - 3s per-pid dedup ring so ETW + WMI never double-decide one process */
static CRITICAL_SECTION g_decide_lock;
static struct {DWORD pid;ULONGLONG tick;}g_dedup[128];static int g_dedup_i=0;static DWORD g_diag_dup=0;
static int v2_recent(DWORD pid){int i;ULONGLONG now=(ULONGLONG)GetTickCount();int seen=0;
 for(i=0;i<128;i++)if(g_dedup[i].pid==pid&&now-g_dedup[i].tick<3000){seen=1;break;}
 if(!seen){g_dedup[g_dedup_i].pid=pid;g_dedup[g_dedup_i].tick=now;g_dedup_i=(g_dedup_i+1)&127;}
 return seen;}
static void v2_decide(DWORD pid,char*up,int upcap,const char*img,DWORD ppid){
 WCHAR host[MAX_PATH],pimg[MAX_PATH];char key[40];int i,have_host,hit_rule=-1,ex=0;V2PAT*pp=NULL;
 EnterCriticalSection(&g_decide_lock);
 if(pid==g_parent||pid==GetCurrentProcessId()){LeaveCriticalSection(&g_decide_lock);return;}
 if(v2_recent(pid)){g_diag_dup++;LeaveCriticalSection(&g_decide_lock);return;}
 if(!up[0]&&!peb_cmdline(pid,up,upcap)&&img[0]){strncpy(up,img,upcap-1);up[upcap-1]=0;}
 if(!up[0]){g_diag_cmdfail++;diag("CMDFAIL pid=%lu",(unsigned long)pid);LeaveCriticalSection(&g_decide_lock);return;}
 have_host=process_path(pid,host,MAX_PATH);
 if(!have_host){lstrcpynW(host,L"<unknown>",MAX_PATH);g_diag_drop++;}
 ex=(have_host&&is_exempt_path(host));
 if(!ex&&ppid&&ppid!=g_parent&&process_path(ppid,pimg,MAX_PATH)&&is_exempt_path(pimg))ex=1;
 make_key(host,key,sizeof(key));if(g_diag_proc<=30)diag("PROC pid=%lu cmd=[%.140s]",(unsigned long)pid,up);
 for(i=0;i<g_v2_count;i++)if(g_v2[i].level[0]=='m'&&strstr(up,"")){}
 for(i=0;i<g_v2_count&&hit_rule<0;i++){RULE2*r2=&g_v2[i];int j;
  for(j=0;j<r2->npat;j++){V2PAT*p=&r2->pats[j];
   if(v2_pat_hit(p,up)){hit_rule=i;pp=p;break;}}}
 if(hit_rule>=0){RULE2*r2=&g_v2[hit_rule];diag("HIT pid=%lu rule=%s match=%s score=%d pid_ok=%d host_ok=%d",(unsigned long)pid,r2->id,pp->match,r2->score,pid>0,have_host);
  if(r2->level[0]=='m'){
   if(ex)diag("EXEMPT-OVERRIDE pid=%lu rule=%s (malicious-level not whitelisted)",(unsigned long)pid,r2->id);
   if(pid&&have_host){char dt2[1024];_snprintf(dt2,sizeof(dt2),"%.160s | cmd: %.480s",pp->note?pp->note:"",up?up:"");
    alert2(pid,r2->id,r2->behavior,r2->level,host,dt2,r2->score,"terminate");
    pend_signal(key,host,pid,r2->id,r2->behavior,pp->type,pp->note,r2->score,up,0);LeaveCriticalSection(&g_decide_lock);return;}
   pend_signal(key,host,pid,r2->id,r2->behavior,pp->type,pp->note,r2->score,up,1);LeaveCriticalSection(&g_decide_lock);return;}
  if(ex){LeaveCriticalSection(&g_decide_lock);return;}
  {ULONGLONG now=GetTickCount();cb_accum(pid,pp->type,r2->score,now);combo_eval(pid,host,now);
   pend_signal(key,host,pid,r2->id,r2->behavior,pp->type,pp->note,r2->score,up,1);LeaveCriticalSection(&g_decide_lock);return;}}
 if(ex){LeaveCriticalSection(&g_decide_lock);return;}
 pend_touch(key,pid,"ProcessOther",0);
 LeaveCriticalSection(&g_decide_lock);
 return;}
static void v2_proc_start(EVENT_RECORD_L*r){ULONG bytes=0,rc;TRACE_EVENT_INFO_L*info;DWORD pid=r->EventHeader.ProcessId;WCHAR host[MAX_PATH];
 char up[2048],img[MAX_PATH*2],key[40];int i,j,hit_rule=-1,have_host;V2PAT*pp=NULL;RULE2*rr=NULL;DWORD ppid=0;
 if(pid==g_parent||pid==GetCurrentProcessId())return;
 rc=pTdhInfo(r,0,NULL,NULL,&bytes);
 if(rc!=122||bytes<sizeof(TRACE_EVENT_INFO_L)||bytes>65536)return;
 info=(TRACE_EVENT_INFO_L*)HeapAlloc(GetProcessHeap(),HEAP_ZERO_MEMORY,bytes);if(!info)return;
 rc=pTdhInfo(r,0,NULL,info,&bytes);
 if(rc){HeapFree(GetProcessHeap(),0,info);return;}
 /* exact names first (etwproc.cpp), then fixed-offset fill for missing fields only */
 {DWORD ep=0,epp=0;WCHAR eimg[MAX_PATH];int gp,gg,gi;
  eimg[0]=0;
  gp=tdh_u32_exact(r,L"ProcessID",&ep)||tdh_u32_exact(r,L"NewProcessId",&ep);
  gg=tdh_u32_exact(r,L"ParentProcessID",&epp)||tdh_u32_exact(r,L"ParentProcessId",&epp);
  gi=tdh_str_exact(r,L"ImageName",eimg,MAX_PATH)||tdh_str_exact(r,L"ImageFileName",eimg,MAX_PATH);
  if(gp&&ep&&ep!=g_parent)pid=ep;
  if(gg&&epp)ppid=epp;
  if(gi&&eimg[0]&&!img[0])wc_upper_ascii(eimg,img,(int)sizeof(img));
  if(!gp||!gg||!gi){
   DWORD fp=0,fpp=0;WCHAR fimg[MAX_PATH];fimg[0]=0;
   if(etw_payload_offset(r,&fp,&fpp,fimg,MAX_PATH)){
    if(!gp&&fp&&fp!=g_parent)pid=fp;
    if(!gg&&fpp)ppid=fpp;
    if(!gi&&fimg[0]&&!img[0])wc_upper_ascii(fimg,img,(int)sizeof(img));
    diag("ETW payload-offset fill gp=%d gg=%d gi=%d pid=%lu ppid=%lu",gp,gg,gi,(unsigned long)pid,(unsigned long)ppid);}}
  if(pid==g_parent||pid==GetCurrentProcessId()){HeapFree(GetProcessHeap(),0,info);return;}}
 up[0]=0;
  for(i=0;i<info->TopLevelPropertyCount&&i<info->PropertyCount;i++){ULONG off=info->EventPropertyInfoArray[i].NameOffset;WCHAR*name;PROPERTY_DATA_DESCRIPTOR_L d;BYTE val[4096];ULONG sz;int is_cmd,is_img,is_par;
   if(off>=bytes)continue;name=(WCHAR*)((BYTE*)info+off);
   is_cmd=has(name,L"command");is_img=has(name,L"image")||has(name,L"file");is_par=has(name,L"parent");
   if(!is_cmd&&!is_img&&!is_par)continue;
   ZeroMemory(&d,sizeof(d));d.PropertyName=(ULONGLONG)(ULONG_PTR)name;d.ArrayIndex=0xffffffff;sz=0;
   if(pTdhSize(r,0,NULL,1,&d,&sz)!=0||sz<2||sz>sizeof(val)||(sz&1))continue;
   if(pTdhGet(r,0,NULL,1,&d,sz,val)!=0)continue;
   if(is_par){if(sz>=4){DWORD v=0;memcpy(&v,val,4);if(v)ppid=v;}continue;}
   {DWORD cch=sz/2;int t=0;WCHAR*w=(WCHAR*)val;char tmp[2048];
    while(t<(int)cch&&w[t]&&t+1<(int)sizeof(tmp)){unsigned wc=(unsigned)w[t++];
     tmp[t-1]=(wc>=128)?'?':(char)(wc>='a'&&wc<='z'?wc-32:wc);}
    tmp[t]=0;
    if(is_cmd){strncpy(up,tmp,sizeof(up)-1);up[sizeof(up)-1]=0;break;}
    if(is_img&&!img[0]){strncpy(img,tmp,sizeof(img)-1);img[sizeof(img)-1]=0;}}
  }
 HeapFree(GetProcessHeap(),0,info);
 v2_decide(pid,up,(int)sizeof(up),img,ppid);
 return;}
/* ===== WMI kernel real-time event source (additive; ETW pump untouched) =====
   Empirical IWbemServices vtable map on this machine (raw COM, TCC, 2026-11-15):
   - slot 20: 6-arg + real-BSTR query call works (data queries deliver objects;
     official ExecNotificationQuery ABI position). Crash-free.
   - slot 18: real-BSTR call -> 0x800706f4 stub-data reject. Crash-free.
   - slots 14/15/21/23/24: mismatched call forms CRASH -> never called here.
   Route per approved plan: try PUSH (Win32_ProcessStartTrace, spawn-child
   self-test); if no event arrives within the test window, fall back to the
   agreed 300ms PULL snapshot diff. ETW keeps running in parallel either way;
   on healthy machines PUSH delivers at slot 20 directly. */
typedef struct { USHORT vt,w1,w2,w3; union { long lVal; void* pVal; } u; } WVAR;
typedef struct WMLVt WMLVt;struct WMLVt{ULONG(WINAPI*qi)(void*,const GUID*,void**);ULONG(WINAPI*ar)(void*);ULONG(WINAPI*rl)(void*);ULONG(WINAPI*conn)(void*,const WCHAR*,const WCHAR*,const WCHAR*,const WCHAR*,unsigned long,const WCHAR*,void*,void**);};
typedef struct{WMLVt*v;}WMLOBJ;
typedef struct WMLEVt WMLEVt;struct WMLEVt{ULONG(WINAPI*qi)(void*,const GUID*,void**);ULONG(WINAPI*ar)(void*);ULONG(WINAPI*rl)(void*);void*rst;ULONG(WINAPI*next)(void*,unsigned long,unsigned long,void**,unsigned long*);};
typedef struct{WMLEVt*v;}WMLENUM;
typedef struct WMOVt WMOVt;struct WMOVt{ULONG(WINAPI*qi)(void*,const GUID*,void**);ULONG(WINAPI*ar)(void*);ULONG(WINAPI*rl)(void*);void*gqs;ULONG(WINAPI*get)(void*,const WCHAR*,long,WVAR*,long*,long*);};
typedef struct{WMOVt*v;}WMOBJ;
static const GUID WMI_CLSID_LOC={0x4590f811,0x1d3a,0x11d0,{0x89,0x1f,0x00,0xaa,0x00,0x4b,0x2e,0x24}};
static const GUID WMI_IID_LOC={0xdc12a687,0x737f,0x11cf,{0x88,0x4d,0x00,0xaa,0x00,0x4b,0x2e,0x24}};
typedef long (WINAPI*PFN_WCOINIT)(void*,unsigned long);
typedef long (WINAPI*PFN_WCOSEC)(void*,long,void*,void*,unsigned long,unsigned long,void*,unsigned long,void*,void*);
typedef long (WINAPI*PFN_WCOCREATE)(const GUID*,void*,unsigned long,const GUID*,void**);
typedef void* (WINAPI*PFN_WALLOC)(const WCHAR*);
typedef void (WINAPI*PFN_WFREE)(void*);
typedef long (WINAPI*PFN_WQL6)(void*,const WCHAR*,const WCHAR*,long,void*,void**);
#define WMI_EXECQ_SLOT 20
#define WMI_EXECQ_SLOT_ALT 18
#define WMI_PULL_MS 300
#define WMI_SNAP_MAX 1024
static void wmi_name2img(const WCHAR*n,char*out,int cap){int i=0,j=0;
 while(n&&n[i]&&j+1<cap){unsigned wc=(unsigned)n[i++];out[j++]=(wc>=128)?'?':(char)(wc>='a'&&wc<='z'?wc-32:wc);}
 out[j]=0;}
static void wmi_spawn_child(void){STARTUPINFOW si;PROCESS_INFORMATION pi;WCHAR cmd[64];
 ZeroMemory(&si,sizeof(si));si.cb=sizeof(si);ZeroMemory(&pi,sizeof(pi));
 lstrcpynW(cmd,L"cmd.exe /c ver",64);
 if(CreateProcessW(NULL,cmd,NULL,NULL,FALSE,0,NULL,NULL,&si,&pi)){CloseHandle(pi.hThread);CloseHandle(pi.hProcess);}}
static void wmi_decide_evt(void*obj){WVAR v;long ty=0,fl=0;long pidv=-1;WCHAR name[260];char up[2048],imgc[MAX_PATH*2];
 name[0]=0;ZeroMemory(&v,sizeof(v));
 if(((WMOBJ*)obj)->v->get(obj,L"ProcessID",0,&v,&ty,&fl)>=0&&v.vt==3)pidv=v.u.lVal;
 ZeroMemory(&v,sizeof(v));
 if(((WMOBJ*)obj)->v->get(obj,L"ProcessName",0,&v,&ty,&fl)>=0&&v.vt==8&&v.u.pVal){lstrcpynW(name,(WCHAR*)v.u.pVal,260);}
 ((WMOBJ*)obj)->v->rl(obj);
 if(pidv<=4||pidv==g_parent||(DWORD)pidv==GetCurrentProcessId())return;
 wmi_name2img(name,imgc,(int)sizeof(imgc));ZeroMemory(up,sizeof(up));
 InterlockedIncrement(&g_diag_proc);g_diag_events++;
 v2_decide((DWORD)pidv,up,(int)sizeof(up),imgc,0);}
static void hook_img_check(DWORD pid);
static void hook_load_rules(void);
static DWORD WINAPI wmi_worker(LPVOID x){
 void *loc=NULL,*svc=NULL,*enm=NULL,*q=NULL;long hr;int push_ok=0;
 HMODULE o,a;PFN_WCOINIT ci;PFN_WCOSEC cs;PFN_WCOCREATE cc;PFN_WALLOC sa;PFN_WFREE sf;
 void** vt;PFN_WQL6 f6;
 (void)x;
 o=LoadLibraryW(L"ole32.dll");a=LoadLibraryW(L"oleaut32.dll");
 if(!o||!a){diag("WMI ole32/oleaut load fail");return 0;}
 ci=(PFN_WCOINIT)GetProcAddress(o,"CoInitializeEx");cs=(PFN_WCOSEC)GetProcAddress(o,"CoInitializeSecurity");
 cc=(PFN_WCOCREATE)GetProcAddress(o,"CoCreateInstance");
 sa=(PFN_WALLOC)GetProcAddress(a,"SysAllocString");sf=(PFN_WFREE)GetProcAddress(a,"SysFreeString");
 if(!ci||!cs||!cc||!sa||!sf){diag("WMI COM entry missing");return 0;}
 hr=ci(NULL,2);if(hr<0){diag("WMI CoInit hr=0x%08lx",(unsigned long)hr);return 0;}
 hr=cs(NULL,-1,NULL,NULL,0,3,NULL,0,NULL,NULL);
 diag("WMI CoInitializeSecurity hr=0x%08lx",(unsigned long)hr);
 hr=cc(&WMI_CLSID_LOC,NULL,1,&WMI_IID_LOC,&loc);
 if(hr<0||!loc){diag("WMI CoCreate hr=0x%08lx",(unsigned long)hr);return 0;}
 {int tries=0;hr=-1;
  for(tries=0;tries<10&&g_running;tries++){
   hr=((WMLOBJ*)loc)->v->conn(loc,L"ROOT\\CIMV2",NULL,NULL,NULL,0,NULL,NULL,&svc);
   if(hr>=0&&svc)break;
   Sleep(1000);}
  if(hr<0||!svc){diag("WMI ConnectServer hr=0x%08lx (10 tries)",(unsigned long)hr);return 0;}}
 diag("WMI ConnectServer OK");
 vt=*(void***)svc;
 /* PUSH attempts: crash-free slots only, real BSTRs. */
 {int slotlist[2];int ns=0,si_,got=0,k;
  slotlist[ns++]=WMI_EXECQ_SLOT;slotlist[ns++]=WMI_EXECQ_SLOT_ALT;
  for(si_=0;si_<ns&&!push_ok&&g_running;si_++){
   f6=(PFN_WQL6)vt[slotlist[si_]];
   {void* bl=sa(L"WQL"),*bq=sa(L"SELECT * FROM Win32_ProcessStartTrace");
    hr=f6(svc,bl,bq,0,NULL,&enm);sf(bl);sf(bq);}
   diag("WMI ExecNotificationQuery slot=%d hr=0x%08lx enm=%d",slotlist[si_],(unsigned long)hr,enm?1:0);
   if(hr>=0&&enm){
    got=0;
    wmi_spawn_child();
    for(k=0;k<3&&!got;k++){void* obj=NULL;unsigned long ret=0;
     hr=((WMLENUM*)enm)->v->next(enm,1000,1,&obj,&ret);
     if(hr>=0&&ret&&obj){got=1;((WMOBJ*)obj)->v->rl(obj);}}
    if(got){push_ok=1;diag("WMI push self-test slot=%d OK -> PUSH mode",slotlist[si_]);}
    else{diag("WMI push self-test slot=%d: no event in 3s",slotlist[si_]);
     ((WMLENUM*)enm)->v->rl(enm);enm=NULL;}}}
 }
 if(push_ok){
  diag("WMI mode=PUSH");
  while(g_running&&enm){
   void* obj=NULL;unsigned long ret=0;
   hr=((WMLENUM*)enm)->v->next(enm,1000,1,&obj,&ret);
   if(hr<0){diag("WMI push Next hr=0x%08lx -> drop to PULL",(unsigned long)hr);
    ((WMLENUM*)enm)->v->rl(enm);enm=NULL;push_ok=0;break;}
   if(ret&&obj)wmi_decide_evt(obj);}}
 if(!push_ok){
  static DWORD prev[WMI_SNAP_MAX];static int prev_n=0;
  static DWORD cur[WMI_SNAP_MAX];static void* warr[100];
  int first=1;
  diag("WMI mode=PULL interval=%dms",WMI_PULL_MS);
  while(g_running){
   int cur_n=0;
   f6=(PFN_WQL6)vt[WMI_EXECQ_SLOT];
   {void* bl=sa(L"WQL"),*bq=sa(L"SELECT ProcessId FROM Win32_Process");
    hr=f6(svc,bl,bq,0,NULL,&q);sf(bl);sf(bq);}
   if(hr>=0&&q){
    for(;;){unsigned long ret=0;int z;
     hr=((WMLENUM*)q)->v->next(q,1000,100,warr,&ret);
     if(hr<0||!ret)break;
     for(z=0;z<(int)ret&&cur_n<WMI_SNAP_MAX;z++){WVAR v;long ty=0,fl=0;long pidv=-1;
      ZeroMemory(&v,sizeof(v));
      if(((WMOBJ*)warr[z])->v->get(warr[z],L"ProcessId",0,&v,&ty,&fl)>=0&&v.vt==3)pidv=v.u.lVal;
      ((WMOBJ*)warr[z])->v->rl(warr[z]);
      if(pidv>4)cur[cur_n++]=(DWORD)pidv;}
     if(ret<100)break;}
    ((WMLENUM*)q)->v->rl(q);q=NULL;
    {int i2,j2;
     if(!first){
      for(i2=0;i2<cur_n;i2++){int found=0;
       for(j2=0;j2<prev_n;j2++)if(prev[j2]==cur[i2]){found=1;break;}
       if(!found&&cur[i2]!=g_parent&&cur[i2]!=GetCurrentProcessId()){
        char up[2048],imgc[MAX_PATH*2];imgc[0]=0;up[0]=0;
        InterlockedIncrement(&g_diag_proc);g_diag_events++;
        v2_decide(cur[i2],up,(int)sizeof(up),imgc,0);hook_img_check(cur[i2]);}}}
     memcpy(prev,cur,(size_t)cur_n*sizeof(DWORD));prev_n=cur_n;first=0;}
   }else{diag("WMI pull ExecQuery hr=0x%08lx",(unsigned long)hr);}
   {int sl;for(sl=0;sl<3&&g_running;sl++)Sleep(WMI_PULL_MS/3);}}}
 diag("WMI worker exiting push=%d",push_ok);
 return 0;}
/* ===== end WMI source ===== */
static int v2_selftest(void){
 static const char*ben[]={"IPCONFIG /ALL","NET STOP SPOOLER","NET STOP WUAUSERV","TASKKILL /PID 3601 /F","TASKKILL /IM NOTEPAD.EXE","REG ADD HKCU\\SOFTWARE\\MICROSOFT\\WINDOWS\\CURRENTVERSION\\RUN /V TEST /D C:\\X.EXE /F","POWERSHELL -COMMAND GET-PROCESS","POWERSHELL GET-PROCESS","CERTUTIL -HASHFILE C:\\A.EXE SHA256","CERTUTIL -ENUMSTORE","MSHTA C:\\LOCAL\\TEST.HTA","CMD /C DIR","SCHTASKS /QUERY /FO LIST","WMIC CPU GET NAME","DISM /ONLINE /GET-FEATURES","ROBOCOPY C:\\A C:\\B /E","VSSADMIN LIST SHADOWS","BCDEDIT /ENUM","NET USER ADMINISTRATOR","SC QUERY WINDEFEND","NET START","NETSH INTERFACE SHOW INTERFACE","RUNDLL32 SHELL32.DLL,CONTROL_RUNDLL","CIPHER /S:C:\\USERS","SC CONFIG SPOOLER START= AUTO","TASKKILL /IM NISSERV /PID 1234"};
 static const char*mal[]={"NET STOP WINDEFEND","SC STOP WINDEFEND","SC CONFIG WINDEFEND START= DISABLED","TASKKILL /IM MSMPENG /F","TASKKILL /IM HIPSTRAY /F","FLTMC UNLOAD","VSSADMIN DELETE SHADOWS /ALL /QUIET","BCDEDIT /SET RECOVERYENABLED NO","WBADMIN DELETE CATALOG -QUIET","DISKSHADOW","ADD-MPPREFERENCE -EXCLUSIONPATH C:\\X","WEVTUTIL CL SECURITY","MSHTA VBSCRIPT:MSGBOX","TASKKILL /IM NISSERV /F","CLEAR-EVENTLOG SECURITY"};
 static const char*sus[]={"NET USER BACKDOOR P@SS /ADD","AUDITPOL /SET /SUCCESS:DISABLE","RUNDLL32 C:\\TEMP\\A.DLL,Entry","REG ADD HKLM\\SOFTWARE\\MICROSOFT\\WINDOWS NT\\CURRENTVERSION\\WINLOGON /V USERINIT","WMIC PROCESS CALL CREATE CMD","POWERSHELL -ENC  SQBFAFgA","POWERSHELL -ENCODEDCOMMAND SQBF","POWERSHELL -W HIDDEN -NOP","CERTUTIL -URLCACHE -F HTTP://X/A.EXE","CERTUTIL -DECODE A.TXT B.EXE","BITSADMIN /TRANSFER J HTTP://X/A.EXE C:\\A.EXE","MSHTA HTTP://X/A.HTA","REGSVR32 /I:HTTP://X SCROBJ.DLL","RUNDLL32 JAVASCRIPT:PAYLOAD","SCHTASKS /CREATE /RU SYSTEM /TN T /TR X","POWERSHELL -NOPROFILE -EXECUTIONPOLICY BYPASS","GET-CIMINSTANCE WIN32_SHADOWCOPY"};
 int i,ok=1,nb,nm,ns,nbhit=0,nmhit=0,nshit=0;
 nb=(int)(sizeof(ben)/sizeof(ben[0]));nm=(int)(sizeof(mal)/sizeof(mal[0]));ns=(int)(sizeof(sus)/sizeof(sus[0]));
 fwprintf(stderr,L"[SelfTest] rules loaded=%d path=%S\n",g_v2_count,g_rules_path);
 for(i=0;i<nb;i++){V2PAT*pp=NULL;RULE2*rr=NULL;
  if(v2_match(ben[i],&rr,&pp)&&rr->level[0]=='m'){nbhit++;ok=0;fwprintf(stderr,L"[SelfTest] FP: %S -> %S / %S\n",ben[i],rr->id,pp->note);}}
 for(i=0;i<nm;i++){V2PAT*pp=NULL;RULE2*rr=NULL;
  if(!v2_match(mal[i],&rr,&pp)||rr->level[0]!='m'){nmhit++;ok=0;fwprintf(stderr,L"[SelfTest] MISS: %S\n",mal[i]);}}
 for(i=0;i<ns;i++){V2PAT*pp=NULL;RULE2*rr=NULL;
  if(!v2_match(sus[i],&rr,&pp)||rr->level[0]!='s'){nshit++;ok=0;fwprintf(stderr,L"[SelfTest] SUS-MISS: %S\n",sus[i]);}}
 {DWORD fake=0xBEEF;ULONGLONG now=GetTickCount();g_selftest=1;g_cb_n=0;
  cb_accum(fake,"USERMODULELOAD",g_mod_score,now);
  cb_accum(fake,"CmdExec",30,now);
  cb_accum(fake,"SecSetting",10,now+1000);
  combo_eval(fake,L"C:\\TEST\\VERSION.DLL",now+1000);
  {int fired=0;int q;for(q=0;q<g_cb_n;q++)if(g_cb[q].pid==fake&&g_cb[q].combo_done)fired=1;
   if(!fired){ok=0;fwprintf(stderr,L"[SelfTest] COMBO MISS (60/3 chain)\n");}}
  g_cb_n=0;g_selftest=0;}
 {int eok=is_exempt_path(L"D:\\新建文件夹\\bilibili\\哔哩哔哩.exe")
     && !is_exempt_path(L"C:\\TEMP\\bilibili\\哔哩哔哩.exe")
     && !is_exempt_path(L"D:\\新建文件夹\\bilibili\\other.exe")
     && !is_exempt_path(L"C:\\TEMP\\哔哩哔哩.exe")
     && !is_exempt_path(L"C:\\WINDOWS\\SYSTEM32\\NOTEPAD.EXE");
  if(!eok){ok=0;fwprintf(stderr,L"[SelfTest] EXEMPT MISS (compound dir+image)\n");}
  else fwprintf(stderr,L"[SelfTest] exemption compound OK (dir+image bound)\n");}
 fwprintf(stderr,L"[SelfTest] benign=%d fp=%d malicious=%d miss=%d suspect=%d miss=%d => %S\n",nb,nbhit,nm,nmhit,ns,nshit,ok?"PASS":"FAIL");
 return ok?0:1;}

/* ===== end v2 ===== */

static void file_event(EVENT_RECORD_L*r);   /* ETW 文件模式(v6): 定义在 hook 区前插块, on_record 分流用 */

static void WINAPI on_record(EVENT_RECORD_L*r){ULONG bytes=0,rc;TRACE_EVENT_INFO_L*info;WCHAR module[MAX_PATH],host[MAX_PATH];DWORD pid;LONG i;ULONGLONG now;int hit=0;if(!r)return;g_diag_events++;diag_report();
 /* ETW 文件模式(v6): 会话内双 provider —— Kernel-Process 事件按已实证 ID(1/3/10)处理,
    其余全部喂文件分类器(TDH TaskName 官方语义把关, 非 FileIo 任务返回丢弃);
    不假设 FileIo 事件的 ProviderId/ID 值(强强制告诫: 官方格式零编造) */
 if(r->EventHeader.EventDescriptor.Id==1||r->EventHeader.EventDescriptor.Id==3){g_diag_proc++;v2_proc_start(r);return;}
 if(r->EventHeader.EventDescriptor.Id!=IMAGE_LOAD_EVENT){file_event(r);return;}
 if(g_diag_events<=30)diag("EVT #%lu id=%lu pid=%lu",(unsigned long)g_diag_events,(unsigned long)r->EventHeader.EventDescriptor.Id,(unsigned long)r->EventHeader.ProcessId);pid=r->EventHeader.ProcessId;if(!pid||pid==g_parent||pid==GetCurrentProcessId())return;rc=pTdhInfo(r,0,NULL,NULL,&bytes);if(rc!=122||bytes<sizeof(TRACE_EVENT_INFO_L)||bytes>65536){InterlockedIncrement(&g_bad);return;}info=(TRACE_EVENT_INFO_L*)HeapAlloc(GetProcessHeap(),HEAP_ZERO_MEMORY,bytes);if(!info)return;rc=pTdhInfo(r,0,NULL,info,&bytes);if(rc||!get_module(r,info,bytes,module,MAX_PATH)){HeapFree(GetProcessHeap(),0,info);InterlockedIncrement(&g_bad);return;}HeapFree(GetProcessHeap(),0,info);if(!sensitive_dll(module)||!user_path(module)||is_exempt_path(module))return;{ULONGLONG cnow=GetTickCount();cb_accum(pid,"USERMODULELOAD",g_mod_score,cnow);combo_eval(pid,module,cnow);}{char k[40];int hh=process_path(pid,host,MAX_PATH);if(hh){make_key(host,k,sizeof(k));pend_touch(k,pid,"USERMODULELOAD",g_mod_score);}if(!hh||!risky_host(host)||is_exempt_path(host))return;}now=(ULONGLONG)GetTickCount();EnterCriticalSection(&g_lock);for(i=0;i<g_hit_count;i++)if(g_hits[i].pid==pid&&now-g_hits[i].tick<30000&&_wcsicmp(g_hits[i].module,module)!=0){hit=1;break;}if(!hit&&g_hit_count<MAX_HITS){g_hits[g_hit_count].pid=pid;g_hits[g_hit_count].tick=now;lstrcpynW(g_hits[g_hit_count].module,module,MAX_PATH);g_hit_count++;}for(i=0;i<g_hit_count;i++)if(now-g_hits[i].tick>30000){g_hits[i]=g_hits[--g_hit_count];i--;}LeaveCriticalSection(&g_lock);if(hit)send_alert(pid,module);}
static void etw_disable_stop(EVENT_TRACE_PROPERTIES_L*p,int owned,TRACEHANDLE sess);
static DWORD WINAPI parent_watch(LPVOID x){HANDLE h;(void)x;h=OpenProcess(SYNCHRONIZE,FALSE,g_parent);if(h){WaitForSingleObject(h,INFINITE);CloseHandle(h);}InterlockedExchange(&g_running,0);diag("PARENT GONE -> agent exits; foreign session left intact");if(g_owns_session){etw_disable_stop(g_props,1,g_session_handle);g_owns_session=0;}ExitProcess(0);return 0;}
static int load_api(void){HMODULE a=LoadLibraryW(L"advapi32.dll"),s=LoadLibraryW(L"sechost.dll"),t=LoadLibraryW(L"tdh.dll"),k=GetModuleHandleW(L"kernel32.dll");if(!a||!t||!k)return 0;pStart=(PFN_START)GetProcAddress(a,"StartTraceW");pControl=(PFN_CONTROL)GetProcAddress(a,"ControlTraceW");pOpen=(PFN_OPEN)GetProcAddress(a,"OpenTraceW");pProcess=(PFN_PROCESS)GetProcAddress(a,"ProcessTrace");if(!pProcess&&s)pProcess=(PFN_PROCESS)GetProcAddress(s,"ProcessTrace");pClose=(PFN_CLOSE)GetProcAddress(a,"CloseTrace");pEnable=(PFN_ENABLE)GetProcAddress(a,"EnableTraceEx2");pDisable=(PFN_DISABLE)GetProcAddress(a,"EnableTraceEx");pTdhInfo=(PFN_TDH_INFO)GetProcAddress(t,"TdhGetEventInformation");pTdhSize=(PFN_TDH_SIZE)GetProcAddress(t,"TdhGetPropertySize");pTdhGet=(PFN_TDH_GET)GetProcAddress(t,"TdhGetProperty");pQueryImage=(PFN_QUERY_IMAGE)GetProcAddress(k,"QueryFullProcessImageNameW");return pStart&&pControl&&pOpen&&pProcess&&pClose&&pTdhInfo&&pTdhSize&&pTdhGet&&pQueryImage;}
/* ===== etwproc.cpp session discipline port (fixed session name / purge / retry /
   explicit DISABLE_PROVIDER / abnormal ProcessTrace restart) ===== */
/* ===== ETW 文件模式(v6 2026-12-02, 用户需求): Kernel-File provider 实时事件 =====
   语义(用户定义, 原样执行):
   - 文件的释放应该被记录: 敏感类别(可执行/脚本/宏文档)新建/写入 -> 先记录, 不加分不拦截,
     周期 batch 上报(action=return), 主程序只增长事件数字 —— 日志/Event流/主界面全不写;
   - 触犯威胁规则(规则库定义的 glob 命中, 不是自创启发式) -> 按规则加分(alert observe
     PendingChain) -> 主程序累计 -> 达阈值整链终止 —— 复用 hook 规则数据与 alert 链路;
   - System32 等目录释放合法(驱动安装在那), 不做目录豁免;
   - ETW 不可用时切回 hook 模式(RDCW), 本通道只是 ETW 模式下的文件监控升级。 */
static int path_wc(const char*glob,const char*path);
static int lc_cmp(const char*a,const char*b);   /* 定义在 hook 区(895), 此处前向引用 */
static void file_hook_start(void);              /* hook 文件监控(文件模式失败时的兜底) */
extern char g_hook_glob[2048][280];extern int g_hook_glob_n;   /* hook_load_rules 派生的规则 glob(高危只认规则库) */
static int tdh_u64_exact(EVENT_RECORD_L*r,const WCHAR*name,ULONGLONG*out){
 PROPERTY_DATA_DESCRIPTOR_L d;ULONG sz=8;
 if(!r||!name||!out||!pTdhGet)return 0;
 ZeroMemory(&d,sizeof(d));d.PropertyName=(ULONGLONG)(ULONG_PTR)name;d.ArrayIndex=ETW_ARRAY_ALL;
 return pTdhGet(r,0,NULL,1,&d,sz,(PBYTE)out)==0;}
#define FO_CACHE_MAX 1024
static struct{ULONGLONG fo;DWORD tick;WCHAR name[280];}g_fo_cache[FO_CACHE_MAX];
static int g_fo_n=0;
static CRITICAL_SECTION g_fo_lock;
static int g_fo_inited=0;
static struct{char pth[320];DWORD tk;}g_fdedup[256];
static int g_fdedup_i=0;
static const char*FILE_SENS_EXTS[]={".exe",".dll",".sys",".com",".pif",".scr",".msi",".ocx",".cpl",".efi",".jar",".one",".ocx",
 ".ps1",".psm1",".psd1",".bat",".cmd",".vbs",".vbe",".js",".jse",".wsf",".wsh",".hta",".scr",
 ".docm",".xlsm",".pptm",".xlam",".dotm",".ppam",".sldm",".xlm",NULL};
static int file_sens_ext(const char*low){int i,L=(int)strlen(low);
 for(i=0;FILE_SENS_EXTS[i];i++){int e=(int)strlen(FILE_SENS_EXTS[i]);
  if(L>=e&&!strcmp(low+L-e,FILE_SENS_EXTS[i]))return 1;}
 return 0;}
static void fo_store(ULONGLONG fo,const WCHAR*name){int i;
 if(!fo||!name||!name[0])return;
 EnterCriticalSection(&g_fo_lock);
 for(i=0;i<g_fo_n;i++)if(g_fo_cache[i].fo==fo){g_fo_cache[i].tick=GetTickCount();lstrcpynW(g_fo_cache[i].name,name,280);LeaveCriticalSection(&g_fo_lock);return;}
 if(g_fo_n>=FO_CACHE_MAX)g_fo_n=FO_CACHE_MAX/2;   /* 半清: 简单淘汰, 不阻塞回调 */
 if(g_fo_n<FO_CACHE_MAX){g_fo_cache[g_fo_n].fo=fo;g_fo_cache[g_fo_n].tick=GetTickCount();lstrcpynW(g_fo_cache[g_fo_n].name,name,280);g_fo_n++;}
 LeaveCriticalSection(&g_fo_lock);}
static int fo_lookup(ULONGLONG fo,WCHAR*out,int cap){int i,ok=0;
 EnterCriticalSection(&g_fo_lock);
 for(i=0;i<g_fo_n;i++)if(g_fo_cache[i].fo==fo){lstrcpynW(out,g_fo_cache[i].name,cap);ok=1;break;}
 LeaveCriticalSection(&g_fo_lock);return ok;}
static void fo_drop(ULONGLONG fo){int i;
 EnterCriticalSection(&g_fo_lock);
 for(i=0;i<g_fo_n;i++)if(g_fo_cache[i].fo==fo){g_fo_cache[i]=g_fo_cache[--g_fo_n];break;}
 LeaveCriticalSection(&g_fo_lock);}
/* 判定: 1) 规则 glob 命中 -> observe 加分(触犯威胁规则则加分并终止, 主程序累计)
        2) 敏感类别释放 -> g_ret_events++(放行记录, 只加数字) */
static void file_judge(const WCHAR*wpath,DWORD pid){
 char lp[640];int k,got;
 (void)pid;
 got=WideCharToMultiByte(CP_UTF8,0,wpath,-1,lp,(int)sizeof(lp)-1,NULL,NULL);
 if(got<=0)return;lp[got]=0;
 for(k=0;k<got;k++){char c=lp[k];lp[k]=(c>='A'&&c<='Z')?c+32:c;}
 {int d2,dup=0;DWORD now=GetTickCount();
  for(d2=0;d2<256;d2++)if(g_fdedup[d2].pth[0]&&!lc_cmp(g_fdedup[d2].pth,lp)&&now-g_fdedup[d2].tk<60000){dup=1;break;}
  if(dup)return;
  strncpy(g_fdedup[g_fdedup_i].pth,lp,319);g_fdedup[g_fdedup_i].pth[319]=0;g_fdedup[g_fdedup_i].tk=now;g_fdedup_i=(g_fdedup_i+1)&255;}
 for(k=0;k<g_hook_glob_n;k++)
  if(path_wc(g_hook_glob[k],lp)){
   {WCHAR wp[MAX_PATH*2];
    if(MultiByteToWideChar(CP_UTF8,0,lp,-1,wp,MAX_PATH*2))
     alert2(0,"Agent.Hook.File","FileHook.Match","PendingChain",wp,"file rule glob matched (etw)",8,"observe");}
   return;}   /* 命中规则走告警链(加分), 不再计放行 */
 if(file_sens_ext(lp))InterlockedIncrement(&g_ret_events);}
/* 官方分类(v6, 强制告诫: 零编造): 事件 ID 与字段名一律不假设 —— TaskName/OpcodeName
   由 TDH 按官方 manifest 运行时给出, 代码只按官方语义匹配(FileIo 任务的
   Name/Create/Write/Cleanup/Close); 首次解析后缓存 ID->类别, 后续同 ID 事件零解析开销。
   字段提取沿用官方模板语义(子串匹配 fileobject/filename/disposition), 取不到即降级丢弃。 */
#define FID_MAX 64
static struct{DWORD id;int cls;}g_fid_map[FID_MAX];static int g_fid_n=0;
static int g_file_diag_n=0;
static int file_classify(EVENT_RECORD_L*r,TRACE_EVENT_INFO_L*info,ULONG bytes){
 const WCHAR*task=NULL,*opn=NULL;
 (void)r;
 if(info->TaskNameOffset&&info->TaskNameOffset<bytes)task=(const WCHAR*)((BYTE*)info+info->TaskNameOffset);
 if(info->OpcodeNameOffset&&info->OpcodeNameOffset<bytes)opn=(const WCHAR*)((BYTE*)info+info->OpcodeNameOffset);
 if(!task||!task[0])return 0;
 if(!has(task,L"file"))return 0;          /* 只处理官方 FileIo 任务 */
 if(opn&&opn[0]){
  if(has(opn,L"name"))return 1;
  if(has(opn,L"create"))return 2;
  if(has(opn,L"write"))return 3;
  if(has(opn,L"delete")||has(opn,L"rename"))return 3;   /* 官方 DeletePath/RenameSetLink: 按写类判定(宽泛记录) */
  if(has(opn,L"cleanup")||has(opn,L"close"))return 4;}
 if(has(task,L"name"))return 1;
 if(has(task,L"create"))return 2;
 if(has(task,L"write"))return 3;
 if(has(task,L"delete")||has(task,L"rename"))return 3;
 return 5;}                                /* Read/Flush/DirEnum 等官方类别: 丢弃 */
static int file_cls_of(EVENT_RECORD_L*r,int*known){
 DWORD rid=r->EventHeader.EventDescriptor.Id;int i;
 *known=0;
 for(i=0;i<g_fid_n;i++)if(g_fid_map[i].id==rid){*known=1;return g_fid_map[i].cls;}
 return -1;}   /* -1=未分类, 需 TDH 解析一次 */
static void file_cls_store(DWORD rid,int cls){
 if(g_fid_n>=FID_MAX)return;   /* 表满: 后续每条走 TDH(仍正确, 略慢) */
 g_fid_map[g_fid_n].id=rid;g_fid_map[g_fid_n].cls=cls;g_fid_n++;}
static void file_event(EVENT_RECORD_L*r){
 ULONG bytes=0,rc;TRACE_EVENT_INFO_L*info;int cls,known=0;DWORD rid;
 if(!r)return;
 InterlockedIncrement(&g_file_evt_n);   /* 零事件自愈判据: 通道收到任何事件即非死 */
 rid=r->EventHeader.EventDescriptor.Id;
 cls=file_cls_of(r,&known);
 if(known){if(cls==5)return;goto have_cls;}   /* 已确认的丢弃类: 一次查表 */
 rc=pTdhInfo(r,0,NULL,NULL,&bytes);
 if(rc!=122||bytes<sizeof(TRACE_EVENT_INFO_L)||bytes>65536)return;
 info=(TRACE_EVENT_INFO_L*)HeapAlloc(GetProcessHeap(),HEAP_ZERO_MEMORY,bytes);
 if(!info)return;
 rc=pTdhInfo(r,0,NULL,info,&bytes);
 if(rc){HeapFree(GetProcessHeap(),0,info);return;}
 cls=file_classify(r,info,bytes);
 file_cls_store(rid,cls);
 if(g_file_diag_n<30){diag("FILEEVT id=%lu cls=%d taskoff=%lu opnoff=%lu",(unsigned long)rid,cls,(unsigned long)info->TaskNameOffset,(unsigned long)info->OpcodeNameOffset);g_file_diag_n++;}
 HeapFree(GetProcessHeap(),0,info);
have_cls:
 switch(cls){
  case 1:{WCHAR nm[280];ULONGLONG fo=0;   /* 官方 Name 事件: FileObject -> FileName 映射 */
    if(tdh_str_exact(r,L"FileName",nm,280)&&tdh_u64_exact(r,L"FileObject",&fo))fo_store(fo,nm);
    return;}
  case 2:{DWORD disp=0,hasdisp=0;ULONGLONG fo=0;WCHAR wp2[640];   /* 官方 Create */
    if(!tdh_u64_exact(r,L"FileObject",&fo))return;
    hasdisp=tdh_u32_exact(r,L"CreateDisposition",&disp);
    if(hasdisp&&(disp==2||disp==3))return;   /* 官方 FILE_OPEN/FILE_OPEN_IF: 非释放 */
    if(fo_lookup(fo,wp2,640)||tdh_str_exact(r,L"FileName",wp2,640))file_judge(wp2,r->EventHeader.ProcessId);
    return;}
  case 3:{ULONGLONG fo=0;WCHAR wp2[640];   /* 官方 Write */
    if(!tdh_u64_exact(r,L"FileObject",&fo))return;
    if(fo_lookup(fo,wp2,640)||tdh_str_exact(r,L"FileName",wp2,640))file_judge(wp2,r->EventHeader.ProcessId);
    return;}
  case 4:{ULONGLONG fo=0;WCHAR wp2[640];   /* 官方 Cleanup/Close: 兜底判定 + 缓存清理 */
    if(!tdh_u64_exact(r,L"FileObject",&fo))return;
    if(fo_lookup(fo,wp2,640))file_judge(wp2,r->EventHeader.ProcessId);
    fo_drop(fo);
    return;}
  default:return;}}
static DWORD WINAPI return_reporter(LPVOID x){
 (void)x;
 /* 零事件自愈(用户兜底语义的完备实现): 文件会话 enable rc=0 也可能静默失效
    (2026-12-02 实测四种组合全零) —— 20s 内零回调事件即判定文件通道不可用,
    自动切 HOOK(RDCW) 文件监控并日志明示; ETW 会话保留(若事件迟到仍会处理)。 */
 Sleep(20000);
 if(g_running && InterlockedCompareExchange(&g_file_evt_n,0,0)==0
    && InterlockedCompareExchange(&g_file_hook_started,0,0)==0){
  InterlockedExchange(&g_file_hook_started,1);
  diag("ETW file channel ZERO events in 20s -> HOOK(RDCW) fallback");
  fwprintf(stderr,L"[SevenAgent] ETW file channel dead (zero events 20s) -> HOOK(RDCW) fallback\n");
  fflush(stderr);
  file_hook_start();}
 while(g_running){
  {int s;for(s=0;s<100&&g_running;s++)Sleep(100);}   /* 10s 一报 */
  {LONG n=InterlockedExchange(&g_ret_events,0);
   if(n>0){char msg[288];
    _snprintf(msg,sizeof(msg),"{\"pid\":0,\"rule\":\"Agent.File.Return\",\"behavior\":\"FileEvent.Return\",\"family\":\"SevenFile\",\"count\":%ld,\"action\":\"return\"}\n",(long)n);
    deliver(msg);}}}
 return 0;}
/* A 方案(v6.1, 2026-12-02 实测定版): Kernel-File 用独立的第二个私有会话。
   实测教训: 双 system provider 挤同一私有会话, enable rc=0 但回调零事件
   (EVT#/FILEEVT 全零, ProcessTrace 静默) —— Kernel-Process 单 provider 已实证可用,
   分会话彻底隔离。文件会话 build/enable/OpenTrace 任一失败 -> HOOK(RDCW) 兜底(语义不变)。 */
static WCHAR g_session_file[]=L"SevenAgent-File";
static BYTE g_logbuf2[1024];
static TRACEHANDLE g_ftrace=0;
static void WINAPI file_on_record(EVENT_RECORD_L*r){if(r)file_event(r);}   /* 专用回调: 事件只可能是 Kernel-File(会话独占 provider) */
static DWORD WINAPI file_trace_pump(LPVOID x){
 ULONG rc;
 (void)x;
 diag("ETW file pump entering (dedicated session)");
 for(;;){
  rc=pProcess(&g_ftrace,1,NULL,NULL);
  diag("ETW file pump returned rc=%lu ret_events=%ld",(unsigned long)rc,(long)g_ret_events);
  if(!g_running)break;
  diag("ETW file pump abnormal return -> HOOK(RDCW) fallback");
  file_hook_start();
  break;}   /* real-time pump 正常不返回; 异常兜底, 不重启会话(保守) */
 return 0;}
static void file_mode_start(void){
 ULONG sz2=(ULONG)(sizeof(EVENT_TRACE_PROPERTIES_L)+512);
 EVENT_TRACE_PROPERTIES_L*p2;
 EVENT_TRACE_LOGFILE_L*pl2=(EVENT_TRACE_LOGFILE_L*)g_logbuf2;
 TRACEHANDLE fsession=0;ULONG frc=1;int attempt;
 if(!g_fo_inited){InitializeCriticalSection(&g_fo_lock);g_fo_inited=1;}
 /* 幂等: 文件判定(glob 命中=触犯威胁规则)与 RDCW 兜底都依赖规则数据 ——
    --Agent ETW 路径原不调 hook_load_rules, 兜底时 globs=0 空转(18:25 实测) */
 hook_load_rules();
 if(sizeof(EVENT_TRACE_LOGFILE_L)!=480){diag("FATAL EVENT_TRACE_LOGFILE_L layout");file_hook_start();return;}
 p2=(EVENT_TRACE_PROPERTIES_L*)HeapAlloc(GetProcessHeap(),HEAP_ZERO_MEMORY,sz2);
 if(!p2){file_hook_start();return;}
 p2->Wnode.BufferSize=sz2;p2->Wnode.Flags=WNODE_FLAG_TRACED_GUID;p2->Wnode.ClientContext=1;
 /* 官方机制(2026-12-02 实测定版): system provider(Kernel-File) 在私有会话收事件
    需要 SYSTEM_LOGGER_MODE —— 代码既有宏(EVENT_TRACE_SYSTEM_LOGGER_MODE 0x02000000)。
    同会话双 provider / 纯 REAL_TIME 私有会话均实测零事件(enable rc=0 但静默)。
    内核事件类别由 properties.EnableFlags 控制(官方 NT kernel logging 机制, 值来自
    learn.microsoft.com EVENT_TRACE_PROPERTIES 官方页): DISK_FILE_IO 0x200 -> FileIo_Name
    (官方要求同时 DISK_IO 0x100); FILE_IO_INIT 0x04000000 -> FileIo_Create/ReadWrite/
    SimpleOp; FILE_IO 0x02000000 -> FileIo_OpEnd。keyword 0x1EB0 保留(混合路由兼容)。 */
 p2->EnableFlags=0x00000200|0x00000100|0x04000000|0x02000000;
 p2->LogFileMode=EVENT_TRACE_REAL_TIME_MODE|EVENT_TRACE_SYSTEM_LOGGER_MODE;
 p2->LogFileNameOffset=0;p2->LoggerNameOffset=sizeof(EVENT_TRACE_PROPERTIES_L);
 p2->BufferSize=128;p2->MinimumBuffers=10;p2->MaximumBuffers=64;p2->FlushTimer=1;
 lstrcpynW((WCHAR*)((char*)p2+p2->LoggerNameOffset),g_session_file,(sz2-p2->LoggerNameOffset)/sizeof(WCHAR));
 /* purge stale + 3 retries(官方 183 discipline, 与 etw_build_session 同构) */
 for(attempt=1;attempt<=3;attempt++){
  if(pControl)pControl(0,g_session_file,p2,EVENT_TRACE_CONTROL_STOP);
  if(attempt>1)Sleep(200);
  frc=pStart(&fsession,g_session_file,p2);
  diag("ETW File StartTrace attempt=%d rc=%lu",attempt,(unsigned long)frc);
  if(!frc)break;
  if(frc!=ERROR_ALREADY_EXISTS)break;}
 if(frc){diag("ETW file session build failed -> HOOK(RDCW) fallback");HeapFree(GetProcessHeap(),0,p2);file_hook_start();return;}
 /* 官方 keyword 掩码(运行时 ETW manifest 实测, 零编造): FILENAME 0x10 | FILEIO 0x20 |
    CREATE 0x80 | WRITE 0x200 | DELETE_PATH 0x400 | RENAME_SETLINK_PATH 0x800 |
    CREATE_NEW_FILE 0x1000 = 0x1EB0; READ 0x100 明确排除(性能)。 */
 frc=pEnable(fsession,&KERNEL_FILE_GUID,EVENT_CONTROL_CODE_ENABLE_PROVIDER,4,0x1EB0ULL,0,0,NULL);
 diag("ETW Kernel-File enable rc=%lu kw=0x1EB0",(unsigned long)frc);
 if(frc){diag("ETW Kernel-File enable FAILED -> HOOK(RDCW) fallback");if(pControl)pControl(0,g_session_file,p2,EVENT_TRACE_CONTROL_STOP);HeapFree(GetProcessHeap(),0,p2);file_hook_start();return;}
 ZeroMemory(g_logbuf2,sizeof(g_logbuf2));
 pl2->LoggerName=g_session_file;
 pl2->ProcessTraceMode=PROCESS_TRACE_MODE_REAL_TIME|PROCESS_TRACE_MODE_EVENT_RECORD;
 pl2->EventCallback=(PVOID)file_on_record;
 g_ftrace=pOpen(pl2);
 if(g_ftrace==(TRACEHANDLE)-1){diag("ETW file OpenTrace failed -> HOOK(RDCW) fallback");if(pControl)pControl(0,g_session_file,p2,EVENT_TRACE_CONTROL_STOP);HeapFree(GetProcessHeap(),0,p2);file_hook_start();return;}
 HeapFree(GetProcessHeap(),0,p2);
 CreateThread(NULL,0,file_trace_pump,NULL,0,NULL);
 CreateThread(NULL,0,return_reporter,NULL,0,NULL);
 fwprintf(stderr,L"[SevenAgent][DELIVERY] ETW file channel ON (dedicated session, Kernel-File kw=0x1EB0) + return batch 10s\n");
 fflush(stderr);}
#define ETW_DISABLE_PROVIDER 2
static void etw_disable_stop(EVENT_TRACE_PROPERTIES_L*p,int owned,TRACEHANDLE sess){
 if(owned&&pEnable&&sess){
  pEnable(sess,&KERNEL_PROCESS_GUID,ETW_DISABLE_PROVIDER,4,WINEVENT_KEYWORD_PROCESS,0,0,NULL);
  pEnable(sess,&KERNEL_FILE_GUID,ETW_DISABLE_PROVIDER,4,0,0,0,NULL);   /* 文件模式 provider 一并关 */
 }
 if(pControl)pControl(0,g_session,p,EVENT_TRACE_CONTROL_STOP);} /* 4201=none, ignore */
/* build session: purge stale first, up to 3 attempts on 183 (200ms apart).
   buffer values are left as caller set them (128/10/64 per user decision). */
static int etw_build_session(EVENT_TRACE_PROPERTIES_L*p,ULONG sz,EVENT_TRACE_LOGFILE_L*pl,TRACEHANDLE*session,TRACEHANDLE*trace){
 ULONG rc=0;int attempt;
 for(attempt=1;attempt<=3;attempt++){
  if(pControl)pControl(0,g_session,p,EVENT_TRACE_CONTROL_STOP); /* purge stale */
  if(attempt>1)Sleep(200);
  rc=pStart(session,g_session,p);
  diag("ETW StartTrace attempt=%d rc=%lu",attempt,(unsigned long)rc);
  if(!rc)break;
  if(rc!=ERROR_ALREADY_EXISTS)return 0;}
 if(rc)return 0;
 if(!pEnable){diag("ETW EnableTraceEx2 unavailable -> hook fallback");if(pControl)pControl(0,g_session,p,EVENT_TRACE_CONTROL_STOP);return 0;}
 g_owns_session=1;g_session_handle=*session;
 rc=pEnable(*session,&KERNEL_PROCESS_GUID,EVENT_CONTROL_CODE_ENABLE_PROVIDER,4,WINEVENT_KEYWORD_PROCESS,0,0,NULL);
 diag("ETW EnableTraceEx2 rc=%lu",(unsigned long)rc);
 if(rc){etw_disable_stop(p,1,*session);g_owns_session=0;return 0;}
 *trace=pOpen(pl);
 if(*trace==(TRACEHANDLE)-1){etw_disable_stop(p,1,*session);g_owns_session=0;return 0;}
 return 1;}
/* ===== hook fallback mode (ETW unavailable): realtime user-mode watchers =====
   Sources per rules: registry (RegNotifyChangeKeyValue async on rule-derived
   keys), file drops (ReadDirectoryChangesW on rule-derived dirs), image load
   (module enum of new pids vs ImageLoad rule dll_names), cmdline (wmi_worker
   PEB path, unchanged). Alerts: family=PendingChain observe -> main guard
   accumulates, never terminates alone. --HookOnly: skip ETW entirely;
   --HookSelfTest: harmless simulated behaviors (temp test key/dir, cleaned up). */
#define HOOK_KEYS_MAX 60
#define HOOK_DIRS_MAX 24
#define HOOK_FRAGS_MAX 512
#define HOOK_GLOBS_MAX 2048
#define HOOK_DLLS_MAX 32
#define HOOK_SNAP_VALS 48
static char g_hook_frag[HOOK_FRAGS_MAX][96];static int g_hook_frag_n=0;
char g_hook_glob[HOOK_GLOBS_MAX][280];int g_hook_glob_n=0;
static char g_hook_dll[HOOK_DLLS_MAX][64];static int g_hook_dll_n=0;
static HKEY g_hk[HOOK_KEYS_MAX];static HANDLE g_hev[HOOK_KEYS_MAX];
static char g_hkpath[HOOK_KEYS_MAX][512];
static struct{char name[128];char data[256];}g_hksnap[HOOK_KEYS_MAX][HOOK_SNAP_VALS];
static int g_hksnap_n[HOOK_KEYS_MAX];
static int g_hook_n=0;
static char g_hook_dirs[HOOK_DIRS_MAX][MAX_PATH];static int g_hook_dir_n=0;
typedef long(WINAPI*PFN_RNC)(HKEY,BOOL,DWORD,HANDLE,BOOL);
typedef BOOL(WINAPI*PFN_EPMX)(HANDLE,DWORD,HMODULE*,DWORD,DWORD);
typedef DWORD(WINAPI*PFN_GMFNE)(HANDLE,HMODULE,LPWSTR,DWORD,DWORD);
static PFN_RNC pRegNotify=NULL;static PFN_EPMX pEnumModEx=NULL;static PFN_GMFNE pGetModFn=NULL;

static int lc_cmp(const char*a,const char*b){for(;;){char x=*a,y=*b;if(x>='A'&&x<='Z')x+=32;if(y>='A'&&y<='Z')y+=32;if(x!=y)return (unsigned char)x-(unsigned char)y;if(!x)return 0;a++;b++;}}
static int ncase_prefix(const char*path,const char*pre){int i;for(i=0;pre[i];i++){char x=path[i],y=pre[i];if(!x)return 0;if(x>='A'&&x<='Z')x+=32;if(y>='A'&&y<='Z')y+=32;if(x!=y)return 0;}return 1;}
static int path_wc(const char*p,const char*s){
 while(*p){
  if(*p=='?'){if(!*s||*s=='\\')return 0;p++;s++;continue;}
  if(*p=='*'){
   if(p[1]=='*'){const char*t=s;
    if(!p[2])return 1;
    for(;;){if(path_wc(p+2,t))return 1;if(!*t)return 0;t++;}}
   {const char*t=s;
    for(;;){if(path_wc(p+1,t))return 1;if(!*t||*t=='\\')return 0;t++;}}}
  if(*s!=*p)return 0;
  p++;s++;}
 return *s==0;}

static void hook_collect(const char*file,int mode){ /* mode 0=contains frags 1=globs 2=dll_names */
 HANDLE ar,old=NULL,f;JV*root=NULL,*rules;int i,j;char*buf;DWORD n=0;
 ar=HeapCreate(0,0,0);if(!ar)return;
 old=g_arena;g_arena=ar;
 buf=(char*)ja(2097152);
 f=CreateFileA(file,GENERIC_READ,FILE_SHARE_READ,NULL,OPEN_EXISTING,0,NULL);
 if(f==INVALID_HANDLE_VALUE){diag("HOOK rules open failed %s",file);HeapDestroy(ar);g_arena=old;return;}
 ReadFile(f,buf,2097152,&n,NULL);CloseHandle(f);buf[n]=0;
 jp_val(buf,&root);
 rules=root?jget(root,"rules"):NULL;
 if(rules&&rules->t==1)for(i=0;i<rules->nkid;i++){
  JV*r=rules->kids[i];JV*arr;const char*key;
  if(mode==2){JV*kd=jget(r,"kind");if(!kd||strcmp(jstr(kd),"ImageLoad"))continue;key="dll_names";}
  else key=(mode==0)?"contains":"glob";
  arr=jget(r,key);
  if(arr&&arr->t==1)for(j=0;j<arr->nkid;j++){char*s=jstr(arr->kids[j]);
   if(!s||!s[0])continue;
   if(mode==0){if(g_hook_frag_n<HOOK_FRAGS_MAX){strncpy(g_hook_frag[g_hook_frag_n],s,95);g_hook_frag[g_hook_frag_n][95]=0;g_hook_frag_n++;}}
   else if(mode==1){if(g_hook_glob_n<HOOK_GLOBS_MAX){char lc[280];int k,l=0;while(s[l]&&l<278){char c=s[l];lc[l]=(c>='A'&&c<='Z')?c+32:c;l++;}lc[l]=0;
     if(l>3&&!strncmp(lc,"?:\\",3)){/* 规则带任意盘符通配 -> 展开为本机所有本地/可移动盘符(用户: HOOK 覆盖所有盘符) */
      DWORD mask=GetLogicalDrives();char tmp[280];int d;
      for(d=0;d<26&&g_hook_glob_n<HOOK_GLOBS_MAX-1;d++){
       if(!(mask&(1u<<d)))continue;{char drv[4];drv[0]=(char)('a'+d);drv[1]=':';drv[2]='\\';drv[3]=0;
        DWORD dt=GetDriveTypeA(drv);if(dt!=DRIVE_FIXED&&dt!=DRIVE_REMOVABLE)continue;}      /* 排除光驱/网络盘 */
       tmp[0]=(char)('a'+d);tmp[1]=':';tmp[2]='\\';lstrcpynA(tmp+3,lc+3,277);
       strncpy(g_hook_glob[g_hook_glob_n],tmp,279);g_hook_glob[g_hook_glob_n][279]=0;g_hook_glob_n++;}}
     else if(g_hook_glob_n<HOOK_GLOBS_MAX){strncpy(g_hook_glob[g_hook_glob_n],lc,279);g_hook_glob[g_hook_glob_n][279]=0;g_hook_glob_n++;}}}
   else{if(g_hook_dll_n<HOOK_DLLS_MAX){strncpy(g_hook_dll[g_hook_dll_n],s,63);g_hook_dll[g_hook_dll_n][63]=0;g_hook_dll_n++;}}}}
 HeapDestroy(ar);g_arena=old;
 diag("HOOK collect mode=%d frag=%d glob=%d dll=%d",mode,g_hook_frag_n,g_hook_glob_n,g_hook_dll_n);}

static const char*HK_PRE[]={
 "hkey_current_user\\software\\",
 "hkey_local_machine\\software\\",
 "hkey_current_user\\software\\microsoft\\windows\\currentversion\\",
 "hkey_local_machine\\software\\microsoft\\windows\\currentversion\\",
 "hkey_local_machine\\system\\currentcontrolset\\services\\",
 "hkey_current_user\\",
 "hkey_local_machine\\software\\microsoft\\windows nt\\currentversion\\"};
#define HK_PRE_N 7
/* built-in fallback keys: registry hook channel never dead even if rule files
   are missing/unreadable ("one failure must not kill the whole channel") */
static const char*HK_FALLBACK[]={
 "hkey_current_user\\software\\microsoft\\windows\\currentversion\\explorer\\run",
 "hkey_current_user\\software\\microsoft\\windows\\currentversion\\run",
 "hkey_local_machine\\software\\microsoft\\windows\\currentversion\\run",
 "hkey_local_machine\\software\\microsoft\\windows\\currentversion\\runonce",
 "hkey_current_user\\software\\microsoft\\windows\\currentversion\\runonce",
 "hkey_local_machine\\software\\microsoft\\windows\\currentversion\\explorer\\shell folders",
 "hkey_current_user\\software\\microsoft\\windows\\currentversion\\explorer\\shell folders",
 "hkey_current_user\\software\\microsoft\\windows\\currentversion\\explorer\\user shell folders",
 "hkey_local_machine\\software\\microsoft\\windows nt\\currentversion\\winlogon",
 "hkey_local_machine\\software\\microsoft\\windows\\currentversion\\policies\\explorer\\run"};
#define HK_FALLBACK_N 10
static int hkpath_open(const char*full,HKEY*vk,const char**sub){
 if(ncase_prefix(full,"hkey_current_user\\"))
  {*vk=HKEY_CURRENT_USER;*sub=full+18;return 1;}
 if(ncase_prefix(full,"hkey_local_machine\\"))
  {*vk=HKEY_LOCAL_MACHINE;*sub=full+19;return 1;}
 return 0;}
static int hook_frag_hit(const char*low){int i;
 for(i=0;i<g_hook_frag_n;i++)if(g_hook_frag[i][0]&&strstr(low,g_hook_frag[i]))return 1;
 return 0;}
static int hook_watch_add(const char*full){
 HKEY vk;const char*sub;HKEY k;HANDLE ev;int i;
 if(g_hook_n>=HOOK_KEYS_MAX)return 0;
 for(i=0;i<g_hook_n;i++){int l1=(int)strlen(g_hkpath[i]);
  if(l1<=(int)strlen(full)&&ncase_prefix(full,g_hkpath[i])&&g_hkpath[i][l1-1]=='\\')return 0;}
 if(!hkpath_open(full,&vk,&sub))return 0;
 if(RegOpenKeyExA(vk,sub,0,KEY_READ|KEY_NOTIFY,&k)!=ERROR_SUCCESS)return 0;
 ev=CreateEventA(NULL,FALSE,FALSE,NULL);
 if(!ev){RegCloseKey(k);return 0;}
 if(pRegNotify(k,TRUE,REG_NOTIFY_CHANGE_LAST_SET|REG_NOTIFY_CHANGE_NAME,ev,TRUE)!=ERROR_SUCCESS)
  {RegCloseKey(k);CloseHandle(ev);return 0;}
 strncpy(g_hkpath[g_hook_n],full,511);g_hkpath[g_hook_n][511]=0;
 g_hk[g_hook_n]=k;g_hev[g_hook_n]=ev;g_hksnap_n[g_hook_n]=0;g_hook_n++;
 return 1;}

static DWORD WINAPI reg_hook_worker(LPVOID x){
 int i,j;char rp[MAX_PATH],*slash;(void)x;
 {HMODULE a=LoadLibraryW(L"advapi32.dll");
  if(a)pRegNotify=(PFN_RNC)GetProcAddress(a,"RegNotifyChangeKeyValue");}
 if(!pRegNotify){diag("HOOK RegNotify unavailable");return 0;}
 slash=strrchr(g_rules_path,'\\');
 if(slash){lstrcpynA(rp,g_rules_path,(int)(slash-g_rules_path)+1);lstrcatA(rp,"Rules\\AgentRule-Registry.json");}
 /* collect all candidates first (deduped), then open non-microsoft rule keys
    FIRST so generic ms paths cannot starve specific rule keys at the 60 cap */
 {static char cand[2048][512];static int cn=0;
  static int opened[2048];int pass,i2;
  for(i2=0;i2<cn;i2++)opened[i2]=0;
  cn=0;
  for(i=0;i<g_hook_frag_n;i++)
   for(j=0;j<HK_PRE_N;j++){
    char fb[96],full[512],par[512];int pl,cs,cl,z,diff=0,fl;
    strncpy(fb,g_hook_frag[i],95);fb[95]=0;fl=(int)strlen(fb);
    pl=(int)strlen(HK_PRE[j]);cs=pl-2;
    while(cs>=0&&HK_PRE[j][cs]!='\\')cs--;cs++;
    cl=pl-1-cs;
    if(cl>0&&fl>cl){
     for(z=0;z<cl;z++){char x=fb[z],y=HK_PRE[j][cs+z];if(x>='A'&&x<='Z')x+=32;if(y>='A'&&y<='Z')y+=32;if(x!=y){diff=1;break;}}
     if(!diff&&fb[cl]=='\\'){memmove(fb,fb+cl+1,(size_t)(fl-cl));fb[fl-cl]=0;}}
    lstrcpynA(full,HK_PRE[j],500);lstrcatA(full,fb);
    {int d,dup=0;for(d=0;d<cn;d++)if(!lc_cmp(cand[d],full)){dup=1;break;}
     if(!dup&&cn<2048){strncpy(cand[cn],full,511);cand[cn][511]=0;cn++;}}
    /* parent candidate: value-name changes fire on the parent key */
    lstrcpynA(par,full,500);
    {int k2=(int)strlen(par)-1,d,dup=0;
     while(k2>3&&par[k2]!='\\')k2--;
     if(k2>3){par[k2]=0;
      for(d=0;d<cn;d++)if(!lc_cmp(cand[d],par)){dup=1;break;}
      if(!dup&&cn<2048){strncpy(cand[cn],par,511);cand[cn][511]=0;cn++;}}}}
  for(pass=0;pass<2&&g_hook_n<HOOK_KEYS_MAX;pass++)
   for(i2=0;i2<cn&&g_hook_n<HOOK_KEYS_MAX;i2++){
    int ms;
    if(opened[i2])continue;
    ms=(strstr(cand[i2],"microsoft")!=NULL);
    if((pass==0)==(ms!=0))continue;
    if(hook_watch_add(cand[i2]))opened[i2]=1;}}
 /* fallback: rule files missing/broken -> core persistence keys keep channel alive */
 if(g_hook_n<10)
  for(j=0;j<HK_FALLBACK_N&&g_hook_n<HOOK_KEYS_MAX;j++)
   hook_watch_add(HK_FALLBACK[j]);
 diag("HOOK registry keys watched=%d",g_hook_n);
 fwprintf(stderr,L"[SevenAgent][HOOK] registry keys watched=%d frags=%d\n",(unsigned long)g_hook_n,(unsigned long)g_hook_frag_n);
 for(i=0;i<g_hook_n;i++){DWORD k2;
  for(k2=0;k2<HOOK_SNAP_VALS;k2++){DWORD vn=127,vd=255,ty=0;
   if(RegEnumValueA(g_hk[i],k2,g_hksnap[i][k2].name,&vn,NULL,&ty,(BYTE*)g_hksnap[i][k2].data,&vd)!=ERROR_SUCCESS)break;}
  g_hksnap_n[i]=(int)k2;}
 while(g_running){
  DWORD w;
  if(!g_hook_n){Sleep(5000);continue;}
  w=WaitForMultipleObjects((DWORD)g_hook_n,g_hev,FALSE,1000);
  if(w>=WAIT_OBJECT_0&&w<(DWORD)(WAIT_OBJECT_0+g_hook_n)){
   int idx=(int)(w-WAIT_OBJECT_0);
   struct{char name[128];char data[256];}cur[HOOK_SNAP_VALS];int cn=0;
   pRegNotify(g_hk[idx],TRUE,REG_NOTIFY_CHANGE_LAST_SET|REG_NOTIFY_CHANGE_NAME,g_hev[idx],TRUE);
   for(j=0;j<HOOK_SNAP_VALS;j++){DWORD vn=127,vd=255,ty=0;
    if(RegEnumValueA(g_hk[idx],j,cur[j].name,&vn,NULL,&ty,(BYTE*)cur[j].data,&vd)!=ERROR_SUCCESS)break;cn++;}
   for(j=0;j<cn;j++){int old=-1,k3;
    for(k3=0;k3<g_hksnap_n[idx];k3++)if(!lc_cmp(cur[j].name,g_hksnap[idx][k3].name)){old=k3;break;}
    if(old>=0&&!lc_cmp(cur[j].data,g_hksnap[idx][old].data))continue;
    {char comp[768];int z2,cl2;
     lstrcpynA(comp,g_hkpath[idx],500);lstrcatA(comp,"\\");lstrcatA(comp,cur[j].name);
     cl2=(int)strlen(comp);
     for(z2=0;z2<cl2;z2++){char c=comp[z2];if(c>='A'&&c<='Z')comp[z2]=c+32;}
     if(hook_frag_hit(comp)||hook_frag_hit(cur[j].data)){
     char det[280];WCHAR wp[MAX_PATH*2];
     _snprintf(det,sizeof(det),"registry hook: %s = %.180s",cur[j].name,cur[j].data);
     if(MultiByteToWideChar(CP_UTF8,0,g_hkpath[idx],-1,wp,MAX_PATH*2))
      alert2(0,"Agent.Hook.Registry","RegistryHook.Match","PendingChain",wp,det,30,"observe");}}}
   for(j=0;j<cn;j++){strncpy(g_hksnap[idx][j].name,cur[j].name,127);g_hksnap[idx][j].name[127]=0;
    strncpy(g_hksnap[idx][j].data,cur[j].data,255);g_hksnap[idx][j].data[255]=0;}
   g_hksnap_n[idx]=cn;}}
 for(i=0;i<g_hook_n;i++){RegCloseKey(g_hk[i]);CloseHandle(g_hev[i]);}
 return 0;}

static DWORD WINAPI file_hook_worker(LPVOID x){
 char*dir=(char*)x;WCHAR wdir[MAX_PATH];HANDLE h;char buf[8192];DWORD n=0;
 if(!MultiByteToWideChar(CP_UTF8,0,dir,-1,wdir,MAX_PATH))return 0;
 while(g_running){
  h=CreateFileW(wdir,FILE_LIST_DIRECTORY,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,NULL,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS,NULL);
  if(h==INVALID_HANDLE_VALUE){Sleep(5000);continue;}
  diag("HOOK file watch dir=%s",dir);
  while(g_running){
   n=0;
   if(!ReadDirectoryChangesW(h,buf,sizeof(buf),TRUE,
     FILE_NOTIFY_CHANGE_FILE_NAME|FILE_NOTIFY_CHANGE_LAST_WRITE|FILE_NOTIFY_CHANGE_SIZE|FILE_NOTIFY_CHANGE_CREATION,&n,NULL,NULL)||!n)break;
   {FILE_NOTIFY_INFORMATION*fn=(FILE_NOTIFY_INFORMATION*)buf;
    for(;;){int cl=(int)(fn->FileNameLength/sizeof(WCHAR)),k,got,ml;char nm[300],lp[640];WCHAR wp[MAX_PATH*2];
     if(cl>259)cl=259;
     got=WideCharToMultiByte(CP_UTF8,0,fn->FileName,cl,nm,(int)sizeof(nm)-1,NULL,NULL);
     if(got<=0)break;nm[got]=0;ml=got;
     for(k=0;k<ml;k++){char c=nm[k];nm[k]=(c>='A'&&c<='Z')?c+32:c;}
     if(fn->Action==FILE_ACTION_ADDED||fn->Action==FILE_ACTION_MODIFIED||fn->Action==FILE_ACTION_RENAMED_NEW_NAME){
      lstrcpynA(lp,dir,300);lstrcatA(lp,"\\");lstrcatA(lp,nm);
      /* dedupe: RDCW fires 2+ events per save; same path within 60s -> one alert only */
      {static char pth[64][300];static DWORD tk[64];static int pi=0;int d2,dup=0;
       DWORD now=GetTickCount();
       for(d2=0;d2<64;d2++)if(pth[d2][0]&&!lc_cmp(pth[d2],lp)&&now-tk[d2]<60000){dup=1;break;}
       if(!dup){
        strncpy(pth[pi],lp,299);pth[pi][299]=0;tk[pi]=now;pi=(pi+1)&63;
        {int gm=0;
         for(k=0;k<g_hook_glob_n;k++)
          if(path_wc(g_hook_glob[k],lp)){
           if(MultiByteToWideChar(CP_UTF8,0,lp,-1,wp,MAX_PATH*2))
            alert2(0,"Agent.Hook.File","FileHook.Match","PendingChain",wp,"file rule glob matched (hook)",8,"observe");
           gm=1;break;}
         if(!gm&&file_sens_ext(lp))InterlockedIncrement(&g_ret_events);}   /* 释放先记录: 敏感类别 -> 放行计数(与 ETW 文件模式同语义) */}}}
     if(!fn->NextEntryOffset)break;
     fn=(FILE_NOTIFY_INFORMATION*)((char*)fn+fn->NextEntryOffset);}}}
  CloseHandle(h);}
 return 0;}
static void file_hook_start(void){
 int i;
 {char tp[MAX_PATH];DWORD l=GetTempPathA(MAX_PATH,tp);
  if(l&&g_hook_dir_n<HOOK_DIRS_MAX){if(tp[l-1]=='\\')tp[l-1]=0;
   strncpy(g_hook_dirs[g_hook_dir_n],tp,MAX_PATH-1);g_hook_dirs[g_hook_dir_n][MAX_PATH-1]=0;g_hook_dir_n++;}}
 for(i=0;i<g_hook_glob_n&&g_hook_dir_n<HOOK_DIRS_MAX;i++){
  char*g=g_hook_glob[i];int q=0,comp_start=0,li=0,use_last_bs=0;
  /* final component is always a filename: dir ends before it. No-wildcard globs
     like c:\windows\system32\apds.dll must yield system32, never the file path. */
  for(q=0;;q++){char c=g[q];
   if(c=='\\'){int w;
    for(w=comp_start;w<q;w++)if(g[w]=='*'||g[w]=='?')break;
    if(w<q)break;
    li=q;comp_start=q+1;continue;}
   if(!c){int w;
    for(w=comp_start;w<q;w++)if(g[w]=='*'||g[w]=='?')break;
    if(w>=q&&li>0)use_last_bs=1;
    break;}}
  if(use_last_bs){int b;li=0;
   for(b=0;g[b];b++)if(g[b]=='\\')li=b;}
  if(li>3){char dir[MAX_PATH];int d,dup=0;
   memcpy(dir,g,li);dir[li]=0;
   for(d=0;d<g_hook_dir_n;d++)if(!lc_cmp(g_hook_dirs[d],dir)){dup=1;break;}
   if(!dup){strncpy(g_hook_dirs[g_hook_dir_n],dir,MAX_PATH-1);g_hook_dirs[g_hook_dir_n][MAX_PATH-1]=0;g_hook_dir_n++;}}}
 for(i=0;i<g_hook_dir_n;i++)CreateThread(NULL,0,file_hook_worker,g_hook_dirs[i],0,NULL);
 diag("HOOK file dirs=%d globs=%d",g_hook_dir_n,g_hook_glob_n);}

static void hook_img_check(DWORD pid){
 HANDLE h,m;HMODULE mods[128];DWORD need=0,i,cnt;
 if(!g_hook_dll_n)return;
 if(!pEnumModEx||!pGetModFn){m=GetModuleHandleW(L"kernel32.dll");
  if(m){pEnumModEx=(PFN_EPMX)GetProcAddress(m,"K32EnumProcessModulesEx");
   pGetModFn=(PFN_GMFNE)GetProcAddress(m,"K32GetModuleFileNameExW");}}
 if(!pEnumModEx||!pGetModFn)return;
 h=OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION|PROCESS_VM_READ,FALSE,pid);
 if(!h)return;
 if(pEnumModEx(h,mods,sizeof(mods),&need,3)&&need){
  cnt=need/sizeof(HMODULE);if(cnt>128)cnt=128;
  for(i=0;i<cnt;i++){WCHAR wm[MAX_PATH*2];char lc[MAX_PATH*2];int k,len,d;
   if(!pGetModFn(h,mods[i],wm,MAX_PATH*2,0))continue;
   len=WideCharToMultiByte(CP_UTF8,0,wm,-1,lc,(int)sizeof(lc),NULL,NULL);
   if(len<=0)continue;
   for(k=0;k<len&&lc[k];k++){char c=lc[k];lc[k]=(c>='A'&&c<='Z')?c+32:c;}
   {const char*base=lc+len-1;int sbl;
    while(base>lc&&base[-1]!='\\')base--;
    sbl=(int)strlen(base);
    for(d=0;d<g_hook_dll_n;d++){int dl=(int)strlen(g_hook_dll[d]);
     if(sbl==dl&&!lc_cmp(base,g_hook_dll[d])){
      if(strstr(lc,"\\users\\")||strstr(lc,"\\programdata\\")||strstr(lc,"\\temp\\"))
       alert2(pid,"Agent.HighConfidence.SideloadChain","ImageLoad.SuspiciousSideload","PendingChain",wm,"sensitive dll in user-writable dir (hook)",30,"observe");
      break;}}}}}
 CloseHandle(h);}

static int g_hook_rules_loaded=0;
static int hook_mode_run(void){
 /* rules must load even when entering via ETW-failure fallback in --Agent mode
    (was only called from --HookOnly branch -> frag=0/glob=0 channel death) */
 if(!load_api()){diag("HOOK load_api FAILED (QueryFullProcessImageName ptr missing -> host_ok=0)");}
 hook_load_rules();
 diag("HOOK mode init parent=%lu",(unsigned long)g_parent);
 CreateThread(NULL,0,parent_watch,NULL,0,NULL);
 CreateThread(NULL,0,wmi_worker,NULL,0,NULL);
 CreateThread(NULL,0,reg_hook_worker,NULL,0,NULL);
 file_hook_start();
 fwprintf(stderr,L"[SevenAgent] HOOK fallback mode: RegNotify registry + RDCW file + WMI/PEB cmdline + module image (no ETW)\n");
 fflush(stderr);
 while(g_running)Sleep(1000);
 return 0;}

static char g_st_file[MAX_PATH];
static DWORD WINAPI hook_st_writer(LPVOID x){
 (void)x;Sleep(500);
 {HANDLE f=CreateFileA(g_st_file,GENERIC_WRITE,0,NULL,CREATE_ALWAYS,0,NULL);
  if(f!=INVALID_HANDLE_VALUE){DWORD w;WriteFile(f,"probe",5,&w,NULL);CloseHandle(f);}}
 return 0;}
static int hook_selftest(void){
 /* stage 1: RegNotify async notification on a disposable HKCU test key */
 int ok=0,fok=0;HKEY k;HANDLE ev;DWORD rc;HMODULE a=LoadLibraryW(L"advapi32.dll");
 if(a)pRegNotify=(PFN_RNC)GetProcAddress(a,"RegNotifyChangeKeyValue");
 if(!pRegNotify){fwprintf(stderr,L"[HookSelfTest] registry=FAIL (no RegNotify)\n");return 22;}
 if(RegCreateKeyExA(HKEY_CURRENT_USER,"Software\\SevenAgentHookTest",0,NULL,0,KEY_SET_VALUE|KEY_NOTIFY|KEY_QUERY_VALUE,NULL,&k,NULL)!=ERROR_SUCCESS)
  {fwprintf(stderr,L"[HookSelfTest] registry=FAIL (cannot create test key)\n");return 22;}
 ev=CreateEventA(NULL,FALSE,FALSE,NULL);
 if(ev){
  if(pRegNotify(k,TRUE,REG_NOTIFY_CHANGE_LAST_SET|REG_NOTIFY_CHANGE_NAME,ev,TRUE)==ERROR_SUCCESS){
   Sleep(300);
   RegSetValueExA(k,"probe",0,REG_SZ,(const BYTE*)"1",2);
   rc=WaitForSingleObject(ev,5000);ok=(rc==WAIT_OBJECT_0);}
  CloseHandle(ev);}
 RegCloseKey(k);
 RegDeleteKeyA(HKEY_CURRENT_USER,"Software\\SevenAgentHookTest");
 /* stage 2: RDCW on a disposable %TEMP% test dir */
 {char tp[MAX_PATH];DWORD l=GetTempPathA(MAX_PATH,tp);
  if(l&&tp[l-1]=='\\')tp[l-1]=0;
  lstrcatA(tp,"\\SevenHookTest");
  CreateDirectoryA(tp,NULL);
  lstrcpynA(g_st_file,tp,MAX_PATH-16);lstrcatA(g_st_file,"\\probe.txt");
  {HANDLE wd=CreateFileA(tp,FILE_LIST_DIRECTORY,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,NULL,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS,NULL);
   if(wd!=INVALID_HANDLE_VALUE){
    char wbuf[4096];DWORD wn=0;HANDLE wt=CreateThread(NULL,0,hook_st_writer,NULL,0,NULL);
    if(ReadDirectoryChangesW(wd,wbuf,sizeof(wbuf),TRUE,FILE_NOTIFY_CHANGE_FILE_NAME|FILE_NOTIFY_CHANGE_CREATION,&wn,NULL,NULL)&&wn)fok=1;
    if(wt)WaitForSingleObject(wt,2000);
    CloseHandle(wd);}}
  DeleteFileA(g_st_file);RemoveDirectoryA(tp);}
 /* fwprintf: %s = wide string (TCC/MSVCRT); %S would read L"PASS" as narrow -> only "P" */
 fwprintf(stderr,L"[HookSelfTest] registry=%s file=%s\n",ok?L"PASS":L"FAIL",fok?L"PASS":L"FAIL");
 {FILE*rf=fopen("hook_selftest_result.txt","w");if(rf){fprintf(rf,"registry=%s file=%s\n",ok?"PASS":"FAIL",fok?"PASS":"FAIL");fclose(rf);}}
 return (ok&&fok)?0:22;}

static void hook_rules_dir(char*out,int cap){
 /* manual copy: lstrcpynA truncation semantics cut the trailing backslash
    (lstrcpyn copies n-1 chars + null) -> "SevenAgentRules" path bug */
 char*slash=strrchr(g_rules_path,'\\');
 int n;
 if(!slash){out[0]=0;return;}
 n=(int)(slash-g_rules_path)+1;
 if(n>=cap)n=cap-1;
 memcpy(out,g_rules_path,n);out[n]=0;}
static void hook_load_rules(void){
 static int loaded=0;if(loaded)return;loaded=1;
 char rp[MAX_PATH];
 hook_rules_dir(rp,MAX_PATH);
 if(!rp[0]){diag("HOOK rules dir unavailable");return;}
 lstrcatA(rp,"Rules\\AgentRule-Registry.json");
 hook_collect(rp,0);
 hook_rules_dir(rp,MAX_PATH);
 lstrcatA(rp,"Rules\\AgentRule-File.json");
 hook_collect(rp,1);
 hook_collect(g_rules_path,2); /* dll_names from agent_rules.json ImageLoad rule */}

int wmain(int argc,WCHAR**argv){ULONG sz=(ULONG)(sizeof(EVENT_TRACE_PROPERTIES_L)+512),rc;EVENT_TRACE_PROPERTIES_L*p;
EVENT_TRACE_LOGFILE_L*pl=(EVENT_TRACE_LOGFILE_L*)g_logbuf;TRACEHANDLE session=0,trace;WCHAR env[MAX_PATH];WCHAR wrules[MAX_PATH];DWORD wrn;InitializeCriticalSection(&g_lock);InitializeCriticalSection(&g_diag_lock);InitializeCriticalSection(&g_decide_lock);diag_open();diag("BOOT pid=%lu session=[%S] log=%s",(unsigned long)GetCurrentProcessId(),g_session,g_diagf?"open":"FAILED");wrn=GetModuleFileNameW(NULL,wrules,MAX_PATH);if(wrn&&wrn<MAX_PATH){WCHAR*sl=wcsrchr(wrules,L'\\');if(sl)*(sl+1)=0;wcscat(wrules,L"agent_rules.json");wcstombs(g_rules_path,wrules,MAX_PATH-1);}if(GetEnvironmentVariableW(L"SEVEN_AGENT_RULES",env,MAX_PATH)){char vpath[MAX_PATH];wcstombs(vpath,env,MAX_PATH-1);strncpy(g_rules_path,vpath,MAX_PATH-1);g_rules_path[MAX_PATH-1]=0;}if(argc>=2&&!_wcsicmp(argv[1],L"--SelfTest")){g_selftest=1;v2_load();g_selftest=0;return v2_selftest();}if(argc>=2&&!_wcsicmp(argv[1],L"--EtwLayoutTest")){return etw_offset_selftest();}if(argc>=2&&!_wcsicmp(argv[1],L"--HookSelfTest")){v2_load();hook_load_rules();return hook_selftest();}if(argc>=2&&!_wcsicmp(argv[1],L"--HookOnly")){if(GetEnvironmentVariableW(L"SEVEN_PARENT_PID",env,MAX_PATH))g_parent=wcstoul(env,NULL,10);if(!g_parent)g_parent=find_controller();if(!g_parent)g_parent=GetCurrentProcessId();v2_load();hook_load_rules();return hook_mode_run();}if(argc>=2&&(!_wcsicmp(argv[1],L"--Agent")||!_wcsicmp(argv[1],L"--test"))){v2_load();fwprintf(stderr,L"[SevenAgent][DIAG] v2 rules=%d path=%S\n",g_v2_count,g_rules_path);}
if(argc>=2&&!_wcsicmp(argv[1],L"--LoopbackTest")){char k[40],tm[768];int ok;make_key(L"C:\\TEST\\SILVERFOX_SIM.EXE",k,sizeof(k));_snprintf(tm,sizeof(tm)-1,"{\"pid\":0,\"rule\":\"Agent.Cmdline.Malicious\",\"behavior\":\"Loopback.Test\",\"family\":\"PendingChain\",\"module\":\"loopback\",\"detail\":\"selftest\",\"score\":0,\"action\":\"observe\",\"pid_unknown\":1,\"chain_key\":\"%s\",\"linked\":1,\"cmd\":\"\"}\n",k);tm[sizeof(tm)-1]=0;deliver(tm);ok=g_alert_file_ok;fwprintf(stderr,L"[SevenAgent][LocalLogTest] %S\n",ok?"OK":"FAIL");return ok?0:21;}if(argc<2||(_wcsicmp(argv[1],L"--Agent")&&_wcsicmp(argv[1],L"--test"))){fwprintf(stderr,L"Usage: SevenAgent.exe --Agent | --test\n");return 64;}if(GetEnvironmentVariableW(L"SEVEN_PARENT_PID",env,MAX_PATH))g_parent=wcstoul(env,NULL,10);if(!g_parent)g_parent=find_controller();if(!g_parent&&argc>=2&&!_wcsicmp(argv[1],L"--Agent")){fwprintf(stderr,L"[SevenAgent] Waiting for SevenEndPoint.exe; retrying controller discovery.\n");for(;;){Sleep(2000);g_parent=find_controller();if(g_parent)break;}}if(!g_parent){g_parent=GetCurrentProcessId();diag("--test mode: standalone, no controller wait (parent=self)");fwprintf(stderr,L"[SevenAgent] --test standalone mode (no controller wait)\n");}if(!load_api()){fwprintf(stderr,L"[SevenAgent] ETW/TDH APIs unavailable.\n");return hook_mode_run();}p=(EVENT_TRACE_PROPERTIES_L*)HeapAlloc(GetProcessHeap(),HEAP_ZERO_MEMORY,sz);if(!p)return 12;/* ===== official private-session route: never touches NT Kernel Logger ===== */
p->Wnode.BufferSize=sz;p->Wnode.Flags=WNODE_FLAG_TRACED_GUID;p->Wnode.ClientContext=1;
p->LogFileMode=EVENT_TRACE_REAL_TIME_MODE;
p->LogFileNameOffset=0;p->LoggerNameOffset=sizeof(EVENT_TRACE_PROPERTIES_L);
p->BufferSize=128;p->MinimumBuffers=10;p->MaximumBuffers=64;p->FlushTimer=1;/* ETW tune: 128KB/min10 avoids event loss under burst (MS guidance) */
lstrcpynW((WCHAR*)((char*)p+p->LoggerNameOffset),g_session,(sz-p->LoggerNameOffset)/sizeof(WCHAR));
diag("ETW private-session properties ready mode=0x%lx gsession=[%S] wnodeGuid1=%08x",(unsigned long)p->LogFileMode,g_session,(unsigned)p->Wnode.Guid.Data1);
/* layout guard: must match official x64 ABI (size=480, EventCallback offset=456) */
if(sizeof(EVENT_TRACE_LOGFILE_L)!=480){
 diag("FATAL EVENT_TRACE_LOGFILE_L size=%u offCB=%u",(unsigned)sizeof(EVENT_TRACE_LOGFILE_L),
  (unsigned)((char*)&pl->EventCallback-(char*)pl));
 fwprintf(stderr,L"[SevenAgent] FATAL EVENT_TRACE_LOGFILE_L layout size=%u\n",(unsigned)sizeof(EVENT_TRACE_LOGFILE_L));
 return 15;}
diag("ETW layout ok size=%u offCB=%u",(unsigned)sizeof(EVENT_TRACE_LOGFILE_L),
 (unsigned)((char*)&pl->EventCallback-(char*)pl));
ZeroMemory(g_logbuf,sizeof(g_logbuf));pl->LoggerName=g_session;pl->ProcessTraceMode=PROCESS_TRACE_MODE_REAL_TIME|PROCESS_TRACE_MODE_EVENT_RECORD;pl->EventCallback=(PVOID)on_record;
diag("ETW pre-open cb=%d pProcess=%d pOpen=%d",pl->EventCallback?1:0,pProcess?1:0,pOpen?1:0);
/* etwproc.cpp session discipline: purge stale + 183 retries + ENABLE + OPEN */
if(!etw_build_session(p,sz,pl,&session,&trace)){
 fwprintf(stderr,L"[SevenAgent] ETW session build failed -> HOOK fallback mode\n");
 diag("ETW session build failed -> hook fallback");
 return hook_mode_run();}
diag("ETW session built trace=%llu owns=%d",(unsigned long long)trace,g_owns_session);
g_session_handle=session;g_props=p;file_mode_start();fwprintf(stderr,L"[SevenAgent][DELIVERY] TCP primary (127.0.0.1:47821) + local file\n");diag("DELIVERY TCP primary %d + local file",AGENT_TCP_PORT);CreateThread(NULL,0,parent_watch,NULL,0,NULL);CreateThread(NULL,0,wmi_worker,NULL,0,NULL);diag("WMI event source thread started");fwprintf(stderr,L"[SevenAgent] ETW ready; controller PID=%lu owns_session=%d\n",g_parent,g_owns_session);fflush(stderr);g_trace=trace;
diag("ETW entering ProcessTrace: official callback-driven pump, no polling");
{int restarted=0;
 for(;;){
  rc=pProcess(&trace,1,NULL,NULL);
  diag("ETW ProcessTrace returned rc=%lu events=%lu proc=%lu alerts=%lu restarted=%d",
       (unsigned long)rc,(unsigned long)g_diag_events,(unsigned long)g_diag_proc,
       (unsigned long)g_diag_alert,restarted);
  if(!g_running)break; /* parent requested stop -> normal teardown */
  /* abnormal while running: close trace, explicit DISABLE_PROVIDER + STOP, rebuild once */
  if(pClose)pClose(trace);
  etw_disable_stop(p,g_owns_session,g_session_handle);g_owns_session=0;
  if(restarted){diag("ETW second abnormal return -> HOOK fallback");return hook_mode_run();}
  restarted=1;
  diag("ETW abnormal return -> force rebuild session once");
  if(!etw_build_session(p,sz,pl,&session,&trace)){
   diag("ETW rebuild failed -> HOOK fallback");return hook_mode_run();}
  g_session_handle=session;g_trace=trace;
 }}
HeapFree(GetProcessHeap(),0,p);DeleteCriticalSection(&g_lock);return 0;}