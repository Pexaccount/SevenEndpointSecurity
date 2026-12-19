import atexit
from concurrent.futures import ThreadPoolExecutor
from seven_chain import ReportBook, root_of, parent_of, resolve_owner, adopt_ledger
import ntpath
from seven_image_policy import ImagePolicy
from seven_process_snapshot import process_snapshot
from seven_copy_burst import CopyBurst, identical
from seven_event_scan import Evidence, EventScans, FlashWorker, local_path, fingerprint

_event_evidence = Evidence()
_event_scans = None


def _event_offer(pid, path, source, detail='', urgent=True, scan=True):
    # Event producers must never wait on file I/O, engine startup or report generation.
    try:
        pid = max(0, int(pid or 0))
        if detail:
            _event_evidence.add(pid, path, source, detail)
        if scan and _event_scans is not None:
            _event_scans.submit(path, pid, source, urgent)
    except Exception:
        pass

import os, sys, threading, time, json, subprocess, hashlib
import shutil, zipfile, traceback, re, math, fnmatch, io, queue, struct, zlib
import logging
import ctypes
from ctypes import wintypes
from collections import OrderedDict, Counter

from PyQt6.QtCore import Qt, QTimer, QSize, pyqtSignal, pyqtProperty, QPoint, QRect, QRectF, QPropertyAnimation, QEasingCurve, QObject, QByteArray, QBuffer, QIODevice, QEvent, QVariantAnimation
from PyQt6.QtGui import QFont, QFontMetrics, QIcon, QPixmap, QPainter, QColor, QPen, QBrush, QPainterPath, QLinearGradient, QRadialGradient, QPalette, QAction, QPolygon
from PyQt6.QtWidgets import (QApplication, QWidget, QVBoxLayout, QHBoxLayout, QLabel,
                             QSystemTrayIcon, QMenu, QStackedWidget, QScrollArea,
                             QTextEdit, QPushButton, QFrame, QGraphicsDropShadowEffect,
                             QSizePolicy, QCheckBox, QLineEdit, QFileDialog, QMessageBox,
                             QTableWidget, QTableWidgetItem, QHeaderView, QSplitter,
                             QToolButton, QSpacerItem, QGridLayout,
                             QDialog, QListWidget, QListWidgetItem, QGraphicsOpacityEffect,
                             QComboBox, QGraphicsScene, QGraphicsView,
                             QGraphicsRectItem, QGraphicsLineItem, QGraphicsTextItem)
from PyQt6.QtSvg import QSvgRenderer
from PyQt6.QtSvgWidgets import QSvgWidget

_gui_queue = queue.Queue()
_g_log_lines = []
_g_scan_log_lines = []
MAX_LOG_LINES = 5000
_g_intercept_records = []
_g_intercept_lock = threading.Lock()
MAX_INTERCEPT_RECORDS = 500
_g_behavior_tree = {}
_g_behavior_lock = threading.Lock()
# 进程释放的落盘文件登记(pid -> {path: 落盘时间戳}),供拦截后攻击链回滚
_g_dropped_files = {}
_g_dropped_files_lock = threading.Lock()

def _record_dropped_file(pid, filepath):
    """登记进程释放的落盘文件,供攻击链拦截后回滚删除。"""
    if not pid or not filepath:
        return
    try:
        pid = int(pid)
    except Exception:
        return
    _event_offer(pid, filepath, 'Drop', urgent=False)
    with _g_dropped_files_lock:
        d = _g_dropped_files.setdefault(pid, {})
        d[filepath] = time.time()
        if len(d) > 80:
            for old in sorted(d, key=d.get)[:len(d) - 80]:
                d.pop(old, None)
        if len(_g_dropped_files) > 600:
            oldest = min(_g_dropped_files,key=lambda p:max(_g_dropped_files[p].values(),default=0))
            _g_dropped_files.pop(oldest,None)

# 拦截记录 Type 中文键 -> 英文显示(用户要求 11-25: 控制台全英文, 托盘除外; 键为内部中文标识不动)
_INT_TYPE_EN = {
    'EDR行为拦截': 'EDR Behavior Intercept',
    'EDR行为评分拦截': 'EDR Score Intercept',
    'EDR评分拦截': 'EDR Score Intercept',
    'MBR保护': 'MBR Protection',
    'MSI拦截': 'MSI Install Intercept',
    '主防-hosts回滚': 'Hosts Revert',
    '主防-危险命令': 'Dangerous Command',
    '主防-进程镂空': 'Process Hollowing',
    '主防-注册表回滚': 'Registry Revert',
    '主防-Agent': 'Agent Intercept',
    '主防-侧载链': 'Sideload Chain Intercept',
    '命令拦截': 'Command Intercept',
    '威胁标签循环击杀': 'Threat-Tag Loop Kill',
    '攻击链回滚': 'Chain Rollback',
    '攻击链文件隔离': 'Chain File Quarantine',
    '攻击链文件隔离(端点研判)': 'Chain File Quarantine (Endpoint)',
    'ABD-感染链拦截': 'ABD Infection Chain',
    '敏感操作(恶意源进程)': 'Malicious Dropper Process',
    '敏感操作(批量释放)': 'Mass File Drop',
    '敏感操作(端点二次研判)': 'Endpoint Secondary',
    '敏感操作(系统DLL侧载副本)': 'System DLL Sideload Replica',
    '敏感操作(释放恶意文件)': 'Malicious File Drop',
    '敏感操作(驱动安装)': 'Driver Install Attempt',
    '文件防护': 'File Protection',
    '文件防护(勒索)': 'Ransomware Protection',
    '端点二次研判拦截': 'Endpoint Secondary Intercept',
    '进程拦截(Watcher)': 'Process Intercept (Watchdog)',
    '进程拦截(重复启动)': 'Process Intercept (Repeat)',
    '遥测拦截(端点规则)': 'Telemetry Rule Intercept',
    '实时扫描拦截': 'Realtime Scan Intercept',
    '实时扫描放行': 'Realtime Scan Released',
    '策略自动修复': 'Policy Auto Repair',
    '可疑文件虚拟化': 'Suspect File Virtualization',
    '回溯处置(释放者追杀)': 'Retroactive Disposition (Dropper Hunt)',
    '威胁标签移除': 'Threat Tag Removed',
    '控制台清除威胁': 'Console Threat Removal',
    '控制台自动隔离': 'Console Auto Quarantine',
    '虚拟化失败终止': 'Virtualization Failed - Terminated',
    '进程拦截(看门狗)': 'Process Intercept (Watchdog)',
}

def _record_interception(record_type, name, path, threat_type='', confidence=0, engine='', action='terminated', extra=''):
    global _g_intercept_records
    record_type = _INT_TYPE_EN.get(record_type, record_type)
    rec = {
        'time': time.time(),
        'time_str': time.strftime('%Y-%m-%d %H:%M:%S'),
        'type': record_type,
        'name': name,
        'path': path,
        'threat_type': threat_type,
        'confidence': confidence,
        'engine': engine,
        'action': action,
        'extra': extra,
    }
    with _g_intercept_lock:
        _g_intercept_records.append(rec)
        if len(_g_intercept_records) > MAX_INTERCEPT_RECORDS:
            _g_intercept_records = _g_intercept_records[-MAX_INTERCEPT_RECORDS:]
    match = re.search(r'\bPID[:=]\s*(\d+)',str(extra),re.I)
    incident_pid = int(match[1]) if match else 0
    if incident_pid:
        _reports.refresh(incident_pid,_refresh_chain)
    # 统一事件链: 拦截记录自动镜像为通知(Recent Notifications 与 Recent Interceptions 一致)。
    # 后续紧随的 _notify 同名同路径 10s 内去重, 不会出现双份。
    try:
        if rec.get('threat_type'):
            # 威胁通知统一格式(用户要求 11-25): 标题 Threat Alert, 正文 Threat Alert <名称.扩展名>
            # action 透传(2026-12-01): WebUI 凭 action=quarantined 在详情弹窗显示 Open Quarantine 按钮
            _nm = str(rec.get('name') or '') or os.path.basename(str(rec.get('path') or '')) or 'Unknown.exe'
            with _g_notifications_lock:
                _g_notifications.appendleft({
                    'time': rec['time_str'], 'title': 'Threat Alert',
                    'body': 'Threat Alert {}'.format(_nm),
                    'pid': incident_pid, 'name': rec.get('name', ''), 'path': rec.get('path', ''),
                    '_ts': rec['time'], 'action': rec.get('action', '')})
    except Exception:
        pass
    # 统一事件流镜像(2026-12-01): 主防拦截/放行全部进事件流 —— 放行就是放行, 拦截就是拦截,
    # 主页事件流必须像正常 EDR 事件流(用户要求)。
    try:
        _act = str(rec.get('action', '') or '')
        _blk = _act in ('terminated', 'blocked', 'quarantined')
        _detail = ' · '.join(x for x in (
            str(rec.get('threat_type') or ''),
            str(rec.get('name') or ''),
            str(rec.get('path') or ''),
            str(rec.get('extra') or '')) if x)
        if threat_type and engine != 'EventScan':
            tag_pid = re.search(r'PID:([1-9]\d*)', str(extra or ''))
            if not tag_pid or action in ('detected','reported'):
                _event_offer(int(tag_pid[1]) if tag_pid else 0, path, engine or record_type,
                             threat_type, scan=action in ('detected','reported'))
        _record_agent_event(rec.get('type') or 'Guard Event', _detail,
                            score=int(rec.get('confidence') or 0),
                            blocked=_blk, module=rec.get('path', ''),
                            source='guard', action=_act or 'reported')
    except Exception:
        pass
    return rec


# ============================ EDR 事件记录(行为打分) ============================
# 规则: 违规操作 +10 / 文件操作 +5 / 释放驱动 +15 / DLL释放 +5 / 脚本运行 +5 /
#       敏感注册表 +10 / 持久化(服务创建/Run键/计划任务) +15 / 释放引擎判恶文件 +20 /
#       勒索批量操作 +10; 累计 >= EDR_SCORE_THRESHOLD(70) -> 终止整链 + 回滚全部操作 + 溯源报告。
g_window = None            # main() 注入, 供账本访问 RealtimeMonitor
EDR_EVENT_POINTS = {
    'violation': 10,           # 违规操作(命中拦截规则等)
    'file_op': 5,              # 可疑文件操作(释放/落盘/写入可执行)
    'mal_drop': 20,            # 释放的文件被引擎判恶意(强信号)
    'driver_behavior': 30,     # 已分类的内核驱动威胁，每条独立计分
    'driver_drop': 15,         # 释放驱动
    'dll_drop': 5,             # DLL 释放
    'script_run': 5,           # 任何脚本运行(cmd/bat/ps1/js/vbs...)
    'registry_sensitive': 10,  # 敏感注册表操作(防火墙策略/LSA/策略键等)
    'persistence': 15,         # 持久化驻留(Run键/服务创建/IFEO/Winlogon)
    'privilege': 15,           # 提权/系统修改(sc create/bcdedit/vssadmin/服务创建/凭据转储)
    'task_sched': 15,          # 任务计划/持久化操作
    'c2': 10,                  # C2/可疑外联
    'injection': 10,           # 跨进程内存写入/远程线程注入
    'lsass_access': 15,        # LSASS 凭据读取(mimikatz式)
    'uac_bypass': 10,          # UAC bypass(fodhelper/computerdefaults等)
    'ransom_op': 10,           # 勒索式批量文件操作
    'dropper': 10,             # 释放可执行文件(可疑目录+10/其他+5级) —— dropper 行为链信号
    'av_tamper': 20,           # 对抗安全软件(杀AV/加排除项/关防护)——银狐标志行为
    'cred_dump': 20,           # 凭据转储(comsvcs MiniDump/mimikatz式)
    'ioa': 25,                 # IOA动态行为关联命中(多强信号时间窗内共现)
}

# 白加黑行为判定(非名单): DLL 与 System32/SysWOW64 同名系统DLL重复 = 侧载副本
def _dup_system_dll_name(name_lower):
    """行为判定: 该 DLL 名在 System32/SysWOW64 存在同名系统 DLL(即被复制/伪装)。"""
    try:
        sysroot = os.environ.get('SystemRoot', r'C:\Windows')
        return (os.path.exists(os.path.join(sysroot, 'System32', name_lower))
                or os.path.exists(os.path.join(sysroot, 'SysWOW64', name_lower)))
    except Exception:
        return False

def _is_system_dll_replica(path):
    try:
        if is_system_path(path):
            return False
        name = os.path.basename(path)
        if not name.lower().endswith('.dll'):
            return False
        return _dup_system_dll_name(name.lower())
    except Exception:
        return False

_SIDELOAD_PROXY_DLLS = {
    'version.dll', 'winmm.dll', 'dbghelp.dll', 'dxgi.dll', 'd3d8.dll', 'd3d9.dll',
    'd3d10.dll', 'd3d11.dll', 'opengl32.dll', 'glu32.dll', 'iphlpapi.dll',
    'userenv.dll', 'usp10.dll', 'hid.dll', 'wintrust.dll', 'secur32.dll',
}
_REG_PERSIST_KEYS = ('\\run', '\\runonce', '\\runonceex', 'currentversion\\explorer\\shell folders',
                     'currentversion\\shellserviceobjects', 'services\\', 'image file execution options',
                     'winlogon', 'currentversion\\windows\\load', 'currentversion\\windows\\run',
                     'policies\\system', 'policies\\explorer', 'session manager\\execute',
                     'firewallpolicy', 'taskscheduler', 'lsa\\', 'security providers',
                     'safeboot', 'wow6432node\\services\\')
_DANGEROUS_CMD_PATTERNS = (
    ('av_tamper', 20, re.compile(
        r'set-mppreference|add-mppreference|-exclusionpath|-exclusionprocess|-exclusionextension'
        r'|disablerealtimemonitoring|disablebehaviormonitoring'
        r'|(?:[a-z]:\\[^\s\"]*\\)?taskkill(?:\.exe)?\s+[^&|]*\b(360tray|360safe|360hipstray|zhudongfangyu|hipstray|hipsdaemon|wsctrl|usysdiag|qqpctray|qqpcrtp|kxetray|kwsprotect)\b'
        r'|(?:[a-z]:\\[^\s\"]*\\)?net(?:\.exe)?\s+stop\s+[^&|]*\b(360tray|360safe|zhudongfangyu|hipsdaemon|hipstray|kwsprotect|qqpcrtp|kwatchsvc)\b'
        r'|(?:[a-z]:\\[^\s\"]*\\)?sc(?:\.exe)?\s+(stop|delete|config)\s+[^&|]*\b(360tray|360safe|zhudongfangyu|hipsdaemon|hipstray|kwsprotect|qqpcrtp)\b'
        r'|wmic\s+process\s+where\s+[^&|]*\b(360tray|360safe|hipsdaemon|qqpctray|kxetray|usysdiag)\b'
        r'|(?:[a-z]:\\[^\s\"]*\\)?sc(?:\.exe)?\s+(stop|delete|config)\s+[^&|]*seven(processprotect|file|endpoint|watch|systemprotect|edr|hips|protect)'
        r'|(?:[a-z]:\\[^\s\"]*\\)?net(?:\.exe)?\s+stop\s+[^&|]*seven(file|watch|edr|hips)', re.I)),
    ('cred_dump', 20, re.compile(
        r'comsvcs\.dll[^\r\n]*minidump|procdump\s+(?:-ma\s+)?[^\r\n]*lsass|lsass[^\r\n]*\.dmp'
        r'|secretsdump|mimikatz', re.I)),
    ('privilege', 15, re.compile(
        r'sc\s+(create|config|delete)|new-service|set-service|bcdedit|vssadmin\s+delete|wbadmin\s+delete'
        r'|cipher\s+/w|net\s+(user|localgroup)\s+\S+\s+/add|dsquery|quser\s+/server|icacls\s+\S+\s+/grant'
        r'|comsvcs\.dll[^\r\n]*minidump|procdump\s+-ma\s+[^\r\n]*lsass|lsass[^\r\n]*\.dmp', re.I)),
    ('uac_bypass', 10, re.compile(
        r'fodhelper|computerdefaults|eventvwr(\.exe)?\s|silentlycontinue.*startprocess|-enc\s|frombase64string'
        r'|sdclt|slui(\.exe)?\s|wsreset|delegateexecute', re.I)),
    ('task_sched', 15, re.compile(
        r'schtasks\s+/create|taskschd|register-scheduledtask|new-scheduledtasktrigger|at\s+\d{1,2}:\d{2}', re.I)),
    ('persistence', 15, re.compile(
        r'reg\s+add\s+[^"]*\\run|reg\s+add\s+[^"]*\\runonce|currentversion\\run|new-itemproperty.*\\run', re.I)),
)
_g_edr_scores = {}
_g_edr_scores_lock = threading.Lock()
# 冻结(PyInstaller onefile)模式下 __file__ 指向临时解压目录(_MEIxxxx, 退出即删),
# 所有随目录持久化的资源/配置必须落在 exe 所在目录
if getattr(sys, 'frozen', False):
    BASE_DIR = os.path.dirname(sys.executable)
else:
    BASE_DIR = os.path.dirname(os.path.abspath(__file__))
LINE_REPORT_DIR = os.path.join(BASE_DIR, 'Line')
_IMAGE_POLICY = ImagePolicy(BASE_DIR)

def _chain_report_lookup(pid=0, name='', limit=10):
    """按 PID / 进程名查最近的攻击链报告(新->旧)。
    只按 PID 查不够用: 告警通知(拦截记录镜像)的 pid 常常是 0, 且报告文件名用的是
    报告发起进程的 PID(可能与弹窗里的 PID 不同) —— 名称兜底保证"打开攻击链"可用。"""
    out = []
    try:
        if not os.path.isdir(LINE_REPORT_DIR):
            return out
        files = []
        for f in os.listdir(LINE_REPORT_DIR):
            if f.startswith('chain_') and f.endswith('.html'):
                fp = os.path.join(LINE_REPORT_DIR, f)
                try:
                    files.append((os.path.getmtime(fp), f, fp))
                except Exception:
                    continue
        files.sort(reverse=True)
        try:
            _p = int(pid or 0)
        except Exception:
            _p = 0

        def _item(mt, f):
            return {'file': f, 'mtime': time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(mt))}
        if _p > 0:
            pref = 'chain_{}_'.format(_p)
            for mt, f, fp in files:
                try:
                    with open(fp,'r',encoding='utf8',errors='replace') as fh:
                        marker = re.search(r"<meta name='chain-pids' content='([0-9,]+)'>",fh.read(4096))
                except OSError:
                    continue
                if marker and str(_p) not in marker[1].split(','):
                    continue
                if not marker and not f.startswith(pref):
                    continue
                out.append(_item(mt, f))
                if len(out) >= limit:
                    return out
        _nm = str(name or '').strip()
        if out or not _nm:
            return out[:limit]
        _esc = _html_esc(_nm)
        for mt, f, fp in files[:40]:
            try:
                with open(fp, 'r', encoding='utf-8', errors='replace') as fh:
                    head = fh.read(262144)     # 报告 <head> 里内联了整段 CSS, 必须越过它找 header
            except Exception:
                continue
            m = re.search(r'<b>(.*?)</b>', head, re.S)
            got = (m.group(1).strip() if m else '')
            if got and (got == _nm or got == _esc or got.lower() == _nm.lower()):
                out.append(_item(mt, f))
                if len(out) >= limit:
                    break
        return out[:limit]
    except Exception:
        return out

_EXEC_EXTS_G = ('.exe', '.dll', '.sys', '.ps1', '.vbs', '.js', '.bat', '.cmd', '.scr', '.com', '.ocx', '.msi', '.py', '.pyw')
_re_cmd_script = re.compile(
    r'\\(cmd|powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32|msbuild|installutil)\.exe', re.I)

def _edr_chain_dynamic_score(pid):
    """企业级链式评分: 自身 + 全部存活祖先(沿行为树ppid上溯)的账本分数累计。
    攻击链中任何一环作恶, 整条链共同担责。"""
    total = 0
    try:
        pids = set()
        cur = int(pid or 0)
        for _ in range(10):  # 链上最多10层, 防环
            if cur <= 0 or cur in pids:
                break
            pids.add(cur)
            with _g_behavior_lock:
                node = _g_behavior_tree.get(cur)
                ppid = parent_of(_g_behavior_tree,cur)
            with _g_edr_scores_lock:
                rec = _g_edr_scores.get(cur)
                if rec and not rec.get('enforced'):
                    total += rec.get('score', 0)
            cur = int(ppid or 0)
    except Exception:
        pass
    return total

def _edr_root_pid(pid):
    with _g_behavior_lock:
        return root_of(_g_behavior_tree, int(pid or 0))


def _is_own_chain_pid(pid):
    """pid是否属于本程序进程链(自身+全部子孙, 沿行为树ppid上溯到os.getpid())。
    EDR评分/拦截永不针对自家: 主程序写日志/备份/溯源报告等自身I/O被文件监控
    归因后会'给自己加分'(python.exe(4772)+10[ransom_op] 误报根因)。"""
    try:
        me = os.getpid()
        cur = int(pid or 0)
        seen = set()
        for _ in range(12):
            if cur <= 0 or cur in seen:
                return False
            if cur == me:
                return True
            if cur == _g_ui_reg['pid'] and cur > 0:
                return True   # 已注册的可选 UI 模块进程(UIMain 及其 WebView2 子进程)永不计分
            seen.add(cur)
            with _g_behavior_lock:
                node = _g_behavior_tree.get(cur)
                ppid = (node.get('ppid') if node else 0) or 0
            cur = int(ppid or 0)
    except Exception:
        pass
    return False

def _edr_add_event(pid, name, path, etype, points=None, detail='', *, handled=False, instance=None):
    """给进程累积 EDR 行为分(统一归类到链的主进程/根); 主进程或全链累计达阈值(70)
    自动终止整条链(含全部子孙)+回滚全部操作+生成溯源HTML+通知。
    进程退出后账本保留(冻结), 供溯源报告还原完整攻击链。"""
    try:
        pid = int(pid or 0)
        if pid <= 0:
            return 0
        if _is_own_chain_pid(pid):
            return 0   # 自家进程链(自身+子孙Worker)永不计分
        origin_pid = pid
        if points is None:
            points = EDR_EVENT_POINTS.get(etype, 5)
        points = int(points)
        now = time.time()
        # Parent repair and journal append must agree on one root.
        with _g_behavior_lock, _g_edr_scores_lock:
            origin = _g_behavior_tree.get(origin_pid) or {}
            if instance is not None and origin.get('cmd_identity') != instance:
                return 0
            pid = root_of(_g_behavior_tree,origin_pid)
            if pid == os.getpid():
                return 0
            rec = _g_edr_scores.get(pid)
            if rec is None:
                if len(_g_edr_scores) > 2000:
                    for k in list(_g_edr_scores.keys())[:1000]:
                        _g_edr_scores.pop(k, None)
                rec = {'name': name or '', 'path': path or '', 'score': 0, 'events': [],
                       'alive': True, 'enforced': False}
                _g_edr_scores[pid] = rec
            if name and not rec.get('name'):
                rec['name'] = name
            if path and not rec.get('path'):
                rec['path'] = path
            if points > 0 and etype == 'imageload':
                points, detail = _IMAGE_POLICY.account(rec, origin_pid, points, detail, now)
            elif points > 0 and etype != 'driver_behavior':
                # 防误报双闸: ①同(pid,类型,目标)120s内去重不重复计分(反复写同一键/文件不堆分);
                # ②同(pid,类型)计分封顶4次(正规安装器批量解压Temp不再堆到阈值, 恶意链仍靠多类型组合过阈值)
                _dk = (etype, '' if etype == 'copy_chain' else str(detail)[:150])
                _pd = rec.setdefault('point_dedup', {})
                if now - _pd.get(_dk, 0) < 120:
                    points = 0
                else:
                    _pd[_dk] = now
                    if len(_pd) > 400:
                        rec['point_dedup'] = {k: t for k, t in _pd.items() if now - t < 300}
                    _n = sum(1 for _ev in rec['events'] if _ev[1] == etype and _ev[3] > 0)
                    if _n >= 4:
                        points = 0
            if points > 0:
                rec['score'] += points
                if etype == 'driver_behavior':
                    rec['has_driver_behavior'] = True
                elif etype == 'silvox_behavior':
                    rec['has_silvox_behavior'] = True
            # 事件元组第5位=实际执行进程(origin): 分数/事件都记在链主账本, 溯源报告据此
            # 把每条行为还原到做这件事的进程卡片上(否则子进程卡片永远空白)。
            rec.setdefault('events', []).append((now, etype, str(detail)[:300], points, int(origin_pid or 0)))
            if len(rec['events']) > 400:
                rec['events'] = rec['events'][-400:]
            score = rec['score']
        if points > 0 or instance is not None:
            _reports.refresh(pid,_refresh_chain)
        # 日志只记计分事件(0分留痕事件量大, 写日志会拖垮主进程)
        if points > 0:
            if etype != 'imageload':
                _event_offer(origin_pid, path, etype)
            if origin_pid != pid:
                _log("[EDR评分] {}({}<-链主{}) +{} [{}] => {}分".format(name or '?', origin_pid, pid, points, etype, score))
                _edr_log("SCORE {}({}) root={} +{} [{}] => {} | {}".format(
                    name or '?', origin_pid, pid, points, etype, score, str(detail)[:180]))
            else:
                _log("[EDR评分] {}({}) +{} [{}] => {}分".format(name or '?', pid, points, etype, score))
                _edr_log("SCORE {}({}) +{} [{}] => {} | {}".format(name or '?', pid, points, etype, score, str(detail)[:180]))
        # IOA 动态行为关联(只加不减): 本次有计分事件后做跨事件时间窗关联
        try:
            if points > 0:
                if etype != 'ioa' or not handled:
                    _ioa_evaluate(origin_pid, name, path)
                score = rec['score']
        except Exception:
            pass
        # 判决: 自身分 或 全链累计分 达阈值(0分事件只记录不判决)。
        # 拦截从"起源进程"执行(终止其链+子孙), 账本/报告归主进程(根)
        if points > 0 and not handled:
            chain_total = max(score, _edr_chain_dynamic_score(pid))
            if chain_total >= EDR_SCORE_THRESHOLD:
                try:
                    with _g_edr_scores_lock:
                        _r = _g_edr_scores.get(pid)
                        if _r is not None:
                            _r['last_origin'] = origin_pid
                except Exception:
                    pass
                # DefenseMode promises process release: keep score-based evidence and reporting,
                # but do not terminate a process chain from this threshold.
                if not bool(g_settings.get('DefenseMode', False)):
                    if etype == 'driver_behavior' and _drv_protected_process(
                            origin_pid, name, path, getattr(g_window, '_realtime_monitor', None)):
                        return score  # 受保护的发起者只保留证据，不升级处置
                    if instance is None:
                        _edr_enforce_chain(origin_pid)
                    else:
                        _edr_enforce_chain(origin_pid, expected=instance)
        return score
    except Exception as e:
        _log("[EDR评分] 异常: {}".format(e))
        return 0

# ============================ IOA 动态行为规则(Rules/IOA-*.json 外置, 只加不减) ============================
# IOA(Indicator of Attack): 同一攻击链内多个强信号在时间窗内共现才计分,
# 单一信号规则拒绝加载 —— 与单因素上限(EDR_MAX_SINGLE_FACTOR=35)叠加双保险。
# 规则JSON格式: {"rules": [{"name":.., "signals":[["事件类型","detail正则"|null],..],
#                            "window":秒, "points":分, "enabled":true}]}
IOA_RULES_DIR = os.path.join(BASE_DIR, 'Rules')
_g_ioa_rules = []
_g_ioa_rules_mtime = {}
_g_ioa_lock = threading.Lock()
_g_ioa_fired = {}          # 链根pid -> set(已触发规则名, 防重复计分/防递归)

def _load_ioa_rules():
    """加载 Rules/IOA-*.json 全部规则(文件变化自动热重载)。"""
    global _g_ioa_rules
    try:
        mtimes = {}
        if os.path.isdir(IOA_RULES_DIR):
            for fn in os.listdir(IOA_RULES_DIR):
                if not (fn.lower().startswith('ioa-') and fn.lower().endswith('.json')):
                    continue
                fp = os.path.join(IOA_RULES_DIR, fn)
                try:
                    mtimes[fp] = os.path.getmtime(fp)
                except OSError:
                    continue
        changed = any(_g_ioa_rules_mtime.get(fp) != mt for fp, mt in mtimes.items()) \
                  or len(mtimes) != len(_g_ioa_rules_mtime)
        if not changed and _g_ioa_rules:
            return _g_ioa_rules
        rules = []
        for fp in sorted(mtimes):
            try:
                with open(fp, 'r', encoding='utf-8-sig') as f:
                    data = json.load(f)
                for r in (data.get('rules') or []):
                    try:
                        if not r.get('enabled', True):
                            continue
                        name = str(r.get('name') or '').strip()
                        signals = r.get('signals')
                        if not name or not isinstance(signals, list) or len(signals) < 2:
                            continue  # 单信号/无名规则拒绝加载(防误报设计不变)
                        sigs = []
                        for s in signals:
                            if isinstance(s, str):
                                sigs.append((s, None))
                            elif isinstance(s, (list, tuple)) and s:
                                pat = str(s[1]) if len(s) > 1 and s[1] else None
                                sigs.append((str(s[0]), pat))
                        if len(sigs) >= 2:
                            window = max(60, min(int(r.get('window') or 600), 86400))
                            points = max(5, min(int(r.get('points') or 25), 50))
                            rules.append((name, tuple(sigs), window, points))
                    except Exception:
                        continue
            except Exception as e:
                _log('[IOA] 规则文件加载失败 {}: {}'.format(os.path.basename(fp), e))
        _g_ioa_rules_mtime.clear()
        _g_ioa_rules_mtime.update(mtimes)
        if rules != _g_ioa_rules:
            _g_ioa_rules = rules
            _log('[IOA] 已加载 {} 条动态行为规则 (Rules/IOA-*.json)'.format(len(rules)))
    except Exception:
        pass
    return _g_ioa_rules

def _ioa_chain_events_window(root_pid, window):
    """取链主进程账本中时间窗内的计分事件 [(ts, etype, detail)]。"""
    out = []
    try:
        with _g_edr_scores_lock:
            rec = _g_edr_scores.get(int(root_pid or 0)) or {}
            now = time.time()
            for _ev in (rec.get('events') or []):
                ts, et, det, _pt = _ev[0], _ev[1], _ev[2], _ev[3]
                if _pt > 0 and now - ts <= window:
                    out.append((ts, et, det))
    except Exception:
        pass
    return out

def _ioa_evaluate(pid, name, path):
    """IOA 动态关联判决: 链上出现新的计分事件后, 检查强信号组合是否在时间窗内共现。
    命中即给链补 'ioa' 事件分; 单规则每链只触发一次(防循环/防堆分)。"""
    try:
        root = _edr_root_pid(pid) or int(pid or 0)
        if root <= 0:
            return
        for rule_name, signals, window, pts in _load_ioa_rules():
            with _g_ioa_lock:
                if rule_name in _g_ioa_fired.setdefault(root, set()):
                    continue
            evs = _ioa_chain_events_window(root, window)
            if not evs:
                continue
            matched = True
            for et, pat in signals:
                if not any(e2 == et and (pat is None or re.search(pat, str(det or ''), re.I))
                           for _ts, e2, det in evs):
                    matched = False
                    break
            if matched:
                with _g_ioa_lock:
                    fired = _g_ioa_fired.setdefault(root, set())
                    if rule_name in fired:
                        continue
                    fired.add(rule_name)
                    if len(_g_ioa_fired) > 2000:
                        for k in list(_g_ioa_fired.keys())[:1000]:
                            _g_ioa_fired.pop(k, None)
                _log("[IOA] 命中 {} @ {}({})".format(rule_name, name or '?', root))
                _edr_log("IOA-HIT {} pid={} rule=({})".format(name or '?', root, rule_name))
                evidence = ', '.join(et for et, _ in signals)
                _edr_add_event(pid, name or 'Unknown.exe', path or '', 'ioa', pts,
                               f'{rule_name} (multi-signal correlation) | {evidence}', handled=True)
    except Exception:
        pass

# ============================ ABD 感染链行为分析(感染型病毒/PE 感染器) ============================
# 设计目标: 低误报 + 精确拦截。只加不改, 复用 IOA/遥测账本/签名校验/隔离/链报告设施。
# 感染链定义: 进程 A 原地改写"既有 PE"(MZ 且近期无 filecreate, 即非 A 新建) -> 该 PE 之后被
# 其他进程链执行 -> 感染链成立(写入者链 != 执行者链, 排除安装器/编译器"自己写自己跑")。
# 处置分级(低误报闸门):
#   1) 有可信基线(历史签名有效快照)且执行时头部/大小/签名被证篡改 -> 硬拦截:
#      终止被感染进程链 + 隔离感染源(被改写 PE, 可还原) + Threat 通知 + WebUI 链报告;
#   2) 无基线(无签名目标) -> 只计分告警(pe_infect_write/infected_exec + IOA-Infect 关联),
#      交给既有阈值自动处置, 不做硬拦截;
#   3) 写时签名仍有效 => 合法更新(更新器/安装器) -> 存可信基线, 不跟踪不告警。
_ABD_PE_EXTS = ('.exe', '.dll', '.scr', '.com', '.ocx', '.cpl')
_g_abd_lock = threading.Lock()
_g_abd_created = {}     # path_norm -> ts (近期 filecreate => 新建文件, 排除出感染目标)
_g_abd_pe_writes = {}   # path_norm -> dict(ts, root, writer, size, hdr) 疑似感染写
_g_abd_pe_base = {}     # path_norm -> (size, ep, nsec)  签名有效时记录的可信快照

def _abd_pe_header(path):
    """解析 PE 头: 返回 (AddressOfEntryPoint, NumberOfSections) 或 None(非 PE/损坏)。"""
    try:
        with open(path, 'rb') as f:
            if f.read(2) != b'MZ':
                return None
            f.seek(0x3C)
            e_lfanew = int.from_bytes(f.read(4), 'little')
            if e_lfanew <= 0 or e_lfanew > 10 * 1024 * 1024:
                return None
            f.seek(e_lfanew)
            if f.read(4) != b'PE\x00\x00':
                return None
            f.read(2)                                   # Machine
            nsec = int.from_bytes(f.read(2), 'little')  # NumberOfSections
            f.read(12)                                  # TimeDateStamp/PointerToSymbolTable/NumberOfSymbols
            f.read(2)                                   # SizeOfOptionalHeader
            f.read(2)                                   # Characteristics
            f.seek(e_lfanew + 24 + 16)                  # OptionalHeader.AddressOfEntryPoint
            ep = int.from_bytes(f.read(4), 'little')
        return (ep, nsec)
    except Exception:
        return None

def _abd_excluded(pl):
    """ABD 排除树: Windows 系统(WU/servicing 高频合法改写) + 产品自身 + 引擎目录。"""
    try:
        return ('\\windows\\' in pl
                or '\\sevenendpointsecurity\\' in pl or '\\sevenhips\\' in pl
                or '\\sevenedr\\' in pl or '\\sevenmain\\' in pl or '\\enginers\\' in pl
                or '\\drvinstall\\' in pl
                or _in_engine_dir(pl) or _in_infrasonic_dir(pl)
                or (pl.startswith(BASE_DIR.lower()) if BASE_DIR else False))
    except Exception:
        return True

# ============================ 进程镂空防护(Process Hollowing, T1055.012) ============================
# 哲学与 ABD 一致: 事后取证铁证, 不靠名字/启发式打分 -> 低误报(核心需求)。
# 信号源: MemoryGuard 句柄扫描的 injection 观察目标(跨进程 VM 写句柄且非父子/同exe/系统目录 owner
#         —— 触发源层已完成一轮结构性豁免)。
# 铁证: 延迟回读目标进程内存 PE 头(PEB.ImageBaseAddress) 与磁盘文件 PE 头硬比对;
#       合法软件不改自己内存中的 PE 头 -> 内存 != 磁盘 = 被镂空/内存改写, 误报趋零。
# 外置规则: Rules/Hollow.json (enabled/verify_scope/verify_delay_s/max_queue/fields/exempt_paths)。
# 豁免三层(低误报核心):
#   1) Rules/White.json allow 规则(进程类 kind)命中目标路径 -> 行为规则豁免, 不校验;
#   2) Hollow.json exempt_paths + 系统树/产品树(_abd_excluded) + 自家链(_is_own_chain_pid) -> 跳过;
#   3) 比对本身: 内存头 == 磁盘头 -> 永不告警(结构豁免)。
# 处置(与 ABD 一致): 终止注入者链 + 隔离注入者镜像(感染源, 系统树绝不隔离) +
#                    终止被镂空目标单体(其内存已是攻击者代码) + Threat 通知 + 链报告。
# 局限(如实): NTFS 事务镂空(transacted hollowing)无差异可读; 目标秒退来不及取证;
#             WOW64(32 位目标)首版跳过。
import fnmatch as _fnmatch
_g_hollow_lock = threading.Lock()
_g_hollow_queue = {}      # tpid -> dict(ts, tname, writer_pid, writer_name, writer_path)
_g_hollow_verified = {}   # tpid -> ts 近期已校验(600s 不重复)
_g_hollow_cfg = None
_g_hollow_cfg_mtime = object()
_g_hollow_last_err_ts = 0.0
_g_hollow_parent = None
_g_hollow_worker_started = False
_HOLLOW_FIELDS = ('lfanew', 'machine', 'nsec', 'ep', 'sizeofimage')

def _hollow_load_cfg():
    """加载 Rules/Hollow.json(mtime 缓存热重载); 无文件/损坏 -> 关闭默认(不猜)。"""
    global _g_hollow_cfg, _g_hollow_cfg_mtime
    try:
        fp = os.path.join(IOA_RULES_DIR, 'Hollow.json')
        try:
            mt = os.path.getmtime(fp)
        except OSError:
            mt = None
        if _g_hollow_cfg_mtime == mt and _g_hollow_cfg is not None:
            return _g_hollow_cfg
        cfg = {'enabled': False, 'verify_scope': 'injection_targets', 'verify_delay_s': 1.5,
               'max_queue': 64, 'fields': list(_HOLLOW_FIELDS), 'exempt_paths': []}
        if mt is not None:
            try:
                with open(fp, 'r', encoding='utf-8-sig') as f:
                    data = json.load(f)
                cfg['enabled'] = bool(data.get('enabled', False))
                if data.get('verify_scope'):
                    cfg['verify_scope'] = str(data['verify_scope'])
                try:
                    cfg['verify_delay_s'] = max(0.5, min(float(data.get('verify_delay_s') or 1.5), 30.0))
                except Exception:
                    pass
                try:
                    cfg['max_queue'] = max(8, min(int(data.get('max_queue') or 64), 256))
                except Exception:
                    pass
                flds = [str(x) for x in (data.get('fields') or []) if str(x) in _HOLLOW_FIELDS]
                if flds:
                    cfg['fields'] = flds
                cfg['exempt_paths'] = [str(x).lower() for x in (data.get('exempt_paths') or [])]
            except Exception as e:
                # 瞬时读取失败(EDR文件扫描句柄竞争等)不能缓存死: mt 置 None 强制下轮重试
                mt = None
                cfg['enabled'] = False
                global _g_hollow_last_err_ts
                now_e = time.time()
                if now_e - _g_hollow_last_err_ts > 30:
                    _g_hollow_last_err_ts = now_e
                    _log('[镂空] 规则加载失败(保持关闭, 自动重试): {}'.format(e))
        _g_hollow_cfg_mtime = mt
        _g_hollow_cfg = cfg
        return cfg
    except Exception:
        return _g_hollow_cfg or {'enabled': False, 'verify_scope': 'injection_targets',
                                 'verify_delay_s': 1.5, 'max_queue': 64,
                                 'fields': list(_HOLLOW_FIELDS), 'exempt_paths': []}

def _hollow_parse_header_bytes(b):
    """解析 PE 头(内存镜像或磁盘文件前 0x400 字节) -> dict 或 None(非 PE/截断)。"""
    try:
        if not b or len(b) < 0x100 or b[:2] != b'MZ':
            return None
        lfanew = int.from_bytes(b[0x3C:0x40], 'little')
        if lfanew <= 0 or lfanew + 0x100 > len(b) or b[lfanew:lfanew + 4] != b'PE\x00\x00':
            return None
        machine = int.from_bytes(b[lfanew + 4:lfanew + 6], 'little')
        nsec = int.from_bytes(b[lfanew + 6:lfanew + 8], 'little')
        ep = int.from_bytes(b[lfanew + 24 + 16:lfanew + 24 + 20], 'little')
        sizeofimage = int.from_bytes(b[lfanew + 24 + 56:lfanew + 24 + 60], 'little')
        return {'lfanew': lfanew, 'machine': machine, 'nsec': nsec,
                'ep': ep, 'sizeofimage': sizeofimage}
    except Exception:
        return None

def _hollow_disk_header(path):
    """读目标进程磁盘镜像前 0x400 字节解析 PE 头; 失败返回 None(不判, 不误报)。"""
    try:
        with open(path, 'rb') as f:
            return _hollow_parse_header_bytes(f.read(0x400))
    except Exception:
        return None

_g_hollow_white = None
_g_hollow_white_mtime = None

def _hollow_white_exempt(tpath):
    """行为规则豁免: Rules/White.json allow 规则(进程类 kind 或未限 kind)命中目标路径 -> 免校验。"""
    global _g_hollow_white, _g_hollow_white_mtime
    try:
        fp = os.path.join(IOA_RULES_DIR, 'White.json')
        try:
            mt = os.path.getmtime(fp)
        except OSError:
            mt = None
        if mt != _g_hollow_white_mtime or _g_hollow_white is None:
            rules = []
            if mt is not None:
                try:
                    with open(fp, 'r', encoding='utf-8-sig') as f:
                        data = json.load(f)
                    for r in (data.get('rules') or []):
                        if (r.get('action') or '').lower() != 'allow':
                            continue
                        kinds = r.get('kinds')
                        if kinds and not any(str(k).lower().startswith('process') for k in kinds):
                            continue  # 镂空属进程类操作, 只受进程类/未限 kind 白名单豁免
                        rules.append([str(g).lower() for g in (r.get('glob') or [])])
                except Exception:
                    pass
            _g_hollow_white, _g_hollow_white_mtime = rules, mt
        pl = os.path.normcase(os.path.normpath(str(tpath or '')))
        if not pl:
            return False
        for globs in _g_hollow_white:
            for g in globs:
                try:
                    if _fnmatch.fnmatch(pl, g):
                        return True
                except Exception:
                    continue
        return False
    except Exception:
        return False

def _hollow_read_mem_header(h):
    """读目标进程 PEB.ImageBaseAddress 处 0x400 字节(仅 x64 目标); 失败/受保护 -> None(不判)。"""
    try:
        ntdll = ctypes.windll.ntdll
        k32 = ctypes.windll.kernel32

        class _PBI(ctypes.Structure):
            _fields_ = [('ExitStatus', ctypes.c_void_p), ('PebBaseAddress', ctypes.c_void_p),
                        ('AffinityMask', ctypes.c_void_p), ('BasePriority', ctypes.c_void_p),
                        ('UniqueProcessId', ctypes.c_void_p),
                        ('InheritedFromUniqueProcessId', ctypes.c_void_p)]
        pbi = _PBI()
        rl = ctypes.c_ulong()
        st = ntdll.NtQueryInformationProcess(ctypes.c_void_p(h), 0, ctypes.byref(pbi),
                                             ctypes.sizeof(pbi), ctypes.byref(rl))
        if (st & 0xFFFFFFFF) or not pbi.PebBaseAddress:
            return None
        base = ctypes.c_ulonglong()
        if not k32.ReadProcessMemory(ctypes.c_void_p(h),
                                     ctypes.c_void_p(pbi.PebBaseAddress + 0x10),
                                     ctypes.byref(base), 8, None):
            return None
        if not base.value:
            return None
        buf = ctypes.create_string_buffer(0x400)
        if not k32.ReadProcessMemory(ctypes.c_void_p(h), ctypes.c_void_p(base.value),
                                     buf, 0x400, None):
            return None
        return buf.raw[:0x400]
    except Exception:
        return None

def _hollow_note_target(tpid, tname, writer_pid, writer_name, writer_path=''):
    """MemoryGuard injection 观察挂钩: 目标进入镂空校验队列(去重/限流, 由 worker 延迟取证)。"""
    try:
        cfg = _hollow_load_cfg()
        if not cfg.get('enabled'):
            return
        tpid = int(tpid or 0)
        if tpid <= 0:
            return
        now = time.time()
        with _g_hollow_lock:
            if now - _g_hollow_verified.get(tpid, 0) < 600:
                return  # 近期已校验过该目标
            q = _g_hollow_queue.get(tpid)
            if q and now - q['ts'] < 600:
                return
            if len(_g_hollow_queue) >= int(cfg.get('max_queue') or 64):
                oldest = min(_g_hollow_queue, key=lambda k: _g_hollow_queue[k]['ts'])
                _g_hollow_queue.pop(oldest, None)
            _g_hollow_queue[tpid] = {'ts': now, 'tname': str(tname or ''),
                                     'writer_pid': int(writer_pid or 0),
                                     'writer_name': str(writer_name or ''),
                                     'writer_path': str(writer_path or '')}
    except Exception:
        pass

def _hollow_worker_start(parent):
    """惰性启动取证 worker(由 MemoryGuard.start 调用一次)。"""
    global _g_hollow_parent, _g_hollow_worker_started
    try:
        _g_hollow_parent = parent
        with _g_hollow_lock:
            if _g_hollow_worker_started:
                return
            _g_hollow_worker_started = True
        threading.Thread(target=_hollow_worker, daemon=True, name='HollowGuard').start()
        _log("[镂空防护] HollowGuard 已启动(事后内存取证: Rules/Hollow.json)")
    except Exception:
        pass

def _hollow_worker():
    while True:
        try:
            cfg = _hollow_load_cfg()
            if cfg.get('enabled'):
                now = time.time()
                delay = float(cfg.get('verify_delay_s') or 1.5)
                with _g_hollow_lock:
                    due = [tp for tp, q in _g_hollow_queue.items() if now - q['ts'] >= delay]
                for tp in due[:8]:  # 每轮最多 8 个: 取证含磁盘读, 限流
                    with _g_hollow_lock:
                        rec = _g_hollow_queue.pop(tp, None)
                    if rec:
                        _hollow_verify(tp, rec, cfg)
            time.sleep(0.5)
        except Exception:
            time.sleep(2)

def _hollow_verify(tpid, rec, cfg=None):
    """镂空取证: 目标内存 PE 头 vs 磁盘 PE 头。一致 -> 放行(结构豁免); 差异 -> 铁证处置。
    任何取证步骤失败(打不开进程/受保护/非PE) -> 静默跳过, 不判不误报。"""
    try:
        tpid = int(tpid or 0)
        cfg = cfg or _hollow_load_cfg()
        if tpid <= 0 or not cfg.get('enabled'):
            return
        now = time.time()
        with _g_hollow_lock:
            _g_hollow_verified[tpid] = now
            if len(_g_hollow_verified) > 2000:
                for k in [k for k, t in _g_hollow_verified.items() if now - t > 1800][:1000]:
                    _g_hollow_verified.pop(k, None)
        k32 = ctypes.windll.kernel32
        h = k32.OpenProcess(0x0410, False, tpid)  # QUERY_LIMITED_INFORMATION | VM_READ
        if not h:
            return  # 打不开 = 无法取证, 静默跳过
        try:
            wow = ctypes.c_int(0)
            if k32.IsWow64Process(ctypes.c_void_p(h), ctypes.byref(wow)) and wow.value:
                return  # 豁免: 32 位目标(WOW64)首版跳过
            tbuf = ctypes.create_unicode_buffer(520)
            sz = ctypes.c_ulong(520)
            if not k32.QueryFullProcessImageNameW(ctypes.c_void_p(h), 0, tbuf, ctypes.byref(sz)):
                return
            tpath = tbuf.value
            if not tpath:
                return
            # ---- 豁免层(任一命中即放行, 低误报核心) ----
            if _hollow_white_exempt(tpath):
                return  # 行为规则豁免
            pl = os.path.normcase(tpath)
            for ex in (cfg.get('exempt_paths') or []):
                try:
                    if _fnmatch.fnmatch(pl, str(ex).lower()):
                        return
                except Exception:
                    continue
            if _abd_excluded(pl) or _is_own_chain_pid(tpid):
                return  # 系统树/产品树/自家链
            dhdr = _hollow_disk_header(tpath)
            if not dhdr:
                return  # 磁盘非 PE/读失败: 无法比对, 不判
            raw = _hollow_read_mem_header(h)
            mhdr = _hollow_parse_header_bytes(raw) if raw else None
            if not mhdr:
                return  # 内存头不可读/非PE(合法解包/重映射): 不判, 低误报优先
            fields = [f for f in (cfg.get('fields') or list(_HOLLOW_FIELDS))
                      if f in _HOLLOW_FIELDS] or list(_HOLLOW_FIELDS)
            diffs = [(f, dhdr.get(f), mhdr.get(f)) for f in fields
                     if dhdr.get(f) != mhdr.get(f)]
            if not diffs:
                return  # 内存 == 磁盘: 干净(结构豁免, 永不误报)
            _hollow_enforce(tpid, tpath, rec, diffs)
        finally:
            try:
                k32.CloseHandle(ctypes.c_void_p(h))
            except Exception:
                pass
    except Exception:
        pass

def _hollow_enforce(tpid, tpath, rec, diffs):
    """铁证处置(与 ABD 一致): 终止注入者链 + 隔离注入者镜像 + 终止被镂空目标 + 通知 + 链报告。"""
    try:
        wpid = int(rec.get('writer_pid') or 0)
        wname = rec.get('writer_name') or 'Unknown.exe'
        wpath = rec.get('writer_path') or ''
        det = '; '.join('{}: disk={} mem={}'.format(f, a, b) for f, a, b in diffs[:6])
        chain_desc = ''
        killed = False
        rm = getattr(_g_hollow_parent, '_realtime_monitor', None) if _g_hollow_parent else None
        if wpid > 0 and rm:
            try:
                chain = rm._terminate_chain(wpid, wname or os.path.basename(tpath) or 'unknown',
                                            wpath or '', full=True)
                chain_desc = ' -> '.join('{}({})'.format(n, p) for n, p, _tp, _ta in chain) or wname
                killed = bool(chain)
            except Exception:
                pass
        tkill = False
        try:  # 被镂空目标本体: 内存已是攻击者代码, 终止单体(不动其无辜父链)
            k32 = ctypes.windll.kernel32
            ht = k32.OpenProcess(0x0001, False, tpid)
            if ht:
                tkill = bool(k32.TerminateProcess(ctypes.c_void_p(ht), 0))
                k32.CloseHandle(ctypes.c_void_p(ht))
        except Exception:
            pass
        quarantined = ''
        wp = os.path.normcase(wpath or '')
        if wpath and wp.endswith(_ABD_PE_EXTS) and not _abd_excluded(wp):
            q = _quarantine_file(wpath, 'Process Hollowing injector')
            quarantined = q or ''
            if q:
                _tag_threat_path(wpath, 'Hollow-Injector')
        _log('ABD:PEB.Hollowing(GenRule:T1055.012) {}({}) 内存PE头!=磁盘[{}] | 注入者 {}({}) {}'.format(
            os.path.basename(tpath) or '?', tpid, det[:110], wname, wpid,
            '已终止链' if killed else ('已终止目标' if tkill else '已标记')))
        _scan_log('ABD:PEB.Hollowing(GenRule:T1055.012) {}({}) <- {}({})'.format(
            os.path.basename(tpath) or '?', tpid, wname, wpid))
        _record_interception('主防-进程镂空', wname or os.path.basename(tpath) or 'Unknown.exe',
                             wpath or tpath, threat_type='process_hollowing',
                             confidence=95, engine='HollowGuard取证',
                             action='terminated' if (killed or tkill) else 'detected',
                             extra='目标:{}({}) 注入者:{}({}) 链:{} 隔离:{}'.format(
                                 os.path.basename(tpath), tpid, wname, wpid,
                                 chain_desc[:80], quarantined))
        _edr_add_event(wpid or tpid, wname or 'Unknown.exe', wpath or tpath, 'hollowing', 30,
                       'Process hollowing evidence: {}'.format(det[:150]))
        _queue_chain_report(wpid or tpid, wname or 'Unknown.exe', wpath or tpath,
                          [('Hollowing evidence: {}'.format(det), 30)], action='blocked')
        _notify('Threat Alert', 'Threat Alert {}'.format(
                    wname or os.path.basename(tpath)),
                pid=wpid or tpid, name=wname or os.path.basename(tpath), path=wpath or tpath)
    except Exception:
        pass

def _abd_note_created(pid, target):
    """filecreate 遥测挂钩: 记录新建文件及其创建者链(安装器/编译器产出, 排除出感染目标集)。"""
    try:
        if not target or ':\\' not in target:
            return
        tl = (target or '').lower()
        if not tl.endswith(_ABD_PE_EXTS):
            return
        pn = os.path.normcase(os.path.normpath(target))
        now = time.time()
        with _g_abd_lock:
            _g_abd_created[pn] = (_edr_root_pid(pid) or int(pid or 0), now)
            if len(_g_abd_created) > 5000:
                for k in [k for k, v in _g_abd_created.items() if now - v[1] > 86400][:2500]:
                    _g_abd_created.pop(k, None)
    except Exception:
        pass

def _abd_note_filewrite(parent, pid, name, proc_path, target):
    """filewrite/filemodify 遥测挂钩: 既有 PE 原地改写 -> 感染写跟踪/计分。"""
    try:
        if not target or ':\\' not in target:
            return
        tl = (target or '').lower()
        if not tl.endswith(_ABD_PE_EXTS) or _abd_excluded(tl):
            return
        now = time.time()
        pn = os.path.normcase(os.path.normpath(target))
        writer_root = _edr_root_pid(pid) or int(pid or 0)
        with _g_abd_lock:
            ct = _g_abd_created.get(pn)
        if ct and int(ct[0] or 0) == int(writer_root):
            return                      # 创建者=写入者(同一链): 安装器/编译器自产自用, 非感染目标
        if not os.path.isfile(target):
            return
        try:
            with open(target, 'rb') as f:
                if f.read(2) != b'MZ':
                    return
        except OSError:
            return
        hdr = _abd_pe_header(target)
        try:
            size = os.path.getsize(target)
        except OSError:
            size = 0
        # 签名核验(新鲜, 防缓存陈旧): 写后仍有效 => 合法更新, 存可信基线不跟踪
        for ck in (str(target), pn):
            _AUTH_CACHE.pop(ck, None)
        sig_ok = _authenticode_ok(target)
        root = _edr_root_pid(pid) or int(pid or 0)
        if sig_ok:
            if hdr:
                with _g_abd_lock:
                    _g_abd_pe_base[pn] = (size, hdr[0], hdr[1])
                    _g_abd_pe_writes.pop(pn, None)
            return
        # 未签名/签名失效: 疑似感染写 -> 计分 + 跟踪(执行时取证裁决)
        with _g_abd_lock:
            _g_abd_pe_writes[pn] = {'ts': now, 'root': int(root), 'writer': name or '?',
                                    'size': size, 'hdr': hdr}
            if len(_g_abd_pe_writes) > 500:
                for k in sorted(_g_abd_pe_writes, key=lambda k: _g_abd_pe_writes[k]['ts'])[:250]:
                    _g_abd_pe_writes.pop(k, None)
        _edr_add_event(int(root), name or os.path.basename(proc_path or '') or 'Unknown.exe',
                       proc_path or target, 'pe_infect_write', 10,
                       'ABD: PE rewrite (pre-existing, unsigned/broken-sig): {}'.format(target))
        _edr_log("ABD pe_infect_write pid={} root={} file={}".format(pid, root, target))
    except Exception:
        pass

def _abd_note_processexec(parent, pid, ppid, name, image_path):
    """processcreate 遥测挂钩: 被改写 PE 执行 -> 取证裁决/可信基线记录。"""
    try:
        if not image_path or ':\\' not in image_path:
            return
        il = (image_path or '').lower()
        if not il.endswith(_ABD_PE_EXTS) or _abd_excluded(il):
            return
        pn = os.path.normcase(os.path.normpath(image_path))
        with _g_abd_lock:
            w = _g_abd_pe_writes.get(pn)
            base = _g_abd_pe_base.get(pn)
        now = time.time()
        if w is None:
            # 无嫌疑: 签名缓存有效的镜像 -> 记录可信基线(供日后感染取证), 热路径零额外签名调用
            if base is None and _AUTH_CACHE.get(str(image_path)) is True:
                hdr = _abd_pe_header(image_path)
                if hdr:
                    try:
                        bsize = os.path.getsize(image_path)
                    except OSError:
                        bsize = 0
                    with _g_abd_lock:
                        _g_abd_pe_base.setdefault(pn, (bsize, hdr[0], hdr[1]))
                        if len(_g_abd_pe_base) > 2000:
                            for k in list(_g_abd_pe_base.keys())[:1000]:
                                _g_abd_pe_base.pop(k, None)
            return
        if now - w['ts'] > 48 * 3600:
            with _g_abd_lock:
                _g_abd_pe_writes.pop(pn, None)
            return
        root = _edr_root_pid(pid) or int(pid or 0)
        if int(root) == int(w.get('root') or 0):
            return                      # 同链: 自己写自己跑(安装器/补丁器) -> 放行
        hdr = _abd_pe_header(image_path)
        try:
            size = os.path.getsize(image_path)
        except OSError:
            size = 0
        proof = False
        if base is not None:
            # 可信基线取证: 头部/大小任一被证篡改, 或签名失效 -> 铁证
            if hdr is None or (size, hdr[0], hdr[1]) != base:
                proof = True
            else:
                for ck in (str(image_path), pn):
                    _AUTH_CACHE.pop(ck, None)
                if not _authenticode_ok(image_path):
                    proof = True
        # 无基线: 无签名目标无法证明篡改 -> 仅计分告警(低误报优先)
        if not proof:
            _edr_add_event(int(root), name or os.path.basename(image_path), image_path,
                           'infected_exec', 15,
                           'ABD: exec of recently rewritten PE (unsigned, unproven): {}'.format(image_path))
            _edr_log("ABD infected_exec(unproven) pid={} root={} file={}".format(pid, root, image_path))
            return
        # ---- 铁证: 硬拦截(自动化, 无交互提示链路) ----
        dm = bool(g_settings.get('DefenseMode', False))
        killed = False
        chain_desc = name or ''
        rm = getattr(parent, '_realtime_monitor', None)
        if rm and not dm:
            try:
                ch = rm._terminate_chain(int(pid), name or os.path.basename(image_path),
                                         image_path, full=True)
                chain_desc = ' -> '.join('{}({})'.format(n, p) for n, p, _t, _a in ch) or chain_desc
                killed = bool(ch)
            except Exception:
                pass
        qdest = ''
        try:
            time.sleep(0.3)             # 等句柄释放(运行中镜像不可移动)
            qdest = _quarantine_file(image_path, 'ABD PE-Infect') or ''
        except Exception:
            qdest = ''
        _queue_chain_report(int(pid), name or os.path.basename(image_path), image_path,
                          [('ABD infection chain: PE rewritten by {} then executed (signed-baseline tamper)'.format(
                              w.get('writer') or '?'), 30)],
                          action='quarantined' if qdest else 'blocked')
        _edr_add_event(int(root), name or os.path.basename(image_path), image_path,
                       'infected_exec', 30,
                       'ABD CONFIRMED PE infection (baseline tamper): {}'.format(image_path))
        _record_interception('ABD-感染链拦截', name or os.path.basename(image_path), image_path,
                             threat_type='pe_infect', confidence=95,
                             engine='ABD行为分析', action='quarantined' if qdest else 'terminated',
                             extra='writer={}; chain={}; quarantine={}'.format(
                                 w.get('writer') or '?', chain_desc,
                                 qdest or 'locked'))
        _edr_log("ABD-HIT INFECT pid={} root={} file={} killed={} quarantined={}".format(
            pid, root, image_path, killed, qdest))
        _notify("Threat Alert",
                "Threat Alert {}".format(os.path.basename(image_path)),
                pid=int(pid or 0), name=name or '', path=image_path)
        with _g_abd_lock:
            _g_abd_pe_writes.pop(pn, None)
    except Exception:
        pass

def _edr_mark_ledger_exit(pid):
    """进程退出: 账本冻结(整链保留全程, 不清分), 供溯源。"""
    try:
        with _g_edr_scores_lock:
            rec = _g_edr_scores.get(int(pid or 0))
            if rec:
                rec['alive'] = False
    except Exception:
        pass

def _edr_get_chain_events(pid, name, path, extra_events=None, related_pids=None):
    """汇总溯源事件: 账本(链主+链上各进程) + 传入事件 + 行为链动作 + 拦截记录。
    返回 [{'ts','et','det','pt','org','name','path'}]。
    org = 实际执行该行为的进程 —— 分数/事件都记在链主账本里, 报告靠它把每条行为
    还原到对应进程卡片上。"""
    rows = []
    pids = set()
    try:
        _ip = int(pid or 0)
    except Exception:
        _ip = 0
    if _ip > 0:
        pids.add(_ip)
    for _p in (related_pids or []):
        try:
            _v = int(_p or 0)
        except Exception:
            continue
        if _v > 0:
            pids.add(_v)
    try:
        _root = int(_edr_root_pid(_ip) or 0)
    except Exception:
        _root = 0
    if _root > 0:
        pids.add(_root)
    # 1) EDR 账本事件(链主账本 + 链上各进程账本)
    try:
        with _g_edr_scores_lock:
            recs = [(k, dict(_g_edr_scores.get(k) or {})) for k in pids]
        for k, rec in recs:
            for ev in (rec.get('events') or [])[-400:]:
                try:
                    ts, et, det, pt = ev[0], ev[1], ev[2], ev[3]
                except Exception:
                    continue
                org = k
                try:
                    if len(ev) > 4 and ev[4]:
                        org = int(ev[4])
                except Exception:
                    pass
                rows.append({'ts': ts or 0, 'et': str(et or ''), 'pt': int(pt or 0),
                             'det': '[{}] {}'.format(et, det), 'org': int(org),
                             'name': rec.get('name') or '', 'path': rec.get('path') or '',
                             'src': 'ledger'})
    except Exception:
        pass
    # 2) 调用方传入的事件(例如"评分达阈值, 整链已回滚")
    for ev in (extra_events or []):
        try:
            if isinstance(ev, (int, float, str)):
                continue
            if len(ev) == 3:
                d, et, pt = ev
            else:
                d, pt = ev[0], ev[1]
                et = 'violation'
            rows.append({'ts': time.time(), 'et': str(et), 'pt': int(pt or 0),
                         'det': str(d), 'org': _ip, 'name': str(name or ''),
                         'path': str(path or ''), 'src': 'extra'})
        except Exception:
            continue
    # 3) 行为链动作(进程出现/模块加载/处置)
    nodes = []
    try:
        with _g_behavior_lock:
            nodes = [(k, _g_behavior_tree.get(k)) for k in pids]
        for k, node in nodes:
            if not isinstance(node, dict):
                continue
            for a in (node.get('actions') or [])[-200:]:
                rows.append({'ts': a.get('time') or 0, 'et': 'chain', 'pt': 0,
                             'det': '[chain] {} {}'.format(
                                 a.get('action') or '', a.get('detail') or '')[:240],
                             'org': int(k), 'name': node.get('name') or '',
                             'path': node.get('path') or '', 'src': 'action'})
    except Exception:
        pass
    starts = {k:n.get('first_seen',0) for k,n in nodes if n}
    # 4) 拦截记录: 按 PID 归属; 没有 PID 的旧记录仅按完整路径与时间窗关联
    try:
        with _g_intercept_lock:
            recs = list(_g_intercept_records)[-200:]
        _pth = local_path(path)
        _paths = {}
        for k,node in nodes:
            if node:
                _paths.setdefault(local_path(node.get('path')),set()).add(k)
        _now = time.time()
        for r in recs:
            _extra = str(r.get('extra') or '')
            m = re.search(r'\bPID[:=]\s*(\d+)', _extra, re.I)
            _org = int(m.group(1)) if m else 0
            if _org > 0:
                if _org not in pids or (r.get('time') or 0)<starts.get(_org,0):
                    continue
            else:
                _ts = float(r.get('time') or 0)
                if _now - _ts > 900:
                    continue
                _rp = local_path(r.get('path'))
                # Shared evidence below associates PID-less events by exact path only.
                if not _rp or (_rp != _pth and _rp not in _paths):
                    continue
                candidates = _paths.get(_rp,set())
                _org = next(iter(candidates)) if len(candidates)==1 else (_root or _ip)
                if _ts < starts.get(_org,0)-1:
                    continue
                _extra = '[No PID / exact path] ' + _extra
            rows.append({'ts': r.get('time') or 0, 'et': 'intercept',
                         'pt': int(r.get('confidence') or 0),
                         'det': '[intercept] {} | target={}({}) {} | {}'.format(
                             r.get('type') or '', r.get('name') or '', _org,
                             r.get('path') or '', _extra)[:300],
                         'org': _org, 'name': r.get('name') or '',
                         'path': r.get('path') or '', 'src': 'intercept'})
    except Exception:
        pass
    rows.extend(_event_evidence.related(pids, path, _ip, nodes=nodes))
    rows.sort(key=lambda r: (r['ts'] or 0))
    return rows


def _queue_chain_report(pid, name, path, events, action='blocked', *, refresh=False, owners=()):
    pid, owners = int(pid or 0), tuple(owners)
    with _g_behavior_lock:
        stamp = (_g_behavior_tree.get(pid) or {}).get('first_seen')
    def publish(rows):
        with _reports.writer:
            with _g_behavior_lock:
                if stamp and (_g_behavior_tree.get(pid) or {}).get('first_seen')!=stamp:
                    return
            _render_chain(pid,name,path,rows,action,owners)
    _reports.submit((pid,stamp,name,path,action,owners),events or (),publish)


def _edr_report_chain(pid, name, path, events, action='blocked', *, refresh=False, owners=()):
    # All producers update one snapshot. A refresh never allocates a separate report.
    with _reports.writer:
        return _render_chain(int(pid or 0), name, path, events, action, owners)


def _refresh_chain(pid):
    with _reports.writer:
        with _g_behavior_lock:
            node = dict(_g_behavior_tree.get(pid) or {})
        if not node:
            return
        if any(pid in e['ids'] and (e['ids'].get(pid) == node.get('first_seen') or
               (not e['ids'].get(pid) and time.monotonic()-e['time'] < 15))
               and time.monotonic()-e['time']<600
               for e in _reports.entries):
            _render_chain(pid,node.get('name',''),node.get('path',''),[], 'reported', ())


def _render_chain(pid, name, path, events, action, owners):
    global _g_last_chain_html
    with _g_behavior_lock:
        tree = {k:dict(v) for k,v in _g_behavior_tree.items() if isinstance(k,int) and k>0}
    if not pid:
        pid = resolve_owner(tree,path,owners)
    _rk = root_of(tree,pid)
    try:
        os.makedirs(LINE_REPORT_DIR, exist_ok=True)
        _re = re
        esc = _html_esc

        def _attr(v):
            return _html_esc(v).replace("'", '&#39;').replace('\n', ' ')
        total_score = 0
        try:
            with _g_edr_scores_lock:
                total_score = int((_g_edr_scores.get(pid) or {}).get('score', 0) or 0)
                if _rk != pid:
                    total_score = max(total_score, int((_g_edr_scores.get(_rk) or {}).get('score', 0) or 0))
        except Exception:
            total_score = 0

        def _t(ts, fmt='%H:%M:%S'):
            try:
                return time.strftime(fmt, time.localtime(float(ts or 0)))
            except Exception:
                return '-'

        # ---------- 4. HTML 片段 ----------
        _ET_LABEL = {
            'file_op': 'File Op', 'filecreate': 'File Create', 'filewrite': 'File Write',
            'filedelete': 'File Delete', 'filemodify': 'File Modify', 'filedrop': 'File Drop',
            'driver_drop': 'Driver Drop', 'dll_drop': 'DLL Drop', 'mal_drop': 'Malware Drop',
            'registryset': 'Registry Set', 'registrydelete': 'Registry Delete',
            'registry_sensitive': 'Registry Sensitive', 'persistence': 'Persistence',
            'privilege': 'Privilege Esc', 'uac_bypass': 'UAC Bypass', 'injection': 'Injection',
            'injection_suspect': 'Injection Suspect', 'lsass_access': 'LSASS Access',
            'hollowing': 'Process Hollowing', 'task_sched': 'Task Schedule', 'c2': 'C2 Connect',
            'dnsquery': 'DNS Query', 'netconnect': 'Network Connect', 'imageload': 'Image Load',
            'violation': 'Violation', 'ransom_op': 'Ransomware Op', 'processexit': 'Process Exit',
            'av_tamper': 'AV Tamper', 'cred_dump': 'Credential Dump', 'script_run': 'Script Run',
            'shared_clue': 'Shared Threat Evidence', 'intercept': 'Interception', 'ioa': 'IOA Correlation', 'chain': 'Chain Action',
            'infected_exec': 'Infected Exec', 'pe_infect_write': 'PE Infect Write',
            'dropper': 'Dropper', 'defense_tamper': 'Defense Tamper', 'process': 'Process Start',
        }
        _ET_KIND = {
            'file_op': 'FILE', 'filecreate': 'FILE', 'filewrite': 'FILE', 'filedelete': 'FILE',
            'filemodify': 'FILE', 'filedrop': 'FILE', 'driver_drop': 'DRIVER', 'dll_drop': 'DLL',
            'mal_drop': 'MALWARE', 'registryset': 'REG', 'registrydelete': 'REG',
            'registry_sensitive': 'REG', 'persistence': 'PERSIST', 'c2': 'NET',
            'dnsquery': 'NET', 'netconnect': 'NET', 'injection': 'INJECT',
            'injection_suspect': 'INJECT', 'hollowing': 'INJECT', 'lsass_access': 'CRED',
            'cred_dump': 'CRED', 'privilege': 'PRIV', 'uac_bypass': 'PRIV', 'task_sched': 'PERSIST',
            'ransom_op': 'RANSOM', 'av_tamper': 'TAMPER', 'defense_tamper': 'TAMPER',
            'shared_clue': 'EVIDENCE', 'violation': 'RULE', 'intercept': 'INTERCEPT', 'ioa': 'CORRELATE', 'chain': 'CHAIN',
            'script_run': 'SCRIPT', 'processexit': 'PROCESS', 'imageload': 'IMAGE',
            'infected_exec': 'INFECT', 'pe_infect_write': 'INFECT', 'dropper': 'DROPPER',
        }
        _ACTION_EN = {'terminated': 'Terminated', 'blocked': 'Blocked', 'rolled back': 'Rolled back',
                      'quarantined': 'Quarantined', 'detected': 'Detected', 'reported': 'Reported'}

        def _op_parts(et, det):
            """把一条行为拆成 (做了什么, 具体对象)。对象优先取命令行/文件/注册表/网络地址。"""
            d = str(det or '')
            pfx = '[' + str(et or '') + '] '
            if d.startswith(pfx):
                d = d[len(pfx):]
            segs = [str(s).strip() for s in d.split(' | ') if str(s).strip()]
            head = segs[0] if segs else (d or str(et or ''))
            obj = ''
            for s in segs[1:]:
                if _re.match(r'cmd\s*:', s, _re.I) or _re.search(
                        r'[A-Za-z]:\\|HKEY_|HK(?:LM|CU|CR|U)\\|https?://|(?:\d{1,3}\.){3}\d{1,3}', s):
                    obj = s
                    break
            if not obj:
                for s in segs[1:]:
                    if len(s) >= 16:
                        obj = s
                        break
            if not obj:
                m = (_re.search(r'[A-Za-z]:\\[^\s"\']{2,}', d)
                     or _re.search(r'(?:HK(?:LM|CU|CR|U)|HKEY_[A-Z_]+)\\[^\s"\']{2,}', d, _re.I)
                     or _re.search(r'(?:(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?|https?://[^\s"\']+)', d))
                if m:
                    obj = m.group(0)
            return head[:200], obj[:300]

        # ---------- 1. 进程拓扑(行为树, 从链主 BFS) ----------
        procs = {}
        order = []

        def _rec_of(p0):
            try:
                with _g_edr_scores_lock:
                    return dict(_g_edr_scores.get(int(p0)) or {})
            except Exception:
                return {}

        def _register(p0, depth, ppid):
            if p0 in procs:
                return
            nd = tree.get(p0) or {}
            rec = _rec_of(p0)
            nm = nd.get('name') or rec.get('name') or ''
            pp = nd.get('path') or rec.get('path') or ''
            if p0 in (pid, _rk):
                nm = nm or (name or '')
                pp = pp or (path or '')
            if not nm and pp:
                nm = os.path.basename(pp)
            if nd and 'alive' in nd:
                alive = nd.get('alive')
            else:
                alive = rec.get('alive')
            procs[p0] = {'pid': p0, 'name': nm or 'Unknown.exe', 'path': pp or '',
                         'ppid': int(ppid or 0), 'alive': alive, 'depth': int(depth),
                         'score': int(rec.get('score', 0) or 0), 'ops': [],
                         'children': [], 'more': 0, 'x': 0, 'y': 0, 'h': 0, 'rel': False}
            order.append(p0)

        # The same verified parent links drive scoring and drawing. PID 0 is never a root of live processes.
        kids = {}
        for child in tree:
            parent = parent_of(tree,child)
            if parent and child != _rk:
                kids.setdefault(parent,[]).append(child)
        queue = [(_rk,0)]
        for current, depth in queue:
            if current in procs:
                continue
            _register(current,depth,parent_of(tree,current))
            procs[current]['children'] = kids.get(current,[])
            queue.extend((child,depth+1) for child in kids.get(current,[]))
        rows = _edr_get_chain_events(pid, name, path, events, related_pids=list(procs))
        entry, previous = _reports.prepare(tree,procs,_rk,path,action,rows,total_score,LINE_REPORT_DIR)
        rows, action, total_score = entry['rows'],entry['action'],entry['score']
        procs[_rk]['score'] = total_score
        tl = []
        for _r in rows:
            _tgt = int(_r.get('org') or 0)
            if _tgt not in procs:
                _tgt = _rk if _rk in procs else (order[0] if order else 0)
            if _tgt not in procs:
                continue
            _r['tgt'] = _tgt
            tl.append(_r)
        for _r in tl:
            _h, _o = _op_parts(_r['et'], _r['det'])
            procs[_r['tgt']]['ops'].append({'ts': _r['ts'], 'et': _r['et'], 'det': _r['det'],
                                            'pt': _r['pt'], 'head': _h, 'obj': _o,
                                            'ledger': _r['src']=='ledger'})
        for _p0 in order:
            _ops = procs[_p0]['ops']
            _ops.sort(key=lambda o: (o['ts'] or 0))
            _contrib = sum(o['pt'] for o in _ops if o['ledger'] and o['pt'] > 0)
            procs[_p0]['contrib'] = _contrib
            if _p0 == _rk:
                procs[_p0]['score'] = max(int(procs[_p0]['score'] or 0),
                                          int(total_score or 0))
            else:
                procs[_p0]['score'] = max(int(procs[_p0]['score'] or 0), _contrib)
            procs[_p0]['all_ops'] = _ops
            if len(_ops) > 14:
                procs[_p0]['more'] = len(_ops) - 14
                # Reserve visible slots for late cross-module findings without changing the score.
                clues = [op for op in _ops[14:] if op['et'] == 'shared_clue'][-4:]
                procs[_p0]['ops'] = _ops[:14-len(clues)] + clues

        # ---------- 3. 卡片尺寸 + 树形布局 ----------
        CARD_W, OP_H_T, OP_H_S, HEAD_H, EXEC_H = 372, 56, 38, 62, 96
        PAD, VGAP = 28, 26
        COL_X = CARD_W + 96

        def _card_h(p0):
            ops = procs[p0]['ops']
            if not ops:
                return HEAD_H + 30
            return (HEAD_H + sum(OP_H_T if o.get('obj') else OP_H_S for o in ops)
                    + (24 if procs[p0]['more'] else 4))

        _cursor = {}
        _placed = set()

        def _place(p0, depth):
            if p0 in _placed:
                return
            _placed.add(p0)
            h = _card_h(p0)
            kk = [c for c in procs[p0]['children'] if c not in _placed]
            if kk:
                for c in kk:
                    _place(c, depth + 1)
                _tops = [procs[c]['y'] for c in kk]
                _bots = [procs[c]['y'] + procs[c]['h'] for c in kk]
                y = (min(_tops) + max(_bots) - h) / 2.0
            else:
                y = _cursor.get(depth, PAD)
            y = max(y, _cursor.get(depth, PAD))
            procs[p0]['x'] = PAD + depth * COL_X
            procs[p0]['y'] = int(round(y))
            procs[p0]['h'] = h
            _cursor[depth] = procs[p0]['y'] + h + VGAP

        _place(_rk if _rk in procs else order[0], 0)
        _maxdepth = max(procs[p0]['depth'] for p0 in order)
        _ex_x = PAD + (_maxdepth + 1) * COL_X
        _yb = max(procs[p0]['y'] + procs[p0]['h'] for p0 in order)
        _ex_y = max(PAD, int((PAD + _yb - EXEC_H) / 2))
        W = _ex_x + CARD_W + PAD
        H = max(_yb, _ex_y + EXEC_H) + PAD

        def _score_txt(p0):
            sc = int(procs[p0]['score'] or 0)
            return '{}/{}'.format(sc, EDR_SCORE_THRESHOLD) if p0 == _rk else '{} pts'.format(sc)

        def _sev_of(p0):
            sc = int(procs[p0]['score'] or 0)
            pct = max(1, min(100, int(round(sc * 100.0 / max(1, EDR_SCORE_THRESHOLD))))) if sc else 0
            if pct >= 60:
                return 'high', pct
            if pct >= 30:
                return 'med', pct
            if pct > 0:
                return 'low', pct
            return 'none', pct

        def _op_html(op):
            head = op.get('head') or ''
            obj = op.get('obj') or ''
            pt = int(op['pt'] or 0)
            kind = _ET_KIND.get(op['et'], 'BEHAVIOR')
            label = _ET_LABEL.get(op['et'], op['et'] or 'Event')
            tip = '{} | Behavior: {} | {}'.format(_t(op['ts'], '%Y-%m-%d %H:%M:%S'), label,
                                                 head + ((' | ' + obj) if obj else ''))
            # 拦截记录的 confidence 不是 EDR 计分, 别显示成 "+90 分" 误导用户
            _pts_html = ("<div class='opts conf' title='Interception confidence'>{0}%</div>".format(pt)
                         if op['et'] == 'intercept' else
                         "<div class='opts{0}'>+{1}</div>".format('' if pt > 0 else ' zero', pt))
            return ("<div class='op sev{3}' style='height:{6}px' data-tip='{0}'>"
                    "<span class='dot'></span><div class='opb'><div class='ohd'>{1}{2}</div>{4}</div>"
                    "{5}</div>").format(
                        _attr(tip[:600]),
                        "<span class='okind'>" + esc(kind) + "</span>",
                        esc(head),
                        '-h' if pt >= 10 else ('-m' if pt >= 5 else ('-l' if pt > 0 else '-n')),
                        ("<div class='oob'>" + esc(obj) + "</div>") if obj else '',
                        _pts_html, 56 if obj else 38)

        card_parts = []
        details = {}
        for _p0 in order:
            pr = procs[_p0]
            sev, pct = _sev_of(_p0)
            alive = pr['alive']
            if alive is True:
                st, stc = 'Running', 'on'
            elif alive is False:
                st, stc = 'Exited', 'off'
            else:
                st, stc = 'Unknown', 'unk'
            ops_html = ''.join(_op_html(op) for op in pr['ops'])
            if not pr['ops']:
                ops_html = ("<div class='noop'>No direct behavior recorded (score comes from other processes in this chain)</div>"
                            if (_p0 == _rk and total_score > 0) else
                            "<div class='noop'>No behavior events recorded</div>")
            if pr['more']:
                ops_html += "<div class='moire'>+{} more behaviors not expanded - see the timeline below</div>".format(pr['more'])
            dk = 'proc:{}'.format(_p0)
            details[dk] = []
            for op in pr['all_ops']:
                _h, _o = _op_parts(op['et'], op['det'])
                details[dk].append([_t(op['ts'], '%Y-%m-%d %H:%M:%S'),
                                    '{} | {}'.format(_ET_LABEL.get(op['et'], op['et']),
                                                     (_h + (' | ' + _o if _o else ''))[:500]),
                                    '' if op['et'] == 'intercept' else int(op['pt'] or 0)])
            if not details[dk]:
                details[dk] = [[_t(time.time(), '%Y-%m-%d %H:%M:%S'),
                                pr['path'] or '(no path recorded)', int(pr['score'] or 0)]]
            tip = '{} (PID {}) | {} | score {} | {} behaviors'.format(
                pr['name'], _p0, pr['path'] or '-', _score_txt(_p0), len(pr['ops']))
            card_parts.append(
                "<div class='card sev-{2}' data-key='{3}' data-label='{4}' data-tip='{5}' "
                "style='left:{0}px;top:{1}px;width:{6}px;height:{7}px'>"
                "<div class='chdr'><div class='crow1'><span class='cname'>{8}</span>"
                "<span class='cscore'>{9}</span></div>"
                "<div class='crow2'><span class='pill p-{10}'>{11}</span>"
                "<span class='pill'>PID {12}</span><span class='pill risk-{2}'>{13}% RISK</span></div></div>"
                "<div class='cops'>{14}</div></div>".format(
                    pr['x'], pr['y'], sev, dk, _attr('{} (PID {})'.format(pr['name'], _p0)), _attr(tip),
                    CARD_W, pr['h'], esc(pr['name']), _score_txt(_p0), stc, esc(st),
                    _p0, pct, ops_html))

        # 处置结果节点
        _act_en = _ACTION_EN.get(str(action), str(action))
        details['exec'] = [[_t(time.time(), '%Y-%m-%d %H:%M:%S'),
                            'Action: {} | chain score {}/{}'.format(action, total_score, EDR_SCORE_THRESHOLD),
                            int(total_score or 0)]]
        card_parts.append(
            "<div class='card exec' data-key='exec' data-label='Disposition' data-tip='{6}' "
            "style='left:{0}px;top:{1}px;width:{2}px;height:{3}px'>"
            "<div class='exh'>DISPOSITION</div><div class='exa'>{4}</div>"
            "<div class='exm'>{5}</div></div>".format(
                _ex_x, _ex_y, CARD_W, EXEC_H, esc(_act_en), esc(str(action)),
                _attr('Chain score {}/{} | {}'.format(total_score, EDR_SCORE_THRESHOLD, _act_en))))

        # 连线: 父->子(带关系标签); 叶子->处置结果
        def _edge_label(pp, ch):
            """父子关系证据: 父进程释放了子进程的镜像文件 -> drop & run; 同镜像 -> same image。"""
            a = procs.get(pp) or {}
            b = procs.get(ch) or {}
            bp = str(b.get('path') or '')
            ap = str(a.get('path') or '')
            if not bp:
                return ''
            _dropped = set()
            for op in (a.get('ops') or []):
                if op['et'] in ('filedrop', 'dll_drop', 'mal_drop', 'driver_drop', 'infected_exec'):
                    m = _re.search(r'[A-Za-z]:\\[^\s"\']+', op.get('det') or '')
                    if m:
                        _dropped.add(os.path.normcase(m.group(0).rstrip(' .;')))
            if os.path.normcase(bp) in _dropped:
                return 'drops ' + os.path.basename(bp)
            if not b.get('rel'):
                return ''
            if ap and os.path.basename(ap).lower() == os.path.basename(bp).lower():
                return 'same binary'
            return 'related'
        edge_parts = []
        for _p0 in order:
            pr = procs[_p0]
            _pp = pr['ppid']
            if _pp in procs and _pp != _p0:
                x1 = procs[_pp]['x'] + CARD_W
                y1 = procs[_pp]['y'] + procs[_pp]['h'] // 2
                x2 = pr['x']
                y2 = pr['y'] + pr['h'] // 2
                _dx = max(36, int((x2 - x1) * 0.45))
                edge_parts.append(
                    "<path d='M{0},{1} C{2},{1} {3},{4} {5},{4}' class='e-{6}'/>".format(
                        x1, y1, x1 + _dx, x2 - _dx, y2, x2, _sev_of(_p0)[0]))
                _lbl = _edge_label(_pp, _p0)
                if _lbl:
                    edge_parts.append(
                        "<text class='elab' x='{0}' y='{1}' text-anchor='middle'>{2}</text>".format(
                            int((x1 + x2) / 2), int((y1 + y2) / 2) - 5, esc(_lbl)))
        _leaf_x = max(procs[_p0]['x'] for _p0 in order)
        for _p0 in order:
            pr = procs[_p0]
            if pr['x'] == _leaf_x:
                x1 = pr['x'] + CARD_W
                y1 = pr['y'] + pr['h'] // 2
                edge_parts.append(
                    "<path d='M{0},{1} C{2},{1} {3},{4} {5},{4}' class='e-exec'/>".format(
                        x1, y1, x1 + 60, _ex_x - 60, _ex_y + EXEC_H // 2, _ex_x))

        # ---------- 5. 下方表格 ----------
        tl_rows = []
        for _r in tl:
            _h, _o = _op_parts(_r['et'], _r['det'])
            _py = procs.get(_r['tgt']) or {}
            tl_rows.append(
                "<tr data-pid='{2}' data-source='{8}'><td class='mono'>{0}</td><td class='pc'>{1}<span class='pid'>PID {2}</span></td>"
                "<td><span class='tag'>{3}</span></td><td class='det'><div class='dh'>{4}</div>{5}</td>"
                "<td class='num{6}'>{7}</td></tr>".format(
                    _t(_r['ts'], '%H:%M:%S'), esc(_py.get('name') or '-'), _r['tgt'],
                    esc(_ET_LABEL.get(_r['et'], _r['et'])), esc(_h),
                    ("<div class='dobj'>" + esc(_o) + "</div>") if _o else '',
                    '' if _r['pt'] > 0 else ' z',
                    ('<span class="conf">{}</span>'.format(_r['pt']) if _r['et'] == 'intercept'
                     else '+{}'.format(_r['pt'])), _attr(_r.get('src', ''))))
        proc_rows = ''.join(
            "<tr><td class='pc'>{0}</td><td class='mono'>{1}</td><td>{2}</td>"
            "<td class='mono'>{3}</td><td class='pathcell'>{4}</td></tr>".format(
                esc(procs[_p0]['name']), _p0,
                ('<span class="pill p-on">Running</span>' if procs[_p0]['alive'] is True else
                 ('<span class="pill p-off">Exited</span>' if procs[_p0]['alive'] is False else
                  '<span class="pill">Unknown</span>')),
                _score_txt(_p0), esc(procs[_p0]['path'] or '-')) for _p0 in order)
        _stats = {}
        for _r in tl:
            if _r['et'] in ('intercept', 'chain'):
                continue          # 拦截记录/链动作不是计分规则
            _s = _stats.setdefault(_ET_LABEL.get(_r['et'], _r['et']), [0, 0])
            _s[0] += 1
            _s[1] += int(_r['pt'] or 0)
        _rules_sorted = sorted(_stats.items(), key=lambda kv: -kv[1][1])
        rule_rows = ''.join(
            "<tr><td><b>{0}</b></td><td>{1}</td><td class='num'>{2}</td></tr>".format(
                esc(k), v[0], v[1]) for k, v in _rules_sorted)
        hits = ''.join("<span class='hit'>{0}<b>{1}</b></span>".format(esc(k), v[0])
                       for k, v in _rules_sorted[:8])
        if not hits:
            hits = "<span class='hit none'>No scoring behaviors recorded</span>"
        dropped = []
        try:
            with _g_dropped_files_lock:
                for _k in procs:
                    for _f in sorted(_g_dropped_files.get(int(_k or 0)) or {}):
                        if _f not in dropped:
                            dropped.append(_f)
        except Exception:
            pass
        for _r in tl:
            if _r['et'] in ('filedrop', 'driver_drop', 'dll_drop', 'mal_drop', 'infected_exec'):
                _m = _re.search(r'[A-Za-z]:\\[^\r\n"\']+', _r['det'] or '')
                if _m:
                    _fp = _m.group(0).rstrip(' .;')
                    if _fp not in dropped:
                        dropped.append(_fp)
        dropped = dropped[:60]
        drop_html = ''.join("<li>{}</li>".format(esc(f)) for f in dropped) or "<li class='none'>(none)</li>"
        _first_ts = tl[0]['ts'] if tl else time.time()
        _root = procs.get(_rk) or (procs.get(order[0]) if order else {})
        _root_name = _root.get('name') or name or 'Unknown.exe'
        _risk_pct = _sev_of(_rk)[1] if _rk in procs else 0
        _narrative = ("{} (PID {}) triggered {} behavior records at {} - chain score {}/{}; "
                      "disposition: {}.").format(
            _root_name, _root.get('pid', _rk), len(tl), _t(_first_ts, '%Y-%m-%d %H:%M:%S'),
            total_score, EDR_SCORE_THRESHOLD, _act_en)

        css = (
            "*{box-sizing:border-box}"
            "body{margin:0;padding:22px 26px 46px;background:#f4f6f9;color:#1b2733;"
            "font-family:'Segoe UI','Microsoft YaHei',sans-serif;font-size:13px;line-height:1.5}"
            "h1{font-size:22px;margin:0;color:#0b3d91}"
            "h2{font-size:14px;margin:26px 0 10px;color:#334155;display:flex;align-items:center;gap:8px}"
            "h2:before{content:'';width:3px;height:14px;background:#1565c0;border-radius:2px}"
            ".hd{display:flex;gap:18px;align-items:flex-start;justify-content:space-between;flex-wrap:wrap}"
            ".hdmeta{color:#64748b;font-size:12px;margin-top:6px;word-break:break-all}"
            ".hdmeta b{color:#1b2733}"
            ".badge{background:#c62828;color:#fff;padding:3px 12px;border-radius:999px;"
            "font-size:11.5px;font-weight:700;letter-spacing:.3px;white-space:nowrap}"
            ".hdr{display:flex;flex-direction:column;align-items:flex-end;gap:8px}"
            ".meter{display:flex;align-items:center;gap:9px;font-size:11.5px;color:#475569}"
            ".meter .bar{width:180px;height:8px;background:#e2e8f0;border-radius:999px;overflow:hidden}"
            ".meter .bar i{display:block;height:100%;background:linear-gradient(90deg,#ef6c00,#c62828)}"
            ".narr{margin:14px 0 4px;background:#fff;border:1px solid #e2e8f0;border-left:3px solid #c62828;"
            "border-radius:10px;padding:10px 14px;font-size:12.5px;color:#334155}"
            ".stats{display:flex;gap:10px;margin:14px 0 18px;flex-wrap:wrap}"
            ".st{background:#fff;border:1px solid #e6ecf3;border-radius:12px;padding:9px 16px;min-width:104px}"
            ".st b{display:block;font-size:17px;color:#0b3d91;line-height:1.2}"
            ".st span{font-size:10.5px;color:#7b8a9a}"
            ".gwrap{position:relative;background:#fff;border:1px solid #e2e8f0;border-radius:14px;padding:12px}"
            ".ghead{display:flex;align-items:center;gap:10px;padding:2px 4px 10px;flex-wrap:wrap}"
            ".ghead b{font-size:13px;color:#0b3d91}"
            ".ghead span{font-size:11px;color:#8b9aab}"
            ".tools{margin-left:auto;display:flex;gap:6px}"
            ".tools button{background:#fff;border:1px solid #dbe3ec;border-radius:8px;padding:4px 11px;"
            "cursor:pointer;font-size:11.5px;color:#334155}"
            ".tools button:hover{background:#f1f5f9;border-color:#c7d2de}"
            "#vp{position:relative;overflow:hidden;background:#f8fafc;border:1px solid #e8eef5;"
            "border-radius:10px;cursor:grab;user-select:none}"
            "#vp.drag{cursor:grabbing}"
            ".world{position:absolute;left:0;top:0;transform-origin:0 0}"
            ".edges{position:absolute;left:0;top:0;pointer-events:none}"
            ".edges path{fill:none;stroke-width:1.8;opacity:.75}"
            ".e-high{stroke:#c62828}.e-med{stroke:#ef6c00}.e-low{stroke:#2e7d32}.e-none{stroke:#a8b6c5}"
            ".e-exec{stroke:#ef9a9a;stroke-dasharray:6,5}"
            ".elab{font-size:9.5px;fill:#94a3b8;font-family:Segoe UI,Microsoft YaHei,sans-serif}"
            ".card{position:absolute;background:#fff;border:1px solid #e3e9f1;border-left:4px solid #a8b6c5;"
            "border-radius:12px;box-shadow:0 1px 3px rgba(16,32,48,.06);overflow:hidden;cursor:pointer}"
            ".card:hover{box-shadow:0 8px 24px rgba(16,32,48,.14);border-color:#cfd9e4}"
            ".card.sev-high{border-left-color:#c62828}.card.sev-med{border-left-color:#ef6c00}"
            ".card.sev-low{border-left-color:#2e7d32}.card.sev-none{border-left-color:#94a3b8}"
            ".chdr{height:62px;padding:9px 12px 0;border-bottom:1px solid #eef2f7;background:#fbfcfe}"
            ".crow1{display:flex;align-items:baseline;gap:8px}"
            ".cname{font-size:13.5px;font-weight:700;color:#15233b;flex:1;white-space:nowrap;"
            "overflow:hidden;text-overflow:ellipsis}"
            ".cscore{font-size:12.5px;font-weight:700;color:#c62828;white-space:nowrap}"
            ".cscore i{font-style:normal;font-weight:400;color:#94a3b8;font-size:10.5px}"
            ".crow2{display:flex;gap:6px;margin-top:6px;align-items:center}"
            ".pill{background:#eef2f7;color:#56687d;border-radius:6px;padding:1px 7px;font-size:10px;"
            "white-space:nowrap}"
            ".p-on{background:#e8f5e9;color:#2e7d32}.p-off{background:#eceff1;color:#78909c}"
            ".p-unk{background:#fff8e1;color:#b26a00}"
            ".risk-high{background:#fdecea;color:#c62828}.risk-med{background:#fff3e0;color:#ef6c00}"
            ".risk-low{background:#e8f5e9;color:#2e7d32}.risk-none{background:#eceff1;color:#78909c}"
            ".cops{height:calc(100% - 62px);overflow:hidden}"
            ".op{display:flex;gap:7px;align-items:flex-start;height:38px;padding:6px 10px 6px 9px;"
            "border-bottom:1px solid #f2f5f9}"
            ".op:last-child{border-bottom:none}"
            ".op:hover{background:#f8fbff}"
            ".dot{width:7px;height:7px;border-radius:50%;margin-top:6px;flex:0 0 7px;background:#a8b6c5}"
            ".sev-h .dot{background:#c62828}.sev-m .dot{background:#ef6c00}.sev-l .dot{background:#2e7d32}"
            ".opb{flex:1;min-width:0}"
            ".ohd{font-size:11.5px;line-height:16px;font-weight:600;color:#1e293b;white-space:nowrap;overflow:hidden;"
            "text-overflow:ellipsis}"
            ".okind{display:inline-block;font-size:8.5px;font-weight:700;letter-spacing:.5px;color:#64748b;"
            "background:#eef2f7;border-radius:4px;padding:0 4px;margin-right:5px;vertical-align:1px}"
            ".oob{font-size:10.5px;color:#64748b;line-height:13px;margin-top:1px;display:-webkit-box;"
            "-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden;word-break:break-all}"
            ".opts{font-size:11px;font-weight:700;color:#c62828;min-width:28px;text-align:right;margin-top:1px}"
            ".opts.zero{color:#b0bec5;font-weight:500}"
            ".opts.conf{color:#78909c;font-weight:600;font-size:10px;background:#eef2f7;border-radius:5px;"
            "padding:0 5px;text-align:center}"
            ".conf{color:#78909c;font-weight:600;background:#eef2f7;border-radius:5px;padding:0 6px;"
            "font-size:10px}"
            ".noop{height:30px;padding:7px 12px;font-size:11px;color:#94a3b8}"
            ".moire{height:24px;padding:3px 12px;font-size:10px;color:#8b9aab;background:#fafbfd}"
            ".card.exec{border-left-color:#b71c1c;background:#fffafa;display:flex;flex-direction:column;"
            "justify-content:center;padding:0 16px;cursor:default}"
            ".exh{font-size:11px;color:#78909c;letter-spacing:.6px}"
            ".exa{font-size:17px;font-weight:700;color:#b71c1c;margin:2px 0}"
            ".exm{font-size:10.5px;color:#94a3b8}"
            ".legend{display:flex;gap:14px;flex-wrap:wrap;padding:9px 4px 0;font-size:10.5px;color:#7b8a9a}"
            ".legend i{display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:4px}"
            "#tip{position:fixed;display:none;z-index:60;max-width:420px;background:#1e293b;color:#e2e8f0;"
            "font-size:11.5px;line-height:1.5;padding:8px 11px;border-radius:8px;pointer-events:none;"
            "box-shadow:0 8px 24px rgba(0,0,0,.28);word-break:break-all}"
            "#menu{position:absolute;display:none;right:12px;top:52px;width:344px;max-height:320px;"
            "overflow:auto;background:#fff;border:1px solid #dfe7f0;border-radius:12px;z-index:20;"
            "box-shadow:0 12px 34px rgba(16,32,48,.18);padding:12px}"
            "#menu .mh{display:flex;align-items:center;gap:8px;margin-bottom:6px}"
            "#menu .mh h3{margin:0;font-size:12.5px;color:#0b3d91;flex:1;word-break:break-all}"
            "#mclose{border:none;background:#eef2f7;color:#475569;width:22px;height:22px;border-radius:6px;"
            "cursor:pointer;font-size:13px;line-height:1}"
            ".mi{border-top:1px solid #f1f5f9;padding:6px 0;font-size:11px;position:relative}"
            ".mi:first-child{border-top:none}"
            ".mi .t{color:#94a3b8;font-size:10px}"
            ".mi .d{color:#334155;margin-top:1px;word-break:break-all}"
            ".mi .p{position:absolute;right:0;top:6px;color:#c62828;font-weight:700}"
            "table{width:100%;border-collapse:collapse;background:#fff;border:1px solid #e6ecf3;"
            "border-radius:10px;overflow:hidden}"
            "th{background:#f7f9fc;color:#64748b;font-size:10.5px;text-align:left;font-weight:600;"
            "padding:7px 10px;border-bottom:1px solid #e6ecf3;white-space:nowrap}"
            "td{padding:7px 10px;border-bottom:1px solid #f3f6fa;font-size:11.5px;vertical-align:top}"
            "tr:last-child td{border-bottom:none}"
            ".mono{font-family:'Consolas','Microsoft YaHei',monospace;color:#64748b;white-space:nowrap}"
            ".pc{font-weight:600;color:#1e293b}.pc .pid{display:block;color:#94a3b8;font-weight:400;"
            "font-size:10px}"
            ".tag{display:inline-block;background:#eef2f7;color:#475569;border-radius:6px;padding:1px 7px;"
            "font-size:10px;white-space:nowrap}"
            ".det .dh{color:#1e293b;font-weight:600;word-break:break-word}"
            ".det .dobj{color:#64748b;font-size:10.5px;margin-top:2px;word-break:break-all}"
            ".num{text-align:right;font-weight:700;color:#c62828;white-space:nowrap}"
            ".num.z{color:#b0bec5;font-weight:500}"
            ".pathcell{font-family:'Consolas',monospace;font-size:10px;color:#64748b;word-break:break-all}"
            ".hits{display:flex;gap:8px;flex-wrap:wrap;margin:0 0 12px}"
            ".hit{background:#fff1f0;border:1px solid #ffd7d3;color:#b3261e;border-radius:999px;"
            "padding:2px 10px;font-size:11px}"
            ".hit b{background:#c62828;color:#fff;border-radius:999px;padding:0 6px;margin-left:6px;"
            "font-size:10px}"
            ".hit.none{background:#f1f5f9;border-color:#e2e8f0;color:#94a3b8}"
            ".files{margin:0;padding:0;list-style:none;background:#fff;border:1px solid #e6ecf3;"
            "border-radius:10px;overflow:hidden}"
            ".files li{padding:6px 12px;border-bottom:1px solid #f3f6fa;font-family:'Consolas',monospace;"
            "font-size:10.5px;color:#475569;word-break:break-all}"
            ".files li:last-child{border-bottom:none}"
            ".files li.none{color:#94a3b8;font-family:inherit}"
            ".foot{margin-top:26px;color:#94a3b8;font-size:10.5px;text-align:right}"
        )
        js = (
            "(function(){"
            "var vp=document.getElementById('vp'),world=document.getElementById('world'),"
            "tip=document.getElementById('tip'),menu=document.getElementById('menu'),"
            "mt=document.getElementById('mt'),mb=document.getElementById('mb');"
            "var W=__W__,H=__H__;var D=__DETAILS__;var sc=1,tx=0,ty=0,drag=null,moved=false;"
            "function apply(){world.style.transform='translate('+tx+'px,'+ty+'px) scale('+sc+')';}"
            "function fit(){var w=vp.clientWidth-28,h=vp.clientHeight-28;if(w<=0||h<=0)return;"
            "sc=Math.min(1,w/W,h/H);if(sc<0.25)sc=0.25;"
            "tx=Math.max(6,(vp.clientWidth-W*sc)/2);ty=Math.max(6,(vp.clientHeight-H*sc)/2);apply();}"
            "function zoom(f,px,py){var n=Math.max(0.25,Math.min(2.5,sc*f));"
            "if(px==null){px=vp.clientWidth/2;py=vp.clientHeight/2;}"
            "tx=px-(px-tx)*(n/sc);ty=py-(py-ty)*(n/sc);sc=n;apply();}"
            "function esc(s){var d=document.createElement('div');d.textContent=s==null?'':String(s);"
            "return d.innerHTML;}"
            "function showTip(t,x,y){if(!t){tip.style.display='none';return;}"
            "tip.textContent=t;tip.style.display='block';var r=tip.getBoundingClientRect(),"
            "L=x+16,T=y+16;if(L+r.width>window.innerWidth-10)L=x-r.width-16;"
            "if(T+r.height>window.innerHeight-10)T=y-r.height-16;"
            "tip.style.left=Math.max(8,L)+'px';tip.style.top=Math.max(8,T)+'px';}"
            "function showMenu(k,label){var rows=D[k]||[];mt.textContent=label||k;"
            "mb.innerHTML=rows.length?rows.map(function(r){return \"<div class='mi'>\"+(r[2]===''?'':\"<span class='p'>+\"+r[2]+\"</span>\")+\"<div class='t'>\"+esc(r[0])+\"</div><div class='d'>\"+esc(r[1])+\"</div></div>\";}).join(''):\"<div class='mi'><div class='d'>(no detail)</div></div>\";"
            "menu.style.display='block';}"
            "function hideMenu(){menu.style.display='none';}"
            "document.querySelectorAll('[data-key]').forEach(function(el){"
            "el.addEventListener('click',function(e){e.stopPropagation();if(moved)return;"
            "showMenu(el.getAttribute('data-key'),el.getAttribute('data-label'));});"
            "el.addEventListener('mousemove',function(e){showTip(el.getAttribute('data-tip'),e.clientX,e.clientY);});"
            "el.addEventListener('mouseleave',function(){tip.style.display='none';});});"
            "vp.addEventListener('mousedown',function(e){drag={x:e.clientX,y:e.clientY,tx:tx,ty:ty};"
            "moved=false;vp.classList.add('drag');});"
            "window.addEventListener('mousemove',function(e){if(!drag)return;"
            "var dx=e.clientX-drag.x,dy=e.clientY-drag.y;if(Math.abs(dx)+Math.abs(dy)>4)moved=true;"
            "tx=drag.tx+dx;ty=drag.ty+dy;apply();});"
            "window.addEventListener('mouseup',function(){drag=null;vp.classList.remove('drag');});"
            "vp.addEventListener('wheel',function(e){e.preventDefault();var r=vp.getBoundingClientRect();"
            "zoom(e.deltaY<0?1.12:0.9,e.clientX-r.left,e.clientY-r.top);},{passive:false});"
            "vp.addEventListener('click',function(e){if(!e.target.closest('[data-key]'))hideMenu();});"
            "document.getElementById('mclose').addEventListener('click',hideMenu);"
            "document.addEventListener('keydown',function(e){if(e.key==='Escape')hideMenu();});"
            "document.querySelectorAll('#tools button').forEach(function(b){b.addEventListener('click',function(){"
            "var a=b.getAttribute('data-act');if(a==='in')zoom(1.2);else if(a==='out')zoom(0.83);"
            "else if(a==='fit')fit();else{sc=1;tx=0;ty=0;apply();}});});"
            "var search=document.getElementById('clue-search'),shared=document.getElementById('clue-only');"
            "var rows=Array.from(document.querySelectorAll('#timeline tbody tr')).map(function(row){"
            "return [row,row.textContent.toLowerCase()];});"
            "function filterClues(){var q=search.value.trim().toLowerCase(),ids=new Set(),n=0;"
            "rows.forEach(function(pair){var r=pair[0];r.hidden=(shared.checked&&r.dataset.source!=='shared')||pair[1].indexOf(q)<0;"
            "if(!r.hidden){ids.add('proc:'+r.dataset.pid);n++;}});"
            "document.querySelectorAll('.card[data-key]').forEach(function(card){"
            "card.style.outline=(q||shared.checked)&&ids.has(card.dataset.key)?'3px solid #147a72':'';});"
            "document.getElementById('clue-count').textContent=n+' / '+rows.length+' events';}"
            "search.addEventListener('input',filterClues);shared.addEventListener('change',filterClues);filterClues();"
            "window.addEventListener('resize',function(){fit();});"
            "setTimeout(fit,20);window.addEventListener('load',fit);})();"
        )

        _legend = ("<div class='legend'><span><i style='background:#c62828'></i>High (10+ pts)</span>"
                   "<span><i style='background:#ef6c00'></i>Medium (5-9 pts)</span>"
                   "<span><i style='background:#2e7d32'></i>Low (1-4 pts)</span>"
                   "<span><i style='background:#94a3b8'></i>Recorded (0 pts)</span>"
                   "<span><i style='background:#ef9a9a'></i>dashed = converges to disposition</span></div>")
        # 画布高度随内容增长(上限 1000): 旧版固定 720 要么大片空白, 要么把长卡片压到 8px 字
        _vp_h = int(max(240, min(1500, H + 24)))
        _detail_js = json.dumps(details, ensure_ascii=False).replace('</', '<\\/')

        html = []
        html.append("<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>"
                    "<meta name='viewport' content='width=device-width,initial-scale=1'>"
                    "<title>Attack Chain Report - {} (PID {})</title>".format(esc(_root_name), _rk))
        html.append("<meta name='chain-pids' content='{}'>".format(','.join(map(str,order))))
        html.append("<style>" + css + "</style></head><body>")
        html.append(
            "<div class='hd'><div><h1>Attack Chain Report</h1>"
            "<div class='hdmeta'><b>{0}</b> · PID {1} · {2}</div>"
            "<div class='hdmeta'>{3}</div></div>"
            "<div class='hdr'><span class='badge'>{4}</span>"
            "<div class='meter'><span>Chain score</span><div class='bar'><i style='width:{5}%'></i></div>"
            "<b>{6}/{7}</b></div></div></div>".format(
                esc(_root_name), _root.get('pid', _rk), esc(_t(_first_ts, '%Y-%m-%d %H:%M:%S')),
                esc(_root.get('path') or path or '-'), esc(str(action)), min(100, _risk_pct),
                total_score, EDR_SCORE_THRESHOLD))
        html.append("<div class='narr'>" + esc(_narrative) + "</div>")
        html.append("<div class='stats'>"
                    "<div class='st'><b>{}</b><span>Behavior events</span></div>"
                    "<div class='st'><b>{}</b><span>Processes</span></div>"
                    "<div class='st'><b>{}%</b><span>Chain risk</span></div>"
                    "<div class='st'><b>{}</b><span>Generated</span></div></div>".format(
                        len(tl), len(order), _risk_pct, _t(time.time(), '%H:%M:%S')))
        html.append(
            "<div class='gwrap'><div class='ghead'><b>EDR Behavior Chain Topology</b>"
            "<span>Each card lists what that process actually did - click a card for full details - drag to pan / wheel to zoom</span>"
            "<div class='tools' id='tools'><button data-act='fit'>Fit</button>"
            "<button data-act='in'>+</button><button data-act='out'>−</button>"
            "<button data-act='reset'>Reset</button></div></div>"
            "<div id='vp' style='height:{}px'><div class='world' id='world'>"
            "<svg class='edges' width='{}' height='{}'>{}</svg>{}</div></div>{}</div>".format(
                _vp_h, W, H, ''.join(edge_parts), ''.join(card_parts), _legend))
        html.append("<h2>Attack Timeline</h2>"
                    "<div class='hits'>" + hits + "</div>"
                    "<div style='display:flex;gap:16px;align-items:center;margin:10px 0;flex-wrap:wrap'>"
                    "<input type='search' id='clue-search' aria-label='Search events' placeholder='PID, path, module or technique' "
                    "style='padding:8px 12px;width:300px;border:1px solid #c7d2de;border-radius:8px'>"
                    "<label><input type='checkbox' id='clue-only'> Shared evidence only</label>"
                    "<span id='clue-count' aria-live='polite'></span></div>"
                    "<table id='timeline'><thead><tr><th>Time</th><th>Process</th><th>Behavior</th>"
                    "<th>What it did</th><th style='text-align:right'>Points</th></tr></thead><tbody>"
                    + ''.join(tl_rows) + "</tbody></table>")
        html.append("<h2>Processes</h2><table><thead><tr><th>Process</th><th>PID</th><th>State</th>"
                    "<th>Score</th><th>Path</th></tr></thead><tbody>" + proc_rows + "</tbody></table>")
        html.append("<h2>Hit Rules</h2><table><thead><tr><th>Behavior</th><th>Count</th>"
                    "<th style='text-align:right'>Total</th></tr></thead><tbody>" +
                    (rule_rows or "<tr><td colspan='3'>(none)</td></tr>") + "</tbody></table>")
        html.append("<h2>Dropped Files</h2><ul class='files'>" + drop_html + "</ul>")
        html.append("<div class='foot'>Generated by SevenEndPoint EDR · {} · report dir: Line/</div>".format(
            _t(time.time(), '%Y-%m-%d %H:%M:%S')))
        html.append("<div id='tip'></div>"
                    "<div id='menu'><div class='mh'><h3 id='mt'></h3>"
                    "<button id='mclose' title='Close'>×</button></div><div id='mb'></div></div>"
                    "<script>" + js.replace('__W__', str(int(W))).replace('__H__', str(int(H)))
                    .replace('__DETAILS__', _detail_js) + "</script>")
        html.append("</body></html>")

        fpath = _reports.publish(entry, previous, ''.join(html))
        _g_last_chain_html = fpath
        if not previous:
            _reports.refresh(pid,_refresh_chain)
            _log("[EDR溯源] 攻击链报告已生成: {}".format(fpath))
        _edr_log("REPORT {}({}) -> {} ({} events / {} procs)".format(
            name, pid, fpath, len(tl), len(order)))
        # 只保留最近 100 份报告
        try:
            olds = sorted((f for f in os.scandir(LINE_REPORT_DIR) if
                           f.name.startswith('chain_') and f.name.endswith('.html')),
                          key=lambda f:f.stat().st_mtime)
            for old in olds[:-100]:
                os.remove(old.path)
        except Exception:
            pass
        return fpath
    except Exception as e:
        _log("[EDR溯源] 报告生成失败: {}".format(e))
        return None


def _html_esc(s):
    return (str(s).replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')
            .replace('"', '&quot;'))

def _post_block_event(pid,identity,kind,points,detail,stopped):
    """Keep direct blocks in the journal and check rollback for the stopped instance."""
    image = identity[2]
    with _g_behavior_lock:
        node = _g_behavior_tree.get(pid)
        if not node or node.get('cmd_identity')!=identity:
            return
        members = node.setdefault('stopped_members',{})
        for who,path in stopped:
            child = _g_behavior_tree.get(who)
            if child and local_path(path) and local_path(path)==local_path(child.get('path')):
                members[who] = child['first_seen']
        finished = members.get(pid)==node['first_seen'] or node.get('chain_stopped')==identity
    score = _edr_add_event(pid,ntpath.basename(image),image,kind,points,detail,handled=True,instance=identity)
    if score>=EDR_SCORE_THRESHOLD and (finished or (stopped and _SevenAgentHost._silvox_identity(pid) is None)):
        _edr_enforce_chain(pid,expected=identity)


def _edr_enforce_chain(pid, *, expected=None):
    """Keep the response bound to the same process generation even after a fast block."""
    if g_settings.get('DefenseMode',False):
        return
    with _g_behavior_lock, _g_edr_scores_lock:
        ledger_key = root_of(_g_behavior_tree,pid)
        rec = _g_edr_scores.get(ledger_key)
        if not rec or rec.get('enforced') or rec.get('score',0)<EDR_SCORE_THRESHOLD:
            return
        origin = _g_behavior_tree.get(pid) or {}
        if expected is not None and origin.get('cmd_identity')!=expected:
            return
        if origin.get('command_inflight'):
            # The responder rechecks the threshold after publishing stopped members.
            origin['pending_threshold'] = True
            return
        expected = expected or origin.get('cmd_identity')
        driver_guard = bool(rec.get('has_driver_behavior') or rec.get('has_silvox_behavior') or expected)
        stopped = dict(origin.get('stopped_members',{}))
    rt = getattr(g_window,'_realtime_monitor',None)
    path = origin.get('path') or rec.get('path') or ''
    name = origin.get('name') or rec.get('name') or 'Unknown.exe'
    finished = False
    if expected:
        current = _SevenAgentHost._silvox_identity(pid)
        if current is not None and current!=expected:
            _edr_log(f'STALE origin={pid} root={ledger_key} process identity changed')
            return
        if not current or not origin.get('alive',True) or pid in stopped:
            if not rt or local_path(path)!=local_path(expected[2]):
                return
            if pid not in stopped and time.time()-origin.get('cmd_observed',0)>30:
                return
            finished = True
        else:
            path = current[2]
    elif driver_guard:
        path = rt._get_process_path(pid) if rt else ''
    if driver_guard:
        name = ntpath.basename(path)
        if not path or _drv_protected_process(pid,name,path,rt):
            return
    with _g_behavior_lock, _g_edr_scores_lock:
        if (root_of(_g_behavior_tree,pid)!=ledger_key or _g_edr_scores.get(ledger_key) is not rec
                or rec.get('enforced') or (expected and _g_behavior_tree.get(pid) is not origin)
                or driver_guard!=bool(rec.get('has_driver_behavior') or rec.get('has_silvox_behavior') or expected)):
            return
        if origin.get('command_inflight'):
            origin['pending_threshold'] = True
            return
        # Another member may already be stopping the verified parent and its children.
        # Let that responder publish its stop list before committing a one-shot rollback.
        for who,other in _g_behavior_tree.items():
            if (isinstance(who,int) and other.get('command_inflight') and
                    root_of(_g_behavior_tree,who)==ledger_key):
                other['pending_threshold'] = True
                return
        rec['enforced'] = True
        if expected:
            origin['response_claimed'] = True
    # 0) 收集整条链所有触及的进程: 父链(_terminate_chain 处理) + 全部子孙(此处收集)
    kill_pids = {int(pid or 0)}
    try:
        with _g_behavior_lock:
            stack = [int(pid or 0)]
            seen = set()
            while stack:
                cur = stack.pop()
                if cur in seen:
                    continue
                seen.add(cur)
                node = _g_behavior_tree.get(cur)
                if not node:
                    continue
                for c in (node.get('children') or []):
                    cp = int(c if isinstance(c, int) else (c.get('pid') or 0))
                    if cp > 0 and parent_of(_g_behavior_tree,cp) == cur:
                        stack.append(cp)
                        kill_pids.add(cp)
    except Exception:
        pass
    # Finished refers only to the event origin. Other members may still be alive.
    try:
        chain = []
        if rt and not finished and (not expected or _SevenAgentHost._silvox_identity(pid)==expected):
            chain = rt._terminate_chain(int(pid),name,path,full=True,driver_guard=driver_guard,
                                        expected=expected)
        elif rt and finished and expected:
            anchors = {pid:expected[0]<<32 | expected[1]}
            with _g_behavior_lock:
                for who,stamp in stopped.items():
                    node = _g_behavior_tree.get(who) or {}
                    identity = node.get('chain_stopped')
                    if (identity and node.get('first_seen')==stamp and node.get('chain_anchor')
                            and root_of(_g_behavior_tree,who)==ledger_key):
                        anchors[who] = identity[0]<<32 | identity[1]
            chain = rt._sweep_chain(anchors)
        with _g_behavior_lock:
            for _,who,image,*_ in chain or ():
                node = _g_behavior_tree.get(who)
                if node and local_path(node.get('path'))==local_path(image):
                    stopped[who]=node.get('first_seen')
            # Concurrent command responders publish into different nodes of the same tree.
            for who,node in _g_behavior_tree.items():
                if (isinstance(who,int) and node.get('chain_stopped') and
                        time.time()-node.get('chain_stop_at',0)<=30 and
                        root_of(_g_behavior_tree,who)==ledger_key):
                    stopped[who] = node['first_seen']
    except Exception as e:
        _log("[EDR] 终止进程链失败: {}".format(e))
    if path and not finished:
        _tag_threat_path(path, 'EDR行为判恶: {}'.format(name))
    _edr_log(f"ENFORCE origin={name}({pid}) root={ledger_key} score={rec['score']} "
             f"already_stopped={finished} | {path}")
    # Parent PIDs are eligible only if the original termination actually stopped them.
    with _g_behavior_lock, _g_dropped_files_lock:
        if expected and _g_behavior_tree.get(pid) is not origin:
            _edr_log(f'STALE rollback origin={pid} root={ledger_key} instance changed')
            return
        rollback_pids = {p for p in kill_pids if root_of(_g_behavior_tree,p)==ledger_key}
        rollback_pids.update(p for p,ts in stopped.items() if ts and
            (_g_behavior_tree.get(p) or {}).get('first_seen')==ts and root_of(_g_behavior_tree,p)==ledger_key)
        before = {fp for p in rollback_pids for fp in _g_dropped_files.get(p,{})}
    action = 'terminated' if stopped else 'reported'
    try:
        if rt:
            rt._rollback_chain_drops(rollback_pids,targets=before)
        else:
            _rollback_chain_files(rollback_pids,notify=True)
        remaining = sum(os.path.exists(fp) for fp in before)
        outcome = f'rollback checked={len(before)} remaining={remaining}'
        if before and not remaining:
            action = 'rolled back'
    except Exception as exc:
        outcome = f'rollback failed: {exc}'
        with _g_edr_scores_lock:
            rec['enforced'] = False
    _edr_log(f"ROLLBACK root={ledger_key} origin={pid} members={sorted(rollback_pids)} {outcome}")
    _record_interception('EDR行为评分拦截',name,path,threat_type='Behavior Score',
                        confidence=min(100,rec.get('score',0)),engine='EDR-Ledger',
                        action=action,extra=f'PID:{pid} {outcome}')
    _queue_chain_report(pid,name,path,[('Score threshold reached - '+outcome,0)],action=action)
    _notify("Threat Alert","Threat Alert {}".format(name),pid=pid,name=name,path=path)
    # Preserve the journal and one-shot flag for late evidence. PID reuse clears them.

# ============================ 释放台账 + 恶意判决回溯处置(方案1+2) ============================
# 缺口(用户点破): 释放动作在扫描判不出恶意时"什么都不发生" -> dropper 投放后继续作恶;
# 判毒滞后的文件日后被判恶意时, 没有"谁释放的 -> 回头处置"机制。
# 方案1(台账+回溯): 每个新落盘 PE 记 (路径,时间,归因进程尽力) 24h; 任何文件被判恶意
#   隔离(_quarantine_file 汇聚点) -> 回查台账 -> 处置释放者: 威胁标签循环击杀 + 终止现存实例。
#   dropper 跑了也逃不掉: 其镜像一旦再次出现即被击杀。
# 方案2(释放者计分): 归因成功的释放 -> dropper 行为分(可疑目录+10/其他+5) 入 EDR 账本,
#   与危险命令/持久化/注入等信号 IOA 共振 —— 单次"无害"操作被跨时间累计吸收。
_g_drop_ledger = {}          # path_norm -> dict(ts, pid, name, ppath)
_g_drop_ledger_lock = threading.Lock()
_g_retro_handled = {}        # dropper_path -> ts 回溯处置幂等(10min)
_SYS_GENERATED_FILES_L = None

def _drop_ledger_register(filepath, pid=0, name='', ppath=''):
    """释放台账登记: 新落盘 PE 均记录(归因尽力), 24h 滚动保留。"""
    try:
        if not filepath or ':\\' not in filepath:
            return
        ext = os.path.splitext(filepath)[1].lower()
        if ext not in ('.exe', '.dll', '.sys', '.scr', '.com', '.ocx', '.cpl', '.msi'):
            return
        global _SYS_GENERATED_FILES_L
        if _SYS_GENERATED_FILES_L is None:
            _SYS_GENERATED_FILES_L = {f.lower() for f in _SYS_GENERATED_FILES}
        pl = os.path.normcase(os.path.abspath(filepath))
        if _is_sys_generated_file(pl):
            return
        now = time.time()
        _event_offer(pid, pl, 'DropLedger', urgent=False)
        with _g_drop_ledger_lock:
            _g_drop_ledger[pl] = dict(ts=now, pid=int(pid or 0),
                                      name=str(name or ''), ppath=str(ppath or ''))
            if len(_g_drop_ledger) > 5000:
                for k in [k for k, v in _g_drop_ledger.items() if now - v['ts'] > 86400][:2500]:
                    _g_drop_ledger.pop(k, None)
    except Exception:
        pass

def _drop_ledger_dropper_of(filepath):
    """查释放者: 精确路径优先, 否则同目录最新一条(同批释放归并)。"""
    try:
        pl = os.path.normcase(os.path.abspath(str(filepath or '')))
        now = time.time()
        with _g_drop_ledger_lock:
            ent = _g_drop_ledger.get(pl)
            if ent and ent.get('pid'):
                return dict(ent)
            d = os.path.dirname(pl)
            best = None
            for k, v in _g_drop_ledger.items():
                if v.get('pid') and os.path.dirname(k) == d and now - v['ts'] < 86400:
                    if best is None or v['ts'] > best['ts']:
                        best = v
            return dict(best) if best else None
    except Exception:
        return None

def _retro_drop_recheck(filepath):
    """回溯处置钩子(挂 _quarantine_file): 任何文件被判恶意隔离时, 回查释放台账处置释放者:
    威胁标签(循环击杀, 镜像再现即杀) + 终止现存实例 + 拦截记录 + 通知。"""
    try:
        dropper = _drop_ledger_dropper_of(filepath)
        if not dropper:
            return
        pid = int(dropper.get('pid') or 0)
        if pid <= 4:
            return
        name = dropper.get('name') or ''
        ppath = dropper.get('ppath') or ''
        now = time.time()
        with _g_drop_ledger_lock:
            if now - _g_retro_handled.get(ppath.lower() or str(pid), 0) < 600:
                return
            _g_retro_handled[ppath.lower() or str(pid)] = now
        if _is_own_chain_pid(pid):
            return   # 自家链绝不处置
        if ppath and is_system_path(ppath):
            return   # 系统组件绝不处置
        _tag_threat_path(ppath or (name or 'Dropper'), 'Drop-Retro')
        killed = False
        chain_desc = ''
        rm = getattr(g_window, '_realtime_monitor', None) if g_window else None
        if rm:
            try:
                chain = rm._terminate_chain(pid, name or 'unknown', ppath or '', full=True)
                chain_desc = ' -> '.join('{}({})'.format(n, p) for n, p, _t, _a in chain) or name
                killed = bool(chain)
            except Exception:
                pass
        _log("[回溯处置] {}({}) 释放的 {} 已被判恶意 —— 释放者{}, 链:{}".format(
            name or '?', pid, os.path.basename(filepath),
            '已终止' if killed else '已标记循环击杀', chain_desc[:80]))
        _record_interception('回溯处置(释放者追杀)', name or 'Unknown.exe', ppath or '',
                             threat_type='Dropper Retro', confidence=85, engine='释放台账',
                             action='terminated' if killed else 'tagged',
                             extra='释放文件:{}({}) 链:{}'.format(os.path.basename(filepath),
                                 time.strftime('%H:%M:%S', time.localtime(dropper.get('ts', now))),
                                 chain_desc[:70]))
        _edr_add_event(pid, name or 'Unknown.exe', ppath or '', 'mal_drop', 20,
                       'Retro: dropper of later-flagged {}'.format(os.path.basename(filepath)))
        _notify("Threat Alert",
                "Threat Alert {}".format(name or 'Unknown.exe'),
                pid=pid, name=name or 'Unknown.exe', path=ppath)
    except Exception:
        pass

def _quarantine_file(orig_path, threat='', *, retro=True):
    """隔离文件到 QUARANTINE_DIR 并写入 <dest>.meta.json(记录原始路径/时间/威胁类型)。
    隔离而非删除; 原路径自动保存, 供 --quarantinemove 无需选择位置直接还原。"""
    try:
        os.makedirs(QUARANTINE_DIR, exist_ok=True)
        fname = os.path.basename(orig_path)
        dest = os.path.join(QUARANTINE_DIR, fname + ".quarantine")
        n = 1
        while os.path.exists(dest):
            dest = os.path.join(QUARANTINE_DIR, "{}.{}.quarantine".format(fname, n))
            n += 1
        shutil.move(orig_path, dest)
        try:
            with open(dest + ".meta.json", 'w', encoding='utf-8') as f:
                json.dump({"orig": orig_path, "time": time.strftime('%Y-%m-%d %H:%M:%S'),
                           "threat": str(threat)[:120]}, f, ensure_ascii=False)
        except Exception:
            pass
        try:
            if retro:
                _retro_drop_recheck(orig_path)   # 释放台账回溯: 文件判恶意隔离 -> 追杀释放者
        except Exception:
            pass
        return dest
    except Exception as e:
        _log("[隔离] 失败 {}: {}".format(orig_path, e))
        return None

_QUAR_JUDGE_EXTS = ('.sys', '.dll')   # 只有驱动和DLL释放判毒(其余直接回滚删除)

# 落盘监控启动时间: 恶意DLL隔离的硬闸门 —— 只隔离监控启动之后新落盘的DLL,
# 监控前已存在的DLL一律不自动动(引擎误判旧DLL时直接隔离会导致正常软件损坏)
_g_dropscan_start_ts = time.time()

# 威胁标签: 被任意主防/行为拦截终止过的进程镜像路径 -> 若重生, 循环击杀(DefenseMode 不豁免)
_g_threat_tags = {}
_g_threat_tags_lock = threading.Lock()
_g_threat_tags_ts = {}       # 打标签时间(WebUI Detected Threats 页展示)
_g_tag_exempt = set()        # Remove Tag 后的会话豁免: 不打标签 + 循环击杀跳过(仅本次运行)
_g_tag_alive_paths = set()   # _threat_watch_loop 快照顺带维护: 当前有活进程的标签路径

def _system_service_controller(path):
    # An abusive invocation is evidence against that process, never a reason
    # to block all future uses of the Windows service controller.
    if ntpath.basename(path or '').lower() != 'sc.exe':
        return False
    win = ntpath.normcase(ntpath.normpath(os.environ.get('SystemRoot') or r'C:\Windows'))
    return local_path(path) in {ntpath.join(win, folder, 'sc.exe')
                                for folder in ('system32','syswow64','sysnative')}


def _tag_threat_path(path, tag='Threat'):
    try:
        p = os.path.normcase(os.path.normpath(str(path or '')))
        if not p or not p.endswith(('.exe', '.com', '.scr', '.pif')):
            return
        if _system_service_controller(p) or p in _g_tag_exempt:
            # Remove Tag(本次会话不再拦截): 不再打标签
            return
        if _is_sandboxie_critical(p):
            # Sandboxie 服务/基础设施永不打标签(打了会被15ms循环连坐清杀->服务死)
            return
        if _is_boxed_path(p):
            # 盒子内实例同理: 杀它触发沙箱服务重生循环 -> SbieSvc 卡死(2026-11-28 事故)
            return
        with _g_threat_tags_lock:
            if p in _g_threat_tags:
                return
            _g_threat_tags[p] = tag
            _g_threat_tags_ts[p] = time.time()
        _log("[威胁标签] {}: {} (循环击杀已启用)".format(tag, p))
    except Exception:
        pass

def _is_threat_tagged(path):
    try:
        p = os.path.normcase(os.path.normpath(str(path or '')))
        return bool(p) and p in _g_threat_tags and not _system_service_controller(p)
    except Exception:
        return False

def _is_tag_exempt(path):
    """本次会话豁免(Remove Tag): 不打标签、循环击杀跳过。"""
    try:
        p = os.path.normcase(os.path.normpath(str(path or '')))
        return bool(p) and p in _g_tag_exempt
    except Exception:
        return False

def _remove_threat_tag(path, exempt=True):
    """移除威胁标签(WebUI Detected Threats 页操作)。exempt=True 时本次会话不再拦截。"""
    try:
        p = os.path.normcase(os.path.normpath(str(path or '')))
        removed = False
        with _g_threat_tags_lock:
            if p in _g_threat_tags:
                _g_threat_tags.pop(p, None)
                removed = True
            _g_threat_tags_ts.pop(p, None)
        if exempt and p:
            _g_tag_exempt.add(p)
        if removed:
            _log("[威胁标签] 已移除: {}{}".format(
                p, ' (本次会话不再拦截)' if exempt else ''))
        return removed
    except Exception:
        return False

def _quarantine_new_drop(filepath, vt='', enforce=False):
    """恶意释放文件处置: DLL/OCX/SYS/EXE/TMP/COM -> 隔离(与驱动一致, 可还原); 其余 -> 删除。
    硬闸门: 创建时间早于监控启动(60s容差)的文件绝不自动处置 —— 只动新落盘的。
    enforce=True(引擎/模型已有判毒结论)时跳过时间闸门: 判毒是强信号, 旧文件同样隔离。"""
    try:
        if _in_engine_dir(filepath) or _in_infrasonic_dir(filepath):
            return 'kept'
        ext = os.path.splitext(filepath)[1].lower()
        if ext not in ('.dll', '.ocx', '.sys', '.exe', '.tmp', '.com'):
            try:
                os.remove(filepath)
                return 'removed'
            except Exception:
                return 'kept'
        try:
            created = os.path.getctime(filepath)
        except Exception:
            created = time.time()
        if not enforce and created < _g_dropscan_start_ts - 60:
            _log("[隔离-保守] {} 早于监控启动已存在, 不自动隔离(如需处置请手动): {}".format(ext, filepath))
            return 'kept'
        dest = _quarantine_file(filepath, vt or 'Malicious Drop')
        if dest:
            _log("[隔离-文件] 恶意释放文件已隔离(可还原): {} [{}]".format(filepath, vt))
            _scan_log("[隔离-文件] {} [{}]".format(filepath, vt))
            _notify("Threat Alert", "Threat Alert {}".format(os.path.basename(filepath)))
            return 'quarantined'
        return 'kept'
    except Exception:
        return 'kept'

def _rollback_chain_files(pids, notify=True):
    """回滚一组 pid 的落盘文件: 驱动/DLL 判毒(威胁->隔离不删除, 干净->删除); 其余直接回滚删除。"""
    quarantined = []
    removed = 0
    with _g_dropped_files_lock:
        targets = set()
        for p in (pids or []):
            targets |= set(_g_dropped_files.pop(int(p or 0), ()))
    for fp in targets:
        try:
            if not fp or not os.path.exists(fp):
                continue
            if _in_engine_dir(fp) or _in_infrasonic_dir(fp):
                continue
            fname = os.path.basename(fp)
            ext = os.path.splitext(fp)[1].lower()
            if ext not in _QUAR_JUDGE_EXTS:
                # 非驱动/DLL: 不判毒, 直接回滚删除
                try:
                    os.remove(fp)
                    removed += 1
                except Exception:
                    pass
                continue
            verdict = "CLEAN"
            _t = ""
            try:
                if g_scanner:
                    verdict, _c, _t = g_scanner.scan_file(fp)
            except Exception:
                verdict = "CLEAN"
            if verdict.startswith("MALICIOUS"):
                dest = _quarantine_file(fp, _t or 'Threat')
                if dest:
                    quarantined.append(fname)
                    _record_interception('攻击链文件隔离', fname, fp, threat_type=(_t or 'Threat'),
                                         action='quarantined', extra=verdict)
                    if notify:
                        _notify("Threat Alert", "Threat Alert {}".format(fname))
            else:
                # 纵深防御: 引擎判白后端点仍独立研判, 可疑则隔离而非删除
                _sec = None
                try:
                    _rt = getattr(g_window, '_realtime_monitor', None) if g_window else None
                    if _rt is not None:
                        _sec = _rt._endpoint_secondary_check(fp, fname, 0, 0)
                except Exception:
                    _sec = None
                if _sec:
                    dest = _quarantine_file(fp, 'Suspicious Behavior')
                    if dest:
                        quarantined.append(fname)
                        _record_interception('攻击链文件隔离(端点研判)', fname, fp, threat_type='Suspicious Behavior',
                                             confidence=int(_sec[1]), engine='Endpoint-Secondary',
                                             action='quarantined', extra=_sec[0])
                        if notify:
                            _notify("Threat Alert", "Threat Alert {}".format(fname))
                else:
                    try:
                        os.remove(fp)
                        removed += 1
                    except Exception:
                        pass
        except Exception:
            pass
    if removed:
        _log("[回滚] 已删除 {} 个落盘文件".format(removed))
    return quarantined

# ============================ 隔离区命令行 (--quarantinelist / --quarantinedel / --quarantinemove) ============================
# 打包为 --noconsole 后 stdout 不可见: AttachConsole 附加父终端 + 全部输出双写 Main/QuarantineCmd.txt
_QUAR_CLI_LOG = os.path.join(BASE_DIR, 'Main', 'QuarantineCmd.txt')

def _cli_out(msg):
    print(msg)
    _file_log(_QUAR_CLI_LOG, msg)

def _cli_attach_console():
    """附加到父终端并重定向stdout(--noconsole打包后运行日志/CLI输出可在终端实时可见)。"""
    try:
        k32 = ctypes.windll.kernel32
        if k32.AttachConsole(-1):   # ATTACH_PARENT_PROCESS
            import io as _io
            sys.stdout = _io.TextIOWrapper(_io.FileIO('CONOUT$', 'w'), encoding='utf-8', errors='replace')
            sys.stderr = sys.stdout
        setattr(sys.modules[__name__], '_g_console_attached', True)
    except Exception:
        setattr(sys.modules[__name__], '_g_console_attached', False)

def _quar_entries():
    """返回 [(quar_path, meta_dict_or_None)], 只含 *.quarantine。"""
    out = []
    try:
        for f in os.listdir(QUARANTINE_DIR):
            if not f.endswith('.quarantine'):
                continue
            qp = os.path.join(QUARANTINE_DIR, f)
            meta = None
            try:
                with open(qp + ".meta.json", 'r', encoding='utf-8') as fh:
                    meta = json.load(fh)
            except Exception:
                meta = None
            out.append((qp, meta))
    except Exception:
        pass
    return out

def _cli_quarantine_list():
    entries = _quar_entries()
    _cli_out("Quarantine dir: {}".format(QUARANTINE_DIR))
    _cli_out("Total: {}".format(len(entries)))
    for qp, meta in entries:
        orig = (meta or {}).get('orig', '(no meta)')
        th = (meta or {}).get('threat', '')
        ts = (meta or {}).get('time', '')
        _cli_out("[{}] {} | orig: {} | {}".format(ts or '----', os.path.basename(qp), orig, th))
    return entries

def _quar_match(arg_path):
    """按 隔离文件路径 / 原始路径 / 文件名 匹配隔离条目, 返回 [(quar_path, meta)]。"""
    al = os.path.normcase(os.path.abspath(arg_path))
    base = os.path.basename(al)
    hits = []
    for qp, meta in _quar_entries():
        ql = os.path.normcase(qp)
        orig = os.path.normcase((meta or {}).get('orig', ''))
        if al in (ql, orig) or base in (os.path.basename(qp), os.path.basename(orig)):
            hits.append((qp, meta))
    return hits

def _cli_quarantine_del(arg_path):
    hits = _quar_match(arg_path)
    if not hits:
        _cli_out("NOT FOUND in quarantine: {}".format(arg_path))
        return 1
    for qp, meta in hits:
        try:
            os.remove(qp)
            _cli_out("DELETED: {}".format(qp))
        except Exception as e:
            _cli_out("DELETE FAILED {}: {}".format(qp, e))
            continue
        try:
            os.remove(qp + ".meta.json")
        except Exception:
            pass
    return 0

def _cli_quarantine_move(arg_path):
    hits = _quar_match(arg_path)
    if not hits:
        _cli_out("NOT FOUND in quarantine: {}".format(arg_path))
        return 1
    for qp, meta in hits:
        orig = (meta or {}).get('orig', '')
        if not orig:
            _cli_out("NO META (original path unknown): {}".format(qp))
            continue
        try:
            os.makedirs(os.path.dirname(orig), exist_ok=True)
            if os.path.exists(orig):
                _cli_out("TARGET EXISTS, skip: {}".format(orig))
                continue
            shutil.move(qp, orig)
            _cli_out("RESTORED: {} -> {}".format(qp, orig))
            try:
                os.remove(qp + ".meta.json")
            except Exception:
                pass
        except Exception as e:
            _cli_out("RESTORE FAILED {}: {}".format(qp, e))
    return 0

def _observe_process_identity(pid):
    # Cache the verified birth time before reading the command or queuing a scan.
    # Ordinary observations alone never change scoring or response policy.
    if not globals().get('_g_seven_agent'):
        return None
    ident = _SevenAgentHost._silvox_identity(pid)
    if ident:
        with _g_behavior_lock:
            node = _g_behavior_tree.get(pid)
            if (node and node.get('alive',True) and local_path(node.get('path'))==local_path(ident[2])
                    and node.get('observed_identity',ident)==ident and node.get('cmd_identity',ident)==ident):
                node['observed_identity'] = ident
                node['observed_at'] = time.time()
    return ident


def _recent_observation(pid,ident):
    with _g_behavior_lock:
        node = _g_behavior_tree.get(pid) or {}
        return (node.get('cmd_identity',node.get('observed_identity'))==ident and
                0 <= time.time()-node.get('cmd_observed',node.get('observed_at',0)) <= 30)


def _mark_process_exited(pid):
    """标记进程退出，同一实例的在途证据仍可入账。
    有子节点的节点保留供拓扑回看,无子节点的节点由清理逻辑回收。"""
    global _g_behavior_tree
    with _g_behavior_lock:
        node = _g_behavior_tree.get(pid)
        if node is not None and node.get('alive', True):
            node['alive'] = False
            node['exit_time'] = time.time()

def _record_behavior(pid, name, path, ppid, action, detail='', *, instance=None, observed=None):
    """记录进程行为到拓扑链。
    - 父子关系由进程实例和起止时间校验，允许在途父节点补齐。
    - 已退出节点接收同一实例的在途记录，PID复用时旧链转为墓碑键保留。
    - 已退出且无子节点的进程节点定期回收。"""
    global _g_behavior_tree
    now = time.time()
    merged = []
    with _g_behavior_lock:
        node = _g_behavior_tree.get(pid)
        if observed and node:
            previous = node.get('cmd_identity',node.get('observed_identity'))
            if previous and previous[:2] > observed[:2]:
                return False
            if previous and previous[:2] == observed[:2] and not node.get('alive',True):
                return False
            if previous and previous[:2] != observed[:2] and action == '进程启动':
                node['alive'] = False
                node['exit_time'] = now
        if instance is not None and node is not None:
            known = node.get('cmd_identity',node.get('observed_identity'))
            if (known is not None and known!=instance) or (local_path(node.get('path')) and
                    local_path(node.get('path'))!=local_path(instance[2])):
                return False
            if not node.get('alive', True) and known!=instance:
                return False
        if node is not None and not node.get('alive', True) and action != '进程启动' and instance is None:
            if (local_path(path) == local_path(node.get('path')) or
                    action.startswith('SevenAgent:')) and now-node.get('exit_time',0)<5:
                node['actions'].append(dict(time=now,time_str=time.strftime('%H:%M:%S'),action=action,detail=detail))
                _reports.refresh(pid,_refresh_chain)
                return True
            # Unbound late events cannot start a new lifetime or erase its ledger.
            return False
        if node is not None and not node.get('alive', True) and action == '进程启动':
            with _g_edr_scores_lock:
                _g_edr_scores.pop(pid,None)
            with _g_ioa_lock:
                _g_ioa_fired.pop(pid,None)
            with _g_dropped_files_lock:
                _g_dropped_files.pop(pid,None)
            # PID被复用:旧链转墓碑键保留(供拓扑回看),新进程开新节点
            if not isinstance(pid, str):
                _g_behavior_tree[f"#{pid}#{node.get('first_seen',0)}"] = node
            node = None
        created = node is None
        if created:
            node = _g_behavior_tree[pid] = {
                'pid': pid,
                'name': name,
                'path': path,
                'ppid': ppid or 0,
                'children': [],
                'actions': [],
                'first_seen': now,
                'last_seen': now,
                'alive': True,
            }
        if observed:
            node['observed_identity'] = observed
            node['observed_at'] = now
        if instance is not None:
            node['cmd_identity'] = instance
            node['cmd_observed'] = now
        if ppid and ppid != pid and not node.get('ppid'):
            node['ppid'] = ppid
        ppid = node.get('ppid')
        node['last_seen'] = now
        is_module = action.startswith('SevenAgent:') and bool(node.get('path'))
        if name and not is_module:
            node['name'] = name
        if path and not is_module:
            node['path'] = path
        if len(node['actions']) < 200:
            node['actions'].append({
                'time': now,
                'time_str': time.strftime('%H:%M:%S'),
                'action': action,
                'detail': detail,
            })
        # A process event may arrive before either the polling snapshot or the parent.
        pending = [pid]
        if created and pid > 4:
            pending.extend(c for c,n in _g_behavior_tree.items() if isinstance(c,int)
                           and n.get('ppid') == pid and 'parent_seen' not in n)
        for child in pending:
            item = _g_behavior_tree[child]
            parent = parent_of(_g_behavior_tree,child)
            if not parent or 'parent_seen' in item:
                continue
            pnode = _g_behavior_tree[parent]
            item['parent_seen'] = pnode['first_seen']
            pnode['children'] = [c for c in pnode['children'] if c['pid'] != child]
            pnode['children'].append(dict(pid=child,name=item['name'],path=item['path']))
            root = root_of(_g_behavior_tree,child)
            with _g_edr_scores_lock:
                if adopt_ledger(_g_edr_scores,child,root,item,_g_behavior_tree[root]):
                    with _g_ioa_lock:
                        _g_ioa_fired.setdefault(root,set()).update(_g_ioa_fired.pop(child,set()))
                    merged.append((child,root,item))
            _reports.refresh(child,_refresh_chain)
            _reports.refresh(root,_refresh_chain)
        if pid in _reports.active:
            _reports.refresh(pid,_refresh_chain)
        # 清理:已退出且无子节点的节点(含墓碑)超时回收
        cutoff = now - 600
        tomb_cutoff = now - 1800
        stale = [p for p, n in _g_behavior_tree.items()
                 if not n.get('alive', True) and n['last_seen'] < cutoff and not n['children']]
        stale += [p for p, n in _g_behavior_tree.items()
                  if isinstance(p, str) and n['last_seen'] < tomb_cutoff]
        for p in stale:
            _g_behavior_tree.pop(p, None)
    # Re-evaluate once after adoption, outside all topology and ledger locks.
    for child,root,item in merged:
        _ioa_evaluate(child,item['name'],item['path'])
        with _g_edr_scores_lock:
            ledger = _g_edr_scores.get(root) or {}
            trigger = ledger.get('score',0)>=EDR_SCORE_THRESHOLD and not ledger.get('enforced')
        if trigger and not g_settings.get('DefenseMode',False) and not _is_own_chain_pid(child):
            mon = getattr(g_window,'_realtime_monitor',None)
            if (mon and item.get('alive') and local_path(item['path']) and
                    local_path(mon._get_process_path(child))==local_path(item['path']) and
                    not _drv_protected_process(child,item['name'],item['path'],mon) and
                    _edr_root_pid(child)==root):
                _edr_enforce_chain(child)
            elif item.get('cmd_identity') and _edr_root_pid(child)==root:
                _edr_enforce_chain(child,expected=item['cmd_identity'])
    return True

def _exec_gui():
    _count = 0
    while _count < 20:
        try:
            fn = _gui_queue.get_nowait()
        except queue.Empty:
            break
        try:
            fn()
        except Exception:
            pass
        _count += 1

def _show_log_dialog(title, log_lines):
    from PyQt6.QtWidgets import QDialog, QVBoxLayout, QTextEdit, QPushButton
    dlg = QDialog()
    dlg.setWindowTitle(title)
    dlg.resize(800, 500)
    dlg.setWindowFlags(dlg.windowFlags() & ~Qt.WindowType.WindowContextHelpButtonHint)
    layout = QVBoxLayout(dlg)
    te = QTextEdit()
    te.setReadOnly(True)
    te.setPlainText("\n".join(log_lines) if log_lines else "（暂无日志）")
    layout.addWidget(te)
    btn = QPushButton("关闭")
    btn.clicked.connect(dlg.accept)
    layout.addWidget(btn)
    dlg.exec()

_UI_DEBUG_FILE = os.path.join(BASE_DIR, 'Main', 'UIdebug.txt')
os.makedirs(os.path.dirname(_UI_DEBUG_FILE), exist_ok=True)

# ---- 退出诊断探针(临时): 定位静默退出, 稳定后移除 ----
try:
    import faulthandler as _fh_diag
    _fh_diag.enable(open(os.path.join(BASE_DIR, 'Main', 'fault.log'), 'w', encoding='utf-8'))
except Exception:
    pass

def _diag_excepthook(args):
    try:
        thr = getattr(args, 'thread', None)
        with open(os.path.join(BASE_DIR, 'Main', 'exit.log'), 'a', encoding='utf-8') as _f:
            _f.write('{} [EXC thread={}] {}\n'.format(
                time.strftime('%H:%M:%S'), thr.name if thr else 'main',
                ''.join(traceback.format_exception(args.exc_type, args.exc_value, args.exc_traceback))))
    except Exception:
        pass

def _diag_atexit():
    try:
        with open(os.path.join(BASE_DIR, 'Main', 'exit.log'), 'a', encoding='utf-8') as _f:
            import threading as _th
            _f.write('{} [atexit-clean] threads: {}\n'.format(
                time.strftime('%H:%M:%S'),
                ', '.join(t.name for t in _th.enumerate())))
    except Exception:
        pass

def _diag_sys_hook(t, v, tb):
    try:
        a = type('ED', (), {})()
        a.exc_type = t
        a.exc_value = v
        a.exc_traceback = tb
        a.thread = None
        _diag_excepthook(a)
    except Exception:
        pass

try:
    sys.excepthook = _diag_sys_hook
    threading.excepthook = _diag_excepthook
    atexit.register(_diag_atexit)
    # 活体取证: 每30s导出全线程栈快照(外部TerminateProcess时, 最后一份=死亡现场)
    _fh_diag.dump_traceback_later(30, repeat=True, file=open(
        os.path.join(BASE_DIR, 'Main', 'hb_trace.log'), 'w', encoding='utf-8'))
except Exception:
    pass
# ---- 探针结束 ----

def _log(msg):
    global _g_log_lines
    _g_log_lines.append(time.strftime("[%H:%M:%S] ") + str(msg))
    if len(_g_log_lines) > MAX_LOG_LINES:
        _g_log_lines = _g_log_lines[-MAX_LOG_LINES:]
    # 终端回显: 从终端启动时(已AttachConsole)实时可见
    if getattr(sys.modules[__name__], '_g_console_attached', False):
        try:
            print(time.strftime("[%H:%M:%S] ") + str(msg))
        except Exception:
            pass
    try:
        with open(_UI_DEBUG_FILE, 'a', encoding='utf-8') as _df:
            _df.write(time.strftime("[%Y-%m-%d %H:%M:%S] ") + str(msg) + "\n")
    except:
        pass

def _scan_log(msg):
    global _g_scan_log_lines
    _g_scan_log_lines.append(time.strftime("[%H:%M:%S] ") + str(msg))
    if len(_g_scan_log_lines) > MAX_LOG_LINES:
        _g_scan_log_lines = _g_scan_log_lines[-MAX_LOG_LINES:]

# ===== 专用日志: EDR评分账本 / ETW遥测 / 端点主防 (Main/目录, 与UIdebug分离) =====
_EDR_LOG_FILE = os.path.join(os.path.dirname(_UI_DEBUG_FILE), 'EDRlog.txt')
_ETW_LOG_FILE = os.path.join(os.path.dirname(_UI_DEBUG_FILE), 'ETWlog.txt')
_ENDPOINT_LOG_FILE = os.path.join(os.path.dirname(_UI_DEBUG_FILE), 'Endpointlog.txt')

def _file_log(path, msg):
    try:
        with open(path, 'a', encoding='utf-8') as f:
            f.write(time.strftime("[%Y-%m-%d %H:%M:%S] ") + str(msg) + "\n")
    except Exception:
        pass

def _edr_log(msg):
    """EDR评分账本专用日志(记账/判决/溯源报告)。"""
    _file_log(_EDR_LOG_FILE, msg)

def _etw_log(msg):
    """遥测专用日志(轻量监控启停/规则/拦截/异常)。"""
    _file_log(_ETW_LOG_FILE, msg)

def _endpoint_log(msg):
    """端点主防专用日志(新进程处置/快速拦截/二次研判/回滚)。"""
    _file_log(_ENDPOINT_LOG_FILE, msg)

# ===== 托盘通知(全局, 线程安全: 经 _gui_queue 回 GUI 线程) =====
_g_tray = None
_g_last_chain_html = None
_reports = ReportBook()

_g_last_alert = {}
_g_last_alert_lock = threading.Lock()
SETTINGS_JSON_PATH = os.path.join(BASE_DIR, 'settings.json')
# 通知环形缓冲(LocalHost控制台明细用): 最新200条, 含时间/标题/内容/进程/PID/路径
import collections as _collections
_g_notifications = _collections.deque(maxlen=200)
_g_notifications_lock = threading.Lock()

def _notify(title, body, pid=None, name=None, path=None):
    """托盘气泡通知(任意线程可调)。Name 固定 SevenEndPointSecurity, 图标为 Icon/SevenEndpoint.ico。
    点击气泡弹出威胁详情(含'打开拦截链'按钮, 展示 Line/ 下最新链 HTML)。
    不去重: 重复拦截/重复启动全部入列(用户要求全量)。"""
    body = str(body)
    _ts = time.time()
    with _g_notifications_lock:
        _g_notifications.appendleft({
            'time': time.strftime("%H:%M:%S"), 'title': str(title), 'body': body,
            'pid': int(pid or 0), 'name': name or '', 'path': path or '',
            '_ts': _ts})
    with _g_last_alert_lock:
        _g_last_alert.update({'title': title, 'body': body,
                              'pid': pid or 0, 'name': name or '', 'path': path or ''})
    if _g_tray is not None:
        def _do():
            try:
                _g_tray.showMessage(title, body, app_icon(), 2000)
            except Exception:
                pass
        try:
            _gui_queue.put(_do)
        except Exception:
            pass
    _log("[通知] {}: {}".format(title, body))


# ===== SevenAgent ETA 事件流(11-25): SevenAgent 发送 -> 主程序接收 -> LocalHost 发送到 WebUI =====
# 2026-12-01 升级为统一事件流: SevenAgent 消息(含 weak 静默规则) + 主防拦截/放行镜像 全部入列,
# 放行就是放行、拦截就是拦截, 主页必须像正常 EDR 事件流(用户要求)。
# 事件环形缓冲(事件页展示用): 最新600条; 累计计数供横幅统计
_g_agent_events = _collections.deque(maxlen=600)
_g_agent_events_lock = threading.Lock()
_g_agent_events_total = [0]   # 累计事件数(含已滚出的)
_g_agent_rel_total = [0]      # 累计放行(未阻断)事件数: 横幅 Released Events 用累计口径,
_g_agent_blk_total = [0]      # 累计阻断事件数: 队列只留600条, 数队列会把已滚出的事件算丢
_g_agent_return_total = [0]   # ETW 文件模式放行记录(用户 2026-12-02: 只增长数字, 不写日志/Event/主界面)

_AGENT_EVT_CN = {
    'ImageLoad.SuspiciousSideload': 'Suspicious DLL Sideload Chain',
    'ProcessCmdline.TTP.High': 'High-Risk Command Line Behavior',
    'ProcessCmdline.TTP.Mid': 'Medium-Risk Command Line Behavior',
    'ProcessCmdline.TOP.Low': 'Low-Risk Command Line Behavior',
    'PendingChain': 'Pending Correlation Chain',
}

def _agent_evt_cn(behavior):
    """行为标识 -> 英文事件名(未映射的原样透传)。驱动事件 Kernel-xxx 统一为 'Kernel xxx'。"""
    b = str(behavior or '')
    if b.startswith('Kernel-'):
        return 'Kernel ' + b[7:].replace('_', ' ')
    return _AGENT_EVT_CN.get(b, b or 'Unknown Event')

def _record_agent_event(behavior, detail='', pid=0, score=0, blocked=False, module='',
                        source='agent', action=''):
    """统一事件流入列。source: agent(SevenAgent ETA) / guard(主防拦截·放行镜像);
    blocked=True 表示该事件产生了实际阻止; action: terminated/released/quarantined/reported/blocked。"""
    try:
        if not action:
            action = 'terminated' if blocked else 'reported'
        if source not in ('guard', 'driver') and (blocked or int(score or 0) > 0 or not pid):
            _event_offer(pid, module, str(behavior), detail, scan=not blocked)
        with _g_agent_events_lock:
            _g_agent_events.appendleft({
                'time': time.strftime('%H:%M:%S'), '_ts': time.time(),
                'event': _agent_evt_cn(behavior),
                'detail': str(detail or '')[:300],
                'pid': int(pid or 0), 'score': int(score or 0),
                'blocked': bool(blocked),
                'source': str(source or 'agent')[:16],
                'action': str(action)[:24],
                'module': str(module or '')[:260]})
            _g_agent_events_total[0] += 1
            # 横幅统计用累计口径: 事件滚出600条环形缓冲后 sum(队列) 会算丢
            if bool(blocked):
                _g_agent_blk_total[0] += 1
            else:
                _g_agent_rel_total[0] += 1
    except Exception:
        pass

def _on_tray_message_clicked():
    try:
        with _g_last_alert_lock:
            info = dict(_g_last_alert)
        chain = _g_last_chain_html
        dlg = QDialog()
        dlg.setWindowTitle("Threat Details")
        dlg.resize(560, 300)
        lay = QVBoxLayout(dlg)
        t = QLabel("<b style='font-size:15px'>{}</b><br><br>{}".format(
            _html_esc(info.get('title') or ''), _html_esc(info.get('body') or '')))
        t.setWordWrap(True)
        lay.addWidget(t)
        rows = [("Process", info.get('name') or '-'), ("PID", str(info.get('pid') or '-')),
                ("Path", info.get('path') or '-')]
        for k, v in rows:
            r = QLabel("<b>{}:</b> {}".format(k, _html_esc(v)))
            r.setWordWrap(True)
            r.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            lay.addWidget(r)
        lay.addStretch()
        btns = QHBoxLayout()
        b_chain = QPushButton("Open Attack Chain")
        b_chain.setEnabled(bool(chain and os.path.exists(chain)))
        b_chain.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        b_close = QPushButton("Close")
        b_close.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        def _open_chain():
            try:
                import webbrowser
                webbrowser.open('file://' + (chain or '').replace('\\', '/'))
            except Exception as e:
                _log("[详情] 打开拦截链失败: {}".format(e))
        b_chain.clicked.connect(_open_chain)
        b_close.clicked.connect(dlg.accept)
        btns.addStretch()
        btns.addWidget(b_chain)
        btns.addWidget(b_close)
        lay.addLayout(btns)
        dlg.exec()
    except Exception as e:
        _log("[详情] 威胁详情弹窗异常: {}".format(e))

# ===== LocalHost 控制台(仅本机 127.0.0.1, 浏览器管理设置/通知明细/日志; HTML外置 Web/console.html) =====
from http.server import BaseHTTPRequestHandler as _BaseHTTPHandler, ThreadingHTTPServer as _ThreadingHTTPServer

_CONSOLE_PORT_BASE = 26080
_CONSOLE_HTML = os.path.join(BASE_DIR, 'Web', 'console.html')
_ICON_DIR = os.path.join(BASE_DIR, 'Icon')
_LINE_DIR = os.path.join(BASE_DIR, 'Line')
_G_START_TIME = [time.time()]
# 设置页强制开启的键(与UI开关一致), 控制台同样不允许关闭
_CONSOLE_FORCED_ON = {'realtime_protect'}
# 控制台可设置的模型选项(默认 SevenEngine V3 Flash)
_CONSOLE_MODEL_OPTIONS = ('seven-v3-flash', 'xdows-flash', 'xdows-standard', 'xdows-pro', 'xdows-adaptive', 'tanka2', 'seven')

def _console_threats(limit=200):
    """WebUI Detected Threats 页: 威胁标签表(path/tag/time/alive)。
    alive 来自 _threat_watch_loop 快照维护的 _g_tag_alive_paths, 零额外开销。"""
    try:
        with _g_threat_tags_lock:
            items = list(_g_threat_tags.items())
        alive = set(_g_tag_alive_paths)
        out = []
        for p, t in items:
            ts = _g_threat_tags_ts.get(p, 0)
            out.append({
                'path': p, 'tag': t,
                'time_str': time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(ts)) if ts else '-',
                'alive': p in alive,
                'exempt': p in _g_tag_exempt,
            })
        out.sort(key=lambda x: x['time_str'], reverse=True)
        return out[:limit]
    except Exception:
        return []

def _console_protection_state():
    """WebUI 防护状态卡(主防真实信息): 
    实时保护 = SevenAgent 就绪 + 主防 native(未就绪 -> Partially enabled 橙色);
    文件保护 = file_protect 设置 + file-monitor 子进程存活(未开启 -> Not Enabled)。"""
    agent = _g_seven_agent
    agent_ready = False
    agent_pid = 0
    if agent is not None:
        proc = getattr(agent, 'proc', None)
        if proc is not None:
            try:
                if proc.poll() is None:
                    agent_ready = True
                    agent_pid = proc.pid
            except Exception:
                pass
    agent_mode = 'Off'
    if agent is not None:
        agent_mode = 'HookFallback' if getattr(agent, 'hook_only', False) else 'ETW'
    rm = getattr(g_window, '_realtime_monitor', None) if g_window else None
    native = bool(getattr(rm, '_native_ok', False))
    fm = getattr(g_window, '_file_monitor', None) if g_window else None
    fm_alive = False
    try:
        fm_alive = bool(fm and getattr(fm, '_proc', None) and fm._proc.poll() is None)
    except Exception:
        pass
    # 文件保护以设置开关为准(设置即真相, 用户 2026-12-01: "我文件防护开了"不应显示
    # Not Enabled) —— 子进程死活只在 file_monitor_alive 里做诊断, 不改变用户视角状态。
    file_on = bool(g_settings.get('file_protect', False))
    return {
        'agent_ready': agent_ready, 'agent_pid': agent_pid, 'agent_mode': agent_mode,
        'native_ok': native,
        'realtime': 'active' if (agent_ready and native) else 'partial',
        'file_monitor_alive': fm_alive,
        'file_protect': 'active' if file_on else 'disabled',
    }

def _console_kill_by_path(path):
    """按镜像路径终止进程(Toolhelp 快照 + 精确路径匹配)。返回被终止的 PID 列表。"""
    killed = []
    try:
        rm = getattr(g_window, '_realtime_monitor', None) if g_window else None
        if rm is None or not hasattr(rm, '_terminate_process'):
            return killed
        from ctypes import wintypes as _wt
        k32 = ctypes.windll.kernel32
        target = os.path.normcase(os.path.normpath(str(path or '')))
        if not target:
            return killed
        tname = os.path.basename(target).lower()

        class _PE2(ctypes.Structure):
            _fields_ = [("dwSize", _wt.DWORD), ("cntUsage", _wt.DWORD),
                        ("th32ProcessID", _wt.DWORD), ("th32DefaultHeapID", ctypes.c_size_t),
                        ("th32ModuleID", _wt.DWORD), ("cntThreads", _wt.DWORD),
                        ("th32ParentProcessID", _wt.DWORD), ("pcPriClassBase", ctypes.c_long),
                        ("dwFlags", _wt.DWORD), ("szExeFile", ctypes.c_wchar * 260)]
        k32.CreateToolhelp32Snapshot.restype = ctypes.c_void_p
        hs = k32.CreateToolhelp32Snapshot(0x2, 0)
        if not hs or hs == ctypes.c_void_p(-1).value:
            return killed
        cands = []
        try:
            pe = _PE2()
            pe.dwSize = ctypes.sizeof(pe)
            ok = k32.Process32FirstW(ctypes.c_void_p(hs), ctypes.byref(pe))
            while ok:
                if (pe.szExeFile or '').lower() == tname:
                    cands.append(int(pe.th32ProcessID))
                ok = k32.Process32NextW(ctypes.c_void_p(hs), ctypes.byref(pe))
        finally:
            k32.CloseHandle(ctypes.c_void_p(hs))
        for pid in cands:
            try:
                p = rm._get_process_path(pid)
                if p and os.path.normcase(os.path.normpath(p)) == target:
                    ok2, _acc = rm._terminate_process(pid)
                    if ok2:
                        killed.append(pid)
            except Exception:
                continue
    except Exception:
        pass
    return killed

def _console_list_chains(limit=30):
    """Line/ 下攻击链报告(最新在前)。"""
    try:
        fs = [f for f in os.listdir(_LINE_DIR) if f.lower().endswith('.html')]
        fs.sort(key=lambda f: os.path.getmtime(os.path.join(_LINE_DIR, f)), reverse=True)
        out = []
        for f in fs[:limit]:
            try:
                out.append({'file': f, 'mtime': time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(os.path.getmtime(os.path.join(_LINE_DIR, f))))})
            except Exception:
                continue
        return out
    except Exception:
        return []

def _console_proc_info(pid):
    """控制台通知详情: 进程存活/名称/路径/命令行/网络连接(按需查询)。"""
    try:
        import ctypes
        pid = int(pid or 0)
        info = {'pid': pid, 'alive': False, 'name': '', 'path': '', 'cmdline': '', 'net': []}
        if pid <= 0:
            return info
        k32 = ctypes.windll.kernel32
        k32.OpenProcess.restype = ctypes.c_void_p
        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        PROCESS_VM_READ = 0x0010
        h = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, False, pid & 0xFFFFFFFF)
        if h and h != ctypes.c_void_p(-1).value:
            info['alive'] = True
            try:
                n = ctypes.c_uint32(1024)
                buf = ctypes.create_unicode_buffer(1024)
                if k32.QueryFullProcessImageNameW(ctypes.c_void_p(h), 0, buf, ctypes.byref(n)):
                    info['path'] = buf.value
                    info['name'] = os.path.basename(buf.value)
            except Exception:
                pass
            # 命令行: 优先复用 RealtimeMonitor 的读取链(Wow64/32位进程全覆盖 + 乱码校验),
            # 失败再走下方内联 PEB 读取(仅 x64 原生源) —— 修复控制台 CMDLine 不显示问题
            try:
                rm = getattr(g_window, '_realtime_monitor', None) if g_window else None
                if rm and hasattr(rm, '_get_process_cmdline'):
                    _c = rm._get_process_cmdline(pid) or ''
                    if _c and hasattr(rm, '_cmdline_plausible') and not rm._cmdline_plausible(
                            _c, (info.get('name') or '').lower()):
                        _c = ''
                    if _c:
                        info['cmdline'] = _c
            except Exception:
                pass
            if not info['cmdline']:
                # 内联回退: NtQueryInformationProcess -> PEB -> RTL_USER_PROCESS_PARAMETERS (仅 x64 原生源)
                try:
                    ntdll = ctypes.windll.ntdll
                    peb = ctypes.c_void_p()
                    if ntdll.NtQueryInformationProcess(ctypes.c_void_p(h), 0, ctypes.byref(peb), ctypes.sizeof(peb), None) == 0 and peb.value:
                        params = ctypes.c_void_p()
                        if k32.ReadProcessMemory(ctypes.c_void_p(h), ctypes.c_void_p(peb.value + 0x20),
                                                 ctypes.byref(params), ctypes.sizeof(params), None) and params.value:
                            ln = ctypes.c_ushort()
                            ptr = ctypes.c_void_p()
                            if k32.ReadProcessMemory(ctypes.c_void_p(h), ctypes.c_void_p(params.value + 0x70),
                                                     ctypes.byref(ln), ctypes.sizeof(ln), None) and 0 < ln.value <= 65536:
                                if k32.ReadProcessMemory(ctypes.c_void_p(h), ctypes.c_void_p(params.value + 0x78),
                                                         ctypes.byref(ptr), ctypes.sizeof(ptr), None) and ptr.value:
                                    cb = ctypes.create_unicode_buffer(ln.value // 2 + 1)
                                    if k32.ReadProcessMemory(ctypes.c_void_p(h), ctypes.c_void_p(ptr.value),
                                                             cb, ln.value, None):
                                        info['cmdline'] = cb.value
                except Exception:
                    pass
            k32.CloseHandle(ctypes.c_void_p(h))
        else:
            # 已退出: 通知里记录过名字的话由前端显示, 这里保持空
            info['alive'] = False
        # 网络连接: netstat -ano 按PID过滤(按需一次性查询)
        try:
            r = subprocess.run(['netstat', '-ano'], capture_output=True, text=True,
                               encoding='utf-8', errors='replace', timeout=10,
                               creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
            for line in (r.stdout or '').splitlines():
                parts = line.split()
                if len(parts) >= 5 and parts[-1] == str(pid):
                    info['net'].append({'proto': parts[0], 'local': parts[1],
                                        'remote': parts[2] if len(parts) > 3 else '',
                                        'state': parts[3] if len(parts) > 4 else ''})
                    if len(info['net']) >= 40:
                        break
        except Exception:
            pass
        return info
    except Exception:
        return {'pid': 0, 'alive': False, 'name': '', 'path': '', 'cmdline': '', 'net': []}

class _ConsoleHandler(_BaseHTTPHandler):
    def log_message(self, fmt, *args):
        pass

    def _cors_ok(self):
        """跨域许可判定: 仅 UIMain 内嵌页面(file:// 源 -> Origin: null, 或虚拟主机源
        https://seven.local), 且 UA 带 UIMain 标记。浏览器控制台与本机进程均为同源/
        无 Origin, 不需要也不发放。"""
        try:
            hdrs = self.headers
            return (hdrs is not None
                    and hdrs.get('Origin') in ('null', 'file://', 'https://seven.local')
                    and _UI_CORS_UA in (hdrs.get('User-Agent') or ''))
        except Exception:
            return False

    def _cors_headers(self, allow_json=False):
        """回显请求 Origin(QtWebEngine 的 file:// 源是字面 'file://', WebView2 是 'null')。"""
        try:
            origin = self.headers.get('Origin') or 'null'
        except Exception:
            origin = 'null'
        self.send_header('Access-Control-Allow-Origin', origin)
        self.send_header('Vary', 'Origin')
        if allow_json:
            self.send_header('Access-Control-Allow-Methods', 'GET, POST, OPTIONS')
            self.send_header('Access-Control-Allow-Headers', 'Content-Type')
            self.send_header('Access-Control-Max-Age', '600')

    def do_OPTIONS(self):
        """CORS 预检(仅 UIMain 内嵌页面, 见 _cors_ok)。"""
        try:
            if self._cors_ok():
                self.send_response(204)
                self._cors_headers(allow_json=True)
                self.send_header('Content-Length', '0')
                self.end_headers()
            else:
                self.send_response(403)
                self.send_header('Content-Length', '0')
                self.end_headers()
        except Exception:
            pass

    def _json(self, obj, code=200):
        try:
            data = json.dumps(obj, ensure_ascii=False).encode('utf-8')
            self.send_response(code)
            self.send_header('Content-Type', 'application/json; charset=utf-8')
            self.send_header('Content-Length', str(len(data)))
            self.send_header('Cache-Control', 'no-store')
            if self._cors_ok():
                self._cors_headers()
            self.end_headers()
            self.wfile.write(data)
        except Exception:
            pass

    def _file_bytes(self, fpath, ctype):
        try:
            with open(fpath, 'rb') as f:
                data = f.read()
            self.send_response(200)
            self.send_header('Content-Type', ctype)
            self.send_header('Content-Length', str(len(data)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(data)
        except Exception:
            self.send_response(404)
            self.send_header('Content-Length', '0')
            self.end_headers()

    def do_GET(self):
        try:
            p = self.path.split('?')[0]
            if p.startswith('/api/_win/'):
                # UIMain 窗口命令兜底(js_api 失效时页面会走这条 HTTP 通道)
                ok = False
                try:
                    cmd = p[len('/api/_win/'):].strip().lower()
                    import ctypes as _ct
                    _u = _ct.WinDLL('user32', use_last_error=True)
                    _u.FindWindowW.restype = _ct.c_void_p
                    _u.FindWindowW.argtypes = [_ct.c_wchar_p, _ct.c_wchar_p]
                    hwnd = _u.FindWindowW(None, 'SevenEndpoint UI')
                    if hwnd:
                        if cmd == 'min':
                            _u.ShowWindow(hwnd, 6)
                            ok = True
                        elif cmd == 'close':
                            _u.PostMessageW(hwnd, 0x0010, 0, 0)
                            ok = True
                        elif cmd == 'show':
                            _u.ShowWindow(hwnd, 9)
                            _u.SetForegroundWindow(hwnd)
                            ok = True
                except Exception:
                    ok = False
                self._json({'ok': ok})
                return
            if p.startswith('/api/chains'):
                # 攻击链报告查询: /api/chains?pid=N -> Line/chain_<pid>_*.html 列表(新->旧)
                try:
                    qs = dict(x.split('=', 1) for x in (self.path.split('?', 1)[1] if '?' in self.path else '').split('&') if '=' in x)
                except Exception:
                    qs = {}
                chains = []
                try:
                    _pid = int(qs.get('pid', '0') or 0)
                except Exception:
                    _pid = 0
                _qname = str(qs.get('name') or '').strip()
                if _pid > 0 or _qname:
                    chains = _chain_report_lookup(_pid, _qname, 10)
                self._json({'ok': True, 'pid': _pid, 'name': _qname, 'chains': chains})
                return
            if p.startswith('/line/'):
                # 攻击链报告静态服务(仅 Line 目录下的 .html, 防目录穿越)
                fname = os.path.basename(p[len('/line/'):])
                if fname.endswith('.html'):
                    fp = os.path.join(LINE_REPORT_DIR, fname)
                    if os.path.isfile(fp):
                        data = open(fp, 'rb').read()
                        self.send_response(200)
                        self.send_header('Content-Type', 'text/html; charset=utf-8')
                        self.send_header('Content-Length', str(len(data)))
                        self.end_headers()
                        self.wfile.write(data)
                        return
                self._json({'ok': False, 'error': 'not found'}, 404)
                return
            if p.startswith('/api/proc'):
                try:
                    qs = dict(x.split('=', 1) for x in (p.split('?', 1)[1] if '?' in p else '').split('&') if '=' in x)
                except Exception:
                    qs = {}
                self._json(_console_proc_info(qs.get('pid', '0')))
                return
            if p.startswith('/api/state'):
                with _g_notifications_lock:
                    _nots = list(_g_notifications)
                try:
                    _inter = list(_g_intercept_records)[-100:]
                except Exception:
                    _inter = []
                try:
                    _logs = list(_g_log_lines)[-300:]
                except Exception:
                    _logs = []
                try:
                    with _g_agent_events_lock:
                        _events = list(_g_agent_events)
                except Exception:
                    _events = []
                # 横幅统计(SevenAgent ETA): 统一事件流(SevenAgent 消息 + 主防拦截/放行镜像)后,
                # 事件流是单一事实源 —— 拦截记录已镜像进事件, 不再对 _g_intercept_records 重复计数。
                # ETW 文件模式的放行记录(batch)不在事件流里(用户口径: 只增长数字), 单独累加。
                # Released/Blocked 用累计计数器(_record_agent_event 维护), 不数 600 条环形缓冲:
                # 驱动/ETA 事件滚出缓冲后数队列口径会把数字算回去, 横幅看起来永远不涨。
                _rel = int(_g_agent_rel_total[0]) + _g_agent_return_total[0]
                _blk = int(_g_agent_blk_total[0])
                public_settings = {k: v for k, v in g_settings.items() if k != 'cloud_api_key'}
                self._json({'ok': True,
                            'settings': public_settings,
                            'notifications': _nots,
                            'interceptions': _inter,
                            'events': _events,
                            'threats': _console_threats(),
                            'chains': _console_list_chains(),
                            'logs': _logs,
                            'ui': _console_ui_state(),
                            'stats': {
                                'uptime_sec': int(time.time() - _G_START_TIME[0]),
                                'notification_count': len(_nots),
                                'interception_count': len(_inter),
                                'event_count': int(_g_agent_events_total[0]),
                                'released_count': _rel,
                                'blocked_count': _blk,
                                'defense_mode': bool(g_settings.get('DefenseMode', False)),
                                'protection': _console_protection_state(),
                                'product': 'SevenEndpointSecurity'},
                            })
                return
            if p.startswith('/icon/'):
                name = os.path.basename(p[len('/icon/'):])
                if re.fullmatch(r'[A-Za-z0-9_.-]+', name or '') and name.lower().endswith(('.svg', '.png', '.ico')):
                    ct = {'.svg': 'image/svg+xml', '.png': 'image/png', '.ico': 'image/x-icon'}[os.path.splitext(name)[1].lower()]
                    self._file_bytes(os.path.join(_ICON_DIR, name), ct)
                else:
                    self.send_response(404); self.send_header('Content-Length', '0'); self.end_headers()
                return
            if p.startswith('/ui/'):
                # 可选 UI 模块静态资源(LocalHost 映射给 WebView, 与 API 同源):
                # 仅 Infrasonic\UI 目录内、basename、白名单扩展名 —— 防目录穿越/任意文件读取
                fname = os.path.basename(p[len('/ui/'):])
                ext = os.path.splitext(fname)[1].lower()
                cts = {'.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8',
                       '.js': 'text/javascript; charset=utf-8', '.svg': 'image/svg+xml',
                       '.png': 'image/png', '.ico': 'image/x-icon', '.woff2': 'font/woff2'}
                if fname and ext in cts and os.path.isfile(os.path.join(_UI_MODULE_DIR, fname)):
                    self._file_bytes(os.path.join(_UI_MODULE_DIR, fname), cts[ext])
                else:
                    self.send_response(404); self.send_header('Content-Length', '0'); self.end_headers()
                return
            if p.startswith('/chain/'):
                name = os.path.basename(p[len('/chain/'):])
                if re.fullmatch(r'[A-Za-z0-9_.-]+', name or '') and name.lower().endswith('.html'):
                    self._file_bytes(os.path.join(_LINE_DIR, name), 'text/html; charset=utf-8')
                else:
                    self.send_response(404); self.send_header('Content-Length', '0'); self.end_headers()
                return
            # 其余路径一律回控制台页面(HTML外置: BASE_DIR/Web/console.html)
            try:
                with open(_CONSOLE_HTML, 'rb') as f:
                    data = f.read()
                self.send_response(200)
                self.send_header('Content-Type', 'text/html; charset=utf-8')
                self.send_header('Content-Length', str(len(data)))
                self.send_header('Cache-Control', 'no-store')
                self.end_headers()
                self.wfile.write(data)
            except Exception:
                data = ('<html><body style="font-family:sans-serif"><h3>Console HTML missing</h3>'
                        '<p>Expected: {}</p></body></html>'.format(_CONSOLE_HTML)).encode('utf-8')
                self.send_response(200)
                self.send_header('Content-Type', 'text/html; charset=utf-8')
                self.send_header('Content-Length', str(len(data)))
                self.end_headers()
                self.wfile.write(data)
        except Exception:
            pass

    def do_POST(self):
        try:
            if self.path.startswith('/api/ui/register'):
                # 可选 UI 模块(UIMain)一次性 PID 注册: 连接发起者必须就是 UIMain.exe 本身
                self._json(*_ui_register_pid(self))
                return
            if self.path.startswith('/api/agent/restart'):
                self._api_agent_restart()
                return
            if self.path.startswith('/api/threats/action'):
                self._api_threats_action()
                return
            if self.path.startswith('/api/quarantine/open'):
                self._api_quarantine_open()
                return
            if not self.path.startswith('/api/settings'):
                self._json({'ok': False, 'error': 'unknown endpoint'}, 404)
                return
            n = int(self.headers.get('Content-Length') or 0)
            raw = self.rfile.read(n).decode('utf-8', errors='replace')
            data = json.loads(raw or '{}')
            if not isinstance(data, dict):
                self._json({'ok': False, 'error': 'bad body'}, 400)
                return
            applied = {}
            previous = {}
            for k, v in data.items():
                if k == 'scan_model':
                    if str(v).lower() in _CONSOLE_MODEL_OPTIONS and g_settings.get('scan_model') != str(v).lower():
                        previous[k] = g_settings.get('scan_model')
                        g_settings['scan_model'] = str(v).lower()
                        applied[k] = g_settings['scan_model']
                    continue
                if k == 'cloud_api_key' or k not in g_settings or not isinstance(v, bool):
                    continue
                if k in _CONSOLE_FORCED_ON and not v:
                    continue
                previous[k] = g_settings.get(k)
                g_settings[k] = bool(v)
                applied[k] = bool(v)
            try:
                _save_settings_json()
            except Exception as e:
                g_settings.update(previous)
                self._json({'ok': False, 'error': '设置持久化失败: {}'.format(e)}, 500)
                return
            # 只有磁盘状态提交成功后才触发自启动、文件监控等外部副作用。
            for k, v in applied.items():
                if k == 'scan_model':
                    _log("[设置] 扫描模型: {} (切换后下次扫描自动拉起新Worker)".format(v))
                if k == 'autostart_enabled':
                    _apply_autostart(v)
                if k in ('file_protect', 'file_modify_monitor'):
                    try:
                        fm = getattr(g_window, '_file_monitor', None)
                        if fm:
                            fm._send_command({"cmd": "set_config", "key": k, "value": v})
                    except Exception:
                        pass
            _log("[控制台] 设置变更: {}".format(applied if applied else '无有效键'))
            self._json({'ok': True, 'applied': applied})
        except Exception as e:
            try:
                self._json({'ok': False, 'error': str(e)}, 500)
            except Exception:
                pass

    def _api_quarantine_open(self):
        """WebUI Open Quarantine 按钮: 投递 GUI 队列弹出隔离区对话框(与托盘菜单同路)。"""
        try:
            def _open():
                try:
                    QuarantineDialog(g_window if g_window else None).exec()
                except Exception as e:
                    _log('[控制台] 打开隔离区失败: {}'.format(e))
            _gui_queue.put(_open)
            _log('[控制台] Open Quarantine: 已请求打开隔离区')
            self._json({'ok': True})
        except Exception as e:
            self._json({'ok': False, 'error': str(e)}, 500)

    def _api_agent_restart(self):
        """WebUI 刷新按钮: 终止 SevenAgent 进程, _serve 循环 2s 内自动拉起新实例
        (ETW 会话残留由 C 端退出清理 + 183 自愈兜底)。"""
        try:
            agent = _g_seven_agent
            killed = False
            if agent is not None:
                proc = getattr(agent, 'proc', None)
                if proc is not None:
                    try:
                        if proc.poll() is None:
                            proc.kill()
                            killed = True
                    except Exception:
                        pass
            if killed:
                _log('[控制台] SevenAgent 重启请求: 已终止旧实例, TCP 巡检将自动重拉')
            else:
                _log('[控制台] SevenAgent 重启请求: 当前无存活实例(TCP 巡检将自动拉起)')
            self._json({'ok': True, 'restarted': killed})
        except Exception as e:
            self._json({'ok': False, 'error': str(e)}, 500)

    def _api_threats_action(self):
        """Detected Threats 页操作(全英文界面, 单行操作):
        - eliminate_terminated: 清除被终止威胁(仅当该路径无活进程)
        - terminate_eliminate:  终止威胁并清除(按路径杀进程 + 移除标签)
        - remove_tag:           移除标签且本次会话不再拦截"""
        try:
            n = int(self.headers.get('Content-Length') or 0)
            data = json.loads(self.rfile.read(n).decode('utf-8', errors='replace') or '{}')
            if not isinstance(data, dict):
                self._json({'ok': False, 'error': 'bad body'}, 400)
                return
            act = str(data.get('action', ''))
            # 注意: normpath('') 会变成 '.', 必须先判原始串再归一化, 否则空路径绕过校验
            raw_path = str(data.get('path', '') or '').strip()
            path = os.path.normcase(os.path.normpath(raw_path)) if raw_path else ''
            if act not in ('eliminate_terminated', 'terminate_eliminate', 'remove_tag',
                           'auto_quarantine'):
                self._json({'ok': False, 'error': 'unknown action'}, 400)
                return
            if not path:
                self._json({'ok': False, 'error': 'path required'}, 400)
                return
            if act == 'remove_tag':
                removed = _remove_threat_tag(path, exempt=True)
                _record_interception('威胁标签移除', os.path.basename(path), path,
                                     threat_type='Tag Removed (session exempt)',
                                     engine='Console', action='released',
                                     extra='Remove Tag: 本次会话不再拦截')
                self._json({'ok': True, 'removed': removed})
                return
            alive = set(_g_tag_alive_paths)
            if act == 'auto_quarantine':
                # Auto operation 按钮(用户 2026-12-02): 一键直接隔离威胁文件, 全程隔离不删除
                killed = _console_kill_by_path(path)
                qres = ''
                try:
                    if os.path.isfile(path) and not _in_engine_dir(path) \
                            and not _in_infrasonic_dir(path):
                        dest = _quarantine_file(path, 'Auto Quarantine via Console')
                        qres = dest if dest else 'failed'
                except Exception as _qe:
                    qres = 'error: {}'.format(_qe)
                removed = _remove_threat_tag(path, exempt=False)
                if killed:
                    _record_interception('控制台自动隔离', os.path.basename(path), path,
                                         threat_type='Auto Quarantine',
                                         engine='Console', action='terminated',
                                         extra='Auto operation PID:{} quarantine:{}'.format(
                                             ','.join(str(x) for x in killed), qres or 'n/a'))
                elif qres and qres != 'failed':
                    _record_interception('控制台自动隔离', os.path.basename(path), path,
                                         threat_type='Auto Quarantine',
                                         engine='Console', action='quarantined',
                                         extra='quarantine: {}'.format(qres))
                _log('[控制台] Auto operation: {} killed={} quarantine={}'.format(
                    path, killed, qres or 'n/a'))
                self._json({'ok': True, 'killed': killed, 'quarantine': qres, 'removed': removed})
                return
            alive = set(_g_tag_alive_paths)
            if act == 'eliminate_terminated':
                if path in alive:
                    self._json({'ok': False, 'error': 'process still running'}, 409)
                    return
                removed = _remove_threat_tag(path, exempt=False)
                qres = ''
                try:
                    if os.path.isfile(path) and not _in_engine_dir(path) \
                            and not _in_infrasonic_dir(path):
                        # 清除威胁 = 威胁文件隔离(用户 2026-12-02"是隔离不是删除"): 纯隔离不删除
                        dest = _quarantine_file(path, 'Threat Eliminated via Console')
                        qres = dest if dest else 'failed'
                except Exception as _qe:
                    qres = 'error: {}'.format(_qe)
                if qres and qres != 'failed':
                    _record_interception('控制台清除威胁', os.path.basename(path), path,
                                         threat_type='Eliminated via Console',
                                         engine='Console', action='quarantined',
                                         extra='quarantine: {}'.format(qres))
                self._json({'ok': True, 'removed': removed, 'quarantine': qres})
                return
            # terminate_eliminate: 先杀后清 + 威胁文件隔离
            killed = _console_kill_by_path(path)
            removed = _remove_threat_tag(path, exempt=False)
            qres = ''
            try:
                if os.path.isfile(path) and not _in_engine_dir(path) \
                        and not _in_infrasonic_dir(path):
                    dest = _quarantine_file(path, 'Threat Eliminated via Console')
                    qres = dest if dest else 'failed'
            except Exception as _qe:
                qres = 'error: {}'.format(_qe)
            if killed:
                _record_interception('控制台清除威胁', os.path.basename(path), path,
                                     threat_type='Eliminated via Console',
                                     engine='Console', action='terminated',
                                     extra='Terminate & Eliminate PID:{} quarantine:{}'.format(
                                         ','.join(str(x) for x in killed), qres or 'n/a'))
            elif qres and qres != 'failed':
                _record_interception('控制台清除威胁', os.path.basename(path), path,
                                     threat_type='Eliminated via Console',
                                     engine='Console', action='quarantined',
                                     extra='quarantine: {}'.format(qres))
            _log('[控制台] Terminate & Eliminate: {} killed={} removed={} quarantine={}'.format(
                path, killed, removed, qres or 'n/a'))
            self._json({'ok': True, 'killed': killed, 'removed': removed, 'quarantine': qres})
        except Exception as e:
            try:
                self._json({'ok': False, 'error': str(e)}, 500)
            except Exception:
                pass

def _console_start():
    """启动 LocalHost 控制台(仅绑定127.0.0.1, 端口26080起顺延)。"""
    _G_START_TIME[0] = time.time()
    srv = None
    port = _CONSOLE_PORT_BASE
    class _QuietServer(_ThreadingHTTPServer):
        def handle_error(self, request, client_address):
            try:
                exc = sys.exc_info()[1]
                if isinstance(exc, (ConnectionResetError, ConnectionAbortedError, TimeoutError)):
                    _log('[控制台] 客户端连接中断({}) {}'.format(
                        type(exc).__name__, client_address))
                    return
            except Exception:
                pass
            _log('[控制台] 请求处理异常: {}'.format(sys.exc_info()[1]))

    for _ in range(10):
        try:
            srv = _QuietServer(('127.0.0.1', port), _ConsoleHandler)
            break
        except OSError:
            port += 1
    if srv is None:
        _log("[控制台] 端口 {}~{} 均被占用, 本地控制台未启动".format(_CONSOLE_PORT_BASE, port))
        return
    _g_console_port[0] = port   # 实际端口: 可选 UI 模块(UIMain --port)按此连接
    threading.Thread(target=srv.serve_forever, daemon=True, name='LocalConsole').start()
    _log("[控制台] 已启动: http://127.0.0.1:{} (仅本机可访问, 可查看通知明细/管理设置)".format(port))


def _load_settings_json():
    """启动时从 settings.json 恢复设置(仅接受 g_settings 已存在的键)。"""
    try:
        if os.path.exists(SETTINGS_JSON_PATH):
            with open(SETTINGS_JSON_PATH, 'r', encoding='utf-8') as f:
                data = json.load(f)
            if isinstance(data, dict):
                data.pop('wsc_takeover', None)
                for k, v in data.items():
                    if k in g_settings:
                        g_settings[k] = v
                _log("[设置] 已从 settings.json 恢复 {} 项".format(len(data)))
                _log("[DefenseMode] 当前状态: {}".format("已启用(不扫描进程映像；链追踪+新落盘PE扫描保留)" if g_settings.get("DefenseMode", False) else "关闭(正常拦截)"))
    # Only Defense 仅关闭进程映像扫描与拦截，链追踪及新落盘文件扫描继续运行。
    except Exception as e:
        _log("[设置] settings.json 读取失败: {}".format(e))
    # 持久化副本是启动后的权威来源；不在这里写回文件，也不记录密钥内容。
    CONFIG['cloud_api_key'] = g_settings.get('cloud_api_key', CONFIG.get('cloud_api_key', ''))

def _save_settings_json():
    """同目录临时文件 + fsync + replace 原子提交；任何失败均清理并抛出。"""
    import tempfile
    tmp_path = None
    fd = None
    try:
        directory = os.path.dirname(os.path.abspath(SETTINGS_JSON_PATH))
        fd, tmp_path = tempfile.mkstemp(prefix='.settings.', suffix='.tmp', dir=directory)
        tmp_file = os.fdopen(fd, 'w', encoding='utf-8')
        fd = None  # 文件对象接管描述符；with 负责 flush/close 异常路径。
        with tmp_file as f:
            json.dump(g_settings, f, indent=2, ensure_ascii=False)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, SETTINGS_JSON_PATH)
        tmp_path = None
    except Exception as e:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        if tmp_path is not None:
            try:
                os.remove(tmp_path)
            except OSError:
                pass
        _log("[设置] settings.json 写入失败: {}".format(e))
        raise


_AUTOSTART_TASK_NAME = "SevenEndPointSecurity"
# 兼容迁移: 老版本写在这个 HKCU Run 值上, 切任务计划后必须清掉, 避免双实例
_AUTOSTART_RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
_AUTOSTART_VALUE_NAME = "SevenEndPointSecurity"

def _autostart_command():
    """自启动命令: 打包版=exe本体; 脚本运行=解释器+脚本路径(引号包裹, 兼容空格/中文路径)。"""
    if getattr(sys, 'frozen', False):
        return '"{}"'.format(sys.executable)
    return '"{}" "{}"'.format(sys.executable, os.path.abspath(__file__))

def _autostart_schtasks(args):
    """调用 schtasks, 返回 (returncode, 合并输出)。不弹黑框。"""
    import subprocess
    try:
        p = subprocess.run(["schtasks"] + list(args),
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           timeout=20,
                           creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        out = (p.stdout or b'').decode('utf-8', 'replace').strip()
        return p.returncode, out
    except Exception as e:
        return -1, str(e)

def _is_self_autostart_cmd(detail, proc_path):
    """精确识别本程序自己构造的自启动 schtasks 命令行。
    只豁免与我们构造的命令完全一致的事件, 其他同名/伪装任务照常拦截。"""
    if not detail or os.path.basename(proc_path or '').lower() != 'schtasks.exe':
        return False
    d = detail.lower()
    if '/create' not in d or '/sc' not in d or 'onlogon' not in d:
        return False
    if '/tn' not in d or _AUTOSTART_TASK_NAME.lower() not in d:
        return False
    # /TR 必须是本程序自己的启动命令(含自身完整路径)
    expected = _autostart_command().lower()
    return bool(expected) and expected in d

def _remove_legacy_run_key():
    """迁移: 删除旧 HKCU Run 值, 防止注册表 + 任务计划双启动。"""
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _AUTOSTART_RUN_KEY, 0,
                            winreg.KEY_SET_VALUE | winreg.KEY_QUERY_VALUE) as k:
            try:
                winreg.DeleteValue(k, _AUTOSTART_VALUE_NAME)
                _log("[自启动] 已清理旧 HKCU Run 值(迁移到任务计划): {}".format(_AUTOSTART_VALUE_NAME))
            except FileNotFoundError:
                pass
    except Exception as e:
        _log("[自启动] 清理旧 HKCU Run 值失败: {}".format(e))

def _apply_autostart(enabled):
    """应用 autostart_enabled 设置: 创建/删除登录时任务计划。返回是否生效。"""
    if enabled:
        tr = _autostart_command()   # 已带引号; subprocess 会正确转义 /TR
        highest = ["/Create", "/SC", "ONLOGON", "/RL", "HIGHEST",
                   "/TN", _AUTOSTART_TASK_NAME, "/TR", tr, "/F"]
        plain = ["/Create", "/SC", "ONLOGON",
                 "/TN", _AUTOSTART_TASK_NAME, "/TR", tr, "/F"]
        rc, out = _autostart_schtasks(highest)
        if rc != 0:
            _log("[自启动] 最高权限任务创建失败, 降级普通权限: {}".format(out[:200]))
            rc, out = _autostart_schtasks(plain)
        if rc == 0:
            _log("[自启动] 已创建任务计划(登录时): {} -> {}".format(_AUTOSTART_TASK_NAME, tr))
            _remove_legacy_run_key()
            return True
        _log("[自启动] 任务计划创建失败: {}".format(out[:300]))
        return False

    rc, out = _autostart_schtasks(["/Delete", "/TN", _AUTOSTART_TASK_NAME, "/F"])
    _remove_legacy_run_key()
    if rc == 0:
        _log("[自启动] 已删除任务计划: {}".format(_AUTOSTART_TASK_NAME))
        return True
    low = out.lower()
    if ("cannot find" in low or "not found" in low or "找不到" in out
            or "不存在" in out):
        _log("[自启动] 任务计划不存在, 视为已关闭")
        return True
    _log("[自启动] 任务计划删除失败: {}".format(out[:300]))
    return False


CONFIG = {
    "worker_threads": 20,
    "skip_dirs": [
        "$Recycle.Bin", "System Volume Information", "Windows\\WinSxS",
        "ProgramData\\Package Cache", "AppData\\Local\\Temp", "AppData\\Local\\Microsoft\\Windows\\INetCache",
        "PASW", "Pedefense"
    ],
    "whitelist_file": "whitelist.txt",
    "log_file": "engine.log",
    "cloud_api_base": "https://cloudapi.xiguastudio.top",
    "cloud_api_key": "scan_238e9dc876104329b9488495cfc4ea44",
    "cloud_scan_enabled": True,
    "cloud_timeout": 10,
}

if getattr(sys, 'frozen', False):
    BASE_DIR = os.path.dirname(sys.executable)
else:
    BASE_DIR = os.path.dirname(os.path.abspath(__file__))

SHARED_CONFIG_PATH = os.path.join(BASE_DIR, 'Main', 'Main', 'config.json')
if not os.path.exists(SHARED_CONFIG_PATH):
    SHARED_CONFIG_PATH = os.path.join(BASE_DIR, 'Main', 'config.json')
if not os.path.exists(SHARED_CONFIG_PATH):
    SHARED_CONFIG_PATH = os.path.join(BASE_DIR, 'config.json')
if os.path.exists(SHARED_CONFIG_PATH):
    try:
        with open(SHARED_CONFIG_PATH, 'r', encoding='utf-8') as _f:
            _shared_cfg = json.load(_f)
        _scanner_keys = set(CONFIG.keys())
        for _k in _scanner_keys:
            if _k in _shared_cfg:
                CONFIG[_k] = _shared_cfg[_k]
    except Exception:
        pass

CONFIG["whitelist_file"] = os.path.join(BASE_DIR, CONFIG["whitelist_file"])
CONFIG["log_file"] = os.path.join(BASE_DIR, CONFIG["log_file"])

# 外置引擎位置(SevenEngine\SevenEngine.py 及打包好的 SevenEngine.exe)
SEVENGINE_DIR = os.path.join(BASE_DIR, "SevenEngine")
if not os.path.isdir(SEVENGINE_DIR) and getattr(sys, 'frozen', False):
    SEVENGINE_DIR = os.path.join(os.path.dirname(sys.executable), "SevenEngine")
SEVENGINE_EXE = os.path.join(SEVENGINE_DIR, "SevenEngine.exe")

def _in_engine_dir(path):
    try:
        p = os.path.normpath(str(path or '')).lower().replace('/', '\\')
        e = os.path.normpath(SEVENGINE_DIR).lower().replace('/', '\\')
        return p == e or p.startswith(e + '\\')
    except Exception:
        return False

INFRASONIC_DIR = os.path.join(BASE_DIR, "Infrasonic")
DEFENDNOT_LOADER = os.path.join(INFRASONIC_DIR, "defendnot-loader.exe")
WSC_AV_NAME = "SevenEndPointSecurity"
_INFRASONIC_ASSETS = {'defendnot-loader.exe', 'defendnot.dll', 'defendnot-loader.pdb',
                      'defendnot.pdb', 'extra-strip.bat'}

def _in_infrasonic_dir(path):
    try:
        p = os.path.normpath(str(path or '')).lower().replace('/', '\\')
        e = os.path.normpath(INFRASONIC_DIR).lower().replace('/', '\\')
        return p == e or p.startswith(e + '\\')
    except Exception:
        return False

# ===== 可选 UI 模块(Infrasonic/UI/UIMain.exe): 存在则主程序启动时自动拉起, 托盘出现"打开主界面"; 不存在则无 UI =====
# 主程序侧职责: ① 静态资源 /ui/* (UI 页面经 LocalHost 提供给 WebView, 同源无 CORS)
#               ② UIMain 一次性 PID 注册 ③ 托盘"打开主界面"。其余操作全部由 UIMain 调 API。
_UI_MODULE_DIR = os.path.join(INFRASONIC_DIR, 'UI')
_UI_WINDOW_TITLE = 'SevenEndpoint UI'      # UIMain.py 的窗口标题(FindWindow 用)
_UI_CORS_UA = 'SevenEndpointUI/'           # UIMain 内嵌 WebView2 的 UA 标记(后备 file:// 源时用)
_g_console_port = [0]                      # 控制台实际端口(26080 起顺延)
_g_ui_proc = None                          # 主程序拉起的 UIMain (Popen)
_g_ui_reg = {'pid': 0, 'ts': 0.0}          # 已注册的 UIMain PID; 同一时刻只认一个存活实例
_g_ui_token = [None]                       # 本次拉起 UIMain 下发的一次性注册令牌
_g_ui_reg_lock = threading.Lock()
_G_UI_JOB = [None]                         # UIMain 的 Job Object 句柄(KILL_ON_JOB_CLOSE)


def _ui_job_close():
    """显式关闭 Job 句柄: 实测父进程自然退出时 KILL_ON_JOB_CLOSE 可能不触发,
    必须显式关闭才能终止 UI(含 WebView2 子进程)。atexit 覆盖正常退出;
    被强杀时 OS 关闭句柄, KILL_ON_JOB_CLOSE 同样生效。"""
    try:
        if _G_UI_JOB[0]:
            k32c = ctypes.WinDLL('kernel32', use_last_error=True)
            k32c.CloseHandle.argtypes = [ctypes.c_void_p]
            k32c.CloseHandle(_G_UI_JOB[0])
            _G_UI_JOB[0] = None
            _log('[UI模块] Job 句柄已关闭, UI 模块随之退出')
    except Exception:
        pass


atexit.register(_ui_job_close)
_g_ui_show_ts = [0.0]                      # 托盘"打开主界面" -> 经 /api/state 的 ui.show_ts 下发
_UI_DLLS = []


def _ui_main_exe():
    """UI 模块入口: 仅认打包好的 Infrasonic\\UI\\UIMain.exe; 不存在返回空串(= 无 UI 模块)。"""
    try:
        exe = os.path.join(_UI_MODULE_DIR, 'UIMain.exe')
        return exe if os.path.isfile(exe) else ''
    except Exception:
        return ''


def _ui_dlls():
    """本段专用 ctypes 句柄(独立 WinDLL 实例: 不改全局 windll 的 restype)。"""
    if not _UI_DLLS:
        k32 = ctypes.WinDLL('kernel32', use_last_error=True)
        k32.OpenProcess.restype = ctypes.c_void_p
        k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        k32.QueryFullProcessImageNameW.argtypes = [ctypes.c_void_p, wintypes.DWORD,
                                                   wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]
        k32.GetExitCodeProcess.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD)]
        k32.CloseHandle.argtypes = [ctypes.c_void_p]
        iph = ctypes.WinDLL('iphlpapi', use_last_error=True)
        iph.GetExtendedTcpTable.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD),
                                            wintypes.BOOL, wintypes.ULONG, ctypes.c_int,
                                            wintypes.ULONG]
        _UI_DLLS.extend([k32, iph])
    return _UI_DLLS


class _UiTcpRow(ctypes.Structure):
    _fields_ = [('state', wintypes.DWORD), ('local_addr', wintypes.DWORD),
                ('local_port', wintypes.DWORD), ('remote_addr', wintypes.DWORD),
                ('remote_port', wintypes.DWORD), ('pid', wintypes.DWORD)]


def _console_image_path(pid):
    """进程映像路径(PROCESS_QUERY_LIMITED_INFORMATION); 失败返回空串。"""
    try:
        k32, _ = _ui_dlls()
        h = k32.OpenProcess(0x1000, False, int(pid) & 0xFFFFFFFF)
        if not h or h == ctypes.c_void_p(-1).value:
            return ''
        try:
            buf = ctypes.create_unicode_buffer(1024)
            n = wintypes.DWORD(1024)
            return buf.value if k32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(n)) else ''
        finally:
            k32.CloseHandle(h)
    except Exception:
        return ''


def _ui_pid_alive():
    """已注册的 UIMain 进程是否仍存活(PID + 映像路径双校验, 防 PID 复用)。"""
    try:
        pid = int(_g_ui_reg['pid'] or 0)
        exe = _ui_main_exe()
        if pid <= 0 or not exe:
            return False
        k32, _ = _ui_dlls()
        h = k32.OpenProcess(0x1000, False, pid)
        if not h or h == ctypes.c_void_p(-1).value:
            return False
        try:
            code = wintypes.DWORD(0)
            if not k32.GetExitCodeProcess(h, ctypes.byref(code)) or code.value != 259:
                return False
        finally:
            k32.CloseHandle(h)
        return (os.path.normcase(os.path.normpath(_console_image_path(pid)))
                == os.path.normcase(os.path.normpath(exe)))
    except Exception:
        return False


def _console_peer_pid(remote_port):
    """控制台连接的对端端口 -> 发起进程 PID(GetExtendedTcpTable)。0 = 查不到。"""
    try:
        import socket as _socket
        _, iph = _ui_dlls()
        size = wintypes.DWORD(0)
        iph.GetExtendedTcpTable(None, ctypes.byref(size), False, 2, 5, 0)  # AF_INET, OWNER_PID_ALL
        if not size.value:
            return 0
        buf = ctypes.create_string_buffer(size.value)
        if iph.GetExtendedTcpTable(buf, ctypes.byref(size), False, 2, 5, 0) != 0:
            return 0
        num = ctypes.cast(buf, ctypes.POINTER(wintypes.DWORD))[0]
        row_size = ctypes.sizeof(_UiTcpRow)
        base = ctypes.addressof(buf) + ctypes.sizeof(wintypes.DWORD)
        lport_want = int(_g_console_port[0])
        for i in range(num):
            row = _UiTcpRow.from_address(base + i * row_size)
            if (_socket.ntohs(row.local_port & 0xFFFF) == lport_want
                    and _socket.ntohs(row.remote_port & 0xFFFF) == int(remote_port)):
                return int(row.pid)
    except Exception:
        pass
    return 0


def _ui_register_pid(handler):
    """UIMain 一次性 PID 注册(POST /api/ui/register {"pid":N,"token":T}):
    - token 必须等于本次 _ui_launch 下发的令牌(拉起时随机生成, 经 --token 传递);
    - 已有存活的已注册 UIMain 时通道关闭, 其进程退出后重新开放(崩溃重拉可再注册)。
    (早期版本用 TCP 表反查连接发起者 PID, 但注册连接关闭后表行消失/临时端口复用会
     错配, 稳定性差, 已废弃; 静默拒绝, 不再向控制台刷日志。)"""
    pid, token = 0, ''
    try:
        n = int(handler.headers.get('Content-Length') or 0)
        data = json.loads(handler.rfile.read(n).decode('utf-8', errors='replace') or '{}')
        if isinstance(data, dict):
            pid = int(data.get('pid') or 0)
            token = str(data.get('token') or '')
    except Exception:
        pid, token = 0, ''
    ok, reason = False, ''
    want = _g_ui_token[0]
    with _g_ui_reg_lock:
        if not want:
            reason = 'no pending token'
        elif pid <= 0:
            reason = 'missing pid'
        elif token != want:
            reason = 'token mismatch'
        elif _g_ui_reg['pid'] and _g_ui_reg['pid'] != pid and _ui_pid_alive():
            reason = 'UI module pid {} already registered'.format(_g_ui_reg['pid'])
        else:
            ok = True
    if ok:
        if _g_ui_reg['pid'] != pid:
            _log('[UI模块] PID 注册: UIMain pid={}'.format(pid))
        _g_ui_reg['pid'] = pid
        _g_ui_reg['ts'] = time.time()
        return ({'ok': True, 'pid': pid}, 200)
    return ({'ok': False, 'error': reason}, 403)


def _console_ui_state():
    """/api/state 的 ui 字段: 已注册 PID + 托盘"打开主界面"指令时间戳。"""
    try:
        return {'registered': int(_g_ui_reg['pid'] or 0),
                'show_ts': round(_g_ui_show_ts[0], 3),
                'module': bool(_ui_main_exe()), 'port': int(_g_console_port[0] or 0)}
    except Exception:
        return {'registered': 0, 'show_ts': 0, 'module': False, 'port': 0}


def _ui_job_assign(proc):
    """把 UIMain 进程绑进 Job Object(JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE):
    主程序退出/被杀时句柄关闭, UI 及其 WebView2 子进程自动随之退出, 不留残进程。"""
    try:
        import ctypes as _ct
        from ctypes import wintypes as _wt
        k32 = _ct.WinDLL('kernel32', use_last_error=True)
        k32.CreateJobObjectW.restype = _ct.c_void_p
        k32.CreateJobObjectW.argtypes = [_ct.c_void_p, _wt.LPCWSTR]
        k32.SetInformationJobObject.argtypes = [_ct.c_void_p, ctypes.c_int, ctypes.c_void_p, _wt.DWORD]
        k32.AssignProcessToJobObject.argtypes = [_ct.c_void_p, _ct.c_void_p]

        class _IO(_ct.Structure):
            _fields_ = [(n, _ct.c_ulonglong) for n in
                        ('ReadOperation', 'WriteOperation', 'OtherOperation',
                         'ReadTransferCount', 'WriteTransferCount', 'OtherTransferCount')]

        class _Basic(_ct.Structure):
            _fields_ = [('PerProcessUserTimeLimit', _ct.c_longlong),
                        ('PerJobUserTimeLimit', _ct.c_longlong),
                        ('LimitFlags', _wt.DWORD),
                        ('MinimumWorkingSetSize', _ct.c_size_t),
                        ('MaximumWorkingSetSize', _ct.c_size_t),
                        ('ActiveProcessLimit', _wt.DWORD),
                        ('Affinity', _ct.POINTER(_ct.c_ulong)),
                        ('PriorityClass', _wt.DWORD),
                        ('UIRestrictionsClass', _wt.DWORD)]

        class _Ext(_ct.Structure):
            _fields_ = [('Basic', _Basic), ('Io', _IO),
                        ('ProcessMemoryLimit', _ct.c_size_t),
                        ('JobMemoryLimit', _ct.c_size_t),
                        ('PeakProcessMemoryUsed', _ct.c_size_t),
                        ('PeakJobMemoryUsed', _ct.c_size_t)]

        job = k32.CreateJobObjectW(None, None)
        if not job:
            raise OSError('CreateJobObjectW failed')
        info = _Ext()
        info.Basic.LimitFlags = 0x2000          # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if not k32.SetInformationJobObject(job, 9, ctypes.byref(info), ctypes.sizeof(info)):
            raise OSError('SetInformationJobObject failed')
        if not k32.AssignProcessToJobObject(job, int(proc._handle)):
            raise OSError('AssignProcessToJobObject failed')
        _G_UI_JOB[0] = job                      # hold the handle for our lifetime
        _log('[UI模块] UIMain(pid={}) 已绑定 Job Object, 随主程序退出自动退出'.format(proc.pid))
    except Exception as e:
        _log('[UI模块] Job 绑定失败(不影响 UI 运行): {}'.format(e))


def _ui_launch():
    """拉起可选 UI 模块(存在时)。True=已拉起或已存活; False=无模块/失败。"""
    global _g_ui_proc
    exe, port = _ui_main_exe(), int(_g_console_port[0])
    if not exe or not port:
        return False
    if _ui_pid_alive():
        return True
    try:
        _si = subprocess.STARTUPINFO()
        _si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        _si.wShowWindow = 1                      # SW_SHOWNORMAL: 启动即显示主界面
        import secrets
        _g_ui_token[0] = secrets.token_hex(16)
        _cmd = [exe, '--port', str(port), '--token', _g_ui_token[0]]
        _g_ui_proc = subprocess.Popen(_cmd, cwd=_UI_MODULE_DIR,
                                      close_fds=True, startupinfo=_si)
        _ui_job_assign(_g_ui_proc)
        _log('[UI模块] 已自动拉起 UIMain (pid {}, 控制台端口 {})'.format(_g_ui_proc.pid, port))
        return True
    except Exception as e:
        _log('[UI模块] 拉起 UIMain 失败: {}'.format(e))
        return False


def _ui_bring_front():
    """托盘"打开主界面"的前台兜底: 把 UIMain 顶层窗口拉到前台(校验窗口属于已注册 PID)。"""
    try:
        pid_want = int(_g_ui_reg['pid'] or 0)
        if pid_want <= 0:
            return
        u32 = ctypes.WinDLL('user32', use_last_error=True)
        u32.FindWindowW.restype = ctypes.c_void_p
        u32.FindWindowW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR]
        u32.GetWindowThreadProcessId.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD)]
        u32.ShowWindow.argtypes = [ctypes.c_void_p, ctypes.c_int]
        u32.SetForegroundWindow.argtypes = [ctypes.c_void_p]
        u32.IsIconic.argtypes = [ctypes.c_void_p]
        hwnd = u32.FindWindowW(None, _UI_WINDOW_TITLE)
        if hwnd:
            pid = wintypes.DWORD(0)
            u32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
            if pid.value == pid_want:
                if u32.IsIconic(hwnd):
                    u32.ShowWindow(hwnd, 9)      # SW_RESTORE
                u32.SetForegroundWindow(hwnd)
    except Exception as e:
        _log('[UI模块] 前台切换失败: {}'.format(e))


def _tray_open_ui():
    """托盘"打开主界面": 拉起/唤醒 UIMain -> 经 /api/state 下发 show 指令 -> 前台切换。"""
    try:
        if not _ui_launch():
            _notify('SevenEndpointSecurity', 'UI module is not installed (Infrasonic\\UI\\UIMain.exe)')
            return
        _g_ui_show_ts[0] = time.time()
        pid = int(_g_ui_reg['pid'] or 0)
        if pid > 0:
            try:
                ctypes.windll.user32.AllowSetForegroundWindow(pid)
            except Exception:
                pass
        QTimer.singleShot(250, _ui_bring_front)
    except Exception as e:
        _log('[托盘] 打开主界面失败: {}'.format(e))


_SANDBOX_CRITICAL_NAMES = {
    'sandboxierpcss.exe', 'sandboxiedcomlaunch.exe', 'sandman.exe',
    'sandboxie.exe', 'sbiesvc.exe', 'sbiectrl.exe', 'start.exe',
    'sandboxiedcomlaunch.exe', 'sandboxierpcss.exe'}

def _is_sandboxie_critical(path):
    """Sandboxie 沙箱基础设施(服务/界面/调用器): 主防永远豁免, 绝不终止/打标签。
    服务被杀 -> SBIE2204 '无法启动沙箱服务 RpcSs' -> 虚拟化整条链路失效。"""
    try:
        p = os.path.normpath(str(path or '')).lower().replace('/', '\\')
        n = os.path.basename(p)
        if n in _SANDBOX_CRITICAL_NAMES:
            return True
        # Sandboxie 安装目录(PSLS/Sandboxie、Program Files/Sandboxie-Plus 等)整目录豁免
        return ('\\sandboxie\\' in p or '\\sandboxie-plus\\' in p)
    except Exception:
        return False

_SANDBOX_BOX_ROOT = 'c:\\sandbox\\'

def _is_boxed_path(path):
    """Sandboxie 盒子文件区(C:\\Sandbox\\<user>\\<box>\\...)内的进程: 已虚拟化实例, 全线豁免。
    PID 上报(19777)有 15s 窗口与竞态, 盒子内安装器派生的子进程(如 PYAS.exe)拿不到豁免,
    会被当新进程扫描/快速拦截 -> 杀盒子内进程触发 RpcSs/DcomLaunch 重生连坐循环 -> SbieSvc 卡死。
    按路径判定覆盖所有未上报的盒子内进程(2026-11-28 07:47 屠杀事故根因)。"""
    try:
        p = os.path.normpath(str(path or '')).lower().replace('/', '\\')
        return p.startswith(_SANDBOX_BOX_ROOT)
    except Exception:
        return False

def _wsc_takeover(enable):
    """安全中心接管: defendnot-loader 经 WSC API 注册/注销 SevenEndPointSecurity。
    注册后 Windows Defender 让位; 需管理员。--disable-autorun: 持久化由本程序
    启动时的重注册承担, 不留独立计划任务。"""
    def _run():
        try:
            if not os.path.exists(DEFENDNOT_LOADER):
                _log("[安全中心] defendnot-loader 不存在: {}".format(DEFENDNOT_LOADER))
                return
            args = [DEFENDNOT_LOADER, "--name", WSC_AV_NAME, "--silent", "--disable-autorun"]
            if not enable:
                args.append("--disable")
            _env = dict(os.environ)
            _env['PYTHONIOENCODING'] = 'utf-8'
            _p = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.STDOUT, text=True, encoding='utf-8',
                                  errors='replace', env=_env, cwd=INFRASONIC_DIR,
                                  creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
            try:
                _p.stdin.write(" " * 4 + "\n")
                _p.stdin.flush()
            except Exception:
                pass
            try:
                _out, _ = _p.communicate(timeout=120)
            except subprocess.TimeoutExpired:
                _p.kill()
                _out = ''
            _log("[安全中心] {}完成 (rc={}) {}".format(
                "注册" if enable else "注销", _p.returncode, (_out or '').strip()[:200]))
        except Exception as e:
            _log("[安全中心] 调用失败: {}".format(e))
    threading.Thread(target=_run, daemon=True, name='WscTakeover').start()


def _main_alive(pid):
    """Only a signalled process handle or a nonexistent PID confirms the parent exited."""
    try:
        pid = int(pid or 0)
        if pid<=0:
            return True
        k32 = ctypes.WinDLL('kernel32',use_last_error=True)
        k32.OpenProcess.argtypes = (wintypes.DWORD,wintypes.BOOL,wintypes.DWORD)
        k32.OpenProcess.restype = wintypes.HANDLE
        k32.WaitForSingleObject.argtypes = (wintypes.HANDLE,wintypes.DWORD)
        k32.WaitForSingleObject.restype = wintypes.DWORD
        k32.CloseHandle.argtypes = (wintypes.HANDLE,)
        h = k32.OpenProcess(0x00100000,False,pid)  # SYNCHRONIZE, required by WaitForSingleObject
        if not h:
            return ctypes.get_last_error()!=87  # ERROR_INVALID_PARAMETER for a PID that no longer exists.
        try:
            return k32.WaitForSingleObject(h,0)!=0  # WAIT_OBJECT_0 means process exit.
        finally:
            k32.CloseHandle(h)
    except (OSError,ValueError,TypeError,OverflowError):
        return True


logger = logging.getLogger('Engine')

if getattr(sys, 'frozen', False):
    BASE_DIR = os.path.dirname(sys.executable)
else:
    BASE_DIR = os.path.dirname(os.path.abspath(__file__))
logger = logging.getLogger("Engine")

_engine_exe_missing_warned = False

def _engine_use_exe():
    """引擎调用方式: 设置为 exe 且 SevenEngine.exe 存在时返回 True。"""
    global _engine_exe_missing_warned
    try:
        _mode = g_settings.get("engine_mode", "exe")
    except Exception:
        _mode = "code"
    if _mode != "exe":
        return False
    if os.path.exists(SEVENGINE_EXE):
        return True
    if not _engine_exe_missing_warned:
        _engine_exe_missing_warned = True
        _log("[扫描引擎] 未找到 SevenEngine.exe, 回退引擎代码模式: {}".format(SEVENGINE_EXE))
    return False

def _engine_v3_available():
    return os.path.exists(os.path.join(SEVENGINE_DIR, 'SevenEngine.py'))

def _worker_cmd():
    if _engine_v3_available():
        if getattr(sys, 'frozen', False):
            return [sys.executable, '--engine-worker']
        return [sys.executable, os.path.abspath(__file__), '--engine-worker']
    if _engine_use_exe():
        return [SEVENGINE_EXE, "--WORKER"]
    if getattr(sys, 'frozen', False):
        return [sys.executable, '--worker']
    return [sys.executable, os.path.abspath(__file__), '--worker']

def _file_monitor_cmd():
    if getattr(sys, 'frozen', False):
        return [sys.executable, '--file-monitor']
    return [sys.executable, os.path.abspath(__file__), '--file-monitor']

class _ResidentScanWorker:
    """单个常驻引擎进程。各实例独立握手、串行收发并在连接故障后重建。"""
    def __init__(self):
        self._proc = None
        self._req_lock = threading.RLock()
        self._ready = False

    def _kill(self):
        _p = self._proc
        self._proc = None
        self._ready = False
        if not _p:
            return
        # 先关stdin(丢弃缓冲, 防止GC时flush已死管道报 OSError Errno 22), 再杀进程, 最后收stdout
        try:
            _p.stdin.close()
        except Exception:
            pass
        try:
            _p.kill()
        except Exception:
            pass
        try:
            _p.stdout.close()
        except Exception:
            pass
        try:
            _p.wait(timeout=3)
        except Exception:
            pass

    def _ensure(self,timeout=90):
        with self._req_lock:
            if self._proc and self._proc.poll() is None:
                return self._proc
            if self._proc:
                self._kill()
            _env = dict(os.environ)
            _env['PYTHONIOENCODING'] = 'utf-8'
            _env['SEVEN_MAIN_PID'] = str(os.getpid())
            try:
                _p = subprocess.Popen(
                    _worker_cmd(), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL, bufsize=1, text=True,
                    encoding='utf-8', errors='replace', cwd=BASE_DIR, env=_env
                )
            except Exception as exc:
                _log(f"[扫描引擎] Worker 创建失败: {exc}")
                return None
            self._proc = _p
            # 热身握手: 等引擎完成解压+模型加载(一次性成本)。
            # 否则首个扫描请求会撞上加载期, 超时->杀worker->再拉起->再加载, 恶性循环越跑越卡。
            _t0 = time.time()
            try:
                self._proc.stdin.write(json.dumps({"path": "__warmup__"}) + "\n")
                self._proc.stdin.flush()
            except Exception:
                self._kill()
                return None
            warm_box = {}
            def _warm_reader():
                try:
                    warm_box['line'] = _p.stdout.readline()
                except Exception:
                    warm_box['line'] = None
            wt = threading.Thread(target=_warm_reader, daemon=True)
            wt.start()
            wt.join(timeout=timeout)
            try:
                handshake = json.loads(warm_box.get('line') or '{}')
                valid = handshake.get('path')=='__warmup__' and handshake.get('result')=='CLEAN'
            except (ValueError,AttributeError):
                valid = False
            if not valid or _p.poll() is not None:
                self._kill()
                _log("[扫描引擎] Worker 热身失败, 已放弃本次拉起")
                return None
            _log("[扫描引擎] Worker 就绪 ({:.1f}s)".format(time.time() - _t0))
            self._ready = True
            return self._proc

    def scan(self, filepath, quick=False, timeout=60):
        """串行下发扫描请求; 超时/异常杀Worker(下次自动拉起)。返回 (res, conf, vt) 或 None(Worker不可用)。"""
        deadline = time.monotonic()+timeout
        with self._req_lock:
            timeout = deadline-time.monotonic()
            if timeout<=0:
                return ("ERROR",0,"")
            proc = self._ensure(timeout=min(90,timeout))
            if not proc:
                return None
            try:
                filepath = os.fspath(filepath)
                req = {"path": filepath}
                if quick:
                    req["quick"] = True
                proc.stdin.write(json.dumps(req) + "\n")
                proc.stdin.flush()
            except Exception:
                self._kill()
                return None
            result_box = {}
            def _reader():
                try:
                    result_box['line'] = proc.stdout.readline()
                except Exception:
                    result_box['line'] = None
            rt = threading.Thread(target=_reader, daemon=True)
            rt.start()
            rt.join(timeout=max(0,deadline-time.monotonic()))
            if rt.is_alive():
                self._kill()
                return None
            line = result_box.get('line')
            if not line:
                self._kill()
                return None
            try:
                data = json.loads(line)
                if data.get("path")!=filepath or not isinstance(data.get("result"),str):
                    self._kill()
                    return None
                return data["result"], data.get("conf", 0), data.get("vt", "")
            except Exception:
                self._kill()
                return None



# ===== Xdows Model 调用器(Xdows-Model-Caller.exe By Shiyi) 常驻 Worker =====
_XDOWS_DIR = os.path.join(SEVENGINE_DIR, 'XdowsModel')
_XDOWS_EXE = os.path.join(_XDOWS_DIR, 'Xdows-Model-Caller.exe')
_XDOWS_MODE_FLAG = {'flash': '-f', 'standard': '-s', 'pro': '-p', 'adaptive': '-a'}
_re_xdows_verdict = re.compile(r'模型返回：\s*(Malware|Suspicious|Clean)\s*\(([\d.]+)%\)', re.I)
_re_xdows_error = re.compile(r'模型返回：\s*Error\s*\(([^)]*)\)', re.I)

class _XdowsScanWorker:
    """Xdows Model 常驻调用器(交互协议, GBK 编码):
    启动横幅至'模型初始化完成' -> 每行一个文件路径 -> 响应'输入操作：扫描模式：X' +
    '模型返回：Clean(11.26%)/Suspicious(x)/Malware(x)/Error(…)'。
    返回 (res, conf, vt): CLEAN / MALICIOUS|Xdows[:Suspicious] / ERROR, 与 SevenEngine Worker 同构。"""
    def __init__(self):
        self._proc = None
        self._req_lock = threading.RLock()
        self._ready = False
        self._responses = None

    def _mode(self):
        m = str(g_settings.get('scan_model', 'xdows-flash')).lower()
        mode = m[len('xdows-'):] if m.startswith('xdows-') else 'flash'
        return mode if mode in _XDOWS_MODE_FLAG else 'flash'

    def _kill(self):
        _p, self._proc, self._ready, self._responses = self._proc, None, False, None
        if not _p:
            return
        try:
            _p.stdin.close()
        except Exception:
            pass
        try:
            _p.kill()
        except Exception:
            pass
        try:
            _p.stdout.close()
        except Exception:
            pass
        try:
            _p.wait(timeout=3)
        except Exception:
            pass

    def _ensure(self,timeout=90):
        with self._req_lock:
            if self._proc and self._proc.poll() is None:
                return self._proc
            if self._proc:
                self._kill()
            if not os.path.exists(_XDOWS_EXE):
                _log("[Xdows] 调用器不存在: {}".format(_XDOWS_EXE))
                return None
            flag = _XDOWS_MODE_FLAG[self._mode()]
            try:
                self._proc = subprocess.Popen(
                    [_XDOWS_EXE, flag], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL, text=True, encoding='gbk', errors='replace',
                    bufsize=1, cwd=_XDOWS_DIR,
                    creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
            except Exception as e:
                _log("[Xdows] 启动失败: {}".format(e))
                self._proc = None
                return None
            # Capture both ends of this generation. A late reader cannot deliver
            # an old response into the queue of a replacement process.
            proc = self._proc
            responses = self._responses = queue.SimpleQueue()
            def _rd():
                try:
                    for line in proc.stdout:
                        if '模型初始化完成' in line:
                            responses.put('ready')
                        elif '模型返回' in line:
                            responses.put(line)
                except (OSError,ValueError):
                    pass
                finally:
                    responses.put(None)
            threading.Thread(target=_rd,daemon=True,name='XdowsOutput').start()
            try:
                ready = responses.get(timeout=timeout)=='ready'
            except queue.Empty:
                ready = False
            if not ready or proc.poll() is not None:
                _log("[Xdows] 初始化超时/退出, 放弃本次拉起")
                self._kill()
                return None
            self._ready = True
            _log("[Xdows] Worker 就绪 ({} 模式)".format(self._mode()))
            return self._proc

    def scan(self, filepath, quick=False, timeout=60):
        deadline = time.monotonic()+timeout
        with self._req_lock:
            timeout = deadline-time.monotonic()
            if timeout<=0:
                return ("ERROR",0,"")
            proc = self._ensure(timeout=min(90,timeout))
            if not proc:
                return None
            path = str(filepath)
            try:
                path.encode('gbk','strict')
            except UnicodeError:
                return ('ERROR',0,'')
            if '\r' in path or '\n' in path:
                return ('ERROR',0,'')
            verdict = None
            try:
                proc.stdin.write(path + '\n')
                proc.stdin.flush()
                line = self._responses.get(timeout=max(0,deadline-time.monotonic()))
                if line:
                    m = _re_xdows_verdict.search(line)
                    if m:
                        verdict = (m.group(1),float(m.group(2)))
                    elif _re_xdows_error.search(line):
                        verdict = ('Error',0.0)
            except (queue.Empty,OSError,ValueError):
                pass
            if not verdict:
                # 基础设施级故障(无响应/管道断裂): Worker状态不可信才重建
                self._kill()
                return None
            v, score = verdict
            conf = int(round(score))
            vl = v.lower()
            if vl == 'malware':
                return ("MALICIOUS|Xdows", max(conf, 60), "Xdows")
            if vl == 'suspicious':
                # 三档判定中档: 高于推荐阈值 —— 按产品"宁拦勿漏"策略入恶意处置
                return ("MALICIOUS|Xdows:Suspicious", max(conf, 60), "Xdows:Suspicious")
            if vl == 'clean':
                return ("CLEAN", conf, "Xdows")
            # Error(文件级: 不支持类型/读取失败等): 该文件无法判定, 按留痕放行;
            # Worker 健康常驻, 绝不因文件级结果重建(此前 Error 无百分比解析不到 ->
            # 每次扫描都超时杀Worker, 30s重建循环卡死驱动隔离流程的根因)
            _log("[Xdows] 文件无法判定(Error): {} -> 留痕放行".format(os.path.basename(str(filepath))))
            return ("CLEAN", 0, "Xdows:Error")

# ===== Tanka2-Agent (DEF项目 v1.1.0) 单发CLI Worker =====
_TANKA2_DIR = os.path.join(SEVENGINE_DIR, 'Tanka2Model')
_TANKA2_EXE = os.path.join(_TANKA2_DIR, 'Tanka2Agent.exe')

class _Tanka2ScanWorker:
    """Tanka2-Agent(DEF项目, lite_full_v2/2658 trees, 阈值0.82, 零误报白名单内置):
    无常驻交互模式, 每次扫描单发进程 + --json (stdout 纯 JSON, 引擎加载实测 ~140ms)。
    二值判定 Malware/Clean; 仅检测 PE(非PE/读取错误按 Clean, 与 SevenEngine V3 的 MZ 策略同域)。
    返回 (res, conf, vt): CLEAN / MALICIOUS|Tanka2 / ERROR。"""
    def __init__(self):
        self._req_lock = threading.RLock()
        self._ready = True      # 无常驻进程, 始终可用
        self._proc = None

    def _kill(self):
        self._proc = None

    def _ensure(self):
        self._ready = os.path.isfile(_TANKA2_EXE)
        return self._ready

    def scan(self, filepath, quick=False, timeout=120):
        with self._req_lock:
            if not os.path.exists(_TANKA2_EXE):
                _log("[Tanka2] 调用器不存在: {}".format(_TANKA2_EXE))
                return ("ERROR", 0, "")
            try:
                proc = subprocess.run(
                    [_TANKA2_EXE, str(filepath), '--json'],
                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                    text=True, encoding='utf-8', errors='replace', timeout=timeout, cwd=_TANKA2_DIR,
                    creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
            except Exception as e:
                _log("[Tanka2] 调用失败 {}: {}".format(os.path.basename(filepath), e))
                return ("ERROR", 0, "")
            try:
                rep = json.loads(proc.stdout or '{}')
                r0 = (rep.get('results') or [None])[0]
                if not r0:
                    raise ValueError('no results')
            except Exception as e:
                _log("[Tanka2] JSON 解析失败 rc={} out={}".format(
                    proc.returncode, (proc.stdout or '')[:120]))
                return ("ERROR", 0, "")
            try:
                score = int(round(float(r0.get('score') or 0) * 100))
            except Exception:
                score = 0
            verdict = (r0.get('verdict') or '').lower()
            if verdict == 'malware':
                return ("MALICIOUS|Tanka2", max(score, 60), "Tanka2")
            return ("CLEAN", score, "Tanka2")

# ===== SevenEngine V3 Flash(改名后原生无窗口引擎, Model\\SevenML.onnx) 2并发单发Worker =====
_V3FLASH_CONCURRENCY = 2

class _V3FlashScanWorker:
    """SevenEngine V3 Flash(无窗口原生 exe):
    每次扫描单发 [SevenEngine.exe <path>](CREATE_NO_WINDOW 无窗口), 最多 2 并发
    (主防保留两个名额，后台每个独立实例同一时间只接一个任务);
    回流信息解析见 _parse_engine_output(V3 Return:/Score: 与新版括号行双协议)。
    返回 (res, conf, vt): CLEAN / MALICIOUS|Gen.Malware / ERROR。"""
    def __init__(self):
        self._slots = threading.BoundedSemaphore(_V3FLASH_CONCURRENCY)
        self._ready = True      # 无常驻进程, 始终可用
        self._proc = None

    def _kill(self):
        self._proc = None

    def _ensure(self):
        self._ready = os.path.isfile(SEVENGINE_EXE)
        return self._ready

    def scan(self, filepath, quick=False, timeout=120):
        if not os.path.exists(SEVENGINE_EXE):
            _log("[V3Flash] 引擎不存在: {}".format(SEVENGINE_EXE))
            return ("ERROR", 0, "")
        deadline = time.monotonic()+timeout
        if not self._slots.acquire(timeout=timeout):
            return ("ERROR", 0, "")
        try:
            left = deadline-time.monotonic()
            if left<=0:
                return ("ERROR",0,"")
            return _exe_scan_file(filepath,timeout=left,strict=True)
        finally:
            self._slots.release()

class _ScanWorkerFacade:
    """按 scan_model 设置在 Xdows / Tanka2 / SevenEngine V3 Flash Worker 间路由(同接口 facade)。
    'seven-v3-flash'(默认)/'seven' -> V3Flash 无窗口 2 并发单发引擎; 切换设置时杀掉旧后端, 下次扫描自动拉起新后端。
    旧 'seven' 在代码模式且 SevenEngine.py 存在时仍走常驻 Worker(保留旧路径)。"""
    def __init__(self):
        self._xdows = _XdowsScanWorker()
        self._tanka = _Tanka2ScanWorker()
        self._seven = _ResidentScanWorker()
        self._v3flash = _V3FlashScanWorker()
        self._kind = None
        self._route_lock = threading.RLock()
        self._scan_idle = threading.Condition()
        self._scan_refs = {}

    def _active(self):
        # Route changes drain the old backend, but scans never hold the route
        # lock. Each backend retains its native concurrency semantics.
        self._route_lock.acquire()
        try:
            while True:
                old_worker = None
                if self._kind is not None:
                    old_worker = {'xdows': self._xdows, 'tanka2': self._tanka,
                                  'seven': self._seven, 'v3flash': self._v3flash}[self._kind]
                m = str(g_settings.get('scan_model', 'seven-v3-flash')).lower()
                engine_mode = 'exe' if _engine_use_exe() else 'code'
                available = bool(_engine_v3_available())
                kind = ('xdows' if m.startswith('xdows') else 'tanka2' if m == 'tanka2'
                        else 'seven' if m.startswith('seven') and engine_mode == 'code' and available
                        else 'v3flash')
                route_key = (m, engine_mode, available, kind)
                if old_worker is None or route_key == getattr(self, '_route_key', None):
                    break
                with self._scan_idle:
                    if not self._scan_refs.get(old_worker, 0):
                        break
                self._route_lock.release()
                with self._scan_idle:
                    while self._scan_refs.get(old_worker, 0):
                        self._scan_idle.wait()
                self._route_lock.acquire()
            return self._active_locked()
        except Exception:
            self._route_lock.release()
            raise

    def _active_locked(self):
        m = str(g_settings.get('scan_model', 'seven-v3-flash')).lower()
        engine_mode = 'exe' if _engine_use_exe() else 'code'
        engine_available = bool(_engine_v3_available())
        if m.startswith('xdows'):
            kind = 'xdows'
        elif m == 'tanka2':
            kind = 'tanka2'
        elif m.startswith('seven') and engine_mode == 'code' and engine_available:
            kind = 'seven'
        else:
            kind = 'v3flash'
        # kind 相同也可能已切换调用方式或可用性；路由键变化必须关闭旧后端。
        route_key = (m, engine_mode, engine_available, kind)
        if route_key != getattr(self, '_route_key', None):
            if self._kind is not None:
                self._kill_kind(self._kind)
            self._kind = kind
            self._route_key = route_key
        return {'xdows': self._xdows, 'tanka2': self._tanka, 'seven': self._seven, 'v3flash': self._v3flash}[kind]

    def _kill_kind(self, kind):
        try:
            {'xdows': self._xdows, 'tanka2': self._tanka, 'seven': self._seven, 'v3flash': self._v3flash}[kind]._kill()
        except Exception:
            pass

    @property
    def _ready(self):
        worker = self._active()
        try:
            return bool(getattr(worker, '_ready', False))
        finally:
            self._route_lock.release()

    @property
    def _proc(self):
        worker = self._active()
        try:
            return getattr(worker, '_proc', None)
        finally:
            self._route_lock.release()

    def _ensure(self):
        worker = self._active()
        try:
            return worker._ensure()
        finally:
            self._route_lock.release()

    def _kill(self):
        for w in (self._xdows, self._tanka, self._seven, self._v3flash):
            try:
                w._kill()
            except Exception:
                pass

    def scan(self, filepath, quick=False, timeout=60):
        worker = self._active()
        with self._scan_idle:
            self._scan_refs[worker] = self._scan_refs.get(worker, 0) + 1
        self._route_lock.release()
        try:
            return worker.scan(filepath, quick=quick, timeout=timeout)
        finally:
            with self._scan_idle:
                refs = self._scan_refs[worker] - 1
                if refs:
                    self._scan_refs[worker] = refs
                else:
                    self._scan_refs.pop(worker, None)
                self._scan_idle.notify_all()

class _ScanWorkerPool:
    """Index 0 is reserved for process protection. Other workers are leased exclusively.

    Persistent engines have independent pipes. V3 Flash and Tanka run one child per
    request. EventScans owns its two worker instances outside this pool.
    """
    def __init__(self, workers):
        self._workers = tuple(workers)
        if len(self._workers)<2 or len(set(map(id,self._workers)))!=len(self._workers):
            raise ValueError('independent realtime and background workers required')
        self._free = list(range(1,len(self._workers)))
        self._active = [0]*len(self._workers)
        self._cv = threading.Condition()
        self._closed = False
        self._warming = set()

    @property
    def background_count(self):
        return len(self._workers)-1

    def _acquire(self, realtime, deadline):
        with self._cv:
            def available():
                if self._closed:
                    return True
                if not realtime:
                    return bool(self._free)
                capacity = _V3FLASH_CONCURRENCY if getattr(self._workers[0],'_kind',None)=='v3flash' else 1
                return 0 not in self._warming and self._active[0]<capacity
            if not self._cv.wait_for(available,max(0,deadline-time.monotonic())):
                return None
            if self._closed or time.monotonic()>=deadline:
                return None
            if realtime:
                index = 0
            elif self._free:
                index = self._free.pop(0)
            else:
                return None
            self._active[index] += 1
            return index

    def _release(self,index):
        with self._cv:
            self._active[index] -= 1
            close = self._closed and self._active[index]==0
            if index and not self._closed:
                self._free.append(index)
            self._cv.notify_all()
        if close:
            self._workers[index]._kill()

    def scan(self,filepath,quick=False,timeout=60,*,realtime=False):
        deadline = time.monotonic()+timeout
        # A broken connection may be retried once on the next free background
        # worker. A file verdict (including ERROR) never starts a second scan.
        for _ in range(1 if realtime else 2):
            index = self._acquire(realtime,deadline)
            if index is None:
                return ('ERROR',0,'')
            try:
                left = deadline-time.monotonic()
                if left<=0:
                    break
                result = self._workers[index].scan(filepath,quick=quick,timeout=left)
                if result is not None:
                    return result
                _log(f'[ScanPool] Worker {index} disconnected')
            except Exception as exc:
                _log(f'[ScanPool] Worker {index} failed: {exc}')
            finally:
                self._release(index)
        return ('ERROR',0,'')

    def prewarm(self,timeout=90):
        ready = [False]*len(self._workers)
        def start(index,worker):
            with self._cv:
                if self._closed or self._active[index]:
                    return
                self._warming.add(index)
                if index:
                    self._free.remove(index)
                self._active[index] += 1
            try:
                ready[index] = bool(worker._ensure())
            except Exception as exc:
                _log(f'[ScanPool] startup {index} failed: {exc}')
            finally:
                with self._cv:
                    self._warming.discard(index)
                self._release(index)
        end = time.monotonic()+timeout
        threads = [threading.Thread(target=start,args=(i,w),name=f'ScanWarm-{i}',daemon=True)
                   for i,w in enumerate(self._workers)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=max(0,end-time.monotonic()))
        return sum(ready)

    def close(self):
        with self._cv:
            if self._closed:
                return
            self._closed = True
            idle = [w for i,w in enumerate(self._workers) if not self._active[i]]
            self._cv.notify_all()
        for worker in idle:
            worker._kill()


_SCAN_WORKER = _ScanWorkerFacade()
_SCAN_WORKER_POOL = _ScanWorkerPool([_SCAN_WORKER, _ScanWorkerFacade(), _ScanWorkerFacade()])

class Whitelist:
    def __init__(self):
        self.paths = set()
        self.lock = threading.Lock()
        self.load()
    def load(self):
        if os.path.exists(CONFIG["whitelist_file"]):
            with open(CONFIG["whitelist_file"], 'r', encoding='utf-8') as f:
                self.paths = {line.strip() for line in f if line.strip() and not line.strip().startswith('#')}
    def contains(self, path):
        with self.lock:
            if path in self.paths:
                return True
            norm = os.path.normpath(path)
            for wp in self.paths:
                if os.path.isdir(wp) or not os.path.splitext(wp)[1]:
                    wnorm = os.path.normpath(wp)
                    if norm == wnorm or norm.startswith(wnorm + os.sep):
                        return True
            return False
    def add_path(self, path):
        with self.lock:
            self.paths.add(path)
            self._save()
    def remove_path(self, path):
        with self.lock:
            if path in self.paths:
                self.paths.discard(path)
                self._save()
                return True
            return False
    def get_paths(self):
        with self.lock:
            return sorted(self.paths)
    def _save(self):
        try:
            os.makedirs(os.path.dirname(CONFIG["whitelist_file"]), exist_ok=True)
            with open(CONFIG["whitelist_file"], 'w', encoding='utf-8') as f:
                for p in sorted(self.paths):
                    f.write(p + '\n')
        except Exception as e:
            _log(f"[白名单] 保存失败: {e}")

THREAT_CATEGORIES = {
    'ransom': ('Trojan', 'Ransom'), 'crypt': ('Trojan', 'Crypt'), 'locky': ('Trojan', 'Locky'), 'wannacry': ('Trojan', 'WannaCry'),
    'cerber': ('Trojan', 'Cerber'), 'cryptolocker': ('Trojan', 'CryptoLocker'), 'bitlocker': ('Trojan', 'BitLocker'),
    'bank': ('Trojan', 'Banker'), 'dridex': ('Trojan', 'Dridex'), 'emotet': ('Trojan', 'Emotet'), 'zeus': ('Trojan', 'Zbot'),
    'banker': ('Trojan', 'Banker'), 'onlinebanking': ('Trojan', 'Banker'),
    'stealer': ('Trojan', 'Stealer'), 'password': ('Trojan', 'PSW'), 'grabber': ('Trojan', 'Grabber'), 'info': ('Trojan', 'Stealer'),
    'credential': ('Trojan', 'Stealer'), 'pwd': ('Trojan', 'PSW'), 'mail': ('Trojan', 'MailStealer'),
    'keylog': ('Trojan', 'KeyLogger'), 'keylogger': ('Trojan', 'KeyLogger'), 'hook': ('Trojan', 'Hook'),
    'spy': ('Trojan', 'Spy'), 'agent': ('Trojan', 'Agent'), 'rat': ('Backdoor', 'RAT'), 'remote': ('Backdoor', 'Remote'),
    'backdoor': ('Backdoor', 'Agent'), 'agenttesla': ('Trojan', 'AgentTesla'), 'njrat': ('Backdoor', 'Njrat'),
    'darkcomet': ('Backdoor', 'DarkComet'), 'poisonivy': ('Backdoor', 'Poison'), 'gh0st': ('Backdoor', 'Gh0st'),
    'dropper': ('Trojan', 'Dropper'), 'downloader': ('Trojan', 'Downloader'), 'install': ('Trojan', 'Installer'),
    'miner': ('Trojan', 'CoinMiner'), 'coin': ('Trojan', 'CoinMiner'), 'cryptocurrency': ('Trojan', 'CoinMiner'), 'xmr': ('Trojan', 'XMRMiner'),
    'worm': ('Worm', 'Generic'), 'bot': ('Backdoor', 'Bot'), 'conficker': ('Worm', 'Conficker'), 'morris': ('Worm', 'Morris'),
    'silverfox': ('Trojan', 'SilverFox'), 'sfox': ('Trojan', 'SilverFox'),
    'inject': ('Trojan', 'Injector'), 'reflect': ('Trojan', 'Injector'), 'process hollow': ('Trojan', 'Hollow'),
    'hijack': ('Trojan', 'Hijack'), 'browser': ('Trojan', 'BrowserHijack'), 'dns': ('Trojan', 'DNSHijack'),
    'adware': ('Adware', 'Generic'), 'trojan': ('Trojan', 'Generic'), 'malware': ('Trojan', 'Generic'),
    'packed': ('Trojan', 'Packed'), 'packer': ('Trojan', 'Packed'), 'obfuscated': ('Trojan', 'Obfuscated'),
    'upx': ('Trojan', 'UPX'), 'aspack': ('Trojan', 'ASPack'), 'themida': ('Trojan', 'Themida'),
    'vmprotect': ('Trojan', 'VMProtect'), 'enigma': ('Trojan', 'Enigma'),
    'rootkit': ('Rootkit', 'Generic'), 'bootkit': ('Bootkit', 'Generic'),
    'wiper': ('Trojan', 'Wiper'), 'destructive': ('Trojan', 'Wiper'),
    'exploit': ('Exploit', 'Generic'), 'shellcode': ('Exploit', 'Shellcode'),
    'loader': ('Trojan', 'Loader'), 'stager': ('Trojan', 'Stager'), 'launcher': ('Trojan', 'Launcher'),
    'infostealer': ('Trojan', 'Stealer'), 'exfiltrate': ('Trojan', 'Exfil'), 'clipboard': ('Trojan', 'ClipBanker'),
    'c2': ('Backdoor', 'C2'), 'beacon': ('Backdoor', 'Beacon'),
    'proxy': ('Trojan', 'Proxy'), 'socks': ('Trojan', 'Socks'),
    'ransomware': ('Trojan', 'Ransom'), 'cryptojacking': ('Trojan', 'CoinMiner'),
    'macro': ('Trojan', 'Macro'), 'office': ('Trojan', 'Macro'),
    'phishing': ('Trojan', 'Phish'), 'phish': ('Trojan', 'Phish'), 'fake': ('Trojan', 'Fake'),
    'scareware': ('Trojan', 'Scare'), 'rogue': ('Trojan', 'Rogue'), 'fakeav': ('Trojan', 'FakeAV'),
    'webshell': ('Backdoor', 'Webshell'), 'asp': ('Backdoor', 'Webshell'), 'jsp': ('Backdoor', 'Webshell'),
}

EXTENSION_THREATS = {
    '.scr': ('Trojan', 'Win32', 'SCR'), '.pif': ('Trojan', 'Win32', 'PIF'), '.com': ('Trojan', 'Win32', 'COM'),
    '.vbs': ('Trojan', 'VBS', 'Generic'), '.ps1': ('Trojan', 'Win32', 'PowerShell'),
    '.js': ('Trojan', 'JS', 'Generic'), '.jar': ('Trojan', 'Java', 'Generic'),
    '.wsf': ('Trojan', 'Script', 'WSF'), '.hta': ('Trojan', 'Script', 'HTA'),
    '.vbe': ('Trojan', 'VBS', 'Generic'), '.cpl': ('Trojan', 'Win32', 'CPL'),
    '.msi': ('Trojan', 'Win32', 'MSI'), '.chm': ('Trojan', 'Win32', 'CHM'),
    '.bat': ('Trojan', 'BAT', 'Generic'), '.cmd': ('Trojan', 'BAT', 'Generic'),
    '.sct': ('Trojan', 'Script', 'SCT'), '.wsc': ('Trojan', 'Script', 'WSC'),
}

_VARIANT_POOL = 'abcdefghijkmnpqrstuvwxyz0123456789'

def _gen_variant(seed_str):
    import hashlib
    h = hashlib.md5(seed_str.encode('utf-8')).hexdigest()
    v = ''
    for i in range(0, 6, 2):
        idx = int(h[i:i+2], 16) % len(_VARIANT_POOL)
        v += _VARIANT_POOL[idx]
    return v[:3]

def _get_platform(filepath):
    ext = os.path.splitext(filepath)[1].lower()
    if ext in ('.exe', '.dll', '.sys', '.ocx', '.scr', '.cpl', '.drv', '.com', '.msi', '.chm', '.ps1'):
        return 'Win32'
    if ext in ('.vbs', '.vbe'):
        return 'VBS'
    if ext in ('.js',):
        return 'JS'
    if ext in ('.bat', '.cmd'):
        return 'BAT'
    if ext in ('.py', '.pyw'):
        return 'Python'
    if ext in ('.jar',):
        return 'Java'
    if ext in ('.hta', '.wsf', '.sct', '.wsc'):
        return 'Script'
    return 'Generic'

def classify_threat(filepath, rule_name=None, pe_apis=None, heuristic=False):
    basename = os.path.basename(filepath).lower()
    lower_path = filepath.lower()
    ext = os.path.splitext(filepath)[1].lower()
    platform = _get_platform(filepath)
    is_heur = heuristic
    threat_type = 'Trojan'
    family = 'Generic'
    if rule_name:
        rule_lower = rule_name.lower()
        for kw, (ttype, fam) in THREAT_CATEGORIES.items():
            if kw in rule_lower and len(kw) >= 4:
                threat_type = ttype
                family = fam
                break
        if family == 'Generic':
            if 'silverfox' in rule_lower:
                threat_type, family = 'Trojan', 'SilverFox'
            elif any(x in rule_lower for x in ['ransom','crypt','locky','encrypt']):
                threat_type, family = 'Trojan', 'Ransom'
            elif any(x in rule_lower for x in ['keylog','hook']):
                threat_type, family = 'Trojan', 'KeyLogger'
            elif any(x in rule_lower for x in ['bank','dridex','zeus','emotet']):
                threat_type, family = 'Trojan', 'Banker'
            elif any(x in rule_lower for x in ['pack','upx','aspack','themida','vmprotect']):
                threat_type, family = 'Trojan', 'Packed'
            elif any(x in rule_lower for x in ['miner','coin','xmr','stratum']):
                threat_type, family = 'Trojan', 'CoinMiner'
    if pe_apis and isinstance(pe_apis, list):
        if any(api in ['CreateRemoteThread','WriteProcessMemory','VirtualAllocEx','NtCreateThreadEx','QueueUserAPC','NtUnmapViewOfSection','SetThreadContext','RtlCreateUserThread'] for api in pe_apis):
            if family == 'Generic':
                threat_type, family = 'Trojan', 'Injector'
            is_heur = True
        elif any(api in ['SetWindowsHookEx','GetAsyncKeyState','GetClipboardData'] for api in pe_apis):
            if family == 'Generic':
                threat_type, family = 'Trojan', 'KeyLogger'
            is_heur = True
        elif any(api in ['CredEnumerate','CredRead','LsaOpenPolicy','LsaRetrievePrivateData','SamOpenUser','CryptUnprotectData'] for api in pe_apis):
            if family == 'Generic':
                threat_type, family = 'Trojan', 'Stealer'
            is_heur = True
    packer_kw = ['upx','aspack','themida','vmprotect','enigma','molebox','armadillo','telock','pespin','mpress','obsidium','nspack']
    for pk in packer_kw:
        if pk in basename or pk in lower_path:
            threat_type, family = 'Trojan', pk.upper()
            is_heur = True
            break
    if family == 'Generic':
        for kw, (ttype, fam) in THREAT_CATEGORIES.items():
            if len(kw) >= 5 and kw in basename:
                threat_type, family = ttype, fam
                break
            if len(kw) >= 6 and kw in lower_path:
                threat_type, family = ttype, fam
                break
    if ext in EXTENSION_THREATS and family == 'Generic':
        et_type, et_platform, et_family = EXTENSION_THREATS[ext]
        threat_type = et_type
        if platform == 'Generic':
            platform = et_platform
        family = et_family
        is_heur = True
    if ext in ('.ps1',) and family == 'Generic':
        family = 'PowerShell'
        platform = 'Win32'
        is_heur = True
    if ext in ('.bat', '.cmd') and family == 'Generic':
        family = 'Generic'
        is_heur = True
    if platform == 'Win32' and family in ('PowerShell',):
        pass
    variant = _gen_variant(filepath + family)
    prefix = 'HEUR:' if is_heur else ''
    return f'{prefix}{threat_type}.{platform}.{family}.{variant}'

_SYS_GENERATED_FILES = {'pagefile.sys', 'swapfile.sys', 'hiberfil.sys'}

def _is_sys_generated_file(file_path):
    """系统自生成文件(页面文件/休眠文件/崩溃转储/Windows树) —— 绝不进驱动释放/落盘拦截管线。
    (pagefile.sys 曾被误判驱动释放并误杀归因进程, 2026-11-01)"""
    try:
        pl = os.path.normcase(os.path.abspath(str(file_path or '')))
        if os.path.basename(pl) in _SYS_GENERATED_FILES or pl.endswith('.dmp'):
            return True
        windir = os.path.normcase(os.environ.get('SystemRoot', 'C:\\Windows'))
        return pl.startswith(windir + os.sep)
    except Exception:
        return False

def _is_root_dir_path(file_path):
    """路径是否位于盘根(如 C:\\x.sys): 目录前缀归因无价值, 拒绝归因。"""
    try:
        d = os.path.dirname(os.path.normcase(os.path.abspath(str(file_path or ''))))
        return len(d) <= 3   # 'c:\\'
    except Exception:
        return False

def is_system_path(file_path):
    # Win32 扩展路径前缀必须先剥掉, 否则 \\?\C:\Windows\... 不被识别为系统路径
    norm = str(file_path or '').replace('/', '\\')
    if norm.upper().startswith('\\\\?\\UNC\\'):
        norm = '\\\\' + norm[8:]
    elif norm.upper().startswith('\\\\?\\'):
        norm = norm[4:]
    norm = os.path.normpath(norm).lower().replace('\\', '/')
    if norm.find('/windows/') <= 4 and '/windows/' in norm:
        return True
    if norm.find('/$windows.~bt/') <= 4 and '/$windows.~bt/' in norm:
        return True
    if norm.find('/$windows.~ws/') <= 4 and '/$windows.~ws/' in norm:
        return True
    if norm.find('/$winreagent/') <= 4 and '/$winreagent/' in norm:
        return True
    if norm.find('/program files/') <= 4 and '/program files/' in norm:
        return True
    if norm.find('/program files (x86)/') <= 4 and '/program files (x86)/' in norm:
        return True
    if norm.find('/programdata/') <= 4 and '/programdata/' in norm:
        return True
    if norm.find('/esd/') <= 4 and '/esd/' in norm:
        return True
    if norm.find('/drvpath/') <= 4 and '/drvpath/' in norm:
        return True
    if norm.find('/drivers/') <= 4 and '/drivers/' in norm:
        return True
    if norm.find('/driverstore/') <= 4 and '/driverstore/' in norm:
        return True
    if norm.find('/windowsapps/') <= 4 and '/windowsapps/' in norm:
        return True
    if norm.find('/$windows.~q/') <= 4 and '/$windows.~q/' in norm:
        return True
    if norm.find('/windows.old/') <= 4 and '/windows.old/' in norm:
        return True
    try:
        _self_dir = BASE_DIR.lower().replace('\\', '/')
        if norm.startswith(_self_dir + '/') or norm == _self_dir:
            return True
    except:
        pass
    if '/pasw/' in norm:
        return True
    return False

# 用户文档目录标记: 勒索判定的"内容破坏"目标(改写/删除这些位置的现有文件才算, 重命名不算)
_DOC_DIR_TOKENS = ('\\documents\\', '\\desktop\\', '\\pictures\\', '\\videos\\', '\\music\\')

# 轮转/备份类改后缀: 日志与数据库的滚动改名(LOG->LOG.old / CURRENT->CURRENT.tmp)不是加密改名
_ROTATE_EXTS = ('.old', '.bak', '.backup', '.tmp', '.temp', '.orig', '.previous', '.sav',
                '.1', '.2', '.3')

# 信任锚 = WinVerifyTrust 签名链校验(位置/名称都不可信: 病毒放到哪个目录都不会变正规)
_AUTH_CACHE = {}

class _WTFileInfo(ctypes.Structure):
    _fields_ = [('cbStruct', ctypes.c_ulong), ('pcwszFilePath', ctypes.c_wchar_p),
                ('hFile', ctypes.c_void_p), ('pgKnownSubject', ctypes.c_void_p)]

class _WTData(ctypes.Structure):
    # 字段顺序必须与 x64 WINTRUST_DATA 完全一致: dwStateAction 紧跟 dwUnionChoice,
    # pFile 才落在 union 的偏移上。原顺序(pFile 提前)把 dwStateAction 写到
    # pwszURLReference 偏移 -> WinVerifyTrust 必然异常 -> _authenticode_ok 永远
    # False -> 受信签名程序(OneDrive/WeChatAppEx 等)全被 kill-first 误杀。
    _fields_ = [('cbStruct', ctypes.c_ulong),
                ('pPolicyCallbackData', ctypes.c_void_p), ('pSIPClientData', ctypes.c_void_p),
                ('dwUIChoice', ctypes.c_ulong), ('fdwRevocationChecks', ctypes.c_ulong),
                ('dwUnionChoice', ctypes.c_ulong), ('dwStateAction', ctypes.c_ulong),
                ('pFile', ctypes.c_void_p), ('hWVTStateData', ctypes.c_void_p),
                ('pwszURLReference', ctypes.c_void_p), ('dwProvFlags', ctypes.c_ulong),
                ('dwUIContext', ctypes.c_ulong), ('pSignatureSettings', ctypes.c_void_p)]

def _authenticode_ok(path):
    """对系统证书库做 Authenticode 链验证: 无签名/自签名/被篡改的文件一律 False,
    与文件放在哪个目录无关(不可通过落盘位置绕过)。结果缓存供热路径使用。"""
    try:
        if not path:
            return False
        _p = str(path)
        cached = _AUTH_CACHE.get(_p)
        if cached is not None:
            return cached
        info = _WTFileInfo(ctypes.sizeof(_WTFileInfo), _p, None, None)
        wtd = _WTData()
        wtd.cbStruct = ctypes.sizeof(_WTData)
        wtd.dwUIChoice = 2           # WTD_UI_NONE
        wtd.fdwRevocationChecks = 0  # WTD_REVOKE_NONE
        wtd.dwUnionChoice = 1        # WTD_CHOICE_FILE
        wtd.dwStateAction = 1        # WTD_STATEACTION_VERIFY
        wtd.pFile = ctypes.cast(ctypes.byref(info), ctypes.c_void_p)
        guid = ctypes.create_string_buffer(bytes.fromhex('6BC5AA0044CDD0118CC200C04FC295EE'))
        ret = ctypes.windll.wintrust.WinVerifyTrust(0, guid, ctypes.byref(wtd))
        wtd.dwStateAction = 2        # WTD_STATEACTION_CLOSE
        ctypes.windll.wintrust.WinVerifyTrust(0, guid, ctypes.byref(wtd))
        ok = (ret == 0)
        if len(_AUTH_CACHE) > 4096:
            _AUTH_CACHE.clear()
        _AUTH_CACHE[_p] = ok
        return ok
    except Exception:
        return False

def _op_work_root(dir_lower):
    """把操作目录归一到"顶层工作树", 供勒索判定的跨树扫描检测:
    users\\用户\\appdata\\local|roaming\\厂商 / users\\用户\\文档目录 / 盘符+一级目录。
    正规工具(IDE/云盘/压缩)的批量写盘收敛在单棵工作树内; 勒索扫描必然跨多棵树。"""
    parts = [p for p in (dir_lower or '').replace('/', '\\').split('\\') if p]
    if not parts:
        return ''
    root = parts[0]
    i = 1
    if i < len(parts) and parts[i] in ('users', 'documents and settings'):
        root += '\\users'
        i += 1
        if i < len(parts):
            root += '\\' + parts[i]
            i += 1
            if i < len(parts) and parts[i] == 'appdata':
                root += '\\appdata'
                i += 1
                if i < len(parts) and parts[i] in ('local', 'roaming', 'locallow'):
                    root += '\\' + parts[i]
                    i += 1
                    if i < len(parts):
                        root += '\\' + parts[i]
            elif i < len(parts) and parts[i] in ('documents', 'desktop', 'pictures', 'videos', 'music', 'downloads', 'onedrive'):
                root += '\\' + parts[i]
    elif i < len(parts):
        root += '\\' + parts[i]
    return root


_SYS_PROC_NAMES = frozenset({
    'explorer.exe', 'svchost.exe', 'csrss.exe', 'smss.exe', 'wininit.exe',
    'winlogon.exe', 'lsass.exe', 'services.exe', 'dwm.exe', 'conhost.exe',
    'runtimebroker.exe', 'taskhostw.exe', 'sihost.exe', 'fontdrvhost.exe',
    'ctfmon.exe', 'audiodg.exe', 'spoolsv.exe', 'searchhost.exe',
    'startmenuexperiencehost.exe', 'textinputhost.exe',
    'shellexperiencehost.exe', 'applicationframehost.exe',
    'securityhealthsystray.exe', 'securityhealthservice.exe',
    'securityhealthhost.exe', 'msmpeng.exe', 'nissrv.exe', 'sppsvc.exe',
    'wudfhost.exe', 'dashost.exe', 'system', 'wininit.exe', 'userinit.exe',
    'fontdrvhost.exe', 'dllhost.exe', 'taskhost.exe',
})

def verify_name_path(name_lower, path):
    norm = os.path.normpath(path).lower().replace('\\', '/')
    if name_lower in _SYS_PROC_NAMES:
        # 位置约束: /windows/ 必须在路径前缀处(盘符根/UNC根后), 防子串伪装绕过
        # 如 C:\Users\Public\MyApp\windows\svchost.exe
        return '/windows/' in norm and norm.find('/windows/') <= 4
    # 修复: find()未命中返回-1, 旧写法 -1<=4 恒真 => 任何位置的冒名进程都能通过核验(可被绕过)
    trusted = ['/program files/', '/program files (x86)/', '/windows/', '/programdata/',
               '/appdata/local/programs/']
    if any(p in norm and norm.find(p) <= 4 for p in trusted):
        return True
    if name_lower in {'python.exe', 'pythonw.exe', 'python3.exe', 'python314.exe'}:
        py_markers = ['/python3', '/programs/python', '/appdata/local/programs/python']
        if any(m in norm for m in py_markers):
            return True
    return False

_SILVERFOX_FAKE_VENDORS = frozenset({
    '360.cn', '360安全', '火绒', '向日葵', '上海贝锐', '北京火绒',
    '海南有趣', '腾讯', '奇虎', '金山', '百度', '阿里',
    '卡巴斯基', '迈克菲', '诺顿', '赛门铁克', '微点', '瑞星',
    '江民', '安天', '微步', '猎豹', '2345', '管家', 'netsec',
})

_pe_parse_cache = {}
_pe_parse_lock = threading.Lock()
_pe_cache_max = 600

def _parse_pe_all(filepath):
    try:
        st = os.stat(filepath)
        cache_key = (st.st_mtime_ns, st.st_size, filepath)
    except:
        cache_key = (0, 0, filepath)
    with _pe_parse_lock:
        if cache_key in _pe_parse_cache:
            _pe_parse_cache[cache_key] = _pe_parse_cache.pop(cache_key)
            return _pe_parse_cache[cache_key]
    try:
        import pefile
        pe = pefile.PE(filepath, fast_load=True)
        info = {'apis': [], 'signer': None, 'sections': [], 'has_clr': False, 'import_count': 0, 'version_info': {}, 'is_dll': False, 'exports': [], 'export_count': 0, 'overlay_size': 0}
        try:
            pe.parse_data_directories(directories=[
                pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT'],
                pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_SECURITY'],
                pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR'],
                pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_TLS'],
                pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_EXPORT'],
            ])
            info['is_dll'] = pe.is_dll()
            if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
                for entry in pe.DIRECTORY_ENTRY_IMPORT:
                    for imp in entry.imports:
                        if imp.name:
                            info['apis'].append(imp.name.decode('utf-8', 'ignore'))
                info['import_count'] = len(info['apis'])
            if hasattr(pe, 'DIRECTORY_ENTRY_SECURITY') and pe.DIRECTORY_ENTRY_SECURITY:
                security = pe.DIRECTORY_ENTRY_SECURITY
                cert_offset = security.struct.VirtualAddress
                cert_size = security.struct.Size
                if 8 <= cert_size <= 0x200000:
                    try:
                        with open(filepath, 'rb') as f:
                            f.seek(cert_offset)
                            cert_data = f.read(min(cert_size, 0x200000))
                        if len(cert_data) >= 8:
                            cert_body = cert_data[8:]
                            try:
                                cert_text = cert_body.decode('utf-16-le', errors='ignore')
                            except:
                                cert_text = cert_body.decode('latin-1', errors='ignore')
                            for p in ['Microsoft Corporation','Google','Apple','Mozilla','Adobe','Oracle','Intel','NVIDIA','AMD','VMware','Dell','HP','Inno Setup','Nullsoft','Bitdefender','Kaspersky','ESET','Avast','AVG','Avira','McAfee','Symantec','Norton','Malwarebytes','Trend Micro','Sophos','Fortinet','JetBrains','GitHub','Atlassian','Slack','Zoom','Valve','Epic Games','Electronic Arts','Ubisoft','Blizzard','Autodesk','Docker','Red Hat','Canonical','Tencent','Baidu','Qihoo','Kingsoft','Huawei','Xiaomi','Python','OBS Project','VideoLAN','7-Zip','WinRAR','TeamViewer','AnyDesk','RealVNC','Splashtop','Open Source Developer','Certum','DigiCert','Sectigo','GlobalSign','COMODO','Entrust','IdenTrust',"Let's Encrypt",'Cloudflare','Amazon']:
                                if p.lower() in cert_text.lower():
                                    info['signer'] = p
                                    break
                    except:
                        pass
            if hasattr(pe, 'DIRECTORY_ENTRY_COM_DESCRIPTOR') and pe.DIRECTORY_ENTRY_COM_DESCRIPTOR and pe.DIRECTORY_ENTRY_COM_DESCRIPTOR.Size:
                info['has_clr'] = True
            for sec in pe.sections:
                try:
                    sn = sec.Name.decode('utf-8', 'ignore').rstrip('\x00')
                    se = sec.get_entropy()
                    sr = sec.SizeOfRawData
                    sc = sec.Characteristics
                    info['sections'].append((sn, se, sr, sc))
                except:
                    pass
            try:
                pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_RESOURCE']])
                if hasattr(pe, 'VS_FIXEDFILEINFO') and pe.VS_FIXEDFILEINFO:
                    ffi = pe.VS_FIXEDFILEINFO[0]
                    info['version_info']['FileVersion'] = f"{ffi.FileVersionMS >> 16}.{ffi.FileVersionMS & 0xFFFF}.{ffi.FileVersionLS >> 16}.{ffi.FileVersionLS & 0xFFFF}"
                if hasattr(pe, 'FileInfo'):
                    for finfo in pe.FileInfo:
                        for entry in finfo:
                            if hasattr(entry, 'StringTable'):
                                for st in entry.StringTable:
                                    for k, v in st.entries.items():
                                        try:
                                            key = k.decode('utf-8', 'ignore')
                                            val = v.decode('utf-8', 'ignore').strip()
                                            if key == 'FileVersion' and 'FileVersion' in info['version_info'] and info['version_info']['FileVersion']:
                                                continue
                                            if val:
                                                info['version_info'][key] = val
                                        except:
                                            pass
            except:
                pass
            if hasattr(pe, 'DIRECTORY_ENTRY_EXPORT') and pe.DIRECTORY_ENTRY_EXPORT and pe.DIRECTORY_ENTRY_EXPORT.symbols:
                for sym in pe.DIRECTORY_ENTRY_EXPORT.symbols:
                    if sym.name:
                        try:
                            info['exports'].append(sym.name.decode('utf-8', 'ignore'))
                        except:
                            pass
                info['export_count'] = len(info['exports'])
            try:
                _overlay_offset = pe.get_overlay_data_start_offset()
                if _overlay_offset:
                    info['overlay_size'] = os.path.getsize(filepath) - _overlay_offset
            except:
                pass
        except:
            pass
        pe.close()
        with _pe_parse_lock:
            if len(_pe_parse_cache) >= _pe_cache_max:
                keep = len(_pe_parse_cache) // 2
                keys = list(_pe_parse_cache.keys())
                for k in keys[:len(_pe_parse_cache) - keep]:
                    _pe_parse_cache.pop(k, None)
            _pe_parse_cache[cache_key] = info
        return info
    except:
        empty = {'apis': [], 'signer': None, 'sections': [], 'has_clr': False, 'import_count': 0, 'version_info': {}, 'is_dll': False, 'exports': [], 'export_count': 0, 'overlay_size': 0}
        with _pe_parse_lock:
            _pe_parse_cache[cache_key] = empty
        return empty

# ===== PYAS 式挂起扫描 (2026-12-13, 参考 PYAS-main\PYAS_Realtime.py) =====
# 流程: 新进程可疑 -> NtSuspendProcess 冻结 -> 引擎扫描 + 端点二次研判 ->
#       干净 NtResumeProcess 恢复运行 / 恶意直接终止; 挂起失败(受保护进程)回退立即击杀。
# 句柄集中登记, 由 RealtimeMonitor 超时兜底与退出清理, 防止研判异常导致进程永久冻结。
PROCESS_SUSPEND_SCAN_ACCESS = 0x1C11   # TERMINATE|VM_READ|QUERY_INFORMATION|SUSPEND_RESUME|QUERY_LIMITED
_SUSPEND_API = None


def _suspend_api():
    """懒加载 ntdll/kernel32 原型(PYAS 同款): NtSuspendProcess / NtResumeProcess。"""
    global _SUSPEND_API
    if _SUSPEND_API is not None:
        return _SUSPEND_API
    try:
        import ctypes
        from ctypes import wintypes
        k32 = ctypes.windll.kernel32
        nt = ctypes.windll.ntdll
        k32.OpenProcess.restype = wintypes.HANDLE
        k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        k32.CloseHandle.restype = wintypes.BOOL
        nt.NtSuspendProcess.argtypes = [wintypes.HANDLE]
        nt.NtSuspendProcess.restype = ctypes.c_long
        nt.NtResumeProcess.argtypes = [wintypes.HANDLE]
        nt.NtResumeProcess.restype = ctypes.c_long
        _SUSPEND_API = (k32, nt)
    except Exception:
        _SUSPEND_API = (None, None)
    return _SUSPEND_API


def _open_process_suspend(pid):
    k32, _nt = _suspend_api()
    if not k32:
        return None
    try:
        return k32.OpenProcess(PROCESS_SUSPEND_SCAN_ACCESS, False, int(pid)) or None
    except Exception:
        return None


def _nt_suspend_process(handle):
    _k32, nt = _suspend_api()
    if not nt or not handle:
        return False
    try:
        return (nt.NtSuspendProcess(handle) & 0x80000000) == 0
    except Exception:
        return False


def _nt_resume_process(handle):
    _k32, nt = _suspend_api()
    if not nt or not handle:
        return False
    try:
        return (nt.NtResumeProcess(handle) & 0x80000000) == 0
    except Exception:
        return False


def _close_process_handle(handle):
    k32, _nt = _suspend_api()
    if k32 and handle:
        try:
            k32.CloseHandle(handle)
        except Exception:
            pass


def _same_process_birth(handle, born):
    """Check the actual handle being acted on, even if the PID just got recycled."""
    if not born:
        return True
    times = [wintypes.FILETIME() for _ in range(4)]
    return bool(ctypes.windll.kernel32.GetProcessTimes(
        wintypes.HANDLE(handle), *(ctypes.byref(t) for t in times)) and
        (times[0].dwHighDateTime << 32 | times[0].dwLowDateTime) == born)


def _suspend_process_for_scan(pid, born=0):
    """挂起进程并返回句柄; 失败返回 None(调用方回退终止)。"""
    h = _open_process_suspend(pid)
    if not h:
        return None
    if not _same_process_birth(h,born) or not _nt_suspend_process(h):
        _close_process_handle(h)
        return None
    return h


def _extract_signer(filepath):
    try:
        import pefile
        pe = pefile.PE(filepath, fast_load=True)
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_SECURITY']])
        if not hasattr(pe, 'DIRECTORY_ENTRY_SECURITY'):
            pe.close(); return None
        security = pe.DIRECTORY_ENTRY_SECURITY
        cert_offset = security.struct.VirtualAddress
        cert_size = security.struct.Size
        pe.close()
        if cert_size < 8 or cert_size > 0x200000:
            return None
        with open(filepath, 'rb') as f:
            f.seek(cert_offset)
            cert_data = f.read(min(cert_size, 0x200000))
        if len(cert_data) < 8:
            return None
        cert_body = cert_data[8:]
        try: text = cert_body.decode('utf-16-le', errors='ignore')
        except: text = cert_body.decode('latin-1', errors='ignore')
        for p in ['Microsoft Corporation','Google','Apple','Mozilla','Adobe','Oracle','Intel','NVIDIA','AMD','VMware','Dell','HP','Inno Setup','Nullsoft','Bitdefender','Kaspersky','ESET','Avast','AVG','Avira','McAfee','Symantec','Norton','Malwarebytes','Trend Micro','Sophos','Fortinet','JetBrains','GitHub','Atlassian','Slack','Zoom','Valve','Epic Games','Electronic Arts','Ubisoft','Blizzard','Autodesk','Docker','Red Hat','Canonical','Tencent','Baidu','Qihoo','Kingsoft','Huawei','Xiaomi','Python','OBS Project','VideoLAN','7-Zip','WinRAR','TeamViewer','AnyDesk','RealVNC','Splashtop','Open Source Developer','Certum','DigiCert','Sectigo','GlobalSign','COMODO','Entrust','IdenTrust',"Let's Encrypt",'Cloudflare','Amazon']:
            if p.lower() in text.lower():
                return p
        return None
    except:
        return None

def _extract_msi_signer(filepath):
    try:
        with open(filepath, 'rb') as f:
            data = f.read(min(os.path.getsize(filepath), 80*1024*1024))
        pos = -1
        for i in range(len(data) - 5):
            if data[i:i+3] == b'\x00\x02\x01' and data[i+3] in (0x30,):
                pos = i
                break
        if pos == -1:
            return None
        for start in range(pos, min(pos + 200, len(data) - 4)):
            if data[start:start+2] == b'\x30\x82':
                try:
                    asn1_len = ((data[start+2] << 8) | data[start+3]) + 4
                    if asn1_len > 100 and asn1_len < 0x100000 and start + asn1_len <= len(data):
                        cert_blob = data[start:start+asn1_len]
                        signer = _parse_pkcs7_signer(cert_blob)
                        if signer:
                            return signer
                except:
                    continue
        return None
    except:
        return None

# ---- MSI 内嵌 PE 导入 API 分类表(全小写, 供 _analyze_msi_embedded 与 api_lower 求交集) ----
# 修复: 这 8 个常量此前全文未定义, _analyze_msi_embedded 一走到交集运算就 NameError,
# 被外层 except 吞掉后永远返回 None -> MSI 内嵌注入API/混淆PE/加壳PE/零导入检测全部失效。
_MSI_API_INJECTION = {
    'openprocess', 'virtualallocex', 'virtualprotectex', 'writeprocessmemory',
    'readprocessmemory', 'createremotethread', 'createremotethreadex', 'queueuserapc',
    'getthreadcontext', 'setthreadcontext', 'ntmapviewofsection', 'mapviewofsection',
    'rtlcreateuserthread', 'ntcreatethreadex', 'createnativethread', 'suspendthread',
    'resumethread', 'terminateprocess', 'terminatethread',
}
_MSI_API_NETWORK = {
    'wsastartup', 'socket', 'connect', 'send', 'recv', 'sendto', 'recvfrom',
    'gethostbyname', 'getaddrinfo', 'internetopena', 'internetopenw',
    'internetopenurla', 'internetopenurlw', 'internetconnecta', 'internetconnectw',
    'httpopenrequesta', 'httpopenrequestw', 'httpsendrequesta', 'httpsendrequestw',
    'internetreadfile', 'internetreadfileex', 'internetclosehandle',
    'winhttpopen', 'winhttpconnect', 'winhttpopenrequest', 'winhttpsendrequest',
    'winhttpreaddata', 'urldownloadtofilea', 'urldownloadtofilew',
}
_MSI_API_PERSISTENCE = {
    'regsetvalueexa', 'regsetvalueexw', 'regcreatekeyexa', 'regcreatekeyexw',
    'regopenkeyexa', 'regopenkeyexw', 'regdeletekeya', 'regdeletekeyw',
    'regdeletevaluea', 'regdeletevaluew', 'openscmanagera', 'openscmanagerw',
    'createservicea', 'createservicew', 'startservicea', 'startservicew',
    'netschedulejobadd', 'netshareadd', 'copyfilea', 'copyfilew',
    'movefileexa', 'movefileexw',
}
_MSI_API_ANTIDEBUG = {
    'isdebuggerpresent', 'checkremotedebuggerpresent', 'ntqueryinformationprocess',
    'ntsetinformationthread', 'ntquerysysteminformation', 'outputdebugstringa',
    'outputdebugstringw', 'gettickcount', 'queryperformancecounter',
    'getsystemtime', 'getlocaltime', 'findwindowa', 'findwindoww',
}
_MSI_API_RESOURCE = {
    'findresourcea', 'findresourcew', 'findresourceexa', 'findresourceexw',
    'loadresource', 'lockresource', 'sizeofresource', 'enumresourcenamesa',
    'enumresourcenamesw', 'beginupdateresourcea', 'beginupdateresourcew',
    'updateresourcea', 'updateresourcew', 'endupdateresourcea', 'endupdateresourcew',
}
_MSI_API_FILE = {
    'createfilea', 'createfilew', 'writefile', 'writefileex', 'readfile', 'readfileex',
    'deletefilea', 'deletefilew', 'movefilea', 'movefilew', 'movefileexa', 'movefileexw',
    'copyfilea', 'copyfilew', 'copyfileexa', 'copyfileexw', 'getfilesize', 'setfilepointer',
    'setfileattributesa', 'setfileattributesw', 'getfileattributesa', 'getfileattributesw',
    'createdirectorya', 'createdirectoryw', 'removedirectorya', 'removedirectoryw',
    'shfileoperationa', 'shfileoperationw',
}
_MSI_API_CRYPTO = {
    'cryptacquirecontexta', 'cryptacquirecontextw', 'cryptgenkey', 'cryptderivekey',
    'cryptencrypt', 'cryptdecrypt', 'cryptcreatehash', 'crypthashdata',
    'cryptexportkey', 'cryptimportkey', 'cryptdestroykey', 'cryptreleasecontext',
    'cryptstringtobinarya', 'cryptstringtobinaryw',
    'bcryptopenalgorithmprovider', 'bcryptgeneratekeypair', 'bcryptderivekey',
    'bcryptencrypt', 'bcryptdecrypt', 'bcrypthashdata',
}
_MSI_API_PROCESS = {
    'createprocessa', 'createprocessw', 'winexec', 'shellexecutea', 'shellexecutew',
    'shellexecuteexa', 'shellexecuteexw', 'createtoolhelp32snapshot',
    'process32first', 'process32firstw', 'process32next', 'process32nextw',
    'enumprocesses', 'loadlibrarya', 'loadlibraryw', 'loadlibraryexa', 'loadlibraryexw',
    'getprocaddress', 'getmodulehandlea', 'getmodulehandlew', 'exitprocess',
    'setpriorityclass',
}

def _analyze_msi_embedded(filepath):
    try:
        import struct as _struct
        fsize = os.path.getsize(filepath)
        read_size = min(fsize, 80*1024*1024)
        with open(filepath, 'rb') as f:
            data = f.read(read_size)
        pe_offsets = []
        idx = 0
        while True:
            pos = data.find(b'MZ', idx)
            if pos == -1:
                break
            try:
                if pos + 64 < len(data):
                    pe_off = _struct.unpack_from('<I', data, pos + 60)[0]
                    if pe_off < 1024 and pos + pe_off + 4 <= len(data):
                        if data[pos + pe_off:pos + pe_off + 4] == b'PE\x00\x00':
                            pe_offsets.append(pos)
            except:
                pass
            idx = pos + 2
            if len(pe_offsets) > 50:
                break
        if not pe_offsets:
            return None
        import pefile
        all_apis = set()
        pe_count = 0
        dll_pe_count = 0
        obfuscated_pe_count = 0
        packed_section_count = 0
        high_entropy_count = 0
        has_exports = False
        zero_import_pe_count = 0
        for i, off in enumerate(pe_offsets):
            end = pe_offsets[i+1] if i+1 < len(pe_offsets) else len(data)
            pe_data = data[off:end]
            if len(pe_data) < 512:
                continue
            try:
                pe = pefile.PE(data=pe_data, fast_load=True)
                pe.parse_data_directories(directories=[
                    pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT'],
                    pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_EXPORT'],
                ])
                pe_count += 1
                if pe.is_dll():
                    dll_pe_count += 1
                _pe_imp_count = 0
                if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
                    for entry in pe.DIRECTORY_ENTRY_IMPORT:
                        for imp in entry.imports:
                            if imp.name:
                                all_apis.add(imp.name.decode('utf-8', 'ignore'))
                                _pe_imp_count += 1
                if _pe_imp_count == 0:
                    zero_import_pe_count += 1
                if hasattr(pe, 'DIRECTORY_ENTRY_EXPORT') and pe.DIRECTORY_ENTRY_EXPORT and pe.DIRECTORY_ENTRY_EXPORT.symbols:
                    has_exports = True
                _pe_packed = False
                _pe_obf = False
                for sec in pe.sections:
                    sn = sec.Name.decode('utf-8', 'ignore').rstrip('\x00')
                    try:
                        clean = sn.encode('ascii').isascii() and all(c.isalnum() or c == '.' or c == '_' for c in sn)
                    except:
                        clean = False
                    if not clean and (sec.SizeOfRawData > 512 or sec.Misc_VirtualSize > 10000):
                        _pe_obf = True
                    if sec.SizeOfRawData == 0 and sec.Misc_VirtualSize > 50000:
                        _pe_packed = True
                    if sec.SizeOfRawData > 50000:
                        try:
                            entropy = sec.get_entropy()
                            if entropy > 7.5:
                                high_entropy_count += 1
                        except:
                            pass
                if _pe_obf:
                    obfuscated_pe_count += 1
                if _pe_packed:
                    packed_section_count += 1
                pe.close()
            except:
                continue
        api_lower = set(a.lower() for a in all_apis)
        inj = api_lower & _MSI_API_INJECTION
        net = api_lower & _MSI_API_NETWORK
        pers = api_lower & _MSI_API_PERSISTENCE
        anti = api_lower & _MSI_API_ANTIDEBUG
        res = api_lower & _MSI_API_RESOURCE
        file_apis = api_lower & _MSI_API_FILE
        crypto_apis = api_lower & _MSI_API_CRYPTO
        proc_apis = api_lower & _MSI_API_PROCESS
        return {
            'pe_count': pe_count, 'dll_pe_count': dll_pe_count,
            'obfuscated_pe_count': obfuscated_pe_count, 'packed_section_count': packed_section_count,
            'high_entropy_count': high_entropy_count, 'zero_import_pe_count': zero_import_pe_count,
            'has_exports': has_exports, 'total_apis': len(all_apis),
            'injection_apis': sorted(inj), 'network_apis': sorted(net),
            'persistence_apis': sorted(pers), 'antidebug_apis': sorted(anti),
            'resource_apis': sorted(res), 'file_apis': sorted(file_apis),
            'crypto_apis': sorted(crypto_apis), 'process_apis': sorted(proc_apis),
            'all_apis': sorted(all_apis),
        }
    except Exception:
        return None

_SYS_DLL_NAMES = {
    'uxtheme.dll','version.dll','winhttp.dll','wininet.dll','ws2_32.dll',
    'cryptbase.dll','cryptsp.dll','dbghelp.dll','iphlpapi.dll','msvcr100.dll',
    'msvcp140.dll','vcruntime140.dll','nlaapi.dll','napinsp.dll','pnrpnsp.dll',
    'wshbth.dll','winrnr.dll','nrm.dll','mimefilt.dll','urlmon.dll',
    'mscoree.dll','msvcr110.dll','msvcr120.dll','d3d11.dll','dxgi.dll',
    'dwmapi.dll','userenv.dll','secur32.dll','netprofm.dll','npmproxy.dll',
    'wtsapi32.dll','powrprof.dll','psapi.dll','samlib.dll','sensapi.dll',
    'winmm.dll','mswsock.dll','shlwapi.dll','setupapi.dll',
    'cfgmgr32.dll','clusapi.dll','user32.dll','kernel32.dll','ntdll.dll',
    'advapi32.dll','gdi32.dll','ole32.dll','comctl32.dll','comdlg32.dll',
    'shell32.dll','rpcrt4.dll','oleaut32.dll','wintrust.dll','crypt32.dll',
}

class _StudyProxy:
    """SevenEngine 学习引擎的只读代理(ToolPage 兼容接口)。"""
    def __init__(self, se_study):
        self._s = se_study
    def get_record_count(self):
        return len(getattr(self._s, 'records', {}) or {})
    def get_known_threats(self):
        out = []
        for md5, rec in (getattr(self._s, 'records', {}) or {}).items():
            rtype = rec.get('threat_type', '')
            if rtype not in ('CLEAN', '') or rec.get('type', '') == 'malicious':
                out.append({
                    'md5': md5,
                    'filepath': rec.get('filepath', ''),
                    'threat_type': rtype or rec.get('type', 'malicious'),
                    'confidence': rec.get('confidence', 0),
                    'count': rec.get('count', 0),
                    'last_seen': rec.get('last_seen', ''),
                })
        return out

def _parse_engine_output(stdout):
    """解析 SevenEngine 引擎回流信息(V3 Flash exe / 旧 exe 兼容), 返回 (res, conf, vt)。
    支持三种协议行:
      V3:  Return:ML:Gen.Malware / Return:ML:Clean + Score:99
      新版括号行: [Malware] path | Score:99 / [Clean] path | Score:x / [Error] path | Score:None
      V2:  Result: / Confidence: / Info:"""
    res, conf, vt = "CLEAN", 0, ""
    seen_v3 = False
    for _ln in (stdout or '').splitlines():
        _ln = _ln.strip()
        if _ln.startswith('Return:'):
            seen_v3 = True
            _r = _ln[len('Return:'):].strip()
            if _r.upper().startswith('ML:'):
                _v = _r[3:].strip()
                if _v.lower() == 'clean':
                    res = "CLEAN"
                else:
                    res = "MALICIOUS|{}".format(_v)
                    vt = "ML:{}".format(_v)
            else:
                res = "ERROR"
        elif _ln.startswith('Score:'):
            try:
                conf = int(_ln[len('Score:'):].strip())
            except ValueError:
                conf = 0
        elif _ln.startswith('[Malware]') or _ln.startswith('[Clean]') or _ln.startswith('[Error]'):
            seen_v3 = True
            if _ln.startswith('[Malware]'):
                res = "MALICIOUS|Gen.Malware"
                vt = "V3Flash"
            elif _ln.startswith('[Clean]'):
                res = "CLEAN"
                vt = "V3Flash"
            else:
                res = "ERROR"
            m2 = re.search(r'Score:(\d+)', _ln)
            conf = int(m2.group(1)) if m2 else 0
        elif _ln.startswith('Result:'):
            res = _ln[len('Result:'):].strip()
        elif _ln.startswith('Confidence:'):
            try:
                conf = int(_ln[len('Confidence:'):].strip() or 0)
            except ValueError:
                conf = 0
        elif _ln.startswith('Info:'):
            vt = _ln[len('Info:'):].strip()
    if seen_v3:
        if res.startswith("MALICIOUS") and conf <= 0:
            conf = 60
        return res, conf, vt
    if conf <= 0 and res.startswith('MALICIOUS'):
        try:
            conf = int(res.rsplit('|', 1)[1])
        except Exception:
            conf = 60
    return res, conf, vt

def _exe_scan_file(filepath, timeout=120, strict=False):
    """通过打包好的 SevenEngine.exe(CLI 模式, 无窗口)扫描单个文件, 返回 (res, conf, vt)。
    回流解析见 _parse_engine_output(V3 / V3 Flash 括号行 / V2 兼容)。"""
    try:
        _env = dict(os.environ)
        _env['PYTHONIOENCODING'] = 'utf-8'
        proc = subprocess.run(
            [SEVENGINE_EXE, filepath],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            text=True, encoding='utf-8', errors='replace',
            timeout=timeout, env=_env, cwd=BASE_DIR,
            creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        if strict and not any(line.strip().startswith(('Return:', 'Result:', '[Clean]', '[Malware]', '[Error]'))
                                     for line in proc.stdout.splitlines()):
            return 'ERROR', 0, ''
        return _parse_engine_output(proc.stdout)
    except Exception as e:
        _log("[扫描引擎] exe 调用失败: {}".format(e))
        return "ERROR", 0, ""

class _V3EngineAdapter:
    """SevenEngine V3(LightGBM 静态PE, MZ魔数, 阈值81)适配器:
    对上保持 (res, conf, vt) 协议; 对下调 load_model()+scan_file(path, model)。"""
    def __init__(self, mod):
        self._m = mod
        self._model = None
        self._lock = threading.Lock()
    def _get_model(self):
        with self._lock:
            if self._model is None:
                self._model = self._m.load_model()
            return self._model
    def scan_file(self, filepath, depth=0):
        try:
            st, score = self._m.scan_file(filepath, self._get_model())
        except Exception as e:
            _log("[扫描引擎] V3 扫描异常 {}: {}".format(os.path.basename(filepath), e))
            return "ERROR", 0, ""
        if st == "malware":
            return "MALICIOUS|Gen.Malware|ML", int(score or 0), "ML:Gen.Malware"
        if st == "clean":
            return "CLEAN", int(score or 0), ""
        return "ERROR", 0, ""
    def scan_file_quick(self, filepath):
        return self.scan_file(filepath)

class Scanner:
    """扫描门面:实际引擎为 SevenEngine\\SevenEngine.py(SevenEngine 目录)。
    扫描结果格式保持 MALICIOUS|类型|来源|置信度 不变。
    支持两种调用方式(设置中切换):
      code - import SevenEngine 代码模式(默认)
      exe  - 调用打包好的 SevenEngine.exe(worker 常驻协议 / CLI 单文件)
    V3 引擎(load_model+scan_file 接口)自动走 _V3EngineAdapter 适配。"""
    def __init__(self):
        self.whitelist = Whitelist()
        self._se = None
        self._se_lock = threading.Lock()
        class _CloudCompat:
            api_key = CONFIG.get("cloud_api_key", "")
        self.cloud = _CloudCompat()
        if _engine_use_exe():
            _log(">>> [扫描引擎] 调用方式: 打包引擎 SevenEngine.exe")
        else:
            try:
                self._ensure()
            except Exception as _e:
                _log("[扫描引擎] SevenEngine 初始化失败: {}".format(_e))
    def _use_exe(self):
        if not _engine_use_exe():
            return False
        return True
    def _ensure(self):
        if self._se is None:
            with self._se_lock:
                if self._se is None:
                    if SEVENGINE_DIR not in sys.path:
                        sys.path.insert(0, SEVENGINE_DIR)
                    import SevenEngine as _se_mod
                    if hasattr(_se_mod, 'load_model') and hasattr(_se_mod, 'MALWARE_THRESHOLD'):
                        self._se = _V3EngineAdapter(_se_mod)
                        _log(">>> [扫描引擎] SevenEngine V3 已加载 (阈值{}, 低误报模型)".format(
                            getattr(_se_mod, 'MALWARE_THRESHOLD', 81)))
                    else:
                        self._se = _se_mod.Scanner()
                        _lgbm_ok = getattr(getattr(self._se, 'lgbm', None), 'available', False)
                        _log(">>> [扫描引擎] SevenEngine 已加载 (LightGBM: {})".format('正常' if _lgbm_ok else '未激活'))
        return self._se
    def scan_file(self, filepath, depth=0):
        if self._use_exe():
            return _SCAN_WORKER_POOL.scan(filepath,timeout=120)
        return self._ensure().scan_file(filepath, depth)
    def scan_file_quick(self, filepath):
        if self._use_exe():
            return _SCAN_WORKER_POOL.scan(filepath,quick=True,timeout=60)
        return self._ensure().scan_file_quick(filepath)
    @property
    def study(self):
        return _StudyProxy(getattr(self._ensure(), 'study', None))

QUARANTINE_DIR = os.path.join(os.environ.get('APPDATA', 'C:\\Users\\Public\\AppData'), 'PASW', 'LockFile')
WHITE_LIST_FILE = os.path.join(os.environ.get('APPDATA', 'C:\\Users\\Public\\AppData'), 'PASW', 'White', 'Write.txt')
LOG_FILE = os.path.join(BASE_DIR, 'Main', 'log.txt')
QUIT_SIGNAL = os.path.join(os.environ.get('PROGRAMDATA', 'C:\\ProgramData'), 'PASW', 'quit.signal')
os.makedirs(QUARANTINE_DIR, exist_ok=True)
os.makedirs(os.path.dirname(WHITE_LIST_FILE), exist_ok=True)

SERVER_API_BASE = "http://127.0.0.1:15555"
API_TIMEOUT = 5

THEME = {
    "bg": "#f5f5f5",
    "sidebar_bg": "#ffffff",
    "card_bg": "#ffffff",
    "accent": "#0078d4",
    "accent_hover": "#106ebe",
    "text": "#1a1a1a",
    "text_secondary": "#555555",
    "border": "#e8e8e8",
    "green": "#107c10",
    "red": "#d32f2f",
}

class ApiClient:

    @staticmethod
    def get(endpoint, timeout=API_TIMEOUT):
        import requests
        try:
            resp = requests.get(f"{SERVER_API_BASE}{endpoint}", timeout=timeout)
            if resp.status_code == 200:
                return resp.json()
        except requests.ConnectionError:
            pass
        except Exception:
            pass
        return None

    @staticmethod
    def post(endpoint, data=None, timeout=API_TIMEOUT):
        import requests
        try:
            headers = {"Content-Type": "application/json"}
            resp = requests.post(f"{SERVER_API_BASE}{endpoint}",
                                 json=data or {}, headers=headers, timeout=timeout)
            if resp.status_code == 200:
                return resp.json()
        except requests.ConnectionError:
            pass
        except Exception:
            pass
        return None

    @classmethod
    def get_status(cls):
        return cls.get("/api/status")

    @classmethod
    def get_config(cls):
        return cls.get("/api/config")

    @classmethod
    def update_config(cls, key, value):
        return cls.post("/api/config/update", {"key": key, "value": value})

    @classmethod
    def get_logs(cls, count=200):
        return cls.get("/api/logs")

    @classmethod
    def get_quarantine_list(cls):
        return cls.get("/api/quarantine/list")

    @classmethod
    def get_quarantine_info(cls, name):
        return cls.get(f"/api/quarantine/info/{name}")

    @classmethod
    def get_quarantine_count(cls):
        return cls.get("/api/quarantine/count")

    @classmethod
    def quarantine_restore(cls, name, dest_dir=None):
        data = {"name": name}
        if dest_dir:
            data["dest_dir"] = dest_dir
        return cls.post("/api/quarantine/restore", data)

    @classmethod
    def quarantine_delete(cls, name):
        return cls.post("/api/quarantine/delete", {"name": name})

    @classmethod
    def quarantine_relock(cls):
        return cls.post("/api/quarantine/relock")

g_scanner = None
g_status = {"ok": False, "msg": "初始化中"}
g_settings = {
    "high_sensitivity": False, "auto_handle": False,
    "enhanced_mode": False, "realtime_protect": True,
    "privacy_enabled": False, "autostart_enabled": False,
    "process_protect": True, "process_pause": True,
    "file_protect": True, "system_protect": True,
    "file_modify_monitor": True,
    "driver_protect": True, "network_protect": True,
    "engine_mode": "exe",
    "enhanced_scan": False, "extended_engine": False,
    "cloud_service": True, "ext_filter": True,
    "boot_start": True, "menu_scan": False,
    "cloud_scan": True,
    "edr_protect": True,            # 行为EDR评分(进程落地文件+偏僻位置加分,≥70终止进程链)
    "dll_sideload_protect": True,   # DLL侧载/内存注入拦截(系统进程加载非系统未签名DLL)
    "etw_telemetry": True,          # 遥测拦截(端点规则):默认启动,轻量轮询采集+按Rules端点规则拦截(命中即拦)
    "policy_autorepair": True,      # 策略自动修复: 解除 CMD/任务管理器/注册表工具禁用并修复安全选项键(初次使用备份+MD5)
    "wsc_takeover": True,           # 安全中心接管: 全自动, 启动即向WSC注册本产品接管Defender(无UI开关)
    "DefenseMode": False,           # DefenseMode: True时不做进程扫描/进程拦截(放行所有进程), 保留主动防御+文件防护(落盘/注册表等照常拦)
    "suspend_scan": True,           # PYAS式挂起扫描: 可疑新进程先NtSuspendProcess冻结->扫描->判白恢复/判恶终止(False=旧的先杀后扫)
    "scan_model": "seven-v3-flash", # 扫描模型默认: seven-v3-flash|tanka2|xdows-flash|xdows-standard|xdows-pro|xdows-adaptive|seven —— DefenseMode开关均使用
    "cloud_api_key": CONFIG.get("cloud_api_key", ""),
}

# ============================ 轻量行为EDR配置 ============================
# EDR豁免进程名(不再对其打分):系统关键 + 办公浏览器通讯 + 开发工具
EDR_EXEMPT_NAMES = {
    # 系统关键进程
    'smss.exe','csrss.exe','wininit.exe','services.exe','lsass.exe','svchost.exe',
    'winlogon.exe','dwm.exe','sihost.exe','taskhostw.exe','runtimebroker.exe',
    'fontdrvhost.exe','explorer.exe','conhost.exe','ctfmon.exe','audiodg.exe',
    'spoolsv.exe','searchhost.exe','startmenuexperiencehost.exe','textinputhost.exe',
    'shellexperiencehost.exe','applicationframehost.exe','securityhealthsystray.exe',
    'securityhealthservice.exe','securityhealthhost.exe','msmpeng.exe','nissrv.exe',
    'sppsvc.exe','wudfhost.exe','dashost.exe','system',
    # 办公/浏览器/通讯
    'chrome.exe','msedge.exe','firefox.exe','brave.exe','opera.exe','vivaldi.exe',
    'wps.exe','et.exe','wpp.exe','winword.exe','excel.exe','powerpnt.exe','outlook.exe',
    'onenote.exe','wpscloudsvr.exe','foxitphantom.exe','foxitreader.exe','acrord32.exe',
    'soffice.bin','soffice.exe','notion.exe','obsidian.exe','evernote.exe',
    'qq.exe','tim.exe','wechat.exe','weixin.exe','wechatappex.exe','dingtalk.exe','feishu.exe','lark.exe',
    'telegram.exe','discord.exe','slack.exe','wemeet.exe','tencentmeeting.exe','zoom.exe',
    'teams.exe','skype.exe','youdaodict.exe',
    'wechatapp.exe','wechatbrowser.exe',
    'qqlive.exe','qqplayer.exe','qqmusic.exe','qqbrowser.exe',
    # 开发工具(频繁编译/调用,易误报)
    'python.exe','pythonw.exe','python3.exe','python3w.exe','git.exe','git-bash.exe',
    'bash.exe','node.exe','npm.exe','code.exe','code-server.exe','cursor.exe',
    'devenv.exe','idea64.exe','pycharm64.exe','webstorm64.exe','rider64.exe',
    'goland64.exe','clion64.exe','sublime_text.exe','notepad++.exe','windowsterminal.exe',
    'openconsole.exe','cargo.exe','rustc.exe','rust-analyzer.exe','go.exe','java.exe',
    'mvnd.exe','maven.exe','gradle.exe','msbuild.exe','dotnet.exe',
    # 系统工具/安全
    'taskmgr.exe','regedit.exe','mmc.exe','everything.exe','listary.exe',
    # 自身
    'pedefense.exe','pedefenseserver.exe','pasw.exe','peui.pyw','pescanner.pyw',
    'sevenendpointsecurity.exe','sevenendpoint.exe','sevenend.exe','sevenendpointui.pyw',
}

# 文件防护(批量操作窗口)不再使用进程名豁免名单: 名单永远缺一套软件且可被冒名绕过,
# 一律按行为规则判定(见 FileMonitor._show_dialog: 系统组件位置 + 用户文档内容破坏信号)。

# 需额外监控注入情况的关键/常用进程(银狐惯于注入explorer/浏览器/Office)
# 这些进程即使名字在豁免集,也要检查其加载的非常规DLL
EDR_SYS_PROC_FOR_INJECTION = {
    'explorer.exe','svchost.exe','csrss.exe','winlogon.exe','dwm.exe','runtimebroker.exe',
    'chrome.exe','msedge.exe','firefox.exe','winword.exe','excel.exe','powerpnt.exe',
    'outlook.exe','wps.exe','wechat.exe','qq.exe','dingtalk.exe','soffice.bin',
}

# 偏僻/可疑目录标记(落地于此加分)
EDR_SUSPICIOUS_DIR_TOKENS = (
    '\\temp\\','\\appdata\\roaming\\','\\appdata\\local\\temp\\','\\downloads\\',
    '\\programdata\\','\\users\\public\\','\\public\\','\\$recycle.bin\\',
    '\\startup\\','\\windows\\start menu\\programs\\startup\\',
    '\\application data\\','\\local settings\\',
)

# 系统DLL伪装名(同名DLL落在非system32即为可疑侧载)
EDR_SYSTEM_DLL_NAMES = {
    'version.dll','msvcp140.dll','vcruntime140.dll','vcruntime140_1.dll',
    'ucrtbase.dll','winhttp.dll','wininet.dll','urlmon.dll','cryptbase.dll',
    'nvinit.dll','nvgi.dll','atiadlxx.dll','amdocl64.dll','igdumd64.dll',
    'd3d9.dll','d3d11.dll','d3d12.dll','dxgi.dll','dwmapi.dll','powrprof.dll',
    'propsys.dll','mscoree.dll','clr.dll','ole32.dll','oleaut32.dll',
    'ntdll.dll','kernel32.dll','kernelbase.dll','user32.dll','gdi32.dll',
    'advapi32.dll','ws2_32.dll','iphlpapi.dll','dnsapi.dll','winmm.dll',
}

# 可疑API链(PE导入) -> (特征名, 所需API集合, 加分)
EDR_API_CHAINS = [
    ('进程注入', {'VirtualAllocEx','WriteProcessMemory','CreateRemoteThread'}, 30),
    ('键盘记录', {'SetWindowsHookExW','GetAsyncKeyState'} | {'SetWindowsHookExA','GetAsyncKeyState'}, 25),
    ('凭证转储', {'MiniDumpWriteDump'} | {'CryptDuplicateKey'}, 30),
    ('屏幕监控', {'GetDC','BitBlt','CreateCompatibleBitmap'}, 15),
    ('自启动', {'RegSetValueExW','RegCreateKeyExW'} & {'Software\\Microsoft\\Windows\\CurrentVersion\\Run'}, 20),
    ('网络回连', {'WSAStartup','connect','socket'} | {'InternetOpenA','InternetConnectA'}, 15),
    ('反调试', {'IsDebuggerPresent','CheckRemoteDebuggerPresent'}, 10),
    ('进程操作', {'OpenProcess','TerminateProcess','CreateProcessW'}, 15),
]

# 单因素加分上限(保证纯单因素到不了70终止阈值,降低误报)
EDR_MAX_SINGLE_FACTOR = 35

# 可信签名厂商token(命中即实时快速放行,商业EDR标准)
_TRUSTED_SIGNER_TOKENS = frozenset({
    'microsoft', 'google', 'apple', 'intel', 'nvidia', 'amd', 'oracle', 'adobe',
    'tencent', 'alibaba', 'baidu', 'qihoo', 'kingsoft', 'wps', 'huawei', 'xiaomi',
    'mozilla', 'opera', 'valve', 'epic games', 'github', 'gitlab', 'slack', 'zoom',
    'dropbox', 'atlassian', 'discord', 'lenovo', 'realtek', 'samsung', 'vmware',
    'citrix', 'kaspersky', 'eset', 'avast', 'avg', 'avira', 'bitdefender',
    'mcafee', 'symantec', 'norton', 'malwarebytes', 'sophos', 'trend micro',
    'jetbrains', 'docker', 'red hat', 'canonical', 'python software foundation',
    'dell', 'hp', 'cisco', 'ibm',
})

REG_KEY_DIR = r"Directory\\shell\\SevenEndPointScan"
REG_KEY_DIR_BG = r"Directory\\Background\\shell\\SevenEndPointScan"
REG_KEY_STAR = r"*\\shell\\SevenEndPointScan"
REG_KEY_ALLF = r"AllFilesystemObjects\\shell\\SevenEndPointScan"
# 旧版右键菜单键(升级时清理)
_LEGACY_REG_KEYS = [r"Directory\\shell\\PASWScan", r"Directory\\Background\\shell\\PASWScan",
                    r"*\\shell\\PASWScan", r"AllFilesystemObjects\\shell\\PASWScan"]

def install_context_menu():
    try:
        import winreg
        exe_path = os.path.abspath(sys.argv[0])
        py_exe = sys.executable
        if exe_path.lower().endswith('.pyw'):
            cmd = f'"{py_exe}" "{exe_path}" --scan "%1"'
        else:
            cmd = f'"{exe_path}" --scan "%1"'
        keys = [REG_KEY_DIR, REG_KEY_DIR_BG, REG_KEY_STAR, REG_KEY_ALLF]
        for k in keys:
            key = winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, k, 0, winreg.KEY_SET_VALUE)
            winreg.SetValueEx(key, None, 0, winreg.REG_SZ, "使用 SevenEndPointSecurity 扫描")
            winreg.SetValueEx(key, "Icon", 0, winreg.REG_SZ, exe_path)
            winreg.CloseKey(key)
            cmd_key = winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, k + "\\command", 0, winreg.KEY_SET_VALUE)
            winreg.SetValueEx(cmd_key, None, 0, winreg.REG_SZ, cmd)
            winreg.CloseKey(cmd_key)
        _log("[右键菜单] 已注册右键扫描")
        return True
    except Exception as e:
        _log(f"[右键菜单] 注册失败: {e}")
        return False

def remove_context_menu():
    try:
        import winreg
        keys = [REG_KEY_DIR + "\\command", REG_KEY_DIR_BG + "\\command",
                REG_KEY_STAR + "\\command", REG_KEY_ALLF + "\\command",
                REG_KEY_DIR, REG_KEY_DIR_BG, REG_KEY_STAR, REG_KEY_ALLF]
        for lk in _LEGACY_REG_KEYS:
            keys += [lk + "\\command", lk]
        for k in keys:
            try:
                winreg.DeleteKey(winreg.HKEY_CURRENT_USER, k)
            except:
                pass
        _log("[右键菜单] 已注销右键扫描")
        return True
    except Exception as e:
        _log(f"[右键菜单] 注销失败: {e}")
        return False


WHITE_THEME = {
    "bg_window": QColor(247, 248, 250), "bg_nav": QColor(252, 252, 253),
    "bg_panel": QColor(255, 255, 255), "bg_hover": QColor(0, 120, 215, 12),
    "text_primary": QColor(32, 32, 35), "text_secondary": QColor(130, 130, 140),
    "border": QColor(232, 234, 238), "accent": QColor(0, 120, 215),
    "accent_light": QColor(0, 120, 215, 20), "accent_shadow": QColor(0, 120, 215, 40),
    "danger": QColor(232, 72, 72), "success": QColor(0, 168, 89),
    "shadow": QColor(0, 0, 0, 8),
}

_current_theme = "white"

def get_theme():
    return WHITE_THEME

def set_theme(name):
    global _current_theme
    _current_theme = "white"

SVG_ICONS = {
    "shield": '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 2L4 5v6c0 5.5 3.4 10.6 8 12 4.6-1.4 8-6.5 8-12V5l-8-3z"/></svg>',
    "shield_check": '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 2L4 5v6c0 5.5 3.4 10.6 8 12 4.6-1.4 8-6.5 8-12V5l-8-3z"/><polyline points="8.5 12 11 14.5 15.5 9.5"/></svg>',
    "shield_cross": '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 2L4 5v6c0 5.5 3.4 10.6 8 12 4.6-1.4 8-6.5 8-12V5l-8-3z"/><line x1="9" y1="9" x2="15" y2="15"/><line x1="15" y1="9" x2="9" y2="15"/></svg>',
    "home": '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M3 10.5L12 3l9 7.5V20a1 1 0 0 1-1 1h-5v-7H9v7H4a1 1 0 0 1-1-1z"/></svg>',
    "scan": '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M3 7V5a2 2 0 0 1 2-2h2M17 3h2a2 2 0 0 1 2 2v2M21 17v2a2 2 0 0 1-2 2h-2M7 21H5a2 2 0 0 1-2-2v-2"/><line x1="3" y1="12" x2="21" y2="12"/></svg>',
    "settings": '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6z"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/></svg>',
    "tool": '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M14.7 6.3a4 4 0 0 0-5.4 5.4L3 18l3 3 6.3-6.3a4 4 0 0 0 5.4-5.4l-2.1 2.1-2.7-.3-.3-2.7z"/></svg>',
    "info": '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><circle cx="12" cy="8" r="0.5" fill="currentColor"/></svg>',
    "minimize": '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><line x1="5" y1="12.5" x2="19" y2="12.5"/></svg>',
    "maximize": '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="5" y="5" width="14" height="14" rx="1"/></svg>',
    "restore": '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="7" y="3" width="14" height="14" rx="1"/><path d="M3 7v12a2 2 0 0 0 2 2h12"/></svg>',
    "close": '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><line x1="6" y1="6" x2="18" y2="18"/><line x1="18" y1="6" x2="6" y2="18"/></svg>',
    "chevron_right": '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="9 18 15 12 9 6"/></svg>',
    "chevron_down": '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="6 9 12 15 18 9"/></svg>',
    "play": '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><polygon points="6 4 20 12 6 20 6 4" fill="currentColor"/></svg>',
    "stop": '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="6" y="6" width="12" height="12" rx="1.5" fill="currentColor"/></svg>',
    "folder": '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/></svg>',
    "trash": '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><polyline points="3 6 5 6 21 6"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/></svg>',
    "lock": '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/></svg>',
    "list": '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><line x1="8" y1="6" x2="21" y2="6"/><line x1="8" y1="12" x2="21" y2="12"/><line x1="8" y1="18" x2="21" y2="18"/><line x1="3" y1="6" x2="3.01" y2="6"/><line x1="3" y1="12" x2="3.01" y2="12"/><line x1="3" y1="18" x2="3.01" y2="18"/></svg>',
    "terminal": '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/></svg>',
    "server": '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4" width="18" height="7" rx="1"/><rect x="3" y="13" width="18" height="7" rx="1"/><line x1="7" y1="7.5" x2="7.01" y2="7.5"/><line x1="7" y1="16.5" x2="7.01" y2="16.5"/></svg>',
    "cpu": '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="6" y="6" width="12" height="12" rx="1"/><path d="M9 1v3M15 1v3M9 20v3M15 20v3M1 9h3M1 15h3M20 9h3M20 15h3"/></svg>',
    "book": '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M4 4a2 2 0 0 1 2-2h12a2 2 0 0 1 2 2v16a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2z"/><line x1="8" y1="6" x2="16" y2="6"/><line x1="8" y1="10" x2="16" y2="10"/><line x1="8" y1="14" x2="12" y2="14"/></svg>',
    "shield_alert": '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 2L4 5v6c0 5.5 3.4 10.6 8 12 4.6-1.4 8-6.5 8-12V5l-8-3z"/><line x1="12" y1="8" x2="12" y2="13"/><circle cx="12" cy="16.5" r="0.6" fill="currentColor"/></svg>',
    "file": '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/></svg>',
    "bell": '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M18 8a6 6 0 0 0-12 0c0 7-3 9-3 9h18s-3-2-3-9"/><path d="M13.73 21a2 2 0 0 1-3.46 0"/></svg>',
    "network": '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="5" r="2"/><circle cx="5" cy="19" r="2"/><circle cx="19" cy="19" r="2"/><line x1="12" y1="7" x2="12" y2="11"/><line x1="12" y1="11" x2="6" y2="17"/><line x1="12" y1="11" x2="18" y2="17"/></svg>',
    "refresh": '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><polyline points="23 4 23 10 17 10"/><polyline points="1 20 1 14 7 14"/><path d="M3.51 9a9 9 0 0 1 14.85-3.36L23 10M1 14l4.64 4.36A9 9 0 0 0 20.49 15"/></svg>',
}

def _get_dpr():
    screen = QApplication.primaryScreen()
    return screen.devicePixelRatio() if screen else 1.0

_APP_ICON_PATH = os.path.join(BASE_DIR, 'Icon', 'SevenEndpoint.ico')
_APP_ICON_PNG = os.path.join(BASE_DIR, 'Icon', 'SevenEndpoint.png')
_app_icon_cache = None

def app_icon():
    """应用图标:优先 Icon 目录下的 .ico(多分辨率),其次 .png。"""
    global _app_icon_cache
    if _app_icon_cache is not None:
        return _app_icon_cache
    if os.path.exists(_APP_ICON_PATH):
        _app_icon_cache = QIcon(_APP_ICON_PATH)
    elif os.path.exists(_APP_ICON_PNG):
        _app_icon_cache = QIcon(_APP_ICON_PNG)
    else:
        _app_icon_cache = QIcon()
    return _app_icon_cache

def render_svg(icon_key, color, size=22):
    svg_str = SVG_ICONS.get(icon_key, "")
    if not svg_str:
        return QPixmap(size, size)
    c = f'rgb({color.red()},{color.green()},{color.blue()})'
    svg_str = svg_str.replace('currentColor', c)
    renderer = QSvgRenderer(QByteArray(svg_str.encode('utf-8')))
    if not renderer.isValid():
        return QPixmap(size, size)
    dpr = _get_dpr()
    phys = int(size * dpr)
    pix = QPixmap(phys, phys)
    pix.setDevicePixelRatio(dpr)
    pix.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pix)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    painter.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform)
    target = QRectF(0, 0, size, size)
    renderer.render(painter, target)
    painter.end()
    return pix

def render_svg_byte(svg_str, color, size=22):
    c = f'rgb({color.red()},{color.green()},{color.blue()})'
    svg_str = svg_str.replace('currentColor', c)
    renderer = QSvgRenderer(QByteArray(svg_str.encode('utf-8')))
    if not renderer.isValid():
        return QPixmap(size, size)
    dpr = _get_dpr()
    phys = int(size * dpr)
    pix = QPixmap(phys, phys)
    pix.setDevicePixelRatio(dpr)
    pix.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pix)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    painter.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform)
    target = QRectF(0, 0, size, size)
    renderer.render(painter, target)
    painter.end()
    return pix


class SvgButton(QPushButton):
    def __init__(self, icon_key="", size=32, icon_size=18, parent=None):
        super().__init__(parent)
        self.icon_key = icon_key
        self._size = size
        self._icon_size = icon_size
        self.setFixedSize(size, size)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self._hover = False
        self._active = False
        self._color = None
        self._custom_svg = None
        self._hover_val = 0.0
        self._hover_anim = QPropertyAnimation(self, b"hover_val")
        self._hover_anim.setDuration(150)
        self._hover_anim.setEasingCurve(QEasingCurve.Type.OutCubic)

    def get_hover_val(self):
        return self._hover_val

    def set_hover_val(self, v):
        self._hover_val = v
        self.update()

    hover_val = pyqtProperty(float, get_hover_val, set_hover_val)

    def setIconKey(self, key):
        self.icon_key = key
        self.update()

    def setCustomSvg(self, svg_str):
        self._custom_svg = svg_str
        self.update()

    def setActive(self, active):
        self._active = active
        self.update()

    def update_theme(self):
        self.update()

    def enterEvent(self, event):
        self._hover = True
        self._hover_anim.stop()
        self._hover_anim.setStartValue(self._hover_val)
        self._hover_anim.setEndValue(1.0)
        self._hover_anim.start()
        self.update()

    def leaveEvent(self, event):
        self._hover = False
        self._hover_anim.stop()
        self._hover_anim.setStartValue(self._hover_val)
        self._hover_anim.setEndValue(0.0)
        self._hover_anim.start()
        self.update()

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        th = get_theme()
        w = self.width()
        h = self.height()
        r = QRectF(0, 0, w, h)
        radius = min(8.0, min(w, h) / 4.0)
        path = QPainterPath()
        path.addRoundedRect(r, radius, radius)
        if self._active:
            bg = QColor(th["accent"])
            bg.setAlpha(int(20 + self._hover_val * 15))
            painter.fillPath(path, bg)
        elif self._hover_val > 0:
            bg = QColor(th["accent"])
            bg.setAlpha(int(self._hover_val * 15))
            painter.fillPath(path, bg)
        if self._active:
            painter.setPen(QPen(th["accent"], 0))
        if self._custom_svg:
            icon_color = th["accent"] if self._active else th["text_primary"]
            pix = render_svg_byte(self._custom_svg, icon_color, self._icon_size)
        else:
            if self._active:
                icon_color = th["accent"]
            else:
                base = th["text_primary"]
                icon_color = QColor(
                    base.red() + int((th["accent"].red() - base.red()) * self._hover_val),
                    base.green() + int((th["accent"].green() - base.green()) * self._hover_val),
                    base.blue() + int((th["accent"].blue() - base.blue()) * self._hover_val),
                )
            pix = render_svg(self.icon_key, icon_color, self._icon_size)
        dpr = pix.devicePixelRatio()
        pix_w = pix.width() / dpr if dpr > 0 else pix.width()
        pix_h = pix.height() / dpr if dpr > 0 else pix.height()
        target = QRectF((w - pix_w) / 2.0, (h - pix_h) / 2.0, pix_w, pix_h)
        painter.drawPixmap(target.toRect(), pix)


class ToggleSwitch(QWidget):
    toggled = pyqtSignal(bool)

    def __init__(self, checked=True, parent=None):
        super().__init__(parent)
        self.setFixedSize(44, 24)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self._checked = checked
        self._hover = False
        self._anim_progress = 1.0 if checked else 0.0
        self._anim = QPropertyAnimation(self, b"anim_progress")
        self._anim.setDuration(200)
        self._anim.setEasingCurve(QEasingCurve.Type.OutCubic)

    def setChecked(self, checked):
        if self._checked != checked:
            self._checked = checked
            end = 1.0 if checked else 0.0
            if self._anim.state() == QPropertyAnimation.State.Running:
                self._anim.stop()
            self._anim.setStartValue(1.0 - end)
            self._anim.setEndValue(end)
            self._anim.start()
            self.toggled.emit(checked)
            self.update()

    def isChecked(self):
        return self._checked

    def get_anim_progress(self):
        return getattr(self, '_anim_progress', 0.0)

    def set_anim_progress(self, val):
        self._anim_progress = val
        self.update()

    anim_progress = pyqtProperty(float, get_anim_progress, set_anim_progress)

    def enterEvent(self, event):
        self._hover = True
        self.update()

    def leaveEvent(self, event):
        self._hover = False
        self.update()

    def mousePressEvent(self, event):
        if event.button() == Qt.MouseButton.LeftButton:
            self._checked = not self._checked
            end = 1.0 if self._checked else 0.0
            if self._anim.state() == QPropertyAnimation.State.Running:
                self._anim.stop()
            self._anim.setStartValue(1.0 - end)
            self._anim.setEndValue(end)
            self._anim.start()
            self.toggled.emit(self._checked)
            self.update()

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        th = get_theme()
        w, h = 44, 24
        r = h / 2
        track_rect = QRectF(0, 0, w, h)
        track_path = QPainterPath()
        track_path.addRoundedRect(track_rect, r, r)
        if self._anim_progress > 0.01:
            base = th["accent"]
            bg = QColor(base)
            bg.setAlpha(int(255 * self._anim_progress))
            painter.fillPath(track_path, bg)
        if self._anim_progress < 0.99:
            border_c = th["border"]
            border_c = QColor(border_c)
            border_c.setAlpha(int(255 * (1 - self._anim_progress)))
            painter.setPen(QPen(border_c, 1.5))
            painter.setBrush(Qt.BrushStyle.NoBrush)
            painter.drawPath(track_path)
        knob_size = h - 6
        knob_x = 3 + (w - knob_size - 6) * self._anim_progress
        knob_y = 3
        knob_rect = QRectF(knob_x, knob_y, knob_size, knob_size)
        painter.setPen(QPen(QColor(0, 0, 0, 15), 1))
        painter.setBrush(QBrush(QColor(255, 255, 255)))
        painter.drawEllipse(knob_rect)


class CardWidget(QFrame):
    clicked = pyqtSignal()

    def __init__(self, parent=None):
        super().__init__(parent)
        self._hover = False
        self._clickable = False
        self._hover_val = 0.0
        self._hover_anim = QPropertyAnimation(self, b"hover_val")
        self._hover_anim.setDuration(180)
        self._hover_anim.setEasingCurve(QEasingCurve.Type.OutCubic)
        self._elevation = 0

    def get_hover_val(self):
        return self._hover_val

    def set_hover_val(self, v):
        self._hover_val = v
        self.update()

    hover_val = pyqtProperty(float, get_hover_val, set_hover_val)

    def setClickable(self, clickable):
        self._clickable = clickable
        if clickable:
            self.setCursor(Qt.CursorShape.PointingHandCursor)

    def setElevation(self, level):
        self._elevation = level
        self.update()

    def enterEvent(self, event):
        if self._clickable:
            self._hover = True
            self._hover_anim.stop()
            self._hover_anim.setStartValue(self._hover_val)
            self._hover_anim.setEndValue(1.0)
            self._hover_anim.start()

    def leaveEvent(self, event):
        self._hover = False
        self._hover_anim.stop()
        self._hover_anim.setStartValue(self._hover_val)
        self._hover_anim.setEndValue(0.0)
        self._hover_anim.start()

    def mousePressEvent(self, event):
        if event.button() == Qt.MouseButton.LeftButton and self._clickable:
            self.clicked.emit()

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        th = get_theme()
        r = self.rect().adjusted(0, 0, -1, -1)
        radius = 10.0
        path = QPainterPath()
        path.addRoundedRect(QRectF(r), radius, radius)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(th["bg_panel"])
        painter.drawPath(path)
        if self._hover_val > 0 and self._clickable:
            border = QColor(th["accent"])
            border.setAlpha(int(80 * self._hover_val))
            painter.setPen(QPen(border, 1.5))
        else:
            painter.setPen(QPen(th["border"], 1))
        painter.setBrush(Qt.BrushStyle.NoBrush)
        painter.drawPath(path)


class ListWidgetItem(CardWidget):

    def __init__(self, title="", desc="", parent=None, show_chevron=False, show_toggle=False, toggle_checked=True, icon_key=""):
        super().__init__(parent)
        self.setClickable(True)
        self.setFixedHeight(68)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(20, 10, 20, 10)
        layout.setSpacing(14)
        self._icon_key = icon_key
        if icon_key:
            icon_lbl = QLabel()
            icon_lbl.setFixedSize(36, 36)
            icon_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
            th = get_theme()
            icon_lbl.setPixmap(render_svg(icon_key, th["accent"], 22))
            self._icon_label = icon_lbl
            layout.addWidget(icon_lbl)
        else:
            self._icon_label = None
        info_widget = QWidget()
        info_widget.setStyleSheet("background: transparent;")
        info_layout = QVBoxLayout(info_widget)
        info_layout.setContentsMargins(0, 0, 0, 0)
        info_layout.setSpacing(3)
        self.title_label = QLabel(title)
        self.title_label.setFont(QFont("Microsoft YaHei", 10, QFont.Weight.DemiBold))
        info_layout.addWidget(self.title_label)
        if desc:
            self.desc_label = QLabel(desc)
            self.desc_label.setFont(QFont("Microsoft YaHei", 8))
            info_layout.addWidget(self.desc_label)
        else:
            self.desc_label = None
        layout.addWidget(info_widget, 1)
        self.toggle = None
        if show_toggle:
            self.toggle = ToggleSwitch(toggle_checked)
            layout.addWidget(self.toggle)
        if show_chevron:
            chevron = SvgButton("chevron_right", 28, 18)
            chevron.setCursor(Qt.CursorShape.PointingHandCursor)
            layout.addWidget(chevron)
        self._action_widget = None

    def setActionWidget(self, widget):
        if self._action_widget:
            self.layout().removeWidget(self._action_widget)
        self._action_widget = widget
        self.layout().insertWidget(self.layout().count() - 1, widget)

    def update_theme(self):
        th = get_theme()
        self.title_label.setStyleSheet(f"background: transparent; color: rgb({th['text_primary'].red()},{th['text_primary'].green()},{th['text_primary'].blue()});")
        if self.desc_label:
            self.desc_label.setStyleSheet(f"background: transparent; color: rgb({th['text_secondary'].red()},{th['text_secondary'].green()},{th['text_secondary'].blue()});")
        if self._icon_label:
            self._icon_label.setPixmap(render_svg(self._icon_key, th["accent"], 22))
        self.update()
        for child in self.findChildren(SvgButton):
            child.update_theme()
        if self.toggle:
            self.toggle.update()


class LogWidget(QTextEdit):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setReadOnly(True)
        self.setFont(QFont("Consolas", 9))
        th = get_theme()
        br_c = f"rgb({th['border'].red()},{th['border'].green()},{th['border'].blue()})"
        hs_c = f"rgb({th['text_secondary'].red()},{th['text_secondary'].green()},{th['text_secondary'].blue()})"
        self.setStyleSheet(f"""
            QTextEdit {{
                background-color: rgb({th['bg_panel'].red()},{th['bg_panel'].green()},{th['bg_panel'].blue()});
                color: rgb({th['text_primary'].red()},{th['text_primary'].green()},{th['text_primary'].blue()});
                border: 1px solid rgb({th['border'].red()},{th['border'].green()},{th['border'].blue()});
                border-radius: 10px;
                padding: 12px;
            }}
            QScrollBar:vertical {{
                background: transparent;
                width: 8px;
                margin: 4px 2px 4px 0;
            }}
            QScrollBar::handle:vertical {{
                background: {br_c};
                border-radius: 4px;
                min-height: 40px;
            }}
            QScrollBar::handle:vertical:hover {{
                background: {hs_c};
            }}
            QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{
                height: 0;
            }}
            QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical {{
                background: transparent;
            }}
            QScrollBar:horizontal {{
                background: transparent;
                height: 8px;
                margin: 0 2px;
            }}
            QScrollBar::handle:horizontal {{
                background: {br_c};
                border-radius: 4px;
                min-width: 40px;
            }}
            QScrollBar::handle:horizontal:hover {{
                background: {hs_c};
            }}
            QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal {{
                width: 0;
            }}
            QScrollBar::add-page:horizontal, QScrollBar::sub-page:horizontal {{
                background: transparent;
            }}
        """)
        self.setLineWrapMode(QTextEdit.LineWrapMode.NoWrap)

    def update_theme(self):
        th = get_theme()
        br_c = f"rgb({th['border'].red()},{th['border'].green()},{th['border'].blue()})"
        hs_c = f"rgb({th['text_secondary'].red()},{th['text_secondary'].green()},{th['text_secondary'].blue()})"
        self.setStyleSheet(f"""
            QTextEdit {{
                background-color: rgb({th['bg_panel'].red()},{th['bg_panel'].green()},{th['bg_panel'].blue()});
                color: rgb({th['text_primary'].red()},{th['text_primary'].green()},{th['text_primary'].blue()});
                border: 1px solid rgb({th['border'].red()},{th['border'].green()},{th['border'].blue()});
                border-radius: 10px;
                padding: 12px;
            }}
            QScrollBar:vertical {{
                background: transparent;
                width: 8px;
                margin: 4px 2px 4px 0;
            }}
            QScrollBar::handle:vertical {{
                background: {br_c};
                border-radius: 4px;
                min-height: 40px;
            }}
            QScrollBar::handle:vertical:hover {{
                background: {hs_c};
            }}
            QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{
                height: 0;
            }}
            QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical {{
                background: transparent;
            }}
            QScrollBar:horizontal {{
                background: transparent;
                height: 8px;
                margin: 0 2px;
            }}
            QScrollBar::handle:horizontal {{
                background: {br_c};
                border-radius: 4px;
                min-width: 40px;
            }}
            QScrollBar::handle:horizontal:hover {{
                background: {hs_c};
            }}
            QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal {{
                width: 0;
            }}
            QScrollBar::add-page:horizontal, QScrollBar::sub-page:horizontal {{
                background: transparent;
            }}
        """)


class ScanProgressBar(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self._value = 0
        self._display_value = 0.0
        self.setFixedHeight(8)
        self._anim = QPropertyAnimation(self, b"disp_val")
        self._anim.setDuration(400)
        self._anim.setEasingCurve(QEasingCurve.Type.OutCubic)

    def get_disp_val(self):
        return self._display_value

    def set_disp_val(self, v):
        self._display_value = v
        self.update()

    disp_val = pyqtProperty(float, get_disp_val, set_disp_val)

    def setValue(self, val):
        self._value = max(0, min(100, val))
        if self._anim.state() == QPropertyAnimation.State.Running:
            self._anim.stop()
        self._anim.setStartValue(self._display_value)
        self._anim.setEndValue(float(self._value))
        self._anim.start()

    def value(self):
        return self._value

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        th = get_theme()
        r = self.rect().adjusted(0, 0, -1, -1)
        radius = float(self.height()) / 2.0
        bg_path = QPainterPath()
        bg_path.addRoundedRect(QRectF(r), radius, radius)
        painter.fillPath(bg_path, th["border"])
        if self._display_value > 0.5:
            w = int(r.width() * self._display_value / 100.0)
            if w > 4:
                fill_rect = QRectF(0, 0, w, r.height())
                fill_path = QPainterPath()
                fill_path.addRoundedRect(fill_rect, radius, radius)
                grad = QLinearGradient(0, 0, w, 0)
                grad.setColorAt(0, th["accent"])
                grad.setColorAt(1, QColor(
                    min(255, th["accent"].red() + 30),
                    min(255, th["accent"].green() + 30),
                    min(255, th["accent"].blue() + 30),
                ))
                painter.fillPath(fill_path, QBrush(grad))


class NavButton(SvgButton):
    def __init__(self, icon_key="", target="", parent=None):
        super().__init__(icon_key, 44, 22, parent)
        self.target = target
        self.setFixedSize(44, 44)


class Sidebar(QWidget):
    navClicked = pyqtSignal(str)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setFixedWidth(64)
        self._buttons = {}
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 16, 0, 16)
        layout.setSpacing(8)
        layout.setAlignment(Qt.AlignmentFlag.AlignTop)
        nav_items = [
            ("home", "home", "仪表盘"),
            ("scan", "scan", "扫描"),
            ("notify", "bell", "通知中心"),
            ("behavior", "network", "行为链"),
            ("settings", "settings", "设置"),
            ("tool", "tool", "工具"),
        ]
        for target, icon, hint in nav_items:
            btn = NavButton(icon, target)
            btn.setToolTip(hint)
            btn.clicked.connect(lambda checked, t=target: self._on_nav(t))
            self._buttons[target] = btn
            layout.addWidget(btn, 0, Qt.AlignmentFlag.AlignHCenter)
        layout.addStretch()
        about_btn = NavButton("info", "about")
        about_btn.setToolTip("关于")
        about_btn.clicked.connect(lambda: self._on_nav("about"))
        self._buttons["about"] = about_btn
        layout.addWidget(about_btn, 0, Qt.AlignmentFlag.AlignHCenter)

    def _on_nav(self, target):
        self.setActive(target)
        self.navClicked.emit(target)

    def setActive(self, target):
        for key, btn in self._buttons.items():
            btn.setActive(key == target)

    def update_theme(self):
        th = get_theme()
        self.setStyleSheet(f"background-color: rgb({th['bg_nav'].red()},{th['bg_nav'].green()},{th['bg_nav'].blue()}); border-right: 1px solid rgb({th['border'].red()},{th['border'].green()},{th['border'].blue()});")
        for btn in self._buttons.values():
            btn.update_theme()


class TitleBar(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setFixedHeight(40)
        self._drag_pos = None
        layout = QHBoxLayout(self)
        layout.setContentsMargins(16, 0, 8, 0)
        layout.setSpacing(4)
        self.title_label = QLabel("SevenEndPointSecurity")
        self.title_label.setFont(QFont("Microsoft YaHei", 10, QFont.Weight.DemiBold))
        app_icon_lbl = QLabel()
        app_icon_lbl.setPixmap(app_icon().pixmap(20, 20))
        app_icon_lbl.setFixedSize(20, 20)
        app_icon_lbl.setStyleSheet("background: transparent;")
        layout.addWidget(app_icon_lbl)
        layout.addSpacing(6)
        layout.addWidget(self.title_label)
        layout.addStretch()
        self.min_btn = SvgButton("minimize", 36, 16)
        self.min_btn.setToolTip("最小化")
        self.min_btn.setFixedSize(36, 28)
        self.close_btn = SvgButton("close", 36, 16)
        self.close_btn.setToolTip("关闭")
        self.close_btn.setFixedSize(36, 28)
        layout.addWidget(self.min_btn)
        layout.addWidget(self.close_btn)

    def update_theme(self):
        th = get_theme()
        self.setStyleSheet(f"background-color: rgb({th['bg_nav'].red()},{th['bg_nav'].green()},{th['bg_nav'].blue()}); border-bottom: 1px solid rgb({th['border'].red()},{th['border'].green()},{th['border'].blue()});")
        self.title_label.setStyleSheet(f"background: transparent; color: rgb({th['text_primary'].red()},{th['text_primary'].green()},{th['text_primary'].blue()});")
        for btn in [self.min_btn, self.close_btn]:
            btn.update_theme()

    def mousePressEvent(self, event):
        if event.button() == Qt.MouseButton.LeftButton:
            self._drag_pos = event.globalPosition().toPoint()
            self.window()._drag_offset = event.globalPosition().toPoint() - self.window().pos()
            event.accept()

    def mouseMoveEvent(self, event):
        if self._drag_pos is not None and event.buttons() & Qt.MouseButton.LeftButton:
            self.window().move(event.globalPosition().toPoint() - self.window()._drag_offset)
            event.accept()

    def mouseReleaseEvent(self, event):
        self._drag_pos = None
        event.accept()


class ScrollPage(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        self.scroll = QScrollArea()
        self.scroll.setWidgetResizable(True)
        self.scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.scroll.setFrameShape(QFrame.Shape.NoFrame)
        self.content = QWidget()
        self.content_layout = QVBoxLayout(self.content)
        self.content_layout.setContentsMargins(36, 24, 36, 24)
        self.content_layout.setSpacing(14)
        self.scroll.setWidget(self.content)
        layout.addWidget(self.scroll)

    def addWidget(self, widget):
        self.content_layout.addWidget(widget)

    def addStretch(self):
        self.content_layout.addStretch()

    def update_theme(self):
        th = get_theme()
        self.setStyleSheet(f"background-color: rgb({th['bg_window'].red()},{th['bg_window'].green()},{th['bg_window'].blue()});")
        self.content.setStyleSheet("background: transparent;")
        br_c = f"rgb({th['border'].red()},{th['border'].green()},{th['border'].blue()})"
        hs_c = f"rgb({th['text_secondary'].red()},{th['text_secondary'].green()},{th['text_secondary'].blue()})"
        self.scroll.setStyleSheet(f"""
            QScrollArea {{
                background-color: transparent;
                border: none;
            }}
            QScrollBar:vertical {{
                background: transparent;
                width: 8px;
                margin: 4px 2px 4px 0;
            }}
            QScrollBar::handle:vertical {{
                background: {br_c};
                border-radius: 4px;
                min-height: 40px;
            }}
            QScrollBar::handle:vertical:hover {{
                background: {hs_c};
            }}
            QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{
                height: 0;
            }}
            QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical {{
                background: transparent;
            }}
            QScrollBar:horizontal {{
                background: transparent;
                height: 8px;
                margin: 0 2px;
            }}
            QScrollBar::handle:horizontal {{
                background: {br_c};
                border-radius: 4px;
                min-width: 40px;
            }}
            QScrollBar::handle:horizontal:hover {{
                background: {hs_c};
            }}
            QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal {{
                width: 0;
            }}
            QScrollBar::add-page:horizontal, QScrollBar::sub-page:horizontal {{
                background: transparent;
            }}
        """)


class HomePage(ScrollPage):

    def __init__(self, parent=None):
        super().__init__(parent)
        th = get_theme()
        status_card = CardWidget()
        status_card.setFixedHeight(220)
        sl = QVBoxLayout(status_card)
        sl.setContentsMargins(32, 28, 32, 28)
        sl.setSpacing(10)
        status_header = QHBoxLayout()
        status_header.setSpacing(12)
        self.shield_lbl = QLabel()
        self.shield_lbl.setPixmap(render_svg("shield_check", th["success"], 48))
        self.shield_lbl.setFixedSize(56, 56)
        self.shield_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.shield_lbl.setStyleSheet("background: transparent;")
        status_header.addWidget(self.shield_lbl)
        status_col = QVBoxLayout()
        status_col.setSpacing(2)
        status_title = QLabel("防护状态")
        status_title.setFont(QFont("Microsoft YaHei", 9, QFont.Weight.Medium))
        status_title.setStyleSheet(f"background: transparent; color: rgb({th['text_secondary'].red()},{th['text_secondary'].green()},{th['text_secondary'].blue()});")
        status_col.addWidget(status_title)
        status_header.addLayout(status_col)
        status_header.addStretch()
        sl.addLayout(status_header)
        self.status_label = QLabel("初始化中...")
        self.status_label.setFont(QFont("Microsoft YaHei", 20, QFont.Weight.Bold))
        self.status_label.setStyleSheet(f"background: transparent; color: rgb({th['text_primary'].red()},{th['text_primary'].green()},{th['text_primary'].blue()});")
        sl.addWidget(self.status_label)
        self.status_sub = QLabel("引擎正在加载中，请稍候")
        self.status_sub.setFont(QFont("Microsoft YaHei", 10))
        self.status_sub.setStyleSheet(f"background: transparent; color: rgb({th['text_secondary'].red()},{th['text_secondary'].green()},{th['text_secondary'].blue()});")
        sl.addWidget(self.status_sub)
        self.driver_label = QLabel("Kernel driver: 检测中...")
        self.driver_label.setFont(QFont("Microsoft YaHei", 9))
        self.driver_label.setStyleSheet(f"background: transparent; color: rgb({th['text_secondary'].red()},{th['text_secondary'].green()},{th['text_secondary'].blue()});")
        sl.addWidget(self.driver_label)
        self.addWidget(status_card)
        engine_card = CardWidget()
        engine_card.setFixedHeight(110)
        el = QVBoxLayout(engine_card)
        el.setContentsMargins(28, 20, 28, 20)
        el.setSpacing(10)
        engine_title = QLabel("引擎状态")
        engine_title.setFont(QFont("Microsoft YaHei", 9, QFont.Weight.Medium))
        engine_title.setStyleSheet(f"background: transparent; color: rgb({th['text_secondary'].red()},{th['text_secondary'].green()},{th['text_secondary'].blue()});")
        el.addWidget(engine_title)
        self.engine_label = QLabel("扫描引擎正在初始化...")
        self.engine_label.setFont(QFont("Microsoft YaHei", 11))
        self.engine_label.setStyleSheet(f"background: transparent; color: rgb({th['text_primary'].red()},{th['text_primary'].green()},{th['text_primary'].blue()});")
        el.addWidget(self.engine_label)
        self.engine_progress = ScanProgressBar()
        self.engine_progress.setValue(0)
        el.addWidget(self.engine_progress)
        self.addWidget(engine_card)
        log_card = CardWidget()
        ll = QVBoxLayout(log_card)
        ll.setContentsMargins(28, 20, 28, 20)
        ll.setSpacing(8)
        log_title = QLabel("运行日志")
        log_title.setFont(QFont("Microsoft YaHei", 9, QFont.Weight.Medium))
        log_title.setStyleSheet(f"background: transparent; color: rgb({th['text_secondary'].red()},{th['text_secondary'].green()},{th['text_secondary'].blue()});")
        ll.addWidget(log_title)
        self.log_widget = LogWidget()
        self.log_widget.setFixedHeight(180)
        ll.addWidget(self.log_widget)
        self.addWidget(log_card)
        self.addStretch()
        self._log_timer = QTimer(self)
        self._log_timer.timeout.connect(self._refresh_log)
        self._log_timer.start(100)

    def _refresh_log(self):
        try:
            st = _g_drv_status
            if st.get('worker'):
                # 事件数显示 recv=收到的全部驱动事件(含被豁免的), 豁免不吞计数
                txt = ('Kernel driver: 已加载运行 (阻断{} · 事件{})'.format(
                    st.get('blocks', 0), st.get('recv', st.get('events', 0)))
                    if st.get('connected') else 'Kernel driver: Agent 启动中...')
            else:
                txt = 'Kernel driver: 未启用 (组件缺失或启动失败)'
            if hasattr(self, 'driver_label') and self.driver_label.text() != txt:
                self.driver_label.setText(txt)
        except Exception:
            pass
        if _g_log_lines:
            text = "\n".join(_g_log_lines[-500:])
            if self.log_widget.toPlainText() != text:
                self.log_widget.setPlainText(text)
                sb = self.log_widget.verticalScrollBar()
                sb.setValue(sb.maximum())

    def update_status(self, ok, server_state=""):
        th = get_theme()
        if ok:
            if server_state == "noserver":
                self.status_label.setText("防护未能生效")
                self.status_label.setStyleSheet(f"background: transparent; color: rgb({th['danger'].red()},{th['danger'].green()},{th['danger'].blue()});")
                self.status_sub.setText("主动防御服务未能启动")
                self.status_sub.setStyleSheet(f"background: transparent; color: rgb({th['text_secondary'].red()},{th['text_secondary'].green()},{th['text_secondary'].blue()});")
                self.shield_lbl.setPixmap(render_svg("shield_cross", th["danger"], 48))
            elif server_state == "server":
                self.status_label.setText("您的设备已受保护")
                self.status_label.setStyleSheet(f"background: transparent; color: rgb({th['success'].red()},{th['success'].green()},{th['success'].blue()});")
                self.status_sub.setText("PASW 实时防护正在运行 (服务器已连接)")
                self.status_sub.setStyleSheet(f"background: transparent; color: rgb({th['text_secondary'].red()},{th['text_secondary'].green()},{th['text_secondary'].blue()});")
                self.shield_lbl.setPixmap(render_svg("shield_check", th["success"], 48))
            else:
                self.status_label.setText("您的设备已受保护")
                self.status_label.setStyleSheet(f"background: transparent; color: rgb({th['success'].red()},{th['success'].green()},{th['success'].blue()});")
                self.status_sub.setText("PASW 实时防护正在运行")
                self.status_sub.setStyleSheet(f"background: transparent; color: rgb({th['text_secondary'].red()},{th['text_secondary'].green()},{th['text_secondary'].blue()});")
                self.shield_lbl.setPixmap(render_svg("shield_check", th["success"], 48))
        elif server_state == "init":
            self.status_label.setText("正在初始化...")
            self.status_label.setStyleSheet(f"background: transparent; color: rgb({th['accent'].red()},{th['accent'].green()},{th['accent'].blue()});")
            self.status_sub.setText("扫描引擎正在加载中，请稍候")
            self.status_sub.setStyleSheet(f"background: transparent; color: rgb({th['text_secondary'].red()},{th['text_secondary'].green()},{th['text_secondary'].blue()});")
            self.shield_lbl.setPixmap(render_svg("shield", th["accent"], 48))
        else:
            self.status_label.setText("存在风险")
            self.status_label.setStyleSheet(f"background: transparent; color: rgb({th['danger'].red()},{th['danger'].green()},{th['danger'].blue()});")
            self.status_sub.setText("实时防护未开启，请检查设置")
            self.status_sub.setStyleSheet(f"background: transparent; color: rgb({th['text_secondary'].red()},{th['text_secondary'].green()},{th['text_secondary'].blue()});")
            self.shield_lbl.setPixmap(render_svg("shield_cross", th["danger"], 48))

    def update_engine(self, text):
        self.engine_label.setText(text)

    def update_engine_progress(self, val):
        self.engine_progress.setValue(int(val * 100))

    def update_theme(self):
        super().update_theme()
        th = get_theme()
        self.status_sub.setStyleSheet(f"background: transparent; color: rgb({th['text_secondary'].red()},{th['text_secondary'].green()},{th['text_secondary'].blue()});")
        self.engine_label.setStyleSheet(f"background: transparent; color: rgb({th['text_primary'].red()},{th['text_primary'].green()},{th['text_primary'].blue()});")
        self.log_widget.update_theme()


class ScanPage(ScrollPage):
    scanRequested = pyqtSignal(str)
    stopRequested = pyqtSignal()
    customScanRequested = pyqtSignal()

    def __init__(self, parent=None):
        super().__init__(parent)
        th = get_theme()
        scan_card = CardWidget()
        sl = QVBoxLayout(scan_card)
        sl.setContentsMargins(24, 18, 24, 18)
        sl.setSpacing(14)
        scan_title = QLabel("扫描引擎")
        scan_title.setFont(QFont("Microsoft YaHei", 9, QFont.Weight.Medium))
        scan_title.setStyleSheet(f"background: transparent; color: rgb({th['text_secondary'].red()},{th['text_secondary'].green()},{th['text_secondary'].blue()});")
        sl.addWidget(scan_title)
        btn_row = QHBoxLayout()
        btn_row.setSpacing(10)
        self.btn_quick = self._make_btn("play", "快速扫描", th)
        self.btn_quick.clicked.connect(lambda: self.scanRequested.emit("quick"))
        btn_row.addWidget(self.btn_quick)
        self.btn_full = self._make_btn("scan", "全盘扫描", th)
        self.btn_full.clicked.connect(lambda: self.scanRequested.emit("full"))
        btn_row.addWidget(self.btn_full)
        self.btn_custom = self._make_btn("folder", "自定义扫描", th)
        self.btn_custom.clicked.connect(self.customScanRequested)
        btn_row.addWidget(self.btn_custom)
        self.btn_stop = self._make_btn("stop", "停止", th, danger=True)
        self.btn_stop.clicked.connect(self.stopRequested.emit)
        self.btn_stop.setVisible(False)
        btn_row.addWidget(self.btn_stop)
        btn_row.addStretch()
        sl.addLayout(btn_row)
        self.addWidget(scan_card)
        progress_card = CardWidget()
        pl = QVBoxLayout(progress_card)
        pl.setContentsMargins(24, 20, 24, 20)
        pl.setSpacing(10)
        prog_title = QLabel("扫描进度")
        prog_title.setFont(QFont("Microsoft YaHei", 9, QFont.Weight.Medium))
        prog_title.setStyleSheet(f"background: transparent; color: rgb({th['text_secondary'].red()},{th['text_secondary'].green()},{th['text_secondary'].blue()});")
        pl.addWidget(prog_title)
        timer_row = QHBoxLayout()
        timer_row.setSpacing(20)
        self.timer_label = QLabel("00:00")
        self.timer_label.setFont(QFont("Microsoft YaHei", 22, QFont.Weight.Bold))
        self.timer_label.setStyleSheet(f"background: transparent; color: rgb({th['accent'].red()},{th['accent'].green()},{th['accent'].blue()});")
        self.timer_label.setFixedWidth(100)
        self.timer_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        timer_row.addWidget(self.timer_label)
        prog_col = QVBoxLayout()
        prog_col.setSpacing(6)
        self.progress_bar = ScanProgressBar()
        prog_col.addWidget(self.progress_bar)
        self.progress_label = QLabel("就绪")
        self.progress_label.setFont(QFont("Microsoft YaHei", 9))
        self.progress_label.setStyleSheet(f"background: transparent; color: rgb({th['text_secondary'].red()},{th['text_secondary'].green()},{th['text_secondary'].blue()});")
        prog_col.addWidget(self.progress_label)
        self.current_file_label = QLabel("")
        self.current_file_label.setFont(QFont("Microsoft YaHei", 8))
        self.current_file_label.setStyleSheet(f"background: transparent; color: rgb({th['text_secondary'].red()},{th['text_secondary'].green()},{th['text_secondary'].blue()});")
        self.current_file_label.setWordWrap(False)
        prog_col.addWidget(self.current_file_label)
        self.stat_label = QLabel("已扫描: 0  |  威胁: 0")
        self.stat_label.setFont(QFont("Microsoft YaHei", 9, QFont.Weight.Medium))
        self.stat_label.setStyleSheet(f"background: transparent; color: rgb({th['text_primary'].red()},{th['text_primary'].green()},{th['text_primary'].blue()});")
        prog_col.addWidget(self.stat_label)
        timer_row.addLayout(prog_col, 1)
        pl.addLayout(timer_row)
        self.addWidget(progress_card)
        result_card = CardWidget()
        rl = QVBoxLayout(result_card)
        rl.setContentsMargins(24, 20, 24, 20)
        rl.setSpacing(10)
        result_header = QHBoxLayout()
        result_title = QLabel("扫描结果")
        result_title.setFont(QFont("Microsoft YaHei", 9, QFont.Weight.Medium))
        result_title.setStyleSheet(f"background: transparent; color: rgb({th['text_secondary'].red()},{th['text_secondary'].green()},{th['text_secondary'].blue()});")
        result_header.addWidget(result_title)
        result_header.addStretch()
        self.select_all_chk = QCheckBox("全选")
        self.select_all_chk.setFont(QFont("Microsoft YaHei", 9))
        self.select_all_chk.setStyleSheet("background: transparent;")
        self.select_all_chk.toggled.connect(self._on_select_all)
        result_header.addWidget(self.select_all_chk)
        self.batch_quarantine_btn = QPushButton("批量隔离")
        self.batch_quarantine_btn.setFixedSize(80, 28)
        self.batch_quarantine_btn.setFont(QFont("Microsoft YaHei", 8))
        self.batch_quarantine_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.batch_quarantine_btn.setVisible(False)
        result_header.addWidget(self.batch_quarantine_btn)
        self.batch_delete_btn = QPushButton("批量删除")
        self.batch_delete_btn.setFixedSize(80, 28)
        self.batch_delete_btn.setFont(QFont("Microsoft YaHei", 8))
        self.batch_delete_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.batch_delete_btn.setVisible(False)
        result_header.addWidget(self.batch_delete_btn)
        self.batch_ignore_btn = QPushButton("批量忽略")
        self.batch_ignore_btn.setFixedSize(80, 28)
        self.batch_ignore_btn.setFont(QFont("Microsoft YaHei", 8))
        self.batch_ignore_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.batch_ignore_btn.setVisible(False)
        result_header.addWidget(self.batch_ignore_btn)
        self.view_result_btn = QPushButton("查看报告")
        self.view_result_btn.setFixedSize(90, 30)
        self.view_result_btn.setFont(QFont("Microsoft YaHei", 9))
        self.view_result_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        result_header.addWidget(self.view_result_btn)
        rl.addLayout(result_header)
        self.virus_list_widget = QWidget()
        self.virus_list_layout = QVBoxLayout(self.virus_list_widget)
        self.virus_list_layout.setContentsMargins(0, 0, 0, 0)
        self.virus_list_layout.setSpacing(4)
        self._placeholder = QLabel("选择扫描模式后开始扫描")
        self._placeholder.setFont(QFont("Microsoft YaHei", 9))
        self._placeholder.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._placeholder.setStyleSheet(f"background: transparent; color: rgb({th['text_secondary'].red()},{th['text_secondary'].green()},{th['text_secondary'].blue()});")
        self.virus_list_layout.addWidget(self._placeholder)
        rl.addWidget(self.virus_list_widget)
        self.addWidget(result_card)
        self.addStretch()
        self._scanning = False
        self._stop_requested = False
        self._scanned_count = 0
        self._threat_count = 0
        self._threat_list = []
        self._scan_start_time = 0
        self._scan_elapsed = 0
        self._timer_id = None

    def _on_select_all(self, checked):
        for i in range(self.virus_list_layout.count()):
            w = self.virus_list_layout.itemAt(i).widget()
            if w and hasattr(w, '_checkbox') and w._checkbox:
                w._checkbox.blockSignals(True)
                w._checkbox.setChecked(checked)
                w._checkbox.blockSignals(False)
                w._selected = checked
        self._update_batch_buttons()

    def _update_batch_buttons(self):
        has_selected = False
        for i in range(self.virus_list_layout.count()):
            w = self.virus_list_layout.itemAt(i).widget()
            if w and hasattr(w, '_selected') and w._selected:
                has_selected = True
                break
        self.batch_quarantine_btn.setVisible(has_selected)
        self.batch_delete_btn.setVisible(has_selected)
        self.batch_ignore_btn.setVisible(has_selected)

    def _make_btn(self, icon_key, text, th, danger=False):
        btn = QPushButton()
        btn.setFixedSize(110, 36)
        btn.setCursor(Qt.CursorShape.PointingHandCursor)
        btn_layout = QHBoxLayout(btn)
        btn_layout.setContentsMargins(12, 0, 12, 0)
        btn_layout.setSpacing(8)
        lbl_icon = QLabel()
        c = th["danger"] if danger else th["accent"]
        lbl_icon.setPixmap(render_svg(icon_key, c, 16))
        lbl_icon.setFixedSize(18, 18)
        lbl_icon.setAlignment(Qt.AlignmentFlag.AlignCenter)
        btn_layout.addWidget(lbl_icon)
        lbl_text = QLabel(text)
        lbl_text.setFont(QFont("Microsoft YaHei", 9))
        lbl_text.setStyleSheet(f"background: transparent; color: rgb({c.red()},{c.green()},{c.blue()});")
        btn_layout.addWidget(lbl_text)
        btn_layout.addStretch()
        return btn

    def start_timer(self):
        self._scan_elapsed = 0
        if self._timer_id is None:
            self._timer_id = self.startTimer(1000)
        self._update_timer_display()

    def stop_timer(self):
        if self._timer_id is not None:
            self.killTimer(self._timer_id)
            self._timer_id = None

    def timerEvent(self, event):
        if self._scanning:
            self._scan_elapsed = int(time.time() - self._scan_start_time)
            self._update_timer_display()

    def _update_timer_display(self):
        elapsed = self._scan_elapsed if self._scanning else 0
        mm = elapsed // 60
        ss = elapsed % 60
        self.timer_label.setText(f"{mm:02d}:{ss:02d}")

    def _set_scanning_done(self, threat_count):
        self._scanning = False
        self.stop_timer()
        self.btn_stop.setVisible(False)
        self.progress_bar.setValue(100)
        self.progress_label.setText(f"扫描完成，发现 {threat_count} 个威胁")
        self.current_file_label.setText("")

    def update_theme(self):
        super().update_theme()
        th = get_theme()
        self.progress_bar.update()


class SettingsPage(ScrollPage):
    def __init__(self, parent=None):
        super().__init__(parent)
        th = get_theme()
        settings_list = [
            ("DefenseMode", "DefenseMode", "开启后不进行进程扫描与进程拦截（放行所有进程），保留主动防御与文件防护：进程落盘文件、注册表等操作照常拦截，隔离功能不变", "shield"),
            ("high_sensitivity", "高灵敏模式", "降低检测阈值，提高检出率", "scan"),
            ("auto_handle", "自动处理", "自动隔离检测到的威胁", "shield"),
            ("enhanced_mode", "增强防护", "启用更多检测引擎", "cpu"),
            ("realtime_protect", "实时防护", "实时监控文件系统（强制开启）", "lock"),
            ("process_protect", "进程防护", "监控并拦截恶意程序启动", "cpu"),
            ("file_protect", "文件防护", "监控文件创建、删除、重命名操作", "folder"),
            ("file_modify_monitor", "修改监控", "监控文件修改操作（关闭可减少误报）", "folder"),
            ("cloud_scan", "云端扫描", "启用云端哈希查询与AI推理检测", "server"),
            ("menu_scan", "右键菜单扫描", "在文件右键菜单中加入扫描选项", "list"),
            ("etw_telemetry", "遥测拦截（端点规则）", "轻量行为遥测按Rules端点规则拦截（进程走快速通道+轮询兜底，网络/注册表轮询，无ETW会话近零CPU）", "network"),
            ("privacy_enabled", "隐私保护", "不上报任何文件信息", "shield_check"),
            ("policy_autorepair", "策略自动修复", "解除 CMD/任务管理器/注册表工具禁用并修复安全选项注册表键（初次使用自动备份+MD5 校验）", "shield"),
        ]
        self._toggle_widgets = {}
        for key, title, desc, icon in settings_list:
            _init_on = key in ("realtime_protect", "process_protect", "cloud_scan", "file_protect", "file_modify_monitor")
            if key == "etw_telemetry":
                _init_on = bool(g_settings.get("etw_telemetry", False))
            if key == "policy_autorepair":
                _init_on = bool(g_settings.get("policy_autorepair", True))
            item = ListWidgetItem(title, desc, show_toggle=True, toggle_checked=_init_on, icon_key=icon)
            item.toggle.toggled.connect(lambda c, k=key: self._on_toggle(k, c))
            self._toggle_widgets[key] = item
            self.addWidget(item)
        engine_card = CardWidget()
        el = QVBoxLayout(engine_card)
        el.setContentsMargins(24, 18, 24, 18)
        el.setSpacing(10)
        eg_header = QHBoxLayout()
        eg_header.setSpacing(8)
        eg_icon = QLabel()
        eg_icon.setPixmap(render_svg("cpu", th["accent"], 18))
        eg_icon.setFixedSize(20, 20)
        eg_icon.setAlignment(Qt.AlignmentFlag.AlignCenter)
        eg_header.addWidget(eg_icon)
        eg_title = QLabel("引擎调用方式")
        eg_title.setFont(QFont("Microsoft YaHei", 9, QFont.Weight.Medium))
        eg_title.setStyleSheet(f"background: transparent; color: rgb({th['text_secondary'].red()},{th['text_secondary'].green()},{th['text_secondary'].blue()});")
        eg_header.addWidget(eg_title)
        eg_header.addStretch()
        el.addLayout(eg_header)
        eg_desc = QLabel("代码模式调用 SevenEngine.py（依赖本机 Python 环境）；exe 模式调用打包好的 SevenEngine.exe（无需 Python）")
        eg_desc.setFont(QFont("Microsoft YaHei", 8))
        eg_desc.setStyleSheet(f"background: transparent; color: rgb({th['text_secondary'].red()},{th['text_secondary'].green()},{th['text_secondary'].blue()});")
        el.addWidget(eg_desc)
        self._engine_combo = QComboBox()
        self._engine_combo.setFont(QFont("Microsoft YaHei", 9))
        self._engine_combo.setFixedHeight(36)
        self._engine_combo.addItem("调用引擎代码 (SevenEngine.py)")
        self._engine_combo.addItem("调用打包引擎 (SevenEngine.exe)")
        self._engine_combo.setCurrentIndex(1 if g_settings.get("engine_mode", "exe") == "exe" else 0)
        self._engine_combo.setStyleSheet(f"""
            QComboBox {{
                background: rgb({th['bg_panel'].red()},{th['bg_panel'].green()},{th['bg_panel'].blue()});
                color: rgb({th['text_primary'].red()},{th['text_primary'].green()},{th['text_primary'].blue()});
                border: 1px solid rgb({th['border'].red()},{th['border'].green()},{th['border'].blue()});
                border-radius: 8px;
                padding: 0 36px 0 14px;
                font-family: "Microsoft YaHei";
            }}
            QComboBox:hover, QComboBox:on {{
                border: 2px solid rgb({th['accent'].red()},{th['accent'].green()},{th['accent'].blue()});
            }}
            QComboBox::drop-down {{
                subcontrol-origin: padding;
                subcontrol-position: center right;
                width: 32px;
                border: none;
                background: transparent;
            }}
            QComboBox::down-arrow {{
                width: 0px;
                height: 0px;
                border-left: 5px solid transparent;
                border-right: 5px solid transparent;
                border-top: 7px solid rgb({th['text_secondary'].red()},{th['text_secondary'].green()},{th['text_secondary'].blue()});
            }}
            QComboBox::down-arrow:on {{
                border-top: 0px solid transparent;
                border-bottom: 7px solid rgb({th['accent'].red()},{th['accent'].green()},{th['accent'].blue()});
            }}
            QComboBox QAbstractItemView {{
                background: rgb({th['bg_panel'].red()},{th['bg_panel'].green()},{th['bg_panel'].blue()});
                color: rgb({th['text_primary'].red()},{th['text_primary'].green()},{th['text_primary'].blue()});
                border: 1px solid rgb({th['border'].red()},{th['border'].green()},{th['border'].blue()});
                border-radius: 8px;
                selection-background-color: rgb({th['accent'].red()},{th['accent'].green()},{th['accent'].blue()});
                selection-color: #ffffff;
                outline: 0;
                padding: 4px;
            }}
            QComboBox QAbstractItemView::item {{
                min-height: 34px;
                border-radius: 6px;
                padding: 0 10px;
            }}
        """)
        self._engine_combo.currentIndexChanged.connect(self._on_engine_mode)
        el.addWidget(self._engine_combo)
        self.addWidget(engine_card)
        api_card = CardWidget()
        al = QVBoxLayout(api_card)
        al.setContentsMargins(24, 18, 24, 18)
        al.setSpacing(10)
        api_header = QHBoxLayout()
        api_header.setSpacing(8)
        api_icon = QLabel()
        api_icon.setPixmap(render_svg("server", th["accent"], 18))
        api_icon.setFixedSize(20, 20)
        api_icon.setAlignment(Qt.AlignmentFlag.AlignCenter)
        api_header.addWidget(api_icon)
        api_title = QLabel("云端 API Key")
        api_title.setFont(QFont("Microsoft YaHei", 9, QFont.Weight.Medium))
        api_title.setStyleSheet(f"background: transparent; color: rgb({th['text_secondary'].red()},{th['text_secondary'].green()},{th['text_secondary'].blue()});")
        api_header.addWidget(api_title)
        api_header.addStretch()
        al.addLayout(api_header)
        api_row = QHBoxLayout()
        api_row.setSpacing(8)
        self.api_key_input = QLineEdit()
        self.api_key_input.setFixedHeight(34)
        self.api_key_input.setFont(QFont("Microsoft YaHei", 9))
        self.api_key_input.setPlaceholderText("输入云端 API Key (scan_xxxxx)")
        self.api_key_input.setText(CONFIG.get("cloud_api_key", ""))
        self.api_key_input.setEchoMode(QLineEdit.EchoMode.Password)
        api_row.addWidget(self.api_key_input, 1)
        save_btn = QPushButton("保存")
        save_btn.setFixedSize(64, 34)
        save_btn.setFont(QFont("Microsoft YaHei", 9))
        save_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        save_btn.clicked.connect(self._save_api_key)
        api_row.addWidget(save_btn)
        al.addLayout(api_row)
        self.addWidget(api_card)
        self.addStretch()

    def _save_api_key(self):
        key = self.api_key_input.text().strip()
        old_key = g_settings.get('cloud_api_key', CONFIG.get('cloud_api_key', ''))
        g_settings['cloud_api_key'] = key
        try:
            _save_settings_json()
        except Exception as e:
            g_settings['cloud_api_key'] = old_key
            QMessageBox.critical(self, "保存失败", "API Key 持久化失败，运行配置未更改：\n{}".format(e))
            return
        CONFIG["cloud_api_key"] = key
        if g_scanner and hasattr(g_scanner, 'cloud'):
            g_scanner.cloud.api_key = key
        _log("[设置] 云API Key已更新并持久化")
        QMessageBox.information(self, "已保存", "API Key 已保存")

    def _on_engine_mode(self, idx):
        mode = "exe" if idx == 1 else "code"
        old_mode = g_settings.get("engine_mode", "exe")
        g_settings["engine_mode"] = mode
        try:
            _save_settings_json()
        except Exception as e:
            g_settings["engine_mode"] = old_mode
            self._engine_combo.blockSignals(True)
            self._engine_combo.setCurrentIndex(1 if old_mode == "exe" else 0)
            self._engine_combo.blockSignals(False)
            QMessageBox.critical(self, "保存失败", "引擎调用方式持久化失败，已恢复原设置：\n{}".format(e))
            return
        _log("[设置] 引擎调用方式: {} (下次扫描由Worker facade受控切换)".format("打包引擎 SevenEngine.exe" if mode == "exe" else "引擎代码 SevenEngine.py"))

    def _on_toggle(self, key, checked):
        global g_settings
        if key == "realtime_protect" and not checked:
            sw = self._toggle_widgets.get(key)
            if sw and sw.toggle:
                sw.toggle.blockSignals(True)
                sw.toggle.setChecked(True)
                sw.toggle.blockSignals(False)
            return
        old_value = g_settings.get(key, False)
        g_settings[key] = checked
        try:
            _save_settings_json()
        except Exception as e:
            g_settings[key] = old_value
            sw = self._toggle_widgets.get(key)
            if sw and sw.toggle:
                sw.toggle.blockSignals(True)
                sw.toggle.setChecked(bool(old_value))
                sw.toggle.blockSignals(False)
            QMessageBox.critical(self, "保存失败", "设置持久化失败，已恢复原值：\n{}".format(e))
            return
        _log(f"[设置] {key}: {'开启' if checked else '关闭'}")
        if key == 'autostart_enabled':
            _apply_autostart(checked)
        if key in ("file_protect", "file_modify_monitor"):
            fm = getattr(self, '_file_monitor', None) or getattr(self.window(), '_file_monitor', None)
            if fm:
                fm._send_command({"cmd": "set_config", "key": key, "value": checked})
        if key == "cloud_scan":
            CONFIG["cloud_scan_enabled"] = checked
            if g_scanner and hasattr(g_scanner, 'cloud'):
                pass
            if checked and not CONFIG.get("cloud_api_key", ""):
                QMessageBox.warning(self, "需要API Key", "请在下方输入云端 API Key 并保存")
        if key == "menu_scan":
            if checked:
                ok = install_context_menu()
                if not ok:
                    g_settings[key] = False
                    try:
                        _save_settings_json()
                    except Exception as e:
                        g_settings[key] = old_value
                        sw = self._toggle_widgets.get(key)
                        if sw and sw.toggle:
                            sw.toggle.blockSignals(True)
                            sw.toggle.setChecked(bool(old_value))
                            sw.toggle.blockSignals(False)
                        QMessageBox.critical(self, "保存失败", "右键菜单注册失败，且状态回滚无法持久化：\n{}".format(e))
                        return
                    sw = self._toggle_widgets.get(key)
                    if sw and sw.toggle:
                        sw.toggle.blockSignals(True)
                        sw.toggle.setChecked(False)
                        sw.toggle.blockSignals(False)
                    QMessageBox.warning(self, "注册失败", "无法注册右键菜单，请检查权限")
                    return
            else:
                remove_context_menu()
        if key == "etw_telemetry":
            win = self.window()
            if checked:
                # 默认启动, 无需测试版确认弹窗
                try:
                    if getattr(win, '_etw_monitor', None) is None:
                        win._etw_monitor = LightTelemetryMonitor(win)
                    win._etw_monitor.start()
                except Exception as e:
                    _log(f"[遥测拦截] 启动失败: {e}")
            else:
                try:
                    m = getattr(win, '_etw_monitor', None)
                    if m:
                        m.stop()
                        _log("[遥测拦截] 已关闭,Worker已停止")
                except Exception:
                    pass
        if key == "wsc_takeover":
            _wsc_takeover(checked)
        try:
            def _do():
                ApiClient.update_config(key, checked)
            threading.Thread(target=_do, daemon=True).start()
        except:
            pass

    def reload_settings(self):
        global g_settings
        for key, item in self._toggle_widgets.items():
            val = CONFIG.get(key, g_settings.get(key, False))
            if key == "realtime_protect":
                val = True
            if key == "cloud_scan":
                val = CONFIG.get("cloud_scan_enabled", True)
            g_settings[key] = val
            if item.toggle:
                item.toggle.setChecked(bool(val))

    def update_theme(self):
        super().update_theme()
        for item in self._toggle_widgets.values():
            item.update_theme()


class _ManageDialog(QDialog):
    def __init__(self, title, parent=None):
        super().__init__(parent)
        self.setWindowTitle(title)
        self.setModal(True)
        self.resize(620, 460)
        th = get_theme()
        self._th = th
        self.setStyleSheet(f"QDialog {{ background: rgb({th['bg_panel'].red()},{th['bg_panel'].green()},{th['bg_panel'].blue()}); border-radius: 8px; }}")
        self._main_layout = QVBoxLayout(self)
        self._main_layout.setContentsMargins(0, 0, 0, 0)
        self._main_layout.setSpacing(0)
        header = QFrame()
        header.setFixedHeight(52)
        header.setStyleSheet(f"QFrame {{ background: rgb({th['bg_panel'].red()},{th['bg_panel'].green()},{th['bg_panel'].blue()}); border-bottom: 1px solid rgb({th['border'].red()},{th['border'].green()},{th['border'].blue()}); }}")
        hl = QHBoxLayout(header)
        hl.setContentsMargins(20, 0, 20, 0)
        title_label = QLabel(title)
        title_label.setFont(QFont("Microsoft YaHei", 11, QFont.Weight.Medium))
        title_label.setStyleSheet(f"background: transparent; color: rgb({th['text_primary'].red()},{th['text_primary'].green()},{th['text_primary'].blue()});")
        hl.addWidget(title_label)
        hl.addStretch()
        close_btn = QPushButton()
        close_btn.setFixedSize(28, 28)
        close_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        close_btn.setStyleSheet("QPushButton { background: transparent; border: none; } QPushButton:hover { background: rgba(232,72,72,30); border-radius: 4px; }")
        close_btn.setIcon(QIcon(render_svg("close", th['text_secondary'], 16)))
        close_btn.clicked.connect(self.reject)
        hl.addWidget(close_btn)
        self._main_layout.addWidget(header)
        self._body = QWidget()
        self._body_layout = QVBoxLayout(self._body)
        self._body_layout.setContentsMargins(20, 16, 20, 16)
        self._body_layout.setSpacing(12)
        self._main_layout.addWidget(self._body, 1)
        self._list_widget = QListWidget()
        self._list_widget.setFont(QFont("Microsoft YaHei", 9))
        self._list_widget.setStyleSheet(f"""
            QListWidget {{
                background: rgb({th['bg_panel'].red()},{th['bg_panel'].green()},{th['bg_panel'].blue()});
                border: 1px solid rgb({th['border'].red()},{th['border'].green()},{th['border'].blue()});
                border-radius: 6px;
                outline: none;
            }}
            QListWidget::item {{
                padding: 8px 12px;
                border-bottom: 1px solid rgb({th['border'].red()},{th['border'].green()},{th['border'].blue()});
                color: rgb({th['text_primary'].red()},{th['text_primary'].green()},{th['text_primary'].blue()});
            }}
            QListWidget::item:selected {{
                background: rgb({th['accent'].red()},{th['accent'].green()},{th['accent'].blue()}, 25);
                color: rgb({th['accent'].red()},{th['accent'].green()},{th['accent'].blue()});
            }}
            QListWidget::item:hover {{
                background: rgb({th['bg_hover'].red()},{th['bg_hover'].green()},{th['bg_hover'].blue()});
            }}
            QScrollBar:vertical {{
                background: transparent;
                width: 8px;
                margin: 4px 2px 4px 0;
            }}
            QScrollBar::handle:vertical {{
                background: rgb({th['border'].red()},{th['border'].green()},{th['border'].blue()});
                border-radius: 4px;
                min-height: 40px;
            }}
            QScrollBar::handle:vertical:hover {{
                background: rgb({th['text_secondary'].red()},{th['text_secondary'].green()},{th['text_secondary'].blue()});
            }}
            QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{
                height: 0;
            }}
            QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical {{
                background: transparent;
            }}
            QScrollBar:horizontal {{
                background: transparent;
                height: 8px;
                margin: 0 2px;
            }}
            QScrollBar::handle:horizontal {{
                background: rgb({th['border'].red()},{th['border'].green()},{th['border'].blue()});
                border-radius: 4px;
                min-width: 40px;
            }}
            QScrollBar::handle:horizontal:hover {{
                background: rgb({th['text_secondary'].red()},{th['text_secondary'].green()},{th['text_secondary'].blue()});
            }}
            QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal {{
                width: 0;
            }}
            QScrollBar::add-page:horizontal, QScrollBar::sub-page:horizontal {{
                background: transparent;
            }}
        """)
        self._body_layout.addWidget(self._list_widget, 1)
        btn_bar = QHBoxLayout()
        btn_bar.setSpacing(8)
        self._btn_bar = btn_bar
        self._body_layout.addLayout(btn_bar)
        self._extra_btns = []

    def _make_btn(self, text, color_key="accent"):
        th = self._th
        c = th[color_key]
        btn = QPushButton(text)
        btn.setFixedHeight(32)
        btn.setFont(QFont("Microsoft YaHei", 9))
        btn.setCursor(Qt.CursorShape.PointingHandCursor)
        btn.setStyleSheet(f"""
            QPushButton {{
                background: rgb({c.red()},{c.green()},{c.blue()});
                color: white;
                border: none;
                border-radius: 6px;
                padding: 0 16px;
            }}
            QPushButton:hover {{
                background: rgb({max(0,c.red()-20)},{max(0,c.green()-20)},{max(0,c.blue()-20)});
            }}
            QPushButton:pressed {{
                background: rgb({max(0,c.red()-40)},{max(0,c.green()-40)},{max(0,c.blue()-40)});
            }}
            QPushButton:disabled {{
                background: rgb({th['border'].red()},{th['border'].green()},{th['border'].blue()});
                color: rgb({th['text_secondary'].red()},{th['text_secondary'].green()},{th['text_secondary'].blue()});
            }}
        """)
        return btn

    def _make_outline_btn(self, text):
        th = self._th
        btn = QPushButton(text)
        btn.setFixedHeight(32)
        btn.setFont(QFont("Microsoft YaHei", 9))
        btn.setCursor(Qt.CursorShape.PointingHandCursor)
        btn.setStyleSheet(f"""
            QPushButton {{
                background: transparent;
                color: rgb({th['text_primary'].red()},{th['text_primary'].green()},{th['text_primary'].blue()});
                border: 1px solid rgb({th['border'].red()},{th['border'].green()},{th['border'].blue()});
                border-radius: 6px;
                padding: 0 16px;
            }}
            QPushButton:hover {{
                border-color: rgb({th['accent'].red()},{th['accent'].green()},{th['accent'].blue()});
                color: rgb({th['accent'].red()},{th['accent'].green()},{th['accent'].blue()});
            }}
        """)
        return btn


class WhitelistDialog(_ManageDialog):
    def __init__(self, scanner, parent=None):
        super().__init__("白名单管理 - 扫描排除列表", parent)
        self._scanner = scanner
        add_file_btn = self._make_outline_btn("添加文件")
        add_file_btn.clicked.connect(self._add_file)
        self._btn_bar.addWidget(add_file_btn)
        add_dir_btn = self._make_outline_btn("添加文件夹")
        add_dir_btn.clicked.connect(self._add_dir)
        self._btn_bar.addWidget(add_dir_btn)
        self._btn_bar.addStretch()
        remove_btn = self._make_btn("移除选中", "danger")
        remove_btn.clicked.connect(self._remove_selected)
        self._btn_bar.addWidget(remove_btn)
        close_btn = self._make_outline_btn("关闭")
        close_btn.clicked.connect(self.accept)
        self._btn_bar.addWidget(close_btn)
        self._load_entries()

    def _load_entries(self):
        self._list_widget.clear()
        if self._scanner and self._scanner.whitelist:
            for p in self._scanner.whitelist.get_paths():
                item_text = p
                if os.path.isdir(p):
                    item_text += "  [文件夹]"
                elif os.path.isfile(p):
                    item_text += "  [文件]"
                else:
                    item_text += "  [不存在]"
                item = QListWidgetItem(item_text)
                item.setData(Qt.ItemDataRole.UserRole, p)
                self._list_widget.addItem(item)
        if self._list_widget.count() == 0:
            item = QListWidgetItem("（白名单为空，添加的文件/文件夹将在扫描时被跳过）")
            item.setFlags(Qt.ItemFlag.NoItemFlags)
            self._list_widget.addItem(item)

    def _add_file(self):
        path, _ = QFileDialog.getOpenFileName(self, "选择文件", "", "所有文件 (*)")
        if path:
            if self._scanner and self._scanner.whitelist:
                self._scanner.whitelist.add_path(path)
                _log(f"[白名单] 添加文件: {path}")
            self._load_entries()

    def _add_dir(self):
        path = QFileDialog.getExistingDirectory(self, "选择文件夹")
        if path:
            if self._scanner and self._scanner.whitelist:
                self._scanner.whitelist.add_path(path)
                _log(f"[白名单] 添加文件夹: {path}")
            self._load_entries()

    def _remove_selected(self):
        item = self._list_widget.currentItem()
        if not item:
            return
        path = item.data(Qt.ItemDataRole.UserRole)
        if not path:
            return
        reply = QMessageBox.question(self, "确认移除", f"确定从白名单中移除？\n\n{path}",
                                      QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No)
        if reply != QMessageBox.StandardButton.Yes:
            return
        if self._scanner and self._scanner.whitelist:
            self._scanner.whitelist.remove_path(path)
            _log(f"[白名单] 移除: {path}")
        self._load_entries()


class QuarantineDialog(_ManageDialog):
    def __init__(self, parent=None):
        super().__init__("Quarantine", parent)
        restore_btn = self._make_btn("Restore Selected", "accent")
        restore_btn.clicked.connect(self._restore_selected)
        self._btn_bar.addWidget(restore_btn)
        delete_btn = self._make_btn("Delete Permanently", "danger")
        delete_btn.clicked.connect(self._delete_selected)
        self._btn_bar.addWidget(delete_btn)
        self._btn_bar.addStretch()
        close_btn = self._make_outline_btn("Close")
        close_btn.clicked.connect(self.accept)
        self._btn_bar.addWidget(close_btn)
        self._load_entries()

    def _load_entries(self):
        self._list_widget.clear()
        if not os.path.exists(QUARANTINE_DIR):
            item = QListWidgetItem("(Quarantine directory not found)")
            item.setFlags(Qt.ItemFlag.NoItemFlags)
            self._list_widget.addItem(item)
            return
        items = []
        for qp, meta in _quar_entries():
            try:
                size = os.path.getsize(qp)
                mtime = os.path.getmtime(qp)
            except Exception:
                continue
            import time as _t
            date_str = _t.strftime("%Y-%m-%d %H:%M", _t.localtime(mtime))
            if size < 1024:
                size_str = f"{size} B"
            elif size < 1024 * 1024:
                size_str = f"{size/1024:.1f} KB"
            else:
                size_str = f"{size/1024/1024:.1f} MB"
            orig_name = os.path.basename(qp)
            if orig_name.endswith(".quarantine"):
                orig_name = orig_name[:-len(".quarantine")]
            threat = (meta or {}).get('threat', '')
            display = f"{orig_name}    {size_str}    {date_str}    {threat}"
            items.append((display, qp, meta))
        if not items:
            item = QListWidgetItem("(Quarantine is empty)")
            item.setFlags(Qt.ItemFlag.NoItemFlags)
            self._list_widget.addItem(item)
            return
        for display, fpath, meta in items:
            item = QListWidgetItem(display)
            item.setData(Qt.ItemDataRole.UserRole, fpath)
            item.setData(Qt.ItemDataRole.UserRole + 1, meta or {})
            self._list_widget.addItem(item)

    def _meta_path(self, fpath):
        return fpath + ".meta.json"

    def _restore_selected(self):
        item = self._list_widget.currentItem()
        if not item:
            return
        fpath = item.data(Qt.ItemDataRole.UserRole)
        meta = item.data(Qt.ItemDataRole.UserRole + 1) or {}
        if not fpath or not os.path.exists(fpath):
            return
        orig_name = os.path.basename(fpath)
        if orig_name.endswith(".quarantine"):
            orig_name = orig_name[:-len(".quarantine")]
        meta_orig = (meta or {}).get('orig') or ''
        if meta_orig and os.path.isdir(os.path.dirname(meta_orig)):
            dest = meta_orig
            if os.path.exists(dest):
                reply = QMessageBox.question(self, "File Exists",
                                             "A file already exists at the original location. Overwrite?\n" + dest,
                                             QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No)
                if reply != QMessageBox.StandardButton.Yes:
                    return
                try:
                    os.remove(dest)
                except:
                    pass
        else:
            dest_dir = QFileDialog.getExistingDirectory(self, "Select Restore Directory")
            if not dest_dir:
                return
            dest = os.path.join(dest_dir, orig_name)
            if os.path.exists(dest):
                reply = QMessageBox.question(self, "File Exists", "Target file already exists. Overwrite?",
                                              QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No)
                if reply != QMessageBox.StandardButton.Yes:
                    return
                try:
                    os.remove(dest)
                except:
                    pass
        try:
            shutil.move(fpath, dest)
            try:
                if os.path.exists(self._meta_path(fpath)):
                    os.remove(self._meta_path(fpath))
            except Exception:
                pass
            _log(f"[隔离区] 恢复: {fpath} -> {dest}")
            _scan_log(f"[已恢复] {orig_name}")
            self._load_entries()
        except Exception as e:
            QMessageBox.warning(self, "Restore Failed", str(e))

    def _delete_selected(self):
        item = self._list_widget.currentItem()
        if not item:
            return
        fpath = item.data(Qt.ItemDataRole.UserRole)
        if not fpath or not os.path.exists(fpath):
            return
        reply = QMessageBox.question(self, "Delete Permanently",
                                      "Permanently delete this file? This cannot be undone!",
                                      QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No)
        if reply != QMessageBox.StandardButton.Yes:
            return
        try:
            os.remove(fpath)
            try:
                if os.path.exists(self._meta_path(fpath)):
                    os.remove(self._meta_path(fpath))
            except Exception:
                pass
            _log(f"[隔离区] 永久删除: {fpath}")
            self._load_entries()
        except Exception as e:
            QMessageBox.warning(self, "Delete Failed", str(e))


class StartupDialog(_ManageDialog):
    def __init__(self, parent=None):
        super().__init__("启动项管理", parent)
        delete_btn = self._make_btn("删除选中", "danger")
        delete_btn.clicked.connect(self._delete_selected)
        self._btn_bar.addWidget(delete_btn)
        refresh_btn = self._make_outline_btn("刷新")
        refresh_btn.clicked.connect(self._load_entries)
        self._btn_bar.addWidget(refresh_btn)
        self._btn_bar.addStretch()
        close_btn = self._make_outline_btn("关闭")
        close_btn.clicked.connect(self.accept)
        self._btn_bar.addWidget(close_btn)
        self._load_entries()

    def _load_entries(self):
        self._list_widget.clear()
        self._items_data = []
        import winreg
        reg_paths = [
            (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKCU\\Run"),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKLM\\Run"),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", "HKLM\\WOW6432Node\\Run"),
        ]
        for hive, path, source in reg_paths:
            try:
                key = winreg.OpenKey(hive, path, 0, winreg.KEY_READ)
                idx = 0
                while True:
                    try:
                        name, val, _ = winreg.EnumValue(key, idx)
                        display = f"{name}\n    命令: {val[:80]}\n    来源: {source}"
                        item = QListWidgetItem(display)
                        item.setData(Qt.ItemDataRole.UserRole, len(self._items_data))
                        self._list_widget.addItem(item)
                        self._items_data.append({
                            "type": "registry",
                            "hive": hive,
                            "path": path,
                            "name": name,
                            "value": val,
                            "source": source,
                        })
                        idx += 1
                    except OSError:
                        break
                winreg.CloseKey(key)
            except:
                pass
        startup_dirs = [
            (os.path.join(os.environ.get('APPDATA', ''), r'Microsoft\Windows\Start Menu\Programs\Startup'), "用户启动文件夹"),
            (os.path.join(os.environ.get('PROGRAMDATA', r'C:\ProgramData'), r'Microsoft\Windows\Start Menu\Programs\Startup'), "所有用户启动文件夹"),
        ]
        for dir_path, source in startup_dirs:
            if not os.path.exists(dir_path):
                continue
            for f in os.listdir(dir_path):
                fpath = os.path.join(dir_path, f)
                if os.path.isfile(fpath):
                    display = f"{f}\n    路径: {fpath}\n    来源: {source}"
                    item = QListWidgetItem(display)
                    item.setData(Qt.ItemDataRole.UserRole, len(self._items_data))
                    self._list_widget.addItem(item)
                    self._items_data.append({
                        "type": "folder",
                        "path": fpath,
                        "name": f,
                        "source": source,
                    })
        if self._list_widget.count() == 0:
            item = QListWidgetItem("（未找到启动项）")
            item.setFlags(Qt.ItemFlag.NoItemFlags)
            self._list_widget.addItem(item)

    def _delete_selected(self):
        item = self._list_widget.currentItem()
        if not item:
            return
        idx = item.data(Qt.ItemDataRole.UserRole)
        if idx is None or not isinstance(idx, int) or idx >= len(self._items_data):
            return
        data = self._items_data[idx]
        name = data.get("name", "")
        reply = QMessageBox.question(self, "确认删除", f"确定删除启动项？\n\n{name}\n\n此操作不可撤销！",
                                      QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No)
        if reply != QMessageBox.StandardButton.Yes:
            return
        try:
            if data["type"] == "registry":
                import winreg
                hive = data["hive"]
                path = data["path"]
                key = winreg.OpenKey(hive, path, 0, winreg.KEY_SET_VALUE)
                try:
                    winreg.DeleteValue(key, data["name"])
                    winreg.CloseKey(key)
                except Exception as e:
                    winreg.CloseKey(key)
                    raise e
                _log(f"[启动项] 删除注册表项: {data['name']}")
            elif data["type"] == "folder":
                os.remove(data["path"])
                _log(f"[启动项] 删除文件: {data['path']}")
            self._load_entries()
        except PermissionError:
            QMessageBox.warning(self, "权限不足", "需要管理员权限才能删除此启动项。")
        except Exception as e:
            QMessageBox.warning(self, "删除失败", str(e))


class ToolPage(ScrollPage):
    def __init__(self, parent=None):
        super().__init__(parent)
        th = get_theme()
        tools_info = [
            ("白名单管理", "管理扫描排除列表", "list"),
            ("隔离区管理", "查看/恢复/删除隔离文件", "lock"),
            ("服务器状态", "查看后端服务运行状态", "server"),
            ("学习引擎", "查看机器学习记录", "book"),
            ("系统信息", "查看系统安全状态", "cpu"),
            ("启动项管理", "查看开机启动项", "tool"),
        ]
        for title, desc, icon in tools_info:
            item = ListWidgetItem(title, desc, show_chevron=True, icon_key=icon)
            item.clicked.connect(lambda t=title: self._tool_click(t))
            self.addWidget(item)
        cmd_card = CardWidget()
        cl = QVBoxLayout(cmd_card)
        cl.setContentsMargins(24, 18, 24, 18)
        cl.setSpacing(10)
        cmd_header = QHBoxLayout()
        cmd_header.setSpacing(8)
        cmd_icon = QLabel()
        cmd_icon.setPixmap(render_svg("terminal", th["accent"], 18))
        cmd_icon.setFixedSize(20, 20)
        cmd_icon.setAlignment(Qt.AlignmentFlag.AlignCenter)
        cmd_header.addWidget(cmd_icon)
        cmd_title = QLabel("命令控制台")
        cmd_title.setFont(QFont("Microsoft YaHei", 9, QFont.Weight.Medium))
        cmd_title.setStyleSheet(f"background: transparent; color: rgb({th['text_secondary'].red()},{th['text_secondary'].green()},{th['text_secondary'].blue()});")
        cmd_header.addWidget(cmd_title)
        cmd_header.addStretch()
        cl.addLayout(cmd_header)
        cmd_row = QHBoxLayout()
        cmd_row.setSpacing(8)
        self.cmd_input = QLineEdit()
        self.cmd_input.setFixedHeight(34)
        self.cmd_input.setFont(QFont("Microsoft YaHei", 9))
        self.cmd_input.setPlaceholderText("输入命令 (status, help)")
        cmd_row.addWidget(self.cmd_input, 1)
        self.cmd_btn = QPushButton("发送")
        self.cmd_btn.setFixedSize(64, 34)
        self.cmd_btn.setFont(QFont("Microsoft YaHei", 9))
        self.cmd_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.cmd_btn.clicked.connect(self._send_cmd)
        cmd_row.addWidget(self.cmd_btn)
        cl.addLayout(cmd_row)
        self.addWidget(cmd_card)
        self.addStretch()

    def _tool_click(self, name):
        global g_scanner
        try:
            if name == "白名单管理":
                dlg = WhitelistDialog(g_scanner, self)
                dlg.exec()
            elif name == "隔离区管理":
                dlg = QuarantineDialog(self)
                dlg.exec()
            elif name == "启动项管理":
                dlg = StartupDialog(self)
                dlg.exec()
            elif name == "服务器状态":
                log = ""
                try:
                    s = ApiClient.get_status()
                    if s:
                        log = "服务器状态:\n" + "\n".join(f"  {k}: {v}" for k, v in s.items())
                    else:
                        log = "服务器未连接 (pedefenseserver.exe 未运行)"
                except:
                    log = "服务器未连接 (pedefenseserver.exe 未运行)"
                QMessageBox.information(self, name, log)
            elif name == "学习引擎":
                log = ""
                if g_scanner:
                    log = f"学习引擎记录数: {g_scanner.study.get_record_count()}"
                    threats = g_scanner.study.get_known_threats()
                    if threats:
                        log += "\n已知威胁:\n" + "\n".join(f"  {t.get('filepath','?')}" for t in threats[:10])
                else:
                    log = "引擎未就绪"
                QMessageBox.information(self, name, log)
            elif name == "系统信息":
                log = ""
                try:
                    import platform
                    log = f"系统: {platform.system()} {platform.version()}\n"
                    log += f"主机: {platform.node()}\n"
                    log += f"处理器: {platform.processor()}\n"
                    log += f"Python: {platform.python_version()}"
                except:
                    log = "无法获取系统信息"
                QMessageBox.information(self, name, log)
        except Exception as e:
            _log(f"[工具] {name} 异常: {e}")
            try:
                QMessageBox.warning(self, "错误", f"操作失败: {e}")
            except:
                pass

    def _send_cmd(self):
        cmd = self.cmd_input.text().strip()
        if not cmd:
            return
        cl = cmd.lower().strip()
        try:
            if cl == "status":
                msg = "服务器: " + ("已连接" if g_status.get("ok") else "未连接")
                msg += "\n引擎: " + ("就绪" if g_scanner else "未初始化")
                QMessageBox.information(self, "状态", msg)
            elif cl == "help":
                QMessageBox.information(self, "帮助", "可用: status, help")
            else:
                QMessageBox.information(self, "命令", "未知命令: " + cmd)
        except Exception as e:
            _log(f"[命令] 异常: {e}")
        self.cmd_input.setText("")

    def update_theme(self):
        super().update_theme()
        th = get_theme()
        for item in self.findChildren(ListWidgetItem):
            item.update_theme()
        self.cmd_input.setStyleSheet(f"""
            QLineEdit {{
                background-color: rgb({th['bg_panel'].red()},{th['bg_panel'].green()},{th['bg_panel'].blue()});
                color: rgb({th['text_primary'].red()},{th['text_primary'].green()},{th['text_primary'].blue()});
                border: 1px solid rgb({th['border'].red()},{th['border'].green()},{th['border'].blue()});
                border-radius: 8px;
                padding: 0 12px;
                font-family: "Microsoft YaHei";
            }}
            QLineEdit:focus {{
                border: 2px solid rgb({th['accent'].red()},{th['accent'].green()},{th['accent'].blue()});
            }}
        """)
        self.cmd_btn.setStyleSheet(f"""
            QPushButton {{
                background: rgb({th['accent'].red()},{th['accent'].green()},{th['accent'].blue()});
                border: none;
                border-radius: 8px;
                color: white;
                font-family: "Microsoft YaHei";
            }}
            QPushButton:hover {{
                background: rgb({max(0,th['accent'].red()-20)},{max(0,th['accent'].green()-20)},{max(0,th['accent'].blue()-20)});
            }}
        """)


def _guard_alive(g):
    if not g:
        return False
    try:
        st = getattr(g, '_stop', None) or getattr(g, '_stop_flag', None)
        if st is not None and st.is_set():
            return False
        for ta in ('_thread', '_thr'):
            t = getattr(g, ta, None)
            if t is not None:
                return t.is_alive()
        ts = getattr(g, '_threads', None)
        if ts:
            return any(t.is_alive() for t in ts)
        return True
    except Exception:
        return False


class AboutPage(ScrollPage):
    def __init__(self, parent=None):
        super().__init__(parent)
        self._main = None
        th = get_theme()
        header = QWidget()
        hl = QHBoxLayout(header)
        hl.setContentsMargins(28, 18, 28, 18)
        hl.setSpacing(16)
        logo = QSvgWidget()
        logo.setFixedSize(56, 56)
        try:
            _svg_p = os.path.join(BASE_DIR, 'Icon', 'SevenEndpoint.svg')
            if os.path.exists(_svg_p):
                logo.load(_svg_p)
            else:
                logo.load(QByteArray(render_svg("shield", th["accent"], 56).encode('utf-8')))
        except Exception:
            pass
        hl.addWidget(logo)
        head_txt = QVBoxLayout()
        head_txt.setSpacing(2)
        title = QLabel("SevenEndPointSecurity")
        title.setFont(QFont("Microsoft YaHei", 20, QFont.Weight.Bold))
        head_txt.addWidget(title)
        ver = QLabel("SevenEndpointSecurity - EDR/Endpoint - NewEra Studio")
        ver.setFont(QFont("Microsoft YaHei", 10))
        head_txt.addWidget(ver)
        hl.addLayout(head_txt)
        hl.addStretch()
        self.addWidget(header)

        table_card = CardWidget()
        tl = QVBoxLayout(table_card)
        tl.setContentsMargins(24, 18, 24, 18)
        tl.setSpacing(10)
        self._tbl = QTableWidget(0, 2)
        self._tbl.horizontalHeader().setVisible(False)
        self._tbl.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        self._tbl.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        self._tbl.verticalHeader().setVisible(False)
        self._tbl.verticalHeader().setDefaultSectionSize(34)
        self._tbl.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self._tbl.setSelectionMode(QTableWidget.SelectionMode.NoSelection)
        self._tbl.setShowGrid(False)
        self._tbl.setAlternatingRowColors(True)
        self._tbl.setStyleSheet(
            "QTableWidget::item:hover { background: transparent; color: palette(text); }"
            "QTableWidget::item:selected { background: transparent; color: palette(text); }"
            "QTableWidget { selection-background-color: transparent; }")
        tl.addWidget(self._tbl)
        self.addWidget(table_card)
        foot = QLabel("Copyright 2024-2026 NewEra Studio · Powered by Karlmayer")
        foot.setFont(QFont("Microsoft YaHei", 9))
        self.addWidget(foot)
        self.addStretch()
        try:
            self.refresh_status()
        except Exception:
            pass

    def _win(self):
        return self._main or self.window()

    def refresh_status(self):
        try:
            w = self._win()
            rm = getattr(w, '_realtime_monitor', None)
            rt_ok = False
            try:
                rt_ok = bool(rm and rm._threads and any(t.is_alive() for t in rm._threads)
                             and not rm._stop_flag.is_set())
            except Exception:
                rt_ok = False
            em = getattr(w, '_etw_monitor', None)
            tel_ok = False
            try:
                tel_ok = bool(em and em._threads and any(t.is_alive() for t in em._threads)
                              and not em._stop_flag.is_set())
            except Exception:
                tel_ok = False
            eng = g_status.get("ok")
            rows = [("Realtime Protection", "Running" if rt_ok else "Not Running"),
                    ("Behavior EDR", "Running" if _guard_alive(getattr(w, '_edr', None)) else "Disabled"),
                    ("Drop Scan", "Running" if _guard_alive(getattr(w, '_file_monitor', None)) else "Disabled"),
                    ("Telemetry", "Running" if tel_ok else "Disabled"),
                    ("Memory Guard", "Running" if _guard_alive(getattr(w, '_memory_guard', None)) else "Disabled"),
                    ("MBR Guard", "Running" if _guard_alive(getattr(w, '_mbr_guard', None)) else "Disabled"),
                    ("Scan Engine", "Running" if eng else "Not Ready"),
                    ("Scan Model", str(g_settings.get("scan_model", "xdows-flash")).replace("xdows-", "Xdows ").title()),
                    ("Xdows Model", "Xdows Model 调用器 By Shiyi"),
                    ("Tanka2 Model", "Tanka2-Agent v1.1.0 · DEF Project"),
                    ("Security Center", "Registered" if g_settings.get("wsc_takeover", False) else "Default"),
                    ("Quarantined Files", str(len(_quar_entries())))]
            t = self._tbl
            t.setRowCount(len(rows))
            for i, (k, v) in enumerate(rows):
                t.setItem(i, 0, QTableWidgetItem(k))
                vi = QTableWidgetItem(str(v))
                vi.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
                t.setItem(i, 1, vi)
            t.setFixedHeight(34 * len(rows) + 8)
        except Exception:
            pass

    def showEvent(self, event):
        try:
            self.refresh_status()
        except Exception:
            pass
        try:
            super().showEvent(event)
        except Exception:
            pass

    def update_theme(self):
        super().update_theme()
        th = get_theme()
        for label in self.findChildren(QLabel):
            if label.text() == "SevenEndPointSecurity":
                label.setStyleSheet(f"background: transparent; color: rgb({th['accent'].red()},{th['accent'].green()},{th['accent'].blue()});")


class AnimatedStackedWidget(QStackedWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self._anim_duration = 250
        self._old_opacity_eff = None
        self._new_opacity_eff = None
        self._old_anim = None
        self._new_anim = None
        self._pos_anim = None
        self._pending_widget = None
        self._is_animating = False

    def setCurrentWidget(self, widget):
        if self._is_animating:
            self._pending_widget = widget
            return
        if self.currentWidget() is widget:
            return
        if self.currentWidget() is None:
            super().setCurrentWidget(widget)
            return
        self._animate_switch(widget)

    def _animate_switch(self, new_widget):
        self._is_animating = True
        old_widget = self.currentWidget()
        w = self.width()
        h = self.height()
        offset = 24
        old_widget.setGraphicsEffect(None)
        new_widget.setGraphicsEffect(None)
        self._old_opacity_eff = QGraphicsOpacityEffect(old_widget)
        self._old_opacity_eff.setOpacity(1.0)
        old_widget.setGraphicsEffect(self._old_opacity_eff)
        self._new_opacity_eff = QGraphicsOpacityEffect(new_widget)
        self._new_opacity_eff.setOpacity(0.0)
        new_widget.setGraphicsEffect(self._new_opacity_eff)
        new_widget.move(offset, 0)
        super().setCurrentWidget(new_widget)
        self._old_anim = QPropertyAnimation(self._old_opacity_eff, b"opacity")
        self._old_anim.setDuration(self._anim_duration)
        self._old_anim.setStartValue(1.0)
        self._old_anim.setEndValue(0.0)
        self._old_anim.setEasingCurve(QEasingCurve.Type.OutCubic)
        self._new_anim = QPropertyAnimation(self._new_opacity_eff, b"opacity")
        self._new_anim.setDuration(self._anim_duration)
        self._new_anim.setStartValue(0.0)
        self._new_anim.setEndValue(1.0)
        self._new_anim.setEasingCurve(QEasingCurve.Type.OutCubic)
        self._pos_anim = QPropertyAnimation(new_widget, b"pos")
        self._pos_anim.setDuration(self._anim_duration)
        self._pos_anim.setStartValue(QPoint(offset, 0))
        self._pos_anim.setEndValue(QPoint(0, 0))
        self._pos_anim.setEasingCurve(QEasingCurve.Type.OutCubic)
        self._old_anim.start()
        self._new_anim.start()
        self._pos_anim.start()
        self._new_anim.finished.connect(self._on_anim_finished)

    def _on_anim_finished(self):
        old_w = None
        if self._old_opacity_eff:
            old_w = self._old_opacity_eff.parent()
        if old_w:
            old_w.setGraphicsEffect(None)
        if self._new_opacity_eff and self._new_opacity_eff.parent():
            self._new_opacity_eff.parent().setGraphicsEffect(None)
        self._old_opacity_eff = None
        self._new_opacity_eff = None
        self._old_anim = None
        self._new_anim = None
        self._pos_anim = None
        self._is_animating = False
        if self._pending_widget:
            pw = self._pending_widget
            self._pending_widget = None
            self.setCurrentWidget(pw)


class FileMonitor:
    def __init__(self, parent_window):
        self._parent = parent_window
        self._proc = None
        self._proc_lock = threading.Lock()
        self._stop_flag = threading.Event()
        self._reader_thread = None
        self._trusted_dirs = set()
        self._dialog_active = False
        self._rollback_event = threading.Event()
        self._rollback_count = 0

    def start(self):
        if self._proc:
            return
        self._stop_flag.clear()
        _env = dict(os.environ)
        _env['PYTHONIOENCODING'] = 'utf-8'
        _env['SEVEN_MAIN_PID'] = str(os.getpid())
        try:
            self._proc = subprocess.Popen(
                _file_monitor_cmd(), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, bufsize=1, text=True,
                encoding='utf-8', errors='replace', cwd=BASE_DIR, env=_env
            )
        except Exception as exc:
            _log(f"[文件监控] 启动子进程失败: {exc}")
            return
        self._reader_thread = threading.Thread(target=self._read_loop, daemon=True)
        self._reader_thread.start()
        self._stderr_thread = threading.Thread(target=self._read_stderr, daemon=True)
        self._stderr_thread.start()
        self._send_whitelist()
        self._send_config()

    def _send_whitelist(self):
        try:
            wl_paths = []
            if g_scanner is not None and g_scanner.whitelist:
                with g_scanner.whitelist.lock:
                    wl_paths = list(g_scanner.whitelist.paths)[:500]
            cmd = {"cmd": "set_whitelist", "paths": wl_paths}
            self._send_command(cmd)
        except Exception:
            pass

    def _send_config(self):
        try:
            self._send_command({"cmd": "set_config", "key": "file_protect", "value": g_settings.get("file_protect", True)})
            self._send_command({"cmd": "set_config", "key": "file_modify_monitor", "value": g_settings.get("file_modify_monitor", True)})
            # 子进程重启后信任目录状态会丢: 把主进程侧记住的信任目录重新下发
            for _d in list(self._trusted_dirs):
                self._send_command({"cmd": "trust_dir", "dir": _d})
        except Exception:
            pass

    def _read_stderr(self):
        proc = self._proc
        if not proc:
            return
        while not self._stop_flag.is_set():
            try:
                line = proc.stderr.readline()
            except Exception:
                break
            if not line:
                break
            line = line.strip()
            if line:
                _log("[文件监控子进程] {}".format(line))

    def _send_command(self, cmd_dict):
        with self._proc_lock:
            if not self._proc or not self._proc.stdin:
                return
            try:
                self._proc.stdin.write(json.dumps(cmd_dict, ensure_ascii=False) + "\n")
                self._proc.stdin.flush()
            except Exception:
                pass

    def _read_loop(self):
        proc = self._proc
        if not proc:
            return
        while not self._stop_flag.is_set():
            try:
                line = proc.stdout.readline()
            except Exception:
                break
            if not line:
                break
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except Exception:
                continue
            if msg.get("type") == "file_op_alert":
                count = msg.get("count", 0)
                creates = msg.get("creates", 0)
                deletes = msg.get("deletes", 0)
                modifies = msg.get("modifies", 0)
                renames = msg.get("renames", 0)
                files = msg.get("files", [])
                ops = msg.get("ops", [])
                proc_name = msg.get("proc_name", "")
                proc_pid = msg.get("proc_pid", 0)
                proc_path = msg.get("proc_path", "")
                ransomware = msg.get("ransomware", False)
                score_only = msg.get("score_only", False)
                _gui_queue.put(lambda c=count, cr=creates, d=deletes, m=modifies, r=renames, f=list(files),
                               o=list(ops), pn=proc_name, pp=proc_pid, ppath=proc_path,
                               rw=ransomware, so=score_only:
                               self._show_dialog(c, cr, d, m, r, f, o, pn, pp, ppath, rw, so))
            elif msg.get("type") == "drop_attribution":
                # 方案1+2: file-monitor 释放归因(方案1同步归因结果) -> 台账登记 + dropper 计分
                _da_path = msg.get("path") or ''
                _da_pid = int(msg.get("pid") or 0)
                _da_name = msg.get("name") or ''
                _da_ppath = msg.get("ppath") or ''
                if _da_path:
                    _drop_ledger_register(_da_path, _da_pid, _da_name, _da_ppath)
                    if _da_pid and not _is_own_chain_pid(_da_pid) and _da_ppath \
                            and not is_system_path(_da_ppath):
                        _susp = any(d in _da_path.lower() for d in
                                    ('\\appdata\\', '\\temp\\', '\\tmp\\', '\\programdata\\',
                                     '\\users\\public\\', '\\downloads\\', '\\desktop\\',
                                     '\\recycle\\'))
                        _edr_add_event(_da_pid, _da_name or 'Unknown.exe', _da_ppath, 'dropper',
                                       10 if _susp else 5,
                                       'Dropped executable: {}'.format(_da_path))
                        _endpoint_log("DROPPER-SCORE {}({}) -> {} ({}分, 可疑目录={})".format(
                            _da_name or 'Unknown.exe', _da_pid, _da_path,
                            10 if _susp else 5, _susp))
            elif msg.get("type") == "rollback_result":
                self._rollback_count = msg.get("count", 0)
                self._rollback_failed = msg.get("failed", 0)
                self._rollback_failed_files = msg.get("failed_files", [])
                self._rollback_event.set()
            elif msg.get("type") == "drop_scan":
                # 文件监控Worker全盘转交的新落盘可执行/脚本 -> 引擎扫描队列(既有Worker管线)
                _dp = msg.get("path", "")
                if _dp:
                    try:
                        _rm = getattr(self._parent, '_realtime_monitor', None)
                        if _rm is not None and hasattr(_rm, '_drop_scan_queue'):
                            _rm._drop_scan_queue.put(_dp)
                            _log("[落盘扫描] 文件监控转交: {}".format(_dp))
                    except Exception:
                        pass
            elif msg.get("type") == "document_burst":
                monitor = getattr(self._parent, '_realtime_monitor', None)
                if monitor:
                    rule, members = monitor._copy_burst.document_burst(msg.get('directory',''))
                    if rule:
                        threading.Thread(target=monitor._respond_copy_chain,
                                         args=(rule,members,0),daemon=True).start()
            elif msg.get("type") == "dll_drop":
                # 白加黑行为判定(非名单): 落盘DLL与System32/SysWOW64同名系统DLL重复
                # -> 侧载副本, 隔离(可还原)+拦截记录; 普通DLL -> 引擎扫描队列
                _bp = msg.get("path", "")
                if not _bp:
                    pass
                elif _is_system_dll_replica(_bp):
                    try:
                        _bparent = _find_parent_process(_bp)
                        _bpid, _bname, _bpath = (_bparent[0], _bparent[1], _bparent[2]) if _bparent else (0, '', '')
                        _log("[拦截-DLL] 系统DLL侧载副本: {} 宿主:{}({})".format(_bp, _bname or '?', _bpid))
                        _record_interception('敏感操作(系统DLL侧载副本)', os.path.basename(_bp), _bp,
                                             threat_type='System DLL Sideload Replica', confidence=90,
                                             engine='行为判定', action='blocked',
                                             extra='与System32/SysWOW64同名DLL重复; 宿主:{}({})'.format(_bname, _bpid))
                        _edr_add_event(_bpid, _bname or 'Unknown.exe', _bpath or '', 'dll_drop', 15,
                                       'System DLL replica dropped (sideload staging): {}'.format(_bp))
                        _qdest = _quarantine_file(_bp, 'System DLL Sideload Replica')
                        if _qdest:
                            _log(f"[拦截-DLL] 侧载副本已隔离: {_bp}")
                            _notify("Threat Alert", "Threat Alert {}".format(os.path.basename(_bp)),
                                    pid=_bpid, name=_bname or os.path.basename(_bp), path=_bp)
                        else:
                            try:
                                os.remove(_bp)
                            except Exception:
                                pass
                    except Exception:
                        pass
                else:
                    try:
                        _rm = getattr(self._parent, '_realtime_monitor', None)
                        if _rm is not None and hasattr(_rm, '_drop_scan_queue'):
                            _rm._drop_scan_queue.put(_bp)
                    except Exception:
                        pass

    def _show_dialog(self, count, creates, deletes, modifies, renames, files, ops, proc_name, proc_pid, proc_path, ransomware=False, score_only=False):
        """托盘模式: 文件操作达阈值(60) -> 行为规则判定 -> 豁免放行 或 自动回滚+终止整链+Ransom Block(无需确认)。
        豁免不看进程名(名单永远缺一套软件且可被冒名绕过), 只看行为:
          1) 写入者是系统组件位置(is_system_path, 管理员才能写入) -> OS正常行为;
          2) 无用户文档内容删除, 无真实改后缀重命名爆发 -> 正常应用批量写盘。
        拦截信号(任一): 改后缀重命名>=8(排除轮转改名)、有归因进程删除/替换用户文档现有内容。
        操作窗口是全局聚合的(归因尽力而为, 常为空或张冠李戴), 跨多工作树不能作为拦截信号
        (Chrome/Qoder/安装器并存时必然跨树), 只记日志。
        score_only=True: 子进程按行为规则判定的"仅计分"批量操作(未达拦截阈值/未命中勒索突发),
        不挂起不回滚不终止, 仅EDR行为计分(累计达70仍由EDR整链处置)。"""
        try:
            if score_only:
                # 行为规则放行(子进程已判定): 源码/文本/配置类批量改写、纯创建为主等
                # 正常软件批量写盘(TraeCode等IDE/构建/解压/同步) —— 留痕不计分。
                # 自家进程链(主程序/引擎Worker)的自身I/O不告警不留痕, 防日志刷屏。
                if _is_own_chain_pid(proc_pid):
                    return
                _log("[文件防护] 批量文件操作({}次)未命中勒索突发特征, 放行: {} 建{}删{}改{}名{}".format(
                    count, proc_name or '未知', creates, deletes, modifies, renames))
                _record_behavior(proc_pid, proc_name or '未知', proc_path or '', 0, '批量文件操作(放行)',
                                 f'创建:{creates} 删除:{deletes} 修改:{modifies} 重命名:{renames}')
                return
            _pp = (proc_path or '')
            _pp_sys = bool(_pp) and is_system_path(_pp)
            _doc_del = False
            _pure_del = count > 0
            _ext_renames = 0
            _roots = set()
            for _o in ops:
                _act = _o.get("action", "")
                _p = (_o.get("path") or '').lower().replace('/', '\\')
                if not _p:
                    continue
                _roots.add(_op_work_root(os.path.dirname(_p)))
                _pure_del = _pure_del and _act == 'delete'
                if _act == 'rename_new':
                    _old = (_o.get("old_path") or '').lower().replace('/', '\\')
                    _eo = os.path.splitext(_old)[1].lower()
                    _en = os.path.splitext(_p)[1].lower()
                    if _eo and _en and _eo != _en and _en not in _ROTATE_EXTS:
                        _ext_renames += 1
                elif _act in ('delete', 'create_delete', 'unknown'):
                    if any(t in _p for t in _DOC_DIR_TOKENS):
                        _doc_del = True
            if not _pp_sys and _pure_del and not _ext_renames and not proc_pid:
                _log("[文件防护] 未归因纯删除{}次(用户清理行为), 放行".format(count))
                self._send_command({"cmd": "resume"})
                return
            if _pp_sys or not (_ext_renames >= 8 or (proc_pid and _doc_del)):
                _loc = '系统组件' if _pp_sys else '无文档删除/无真实改后缀爆发'
                _log("[文件防护] 行为规则放行({}): {}次操作无勒索内容破坏信号(树数:{} 改后缀x{} 文档删除:{})".format(
                    _loc, count, len(_roots), _ext_renames, _doc_del))
                self._send_command({"cmd": "resume"})
                return
            _log("[拦截-文件] 勒索信号命中(文档删除:{}/真实改后缀x{}), 自动回滚+终止: {}".format(
                _doc_del, _ext_renames, proc_name))
            _record_behavior(proc_pid, proc_name or '未知', proc_path or '', 0, '文件操作', f'创建:{creates} 删除:{deletes} 修改:{modifies} 重命名:{renames}')
            _edr_add_event(proc_pid, proc_name or 'Unknown.exe', proc_path or '', 'ransom_op', 10,
                           'Mass file ops x{}: create={} delete={} modify={} rename={}'.format(count, creates, deletes, modifies, renames))
            _record_interception('文件防护(勒索)', proc_name or 'Unknown.exe', proc_path or '',
                                 threat_type='Ransomware', action='blocked',
                                 extra='PID:{} 操作{}次(创建{} 删除{} 修改{} 重命名{})'.format(proc_pid, count, creates, deletes, modifies, renames))
            _notify("Threat Alert", "Threat Alert {}".format(proc_name or 'Unknown.exe'),
                    pid=proc_pid, name=proc_name or 'Unknown.exe', path=proc_path)
            # 自动回滚全部操作 + 终止整条进程链
            threading.Thread(target=self._do_rollback_and_terminate,
                             args=(ops, files, proc_name, proc_pid, proc_path, True),
                             daemon=True).start()
        except Exception as e:
            _log("[文件监控] 处理异常: {}".format(e))
            self._send_command({"cmd": "resume"})

    def _do_rollback_and_terminate(self, ops, files, proc_name, proc_pid, proc_path, ransomware=False):
        try:
            if proc_pid:
                rm = getattr(self._parent, '_realtime_monitor', None)
                if rm:
                    chain = rm._terminate_chain(proc_pid, proc_name, proc_path, full=True)
                    if chain:
                        _log("[拦截-文件] 回滚并终止进程链: {}({}) {}".format(proc_name, proc_pid, proc_path))
                        _record_behavior(proc_pid, proc_name or '未知', proc_path or '', 0, '文件防护终止', f'回滚并终止 共{len(chain)}个进程')
                        for t_name, t_pid, t_path, t_access in chain:
                            _record_behavior(t_pid, t_name, t_path, proc_pid, '进程终止', f'文件防护 权限:0x{t_access:04x}')
                        # 溯源报告: 勒索行为整链思维导图
                        try:
                            _queue_chain_report(proc_pid, proc_name or 'Unknown.exe', proc_path or '',
                                              [('Ransomware behavior: mass file ops', 10),
                                               ('Chain terminated + files rolled back', 15)],
                                              action='blocked')
                        except Exception:
                            pass
                        if ransomware:
                            _record_interception('文件防护(勒索)', proc_name or '未知', proc_path or '',
                                threat_type='Ransomware', action='terminated',
                                extra=f'PID:{proc_pid} 回滚{len(ops)}个文件 终止{len(chain)}个进程')
                        else:
                            _record_interception('文件防护', proc_name or '未知', proc_path or '',
                                action='terminated',
                                extra=f'PID:{proc_pid} 回滚{len(ops)}个文件 终止{len(chain)}个进程')
            else:
                self._block_suspicious_processes(files)
            self._rollback_event.clear()
            self._rollback_count = 0
            self._rollback_failed = 0
            self._rollback_failed_files = []
            self._send_command({"cmd": "rollback", "ops": ops})
            self._rollback_event.wait(timeout=10)
            _failed = getattr(self, '_rollback_failed', 0)
            _log("[文件防护] 用户选择回滚并终止 {} 个文件操作, 实际回滚 {} 个, 失败 {} 个".format(
                len(ops), self._rollback_count, _failed))
            if _failed > 0:
                _ff = getattr(self, '_rollback_failed_files', [])
                _log("[文件防护] 回滚失败文件(无备份且无VSS): {}".format('; '.join(_ff[:5])))
            self._send_command({"cmd": "resume"})
        except Exception as e:
            _log("[文件防护] 回滚并终止异常: {}".format(e))

    def _do_rollback(self, ops, files, proc_name, proc_pid, proc_path):
        try:
            if proc_pid:
                rm = getattr(self._parent, '_realtime_monitor', None)
                if rm:
                    chain = rm._terminate_chain(proc_pid, proc_name, proc_path, full=True)
                    if chain:
                        _log("[拦截-文件] 回滚前终止进程链: {}({}) {}".format(proc_name, proc_pid, proc_path))
                        _record_behavior(proc_pid, proc_name or '未知', proc_path or '', 0, '文件防护终止', f'仅回滚 终止{len(chain)}个进程')
                        for t_name, t_pid, t_path, t_access in chain:
                            _record_behavior(t_pid, t_name, t_path, proc_pid, '进程终止', f'文件防护 权限:0x{t_access:04x}')
            else:
                self._block_suspicious_processes(files)
            self._rollback_event.clear()
            self._rollback_count = 0
            self._rollback_failed = 0
            self._rollback_failed_files = []
            self._send_command({"cmd": "rollback", "ops": ops})
            self._rollback_event.wait(timeout=10)
            _failed = getattr(self, '_rollback_failed', 0)
            _log("[文件防护] 用户选择回滚 {} 个文件操作, 实际回滚 {} 个, 失败 {} 个".format(
                len(ops), self._rollback_count, _failed))
            if _failed > 0:
                _ff = getattr(self, '_rollback_failed_files', [])
                _log("[文件防护] 回滚失败文件(无备份且无VSS): {}".format('; '.join(_ff[:5])))
            self._send_command({"cmd": "resume"})
        except Exception as e:
            _log("[文件防护] 回滚异常: {}".format(e))

    def _block_suspicious_processes(self, files):
        try:
            rm = getattr(self._parent, '_realtime_monitor', None)
            if not rm:
                return
            procs = rm._enum_processes()
            my_pid = os.getpid()
            parent_pid = 0
            my_info = procs.get(my_pid)
            if my_info:
                parent_pid = my_info[2]
            system_pids = set()
            for pid, info in list(procs.items()):
                p_name, p_path, _ = info
                p_norm = (p_path or '').lower().replace('\\', '/')
                if not p_path or is_system_path(p_path) or '/appdata/local/programs/' in p_norm:
                    # 行为规则(不看进程名): 系统组件位置/已安装软件目录的驻留进程
                    # 不因"恰好位于文件所在目录"被株连终止
                    system_pids.add(pid)
            system_pids.add(my_pid)
            if parent_pid:
                system_pids.add(parent_pid)
            file_dirs = set()
            for fp in files:
                d = os.path.dirname(fp).lower()
                if d:
                    file_dirs.add(d)
            killed = []
            for pid, info in list(procs.items()):
                if pid in system_pids:
                    continue
                p_name, p_path, _ = info
                if not p_path:
                    continue
                p_lower = p_path.lower()
                should_kill = False
                for fd in file_dirs:
                    if fd in p_lower:
                        should_kill = True
                        break
                if should_kill:
                    chain = rm._terminate_chain(pid, p_name, p_path)
                    if chain:
                        killed.append((p_name, pid, p_path))
                        _record_behavior(pid, p_name, p_path, 0, '文件防护终止', f'阻止可疑进程 权限:0x{chain[0][3]:04x}' if chain else '')
                        for t_name, t_pid, t_path, t_access in chain:
                            _record_behavior(t_pid, t_name, t_path, pid, '进程终止', f'文件防护 权限:0x{t_access:04x}')
            if killed:
                for name, pid, path in killed:
                    _log("[拦截-文件] 终止进程 {}({}) {}".format(name, pid, path))
        except Exception as e:
            _log("[文件防护] 拦截进程异常: {}".format(e))

    def stop(self):
        self._stop_flag.set()
        with self._proc_lock:
            if self._proc:
                try:
                    self._proc.kill()
                except Exception:
                    pass
                self._proc = None


class LightTelemetryMonitor:
    """轻量遥测拦截(替代ETW): 纯用户态, 近零CPU占用。
    旧ETW方案(五内核提供者全关键字+TDH解析)事件量过大, 把CPU打到60%, 已整体移除。
    策略:
      进程   — 双通道: ① 挂在 RealtimeMonitor._on_new_process 上的 on_new_process 回调
               (事件驱动, 毫秒级, 快速规则拦截); ② 批量进程快照轮询(0.5s, 兜底,
               覆盖回调遗漏的进程)。两通道经 _dispatch 按实例和内容去重(60s), 不重复计分
      网络   — GetExtendedTcpTable快照diff(3s): 新TCP外联(IPv4/IPv6) -> netconnect
      注册表 — 敏感键快照diff(15s): Run/RunOnce/IFEO/Winlogon/Services -> registryset/delete
    文件落盘监控由 _sensitive_op_loop + file-monitor Worker 覆盖(本就已存在)。
    block命中走与旧ETW一致的 终止整链+回滚落盘+EDR告警(_handle_alert)。"""

    def __init__(self, parent_window):
        self._parent = parent_window
        self._proc_lock = threading.Lock()
        self._stop_flag = threading.Event()
        self._threads = []
        self._dedup = {}
        self._dedup_lock = threading.Lock()
        self._tel_count = 0        # 遥测事件计数(心跳上报)
        self._tel_alert_count = 0  # 规则命中计数
        self._hb = time.time()
        self._self_pid = os.getpid()
        self._white_rules, self._match_rules = [], []
        self._hosts_last = None   # hosts 完整性基线
        self._create_seen = {}   # 双通道按实例、路径与命令行去重

    # ---------------- 规则引擎(与 Rules/*.json 端点规则同构) ----------------
    _SUPPORTED_KINDS = {'processcreate', 'processexit', 'filecreate', 'fileopen', 'filewrite',
                        'filemodify', 'filedelete', 'filedrop', 'registryset', 'registrydelete',
                        'netconnect', 'dnsquery', 'imageload'}

    @staticmethod
    def _glob_to_re(g):
        r"""glob语义: **跨目录、*单层、?单字符、?:\ 任意盘符。"""
        gl = g.lower().replace('/', '\\')
        out = ['^']
        i, n = 0, len(gl)
        while i < n:
            if gl[i] == '?' and gl[i + 1:i + 3] == ':\\':
                out.append('[a-z]:\\\\')
                i += 3
                continue
            c = gl[i]
            if c == '*':
                if i + 1 < n and gl[i + 1] == '*':
                    out.append('.*')
                    i += 2
                    continue
                out.append('[^\\\\]*')
                i += 1
                continue
            if c == '?':
                out.append('[^\\\\]')
                i += 1
                continue
            out.append(re.escape(c))
            i += 1
        out.append('$')
        try:
            return re.compile(''.join(out))
        except Exception:
            return None

    class _Rule:
        __slots__ = ('id', 'kinds', 'globs', 'proc_globs', 'except_globs',
                     'contains', 'detail_contains', 'action', 'score', 'severity', 'note')

    def _load_rules(self):
        white, match = [], []
        # 双目录: BASE_DIR/Rules(端点规则) + BASE_DIR/SevenAgent/Rules(Elastic 迁移规则, 只加不减)
        files = []
        for d in (os.path.join(BASE_DIR, 'Rules'),
                  os.path.join(BASE_DIR, 'SevenAgent', 'Rules')):
            try:
                files += [os.path.join(d, f) for f in os.listdir(d) if f.lower().endswith('.json')] if os.path.isdir(d) else []
            except Exception:
                continue
        foreign = {}          # 其他引擎 schema 文件 -> (类型, 条数): 各有专属加载器, 本通道按文件整跳
        unconstrained = []    # 真·无约束端点规则(写坏的), 拒载防全匹配误杀 —— 合并为一条告警
        for fp in sorted(files):
            fn = os.path.basename(fp)
            try:
                with open(fp, 'r', encoding='utf-8') as f:
                    data = json.load(f)
            except Exception as e:
                _log(f"[遥测拦截] 规则加载失败 {fn}: {e}")
                _etw_log("RULE LOAD FAIL {}: {}".format(fn, e))
                continue
            rules = data.get('rules', [])
            # 文件级 schema 识别(2026-12-02, 用户"应该优化而不是跳过"): SevenAgent cmd 包
            # (kind 单数+patterns)与 IOA 关联(signals/window/points)由各自专属加载器消费,
            # 本通道整文件跳过并合并为一条汇总日志 —— 不再逐条刷"跳过"误导排查;
            # 防误杀闸门语义不变: 无约束规则绝不载入(全匹配规则叠加命中即拦=全盘误杀事故根因)。
            if isinstance(rules, list) and rules and isinstance(rules[0], dict):
                r0 = rules[0]
                if 'kind' in r0:
                    foreign[fn] = ('SevenAgent cmd', len(rules))
                    continue
                if 'signals' in r0 or 'window' in r0 or 'points' in r0:
                    foreign[fn] = ('IOA', len(rules))
                    continue
            for r in rules:
                try:
                    rule = self._Rule()
                    rule.id = r.get('id', fn)
                    kinds = [k.lower() for k in r.get('kinds', [])]
                    rule.kinds = set(kinds) if kinds else None
                    rule.globs = [x for x in (self._glob_to_re(g) for g in r.get('glob', [])) if x]
                    rule.proc_globs = [x for x in (self._glob_to_re(g) for g in r.get('proc_glob', [])) if x]
                    rule.except_globs = [x for x in (self._glob_to_re(g) for g in r.get('except_glob', [])) if x]
                    rule.contains = [c.lower() for c in r.get('contains', [])]
                    rule.detail_contains = [c.lower() for c in r.get('detail_contains', [])]
                    rule.action = (r.get('action') or 'log').lower()
                    rule.score = int(r.get('score', 5) or 5)
                    rule.severity = int(r.get('severity', 40) or 40)
                    rule.note = r.get('_note', '')
                    if rule.kinds:
                        sup = rule.kinds & self._SUPPORTED_KINDS
                        if not sup:
                            continue
                        rule.kinds = sup
                    # 防误杀关键: 无任何匹配约束的"全匹配规则"一律拒载。
                    if not (rule.kinds or rule.globs or rule.proc_globs
                            or rule.contains or rule.detail_contains):
                        if fn not in unconstrained:
                            unconstrained.append(fn)
                        continue
                    (white if rule.action == 'allow' else match).append(rule)
                except Exception:
                    continue
        if foreign:
            _log("[遥测拦截] {} 个文件为其他引擎规则, 已由专属加载器消费, 本通道跳过: {}".format(
                len(foreign), '; '.join('{}({} {}条)'.format(fn, t, n) for fn, (t, n) in foreign.items())))
        if unconstrained:
            _log("[遥测拦截] 无约束端点规则已拒载(防全匹配误杀): {}".format(', '.join(unconstrained)))
        return white, match

    @staticmethod
    def _any_match(regexes, s):
        if not s:
            return False
        sl = s.lower()
        return any(rx.match(sl) for rx in regexes)

    def _rule_hit(self, rule, kind, target, proc, detail):
        if rule.kinds and kind not in rule.kinds:
            return False
        dl = (detail or '').lower()
        if rule.contains and not any(c in dl for c in rule.contains):
            return False
        if rule.detail_contains and not any(c in dl for c in rule.detail_contains):
            return False
        if rule.except_globs and (self._any_match(rule.except_globs, target) or self._any_match(rule.except_globs, proc)):
            return False
        if rule.globs and not self._any_match(rule.globs, target):
            return False
        if rule.proc_globs and not self._any_match(rule.proc_globs, proc):
            return False
        return True

    def _white_hit(self, rule, kind, target, proc, detail):
        """白名单专属匹配: 与 _rule_hit 相同, 但 glob 同时尝试 target 和 proc。
        进程/网络/DNS类事件的 target 为空(行为主体是进程), White_Program_Files 等
        白名单的 glob 若只匹配 target 永远落空 —— chrome/WorkBuddy 的 netconnect
        穿透白名单被误拦的直接原因。拦截规则的 glob 语义不变(仍只匹配 target)。"""
        if rule.kinds and kind not in rule.kinds:
            return False
        if rule.except_globs and (self._any_match(rule.except_globs, target)
                                  or self._any_match(rule.except_globs, proc)):
            return False
        if rule.globs and not (self._any_match(rule.globs, target)
                               or self._any_match(rule.globs, proc)):
            return False
        if rule.proc_globs and not self._any_match(rule.proc_globs, proc):
            return False
        return True

    def _match_event(self, kind, target, proc, detail):
        # 白名单先行:命中即放行
        for wr in self._white_rules:
            if self._white_hit(wr, kind, target, proc, detail):
                return None
        for r in self._match_rules:
            if self._rule_hit(r, kind, target, proc, detail):
                return r
        return None

    def start(self):
        with self._proc_lock:
            if self._threads:
                return
            self._stop_flag.clear()
            self._white_rules, self._match_rules = self._load_rules()
            for name, fn in (('TelProc', self._proc_loop), ('TelNet', self._net_loop), ('TelReg', self._reg_loop)):
                t = threading.Thread(target=fn, daemon=True, name=name)
                t.start()
                self._threads.append(t)
            _log("[遥测拦截] 轻量遥测已启动(进程0.5s/网络3s/注册表9s轮询, 无ETW内核会话, 近零CPU)")
            _etw_log("START light telemetry poll mode (ETW session removed); rules white={} match={}".format(
                len(self._white_rules), len(self._match_rules)))

    def stop(self):
        self._stop_flag.set()
        with self._proc_lock:
            self._threads = []
        _etw_log("STOP light telemetry")

    # ---------------- 事件分发: 规则匹配 -> 拦截告警 / 入EDR账本 ----------------
    def on_new_process(self, pid, name, path, ppid, ppath):
        """快速通道回调(追加, 不改RealtimeMonitor既有逻辑): 新进程事件驱动实时规则匹配。
        由 RealtimeMonitor._on_new_process 调用; 0.5s轮询兜底通道经 _dispatch 按实例和内容去重。"""
        try:
            pid = int(pid or 0)
            if pid <= 0 or pid == self._self_pid:
                return
            identity = _observe_process_identity(pid)
            cmdline = self._proc_cmdline(pid, name)
            self._dispatch('processcreate', pid, ppid, path or name, ppath or '',
                           'cmd: ' + cmdline if cmdline else '', identity=identity)
            return identity,cmdline
        except Exception:
            pass

    def _dispatch(self, kind, pid, ppid, target, proc, detail, *, identity=None):
        try:
            if kind == 'processcreate' and pid:
                # An image-only hit must not suppress a later complete command.
                now0 = time.time()
                key = (int(pid),identity,ntpath.normcase(target or ''),hash(detail or ''))
                # 方案A修复(危险命令行拦截失效): 快速通道在进程创建瞬间读命令行,
                # PEB未就绪读到乱码被 _cmdline_plausible 丢弃 -> detail 为空;
                # 空命令行事件若占用去重名额, 0.5s轮询兜底通道(能读到完整命令行)
                # 会被60s去重挡掉 -> 命令行分类/危险命令检查永不触发。
                # 故: 空命令行且无规则命中 -> 不占去重名额不入空账, 留给轮询通道
                # 带完整命令行重新入账; 有规则命中照旧即时匹配(毫秒级拦截不受影响)。
                if not (detail or '').strip() and not self._match_event(kind, target, proc, detail):
                    return
                with self._dedup_lock:
                    if now0 - self._create_seen.get(key, 0) < 60:
                        return
                    self._create_seen[key] = now0
                    if len(self._create_seen)>2000:
                        self._create_seen = {p:t for p,t in self._create_seen.items() if now0-t<60}
                agent = globals().get('_g_seven_agent')
                if agent and detail and detail.startswith('cmd: '):
                    agent.match_cmdline(pid,ntpath.basename(target),target,detail[5:],ppid,identity=identity)
            name = os.path.basename(target) if target else (proc and os.path.basename(proc)) or ''
            rule = self._match_event(kind, target, proc, detail)
            if rule:
                self._tel_alert_count += 1
                self._handle_alert({"type": "etw_alert", "rule": rule.id, "kind": kind,
                                    "action": rule.action, "score": rule.score,
                                    "severity": rule.severity, "note": rule.note, "instance": identity,
                                    "pid": pid or 0, "ppid": ppid or 0, "name": name or '',
                                    "path": target or '',
                                    "proc_name": (proc and os.path.basename(proc)) or '',
                                    "proc_path": proc or '', "detail": (detail or '')[:400]})
            else:
                self._tel_count += 1
                self._handle_telemetry({"kind": kind, "pid": pid or 0, "ppid": ppid or 0,
                                        "name": name or '', "path": target or '',
                                        "proc_name": (proc and os.path.basename(proc)) or '',
                                        "proc_path": proc or '', "detail": (detail or '')[:400]})
            # 心跳: 60s上报一次遥测/命中量, 证明轮询在真实产出事件
            now = time.time()
            if now - self._hb > 60:
                self._hb = now
                if self._tel_count or self._tel_alert_count:
                    _etw_log("HEARTBEAT telemetry={} alerts={} (60s窗口)".format(
                        self._tel_count, self._tel_alert_count))
                    self._tel_count = 0
                    self._tel_alert_count = 0
        except Exception:
            pass

    # ---------------- 进程快照diff(0.5s) ----------------
    def _snapshot_procs(self):
        """主防和轻量遥测各自读取批量快照，不共享队列或需要等待的锁。"""
        try:
            return process_snapshot().telemetry()
        except (OSError,ValueError):
            return None

    def _own_chain(self, pid, snap):
        """pid祖先链上是否含本进程(自家GUI/扫描引擎Worker等整条链排除, 防自监控噪音)。"""
        cur = int(pid or 0)
        seen = set()
        for _ in range(12):
            if cur <= 0 or cur in seen:
                return False
            if cur == self._self_pid:
                return True
            seen.add(cur)
            cur = (snap.get(cur) or (None, 0))[1]
        return False

    def _proc_image_path(self, pid):
        try:
            k32 = ctypes.windll.kernel32
            k32.OpenProcess.restype = ctypes.c_void_p
            h = k32.OpenProcess(0x1000, False, int(pid) & 0xFFFFFFFF)  # QUERY_LIMITED_INFORMATION
            if not h or h == ctypes.c_void_p(-1).value:
                return ''
            try:
                buf = ctypes.create_unicode_buffer(520)
                size = wintypes.DWORD(520)
                if k32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(size)):
                    return buf.value or ''
            finally:
                k32.CloseHandle(h)
        except Exception:
            pass
        return ''

    def _proc_cmdline(self, pid, name=''):
        """复用 RealtimeMonitor 的 NtQueryInformationProcess 命令行读取(只对新进程调用, 频率极低)。
        进程刚启动PEB未就绪/已退出时读到的是乱码(日志中 'cmd: 潈᚝Ƀ' 即此), 用与主防
        一致的 _cmdline_plausible 校验丢弃, 防止乱码详情进账本/告警/规则匹配。"""
        try:
            rm = getattr(self._parent, '_realtime_monitor', None)
            if rm and hasattr(rm, '_get_process_cmdline'):
                cmd = rm._get_process_cmdline(pid) or ''
                if cmd and hasattr(rm, '_cmdline_plausible'):
                    try:
                        if not rm._cmdline_plausible(cmd, (name or '').lower()):
                            return ''
                    except Exception:
                        return ''
                return cmd
        except Exception:
            pass
        return ''

    def _proc_loop(self):
        prev = self._snapshot_procs()
        while not self._stop_flag.wait(0.5):
            try:
                cur = self._snapshot_procs()
                if cur is None:
                    continue
                if prev is None:
                    prev = cur
                    continue
                reused = cur.reused(prev.births)
                for pid, (name, ppid) in cur.items():
                    if pid in (0,4,self._self_pid) or (pid not in reused and prev.get(pid)==(name,ppid)):
                        continue
                    if self._own_chain(pid, cur):
                        continue
                    identity = _observe_process_identity(pid)
                    path = identity[2] if identity else self._proc_image_path(pid)
                    cmdline = self._proc_cmdline(pid, name)
                    ppath = ''
                    if ppid and ppid not in (0, 4, self._self_pid) and ppid in cur \
                            and not self._own_chain(ppid, cur):
                        ppath = self._proc_image_path(ppid)
                    self._dispatch('processcreate', pid, ppid, path or name, ppath,
                                   'cmd: ' + cmdline if cmdline else '',identity=identity)
                for pid, (name, _ppid) in prev.items():
                    if pid not in cur and pid not in (0, 4, self._self_pid):
                        self._dispatch('processexit', pid, 0, name, '', '')
                prev = cur
            except Exception:
                continue

    # ---------------- 网络连接快照diff(3s) ----------------
    def _tcp_rows(self):
        """GetExtendedTcpTable(IPv4+IPv6, OWNER_PID) -> {(pid, ip, port)} 活动外联(SYN_SENT/ESTABLISHED)。"""
        import socket as _sock
        rows = set()
        try:
            iph = ctypes.windll.iphlpapi
            for af, is6 in ((2, False), (23, True)):
                size = wintypes.DWORD(0)
                iph.GetExtendedTcpTable(None, ctypes.byref(size), False, af, 5, 0)  # TCP_TABLE_OWNER_PID_ALL
                if size.value <= 4 or size.value > 16 * 1024 * 1024:
                    continue
                buf = ctypes.create_string_buffer(size.value)
                if iph.GetExtendedTcpTable(buf, ctypes.byref(size), False, af, 5, 0) != 0:
                    continue
                raw = buf.raw
                num = struct.unpack_from('<I', raw, 0)[0]
                off = 4
                step = 56 if is6 else 24
                for _ in range(min(int(num), 200000)):
                    if off + step > len(raw):
                        break
                    if is6:
                        ra = raw[off + 24:off + 40]
                        rp, state, pid = struct.unpack_from('<III', raw, off + 44)
                        if state in (2, 5) and any(ra):
                            try:
                                ip = _sock.inet_ntop(_sock.AF_INET6, bytes(ra))
                            except Exception:
                                off += step
                                continue
                            if ip != '::1':
                                rows.add((int(pid), ip, _sock.ntohs(rp & 0xFFFF)))
                    else:
                        state, _la, _lp, ra, rp, pid = struct.unpack_from('<IIIIII', raw, off)
                        if state in (2, 5) and ra:
                            ip = _sock.inet_ntoa(struct.pack('<I', ra))
                            if not ip.startswith('127.'):
                                rows.add((int(pid), ip, _sock.ntohs(rp & 0xFFFF)))
                    off += step
        except Exception:
            pass
        return rows

    def _net_loop(self):
        time.sleep(3)
        prev = self._tcp_rows()
        while not self._stop_flag.wait(3.0):
            try:
                cur = self._tcp_rows()
                new = cur - prev
                prev = cur
                if not new:
                    continue
                snap = self._snapshot_procs()
                if snap is None:
                    continue
                for pid, ip, port in new:
                    if pid in (0, 4, self._self_pid) or self._own_chain(pid, snap):
                        continue
                    path = self._proc_image_path(pid)
                    self._dispatch('netconnect', pid, 0, '', path,
                                   'connect {}:{}'.format(ip, port))
            except Exception:
                continue

    # ---------------- 注册表敏感键快照diff(15s) ----------------
    _REG_WATCH = (
        ('HKLM', r'SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'values'),
        ('HKLM', r'SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce', 'values'),
        ('HKLM', r'SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run', 'values'),
        ('HKLM', r'SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce', 'values'),
        ('HKCU', r'SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'values'),
        ('HKCU', r'SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce', 'values'),
        ('HKLM', r'SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon', 'values'),
        ('HKLM', r'SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options', 'subkeys'),
        ('HKLM', r'SYSTEM\CurrentControlSet\Services', 'subkeys_imagepath'),
        # 防规避: Defender 排除项写入(银狐 TTP) —— 新增/篡改即回滚
        ('HKLM', r'SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths', 'values'),
        ('HKLM', r'SOFTWARE\Microsoft\Windows Defender\Exclusions\Processes', 'values'),
        # 持久化: TypeLib 劫持(HKCU {GUID}\1.0\0\win64 默认值) —— 新增/篡改即回滚
        ('HKCU', r'SOFTWARE\Classes\TypeLib', 'typelib'),
    )

    def _reg_snapshot(self):
        import winreg
        snap = {}
        hives = {'HKLM': winreg.HKEY_LOCAL_MACHINE, 'HKCU': winreg.HKEY_CURRENT_USER}
        for hname, sub, mode in self._REG_WATCH:
            base = '{}\\{}'.format(hname, sub)
            try:
                k = winreg.OpenKey(hives[hname], sub, 0, winreg.KEY_READ | 0x0200)  # KEY_WOW64_64KEY
            except Exception:
                continue
            try:
                if mode == 'typelib':
                    # 深度快照: {GUID} -> '1.0' -> '0' -> 'win64' 默认值(劫持写入点)
                    i = 0
                    while True:
                        try:
                            guid = winreg.EnumKey(k, i)
                        except OSError:
                            break
                        v = ''
                        try:
                            k2 = winreg.OpenKey(k, guid, 0, winreg.KEY_READ | 0x0200)
                            try:
                                ver = winreg.EnumKey(k2, 0)
                                k3 = winreg.OpenKey(k2, ver + r'\0\win64', 0, winreg.KEY_READ | 0x0200)
                                try:
                                    v = str(winreg.QueryValueEx(k3, '')[0])[:200]
                                finally:
                                    winreg.CloseKey(k3)
                            finally:
                                winreg.CloseKey(k2)
                        except Exception:
                            pass
                        snap['{}\\{}'.format(base, guid)] = v
                        i += 1
                elif mode == 'values':
                    i = 0
                    while True:
                        try:
                            vn, vd, _t = winreg.EnumValue(k, i)
                        except OSError:
                            break
                        snap['{}\\{}'.format(base, vn)] = str(vd)[:200]
                        i += 1
                else:
                    val_name = 'Debugger' if mode == 'subkeys' else 'ImagePath'
                    i = 0
                    while True:
                        try:
                            sk = winreg.EnumKey(k, i)
                        except OSError:
                            break
                        v = ''
                        try:
                            k2 = winreg.OpenKey(k, sk, 0, winreg.KEY_READ | 0x0200)
                            try:
                                v = str(winreg.QueryValueEx(k2, val_name)[0])[:200]
                            finally:
                                winreg.CloseKey(k2)
                        except Exception:
                            pass
                        snap['{}\\{}'.format(base, sk)] = v
                        i += 1
            finally:
                winreg.CloseKey(k)
        return snap

    # ---- 基线持久化: 修复"重启时篡改已存在 -> 进入基线 -> 永不回滚"(基线污染) ----
    # 注册表快照/hosts 基线存盘, 重启后沿用上次干净基线; 篡改跨重启也会被识别为 diff 并回滚。
    # TypeLib 条目不持久化(软件安装会新增合法 GUID, 旧基线会误删) —— 每次启动重新快照。
    _BASELINE_PATH = os.path.join(BASE_DIR, 'baseline.json')
    _BASELINE_MAX_AGE = 30 * 24 * 3600   # 基线超 30 天视为失效(避免陈旧基线大面积误报)

    def _baseline_load(self):
        try:
            if os.path.exists(self._BASELINE_PATH):
                # 旧版 hosts 全文入库可产生 GB 级基线(实测 905MB -> 内存 3.66GB): 拒载并删除
                if os.path.getsize(self._BASELINE_PATH) > 50 * 1024 * 1024:
                    try:
                        os.remove(self._BASELINE_PATH)
                    except OSError:
                        pass
                    return None, None
                with open(self._BASELINE_PATH, 'r', encoding='utf-8') as f:
                    d = json.load(f)
                if isinstance(d, dict) and time.time() - d.get('ts', 0) <= self._BASELINE_MAX_AGE:
                    reg = d.get('reg') if isinstance(d.get('reg'), dict) else {}
                    hosts_real = d.get('hosts_real')
                    if not isinstance(hosts_real, list):
                        legacy = d.get('hosts')     # 旧格式 hosts 全文 -> 提取真实条目行集
                        if isinstance(legacy, str):
                            hosts_real = [l.strip() for l in legacy.splitlines()
                                          if l.strip() and not l.strip().startswith('#')]
                        else:
                            hosts_real = []
                    return reg, hosts_real
        except Exception:
            pass
        return None, None

    def _baseline_save(self, reg, hosts_real):
        """基线持久化: 只存注册表快照 + hosts 真实条目行集(不含全文/注释/空行)。
        内容未变则不重写(旧版每~45s全量重写, hosts 膨胀后为 GB 级磁盘 Burn)。"""
        try:
            persist = {k: v for k, v in reg.items() if '\\Classes\\TypeLib\\' not in k}
            hosts_list = list(hosts_real or [])
            core = json.dumps({'reg': persist, 'hosts_real': hosts_list},
                              ensure_ascii=False, sort_keys=True)
            try:
                with open(self._BASELINE_PATH, 'r', encoding='utf-8') as f:
                    d = json.load(f)
                old_core = json.dumps({'reg': {k: v for k, v in (d.get('reg') or {}).items()
                                               if '\\Classes\\TypeLib\\' not in k},
                                       'hosts_real': d.get('hosts_real') or []},
                                      ensure_ascii=False, sort_keys=True)
            except Exception:
                old_core = None
            if old_core == core:
                return
            with open(self._BASELINE_PATH, 'w', encoding='utf-8') as f:
                json.dump({'ts': time.time(), 'reg': persist, 'hosts_real': hosts_list},
                          f, ensure_ascii=False)
        except Exception:
            pass

    def _reg_loop(self):
        time.sleep(5)
        saved_reg, saved_hosts = self._baseline_load()
        if saved_hosts is not None and self._hosts_last is None:
            self._hosts_last = saved_hosts   # 上次干净 hosts 真实条目行集(不含注释/空行) -> 启动前已存在的篡改行会被判为新增并回滚
        fresh = self._reg_snapshot()
        prev = dict(saved_reg) if saved_reg else {}
        for k, v in fresh.items():
            if '\\Classes\\TypeLib\\' in k or k not in prev:
                prev[k] = v   # TypeLib 每次启动重新快照; 其余键以持久化基线为准
        _n_save = 0
        while not self._stop_flag.wait(9.0):
            try:
                cur = self._reg_snapshot()
                for k, v in cur.items():
                    if k not in prev:
                        if self._reg_tamper_block(k, None, v):
                            continue
                        self._dispatch('registryset', 0, 0, k, '', '新增: {} = {}'.format(k, v))
                    elif prev[k] != v:
                        if self._reg_tamper_block(k, prev[k], v):
                            continue
                        self._dispatch('registryset', 0, 0, k, '',
                                       '修改: {} = {} (原:{})'.format(k, v, prev[k][:80]))
                for k in prev:
                    if k not in cur:
                        self._dispatch('registrydelete', 0, 0, k, '', '删除: {}'.format(k))
                prev = cur
                self._hosts_check()
                self._policy_repair_once()
                _n_save += 1
                if _n_save % 5 == 1:   # ~45s 存一次干净基线(回滚成功后的状态)
                    self._baseline_save(prev, self._hosts_last)
            except Exception:
                continue

    # ---- 注册表篡改主动回滚(轮询无写入者PID, 无法杀链 -> 直接还原键值 + 告警) ----
    _REG_REVERT_BAD_DATA = ('cmd.exe', 'powershell', 'wscript', 'cscript', 'mshta', 'rundll32',
                            'regsvr32', '\\users\\public\\', '\\temp\\', '\\tmp\\',
                            '.ps1', '.vbs', '.vbe', '.js', '.jse', '.bat', '.cmd', '.lnk')
    _REG_REVERT_GOOD_DATA = ('program files', '\\windows\\')

    def _reg_tamper_block(self, k, old_v, new_v):
        """持久化/防规避键篡改 -> 还原 + Threat Alert 告警。返回 True=已处置。
        误报控制: 数据指向 Program Files/Windows 的合法自启不回滚。"""
        try:
            if not k:
                return False
            kl = k.lower()
            vl = str(new_v or '').lower()
            parts = k.split('\\')
            hive, leaf = parts[0], parts[-1]
            if hive not in ('HKLM', 'HKCU'):
                return False
            # Defender 排除项: 新增/修改一律回滚(删除该排除值)
            if 'windows defender\\exclusions' in kl:
                if self._reg_write_back(hive, '\\'.join(parts[1:-1]), leaf, None):
                    self._reg_report(k, 'Defender exclusion removed', old_v, new_v)
                    return True
                return False
            # TypeLib 劫持(HKCU): 新增 {GUID} -> 整树删除; 已存在但 win64 默认值被改 -> 恢复
            if '\\typelib' in kl and hive == 'HKCU':
                sub = '\\'.join(parts[1:])
                if old_v is None:
                    if self._reg_delete_tree(hive, sub):
                        self._reg_report(k, 'TypeLib hijack key removed', None, new_v)
                        return True
                elif str(new_v or '').strip() and old_v != new_v:
                    if self._reg_write_back(hive, sub + r'\1.0\0\win64', '', old_v):
                        self._reg_report(k, 'TypeLib hijack value restored', old_v, new_v)
                        return True
                return False
            bad = any(m in vl for m in self._REG_REVERT_BAD_DATA)
            good = any(m in vl for m in self._REG_REVERT_GOOD_DATA)
            # IFEO Debugger 劫持: 新增子键且带 Debugger 值
            if 'image file execution options' in kl and old_v is None and new_v:
                if self._reg_write_back(hive, '\\'.join(parts[1:-1]), leaf, None):
                    self._reg_report(k, 'IFEO Debugger removed', None, new_v)
                    return True
                return False
            # 持久化键(Run/RunOnce/Winlogon/Load): 数据含解释器/脚本/可疑路径 -> 还原
            is_persist = ('\\currentversion\\run' in kl or '\\currentversion\\runonce' in kl
                          or '\\windows\\load' in kl or '\\winlogon\\' in kl)
            if is_persist and bad and not good:
                data = old_v if old_v is not None else None  # 新增->删除值; 篡改->还原旧值
                if self._reg_write_back(hive, '\\'.join(parts[1:-1]), leaf, data):
                    self._reg_report(k, 'persistence reverted', old_v, new_v)
                    return True
            return False
        except Exception:
            return False

    def _reg_write_back(self, hive_name, subpath, value_name, data):
        """data=None 删除值; 否则写回旧值。"""
        try:
            import winreg
            hive = {'HKLM': winreg.HKEY_LOCAL_MACHINE, 'HKCU': winreg.HKEY_CURRENT_USER}[hive_name]
            if data is None:
                pk = winreg.OpenKey(hive, subpath, 0, winreg.KEY_SET_VALUE | 0x0200)
                winreg.DeleteValue(pk, value_name)
                winreg.CloseKey(pk)
            else:
                k = winreg.CreateKeyEx(hive, subpath, 0, winreg.KEY_SET_VALUE | 0x0200)
                winreg.SetValueEx(k, value_name, 0, winreg.REG_SZ, data)
                winreg.CloseKey(k)
            return True
        except Exception:
            return False

    def _reg_delete_tree(self, hive_name, subpath):
        try:
            import winreg, ctypes
            hive = {'HKLM': winreg.HKEY_LOCAL_MACHINE, 'HKCU': winreg.HKEY_CURRENT_USER}.get(hive_name)
            if hive is None:
                return False
            return ctypes.windll.advapi32.RegDeleteTreeW(hive, subpath) == 0
        except Exception:
            return False

    def _reg_report(self, k, action_desc, old_v, new_v):
        try:
            leaf = k.split('\\')[-1] if k else 'Registry'
            _log("[主防-注册表] 已回滚: {} ({})".format(k, action_desc))
            _etw_log("REG-REVERT [{}] {} old={} new={}".format(action_desc, k, str(old_v)[:80], str(new_v)[:80]))
            _record_interception('主防-注册表回滚', leaf, k, threat_type='registry_persistence',
                                 confidence=85, engine='主防轮询', action='terminated',
                                 extra='{} old={} new={}'.format(action_desc, str(old_v)[:60], str(new_v)[:60]))
            _notify("Threat Alert", "Threat Alert {}".format(leaf))
        except Exception:
            pass

    # ---- 策略自动修复(11-25): 解除禁用 CMD/任务管理器/注册表工具, 修复安全选项注册表键 ----
    # 初次使用备份: 全部策略键现状快照 -> policy_backup.json, 文件字节 MD5 -> policy_backup.md5;
    # 每轮校验备份完整性(被删/被改即重建); 修复动作: 禁用型值发现即删(未配置=未禁用), EnableLUA 强制回 1(UAC, 重启生效)。
    _POLICY_KEYS = (
        ('HKCU', r'SOFTWARE\Policies\Microsoft\Windows\System', 'DisableCMD', 'del'),
        ('HKLM', r'SOFTWARE\Policies\Microsoft\Windows\System', 'DisableCMD', 'del'),
        ('HKCU', r'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System', 'DisableTaskMgr', 'del'),
        ('HKLM', r'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System', 'DisableTaskMgr', 'del'),
        ('HKCU', r'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System', 'DisableRegistryTools', 'del'),
        ('HKLM', r'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System', 'DisableRegistryTools', 'del'),
        ('HKCU', r'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer', 'DisallowRun', 'del'),
        ('HKLM', r'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System', 'EnableLUA', 'set:1'),
    )
    _POLICY_BACKUP_PATH = os.path.join(BASE_DIR, 'policy_backup.json')
    _POLICY_MD5_PATH = os.path.join(BASE_DIR, 'policy_backup.md5')
    _policy_fail_logged = set()   # 类级: 每个键每会话只记一次失败, 防刷日志

    def _policy_snapshot_data(self):
        """初次使用备份: 快照全部策略键现状(type+data), 原始禁用值也留存作证据。"""
        import winreg
        hives = {'HKLM': winreg.HKEY_LOCAL_MACHINE, 'HKCU': winreg.HKEY_CURRENT_USER}
        items = {}
        for hname, sub, vn, act in self._POLICY_KEYS:
            key = '{}\\{}\\{}'.format(hname, sub, vn)
            try:
                k = winreg.OpenKey(hives[hname], sub, 0, winreg.KEY_READ | 0x0200)
                try:
                    vd, vt = winreg.QueryValueEx(k, vn)
                    if isinstance(vd, bytes):
                        vd = vd.hex()[:200]
                    items[key] = {'exists': True, 'type': int(vt), 'data': str(vd)[:200]}
                finally:
                    winreg.CloseKey(k)
            except Exception:
                items[key] = {'exists': False, 'type': 0, 'data': ''}
        return items

    def _policy_backup_ensure(self):
        """初次使用: 写备份+MD5; 之后每轮校验 MD5 完整性, 缺失/被篡改即重建。"""
        import hashlib
        try:
            if os.path.exists(self._POLICY_BACKUP_PATH):
                with open(self._POLICY_BACKUP_PATH, 'rb') as f:
                    data = f.read()
                md5 = hashlib.md5(data).hexdigest()
                saved = ''
                try:
                    with open(self._POLICY_MD5_PATH, 'r', encoding='utf-8') as f:
                        saved = f.read().strip().split()[0].lower()
                except Exception:
                    pass
                if saved and saved == md5:
                    return True
                if saved:
                    _log("[PolicyRepair] 备份完整性异常(MD5 不符)已重建: {} != {}".format(saved, md5))
            items = self._policy_snapshot_data()
            blob = json.dumps({'ts': time.time(), 'items': items},
                              ensure_ascii=False, sort_keys=True).encode('utf-8')
            with open(self._POLICY_BACKUP_PATH, 'wb') as f:
                f.write(blob)
            with open(self._POLICY_MD5_PATH, 'w', encoding='utf-8') as f:
                f.write(hashlib.md5(blob).hexdigest())
            _log("[PolicyRepair] 策略键备份已写入(初次使用/重建): {} 项 -> {}".format(
                len(items), self._POLICY_BACKUP_PATH))
            return True
        except Exception as e:
            _log("[PolicyRepair] 备份失败: {}".format(e))
            return False

    def _policy_report(self, key, value_name, old_v):
        """修复成功: 日志 + 拦截记录(策略自动修复) + Threat Alert 通知。"""
        try:
            _log("[PolicyRepair] 已修复: {} (原值: {})".format(key, str(old_v)[:60]))
            _record_interception('策略自动修复', value_name, key,
                                 threat_type='Security Policy Tamper',
                                 confidence=85, engine='PolicyRepair', action='terminated',
                                 extra='repaired, original={}'.format(str(old_v)[:60]))
            _notify("Threat Alert", "Threat Alert {}".format(value_name))
        except Exception:
            pass

    def _policy_repair_once(self):
        """安全选项键修复(一轮): 禁用型值发现即删, EnableLUA 强制回 1。由 _reg_loop 9s 轮询驱动。"""
        try:
            if not bool(g_settings.get('policy_autorepair', True)):
                return
            self._policy_backup_ensure()
            import winreg
            hives = {'HKLM': winreg.HKEY_LOCAL_MACHINE, 'HKCU': winreg.HKEY_CURRENT_USER}
            for hname, sub, vn, act in self._POLICY_KEYS:
                try:
                    k = winreg.OpenKey(hives[hname], sub, 0, winreg.KEY_READ | 0x0200)
                    try:
                        cur = winreg.QueryValueEx(k, vn)
                    finally:
                        winreg.CloseKey(k)
                except Exception:
                    continue   # 键/值不存在 = 未禁用, 跳过
                key_full = '{}\\{}\\{}'.format(hname, sub, vn)
                try:
                    if act == 'del':
                        k2 = winreg.OpenKey(hives[hname], sub, 0, winreg.KEY_SET_VALUE | 0x0200)
                        try:
                            winreg.DeleteValue(k2, vn)
                        finally:
                            winreg.CloseKey(k2)
                    else:   # set:N -> REG_DWORD 写回
                        want = int(act.split(':', 1)[1])
                        if isinstance(cur[0], int) and int(cur[0]) == want:
                            continue
                        k2 = winreg.CreateKeyEx(hives[hname], sub, 0, winreg.KEY_SET_VALUE | 0x0200)
                        try:
                            winreg.SetValueEx(k2, vn, 0, winreg.REG_DWORD, want)
                        finally:
                            winreg.CloseKey(k2)
                    self._policy_report(key_full, vn, cur[0])
                except Exception as e:
                    if vn not in self._policy_fail_logged:
                        self._policy_fail_logged.add(vn)
                        _log("[PolicyRepair] {} 修复失败(需管理员?): {}".format(vn, e))
        except Exception as e:
            _log("[PolicyRepair] 异常: {}".format(e))

    # ---- hosts 完整性监测(篡改即回滚新增行 + 告警) ----
    _HOSTS_PATH = os.path.join(os.environ.get('SystemRoot', r'C:\Windows'),
                               'System32', 'drivers', 'etc', 'hosts')

    def _hosts_check(self):
        # 膨胀闸门: hosts 被空行填充到 MB 级(失控/中毒) -> 自修复(旧版全量读入并入库 baseline.json, 内存/磁盘双爆)
        try:
            sz = os.path.getsize(self._HOSTS_PATH)
        except OSError:
            return
        if sz > 1024 * 1024:
            self._hosts_repair_bloat(sz)
            return
        try:
            with open(self._HOSTS_PATH, 'r', encoding='utf-8', errors='ignore') as f:
                cur = f.read()
        except Exception:
            return
        try:
            # 只对"真实条目"(非空非注释)做篡改判定: 注释/空行不入基线, 防膨胀回环与注释误报
            cur_real = [l.strip() for l in cur.splitlines()
                        if l.strip() and not l.strip().startswith('#')]
            if len(cur_real) > len(set(cur_real)):
                # 重复条目压缩(测试套件每次运行追加同名条目所致): 仅去重, 零数据丢失
                uniq = list(dict.fromkeys(cur_real))
                try:
                    with open(self._HOSTS_PATH, 'w', encoding='utf-8', errors='ignore') as f:
                        f.write('\r\n'.join(uniq) + ('\r\n' if uniq else ''))
                    _log("[主防-hosts] 去重压缩: {} -> {} 条真实条目".format(len(cur_real), len(uniq)))
                except OSError:
                    pass
                cur_real = uniq
            if self._hosts_last is None:
                self._hosts_last = cur_real
                return
            prev_set = set(self._hosts_last)
            cur_set = set(cur_real)
            added = [l for l in cur_real if l not in prev_set]
            removed = [l for l in self._hosts_last if l not in cur_set]
            if added:
                # 回滚: 移除新增行(=篡改的解析记录), 其余行(含注释/空行)原样保留
                try:
                    added_set = set(added)
                    keep = [l for l in cur.splitlines() if l.strip() not in added_set]
                    with open(self._HOSTS_PATH, 'w', encoding='utf-8', errors='ignore') as f:
                        f.write('\r\n'.join(keep) + ('\r\n' if keep else ''))
                    _log("[主防-hosts] 检测到篡改并已回滚 {} 行: {}".format(len(added), ' | '.join(a[:60] for a in added)))
                    _etw_log("HOSTS-REVERT added={}".format(' || '.join(a[:60] for a in added)))
                    _record_interception('主防-hosts回滚', 'hosts', self._HOSTS_PATH,
                                         threat_type='hosts_tamper', confidence=90,
                                         engine='主防轮询', action='terminated',
                                         extra='; '.join(a[:80] for a in added)[:200])
                    _notify("Threat Alert", "Threat Alert hosts ({} 行已回滚)".format(len(added)))
                except Exception as e:
                    _log("[主防-hosts] 回滚失败: {}".format(e))
            elif removed:
                _log("[主防-hosts] 检测到删除 {} 行(留痕不回滚): {}".format(len(removed), ' | '.join(r[:50] for r in removed)))
            # 以磁盘当前真实条目重建基线(回滚成功后不会重复告警)
            self._hosts_last = cur_real
        except Exception:
            pass

    def _hosts_repair_bloat(self, sz):
        """hosts 膨胀自修复: 流式提取真实条目(空行/注释丢弃), 回写紧凑 hosts。
        所有真实条目全部保留(零数据丢失); 若存在基线外未知条目, 追加告警但仍然修复膨胀。"""
        real = []
        buf = b''
        try:
            with open(self._HOSTS_PATH, 'rb') as f:
                while True:
                    chunk = f.read(8 << 20)
                    if not chunk:
                        break
                    buf += chunk
                    parts = buf.split(b'\n')
                    buf = parts.pop()
                    for ln in parts:
                        s = ln.strip()
                        if s and not s.startswith(b'#'):
                            real.append(s.decode('utf-8', 'ignore').strip())
            if buf.strip() and not buf.strip().startswith(b'#'):
                real.append(buf.decode('utf-8', 'ignore').strip())
        except Exception:
            return
        try:
            real = list(dict.fromkeys(real))    # 去重压缩(零数据丢失)
            with open(self._HOSTS_PATH, 'w', encoding='utf-8', errors='ignore') as f:
                f.write('\r\n'.join(real) + ('\r\n' if real else ''))
            self._hosts_last = real
            new_sz = os.path.getsize(self._HOSTS_PATH)
            _log("[主防-hosts] hosts 膨胀自修复: {} -> {} bytes, 保留 {} 条真实条目".format(sz, new_sz, len(real)))
            _record_interception('主防-hosts回滚', 'hosts', self._HOSTS_PATH,
                                 threat_type='hosts_bloat', confidence=95,
                                 engine='主防轮询', action='terminated',
                                 extra='bloat repaired: {} -> {} bytes, {} real entries kept'.format(sz, new_sz, len(real)))
            _notify("Threat Alert", "Threat Alert hosts ({} -> {} 字节)".format(sz, new_sz))
        except Exception:
            pass

    def _hosts_readable(self):
        return True

    _SUSPICIOUS_DIRS = ('\\appdata\\', '\\temp\\', '\\tmp\\', '\\programdata\\', '\\users\\public\\',
                        '\\downloads\\', '\\desktop\\', '\\recycle\\')

    def _handle_telemetry(self, msg):
        """全量遥测入账本: 进程/文件/注册表/网络/DNS/ImageLoad 全部记录(先入账再判决)。
        评分只在可疑上下文给分: 可执行落地/可疑目录 +5, 敏感注册表 +5, 持久化 +8,
        提权/任务计划/UAC bypass +10; 良性操作记0分只留痕(不误杀正常软件)。"""
        kind = (msg.get("kind") or "").lower()
        pid = int(msg.get("pid") or 0)
        ppid = int(msg.get("ppid") or 0)
        target = msg.get("path") or ""
        detail = msg.get("detail") or ""
        proc_name = msg.get("proc_name") or msg.get("name") or "Unknown.exe"
        proc_path = msg.get("proc_path") or ""
        name = msg.get("name") or proc_name
        if kind in ('filecreate', 'filedrop', 'filemodify', 'filewrite', 'processcreate', 'imageload'):
            obj = target or msg.get('module') or msg.get('ImageName') or detail
            if kind == 'processcreate':
                obj = target or proc_path or obj
            urgent = kind in ('processcreate', 'imageload')
            if not pid or urgent or any(d in str(obj).lower() for d in self._SUSPICIOUS_DIRS):
                _event_offer(pid, obj, kind, 'Unattributed event' if not pid else '', urgent)
        if pid <= 0:
            return
        tl = (target or detail or "").lower()
        etype, points = 'observe', 0
        if kind == 'processcreate':
            # ABD: 被改写 PE 执行取证 / 可信签名镜像基线记录
            _abd_note_processexec(self._parent, pid, ppid, name, proc_path or target)
            # 危险命令行分类(提权/服务/计划任务/Run键持久化/UAC bypass)
            for et, pts, rx in _DANGEROUS_CMD_PATTERNS:
                try:
                    if rx.search(detail or ''):
                        etype, points = et, pts
                        break
                except Exception:
                    continue
            if points == 0 and _re_cmd_script.search(detail or ''):
                etype, points = 'script_run', 5
            else:
                etype = etype or 'observe'
            # 高危命令(TTP级): av_tamper/cred_dump/task_sched/persistence 命中即拦(白名单父进程放行)
            if etype in ('av_tamper', 'cred_dump', 'task_sched', 'persistence'):
                self._intercept_dangerous_cmd(pid, ppid, name, proc_path, target, detail, etype)
        elif kind in ('filecreate', 'filewrite', 'filemodify', 'filedrop'):
            etype = 'filedrop' if kind == 'filedrop' else 'file_op'
            # ABD: 新建记录 / 既有 PE 原地改写检测(感染型病毒核心信号)
            if kind == 'filecreate':
                _abd_note_created(pid, target)
            elif kind in ('filewrite', 'filemodify'):
                _abd_note_filewrite(self._parent, pid, name, proc_path, target)
            if tl.endswith(_EXEC_EXTS_G) and any(d in tl for d in self._SUSPICIOUS_DIRS):
                points = 5          # 可疑目录释放可执行
            elif kind == 'filedrop':
                points = 0          # 正常安装器写 Program Files 等不扣分
            else:
                points = 0          # 普通文件写入只留痕
            if points == 0 and tl.endswith(_EXEC_EXTS_G) and 'engine' not in tl and 'sevenendpointsecurity' not in tl:
                # 系统目录外的可执行落地仍记录类型(由快速拦截管线负责扫描)
                etype = 'file_op'
            # 白加黑行为判定(非名单): 落盘DLL与System32/SysWOW64同名系统DLL重复 -> 侧载副本 +15
            if tl.endswith('.dll') and _is_system_dll_replica(tl):
                etype, points = 'dll_drop', 15
        elif kind == 'filedelete':
            etype, points = 'file_delete', 0
        elif kind.startswith('registry'):
            kl = tl
            if any(k in kl for k in _REG_PERSIST_KEYS):
                if 'services\\' in kl or '\\run' in kl or 'image file execution options' in kl or 'winlogon' in kl:
                    etype, points = 'persistence', 15
                else:
                    etype, points = 'registry_sensitive', 10
            else:
                etype, points = 'registryset' if kind == 'registryset' else 'registrydelete', 0
        elif kind == 'netconnect':
            etype, points = 'netconnect', 0
        elif kind == 'dnsquery':
            etype, points = 'dnsquery', 0
        elif kind == 'imageload':
            module = target or msg.get('module') or msg.get('ImageName') or detail
            etype = 'imageload'
            points, evidence = _IMAGE_POLICY.evidence(proc_path or proc_name, module)
            if points:
                agent = globals().get('_g_seven_agent')
                if ((agent and agent._agent_pid_exempt(pid, proc_path)) or
                        _drv_protected_process(pid, proc_name, proc_path, getattr(self._parent, '_realtime_monitor', None))):
                    points = 0
                _edr_add_event(pid, proc_name, proc_path, etype, points, evidence)
                return
            target = module
        elif kind == 'processexit':
            _edr_mark_ledger_exit(pid)   # 账本冻结保留, 不清分
            _edr_add_event(pid, name, proc_path or target, 'processexit', 0, 'process exited: ' + (target or ''))
            return
        else:
            return

        det = "{} {}{}".format(kind, target or '', (' | ' + detail) if detail and detail != target else '')
        if points <= 0:
            # 0分事件(良性留痕): 同一(pid,类型,对象)60s去重, 防止良性噪音刷爆账本
            _seen = getattr(self, '_tel_seen', None)
            if _seen is None:
                _seen = self._tel_seen = {}
            now = time.time()
            key = (pid,etype,(target or detail or '')[:100],hash(detail) if kind=='processcreate' else 0)
            if now - _seen.get(key, 0) < 60:
                return
            _seen[key] = now
            if len(_seen) > 3000:
                for k in [k for k, t in _seen.items() if now - t > 120]:
                    _seen.pop(k, None)
        subject = target if kind=='processcreate' else proc_path or target
        _edr_add_event(pid, name, subject, etype, points, det[:300])

    def _intercept_dangerous_cmd(self, pid, ppid, name, proc_path, target, detail, etype):
        """高危命令检查: 命中即标记(告警+拦截记录), 处置分两种:
        - DefenseMode 关闭: 终止命令执行者进程链(仅产品自身链放行);
        - DefenseMode 开启: 不杀任何进程(语义=所有进程放行), 做命令效果补救 ——
          schtasks 建的任务删除; Run键/Defender排除项由注册表轮询回滚兜底。"""
        try:
            if pid <= 0:
                return
            # 自身自启动命令精确豁免: 只放行本程序构造的 schtasks 命令行。
            # 否则 DefenseMode 开启时主防补救会删掉自己的自启动任务。
            if _is_self_autostart_cmd(detail, proc_path):
                return
            dm = bool(g_settings.get('DefenseMode', False))
            pp = (proc_path or '')
            if not dm:
                parent_path = pp.lower()
                if (parent_path.startswith(BASE_DIR.lower()+os.sep) or _in_engine_dir(parent_path)
                        or _in_infrasonic_dir(parent_path)):
                    return
            now = time.time()
            key = ('cmdkill', int(pid))
            with self._dedup_lock:
                if now - self._dedup.get(key, 0) < 60:
                    return
            with self._dedup_lock:
                self._dedup[key] = now
            killed = False
            chain_desc = name or ''
            rm = getattr(self._parent, '_realtime_monitor', None)
            if not dm and rm:
                with _g_behavior_lock:
                    node = _g_behavior_tree.get(pid) or {}
                    if node.get('command_inflight') or pid in node.get('stopped_members',{}):
                        return
                try:
                    chain = rm._terminate_chain(pid, name or os.path.basename(target) or 'unknown',
                                                target or '', full=True)
                    chain_desc = " -> ".join("{}({})".format(n, p) for n, p, _tp, _ta in chain) or chain_desc
                    killed = bool(chain)
                except Exception:
                    pass
            remedied = ''
            if dm and etype == 'task_sched':
                # 效果补救: 删除刚创建的计划任务(不杀进程)
                try:
                    m = re.search(r'/tn\s+"?([^"\s/]+)"?', detail or '', re.I)
                    if m:
                        task = m.group(1)
                        subprocess.run(['schtasks', '/delete', '/tn', task, '/f'],
                                       capture_output=True, timeout=10,
                                       creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
                        remedied = 'task deleted: {}'.format(task)
                        _log("[主防-命令补救] 已删除高危计划任务: {}".format(task))
                except Exception:
                    pass
            _log("[主防-危险命令] {} {}: {}({}) | {}".format(
                etype, '已终止' if killed else '已标记', name, pid, (detail or '')[:130]))
            _etw_log("CMDCHK [{}] {}({}) dm={} killed={} | {}".format(
                etype, name, pid, dm, killed, (detail or '')[:140]))
            _record_interception('主防-危险命令', name or etype, target or detail,
                                 threat_type=etype, confidence=80, engine='主防命令检查',
                                 action='terminated' if killed else 'detected',
                                 extra='{}PID:{} 父:{} 链:{} {}'.format(
                                     'DM ' if dm else '', pid, pp[:70], chain_desc[:80], remedied))
            _record_behavior(pid, name or 'Unknown.exe', target or '', ppid, '危险命令检查',
                             '{} {}'.format(etype, (detail or '')[:150]))
            _edr_add_event(pid, name or 'Unknown.exe', target or '', 'violation', 10,
                           'Dangerous command [{}]: {}'.format(etype, (detail or '')[:120]))
            done = threading.Event()
            _gui_queue.put(lambda: self._show_alert(pid, name, target or detail, 80,
                                                    ['{}: {}'.format(etype, (detail or '')[:80])], done))
        except Exception:
            pass

    def _handle_alert(self, msg):
        rule = msg.get("rule", "")
        kind = msg.get("kind", "")
        action = (msg.get("action") or "log").lower()
        severity = int(msg.get("severity") or 0)
        pid = int(msg.get("pid") or 0)
        ppid = int(msg.get("ppid") or 0)
        name = msg.get("name", "")
        path = msg.get("path", "")
        proc_name = msg.get("proc_name", "")
        proc_path = msg.get("proc_path", "")
        detail = msg.get("detail", "")
        note = msg.get("note", "")

        key = (rule, (path or detail or "").lower())
        identity = msg.get('instance') if kind=='processcreate' else None
        if kind=='processcreate':
            key += (pid,identity)
            if identity:
                current = _SevenAgentHost._silvox_identity(pid)
                if current!=identity and (current is not None or not _recent_observation(pid,identity)):
                    return
        now = time.time()
        with self._dedup_lock:
            if now - self._dedup.get(key, 0) < 60:
                return
            self._dedup[key] = now
            if len(self._dedup) > 500:
                self._dedup = {k: t for k, t in self._dedup.items() if now - t < 300}

        # 黑猫白猫: 命中拦截规则一律处置(不区分log/block动作, 不卡severity门槛),
        # allow白名单规则在匹配阶段已放行, 不会走到这里。
        # 但仅拦截"活进程正在实施的动作": processexit 等无活体目标的事件只入账 ——
        # 拦已退出的进程既无意义, 更会在PID被系统复用时误杀无关新进程。
        _BLOCKABLE = ('processcreate', 'imageload', 'filecreate', 'fileopen', 'filewrite',
                      'filemodify', 'filedelete', 'filedrop', 'registryset',
                      'registrydelete', 'netconnect', 'dnsquery')
        # 黑猫白猫: 不区分log/block动作, 但severity<60的规则按其作者设计是计分信号
        # (全部log规则25~55, 全部block规则75~100, 60是天然分界) —— 低分一律只入
        # EDR账本参与评分, 由EDR累计70整链处置; >=60 命中即拦。
        if pid and severity >= 60 and (kind or '').lower() in _BLOCKABLE:
            rm = getattr(self._parent, '_realtime_monitor', None)
            chain_desc = name or ''
            chain = []
            with _g_behavior_lock:
                src = _g_behavior_tree.get(pid) or {}
                stopped = bool(identity and (src.get('chain_stopped')==identity or
                               (src.get('cmd_identity')==identity and pid in src.get('stopped_members',{}))))
            if rm and not stopped and (not identity or _SevenAgentHost._silvox_identity(pid)==identity):
                try:
                    chain = rm._terminate_chain(pid, name or os.path.basename(path) or 'unknown',
                                                path or '', full=True, expected=identity)
                    # _terminate_chain 返回 4 元组 (name, pid, path, access): 修复此处曾用
                    # 3 元解包抛 ValueError 被外层吞掉, 导致回滚/告警分支整体跳过的问题
                    chain_desc = " -> ".join(f"{n}({p})" for n, p, _tp, _ta in chain) or name
                except Exception:
                    pass
            _log(f"[遥测拦截] {rule} {kind} {name}({pid}) {path} {detail}")
            _etw_log("BLOCK [{}] {} kind={} {}({}) {} | {}".format(
                rule, severity, kind, name, pid, path or detail, detail[:150]))
            _scan_log(f"[遥测拦截] {rule} [{kind}] {name} 严重度:{severity}")
            _record_interception('遥测拦截(端点规则)', name or rule, path or detail,
                                 threat_type=rule, confidence=severity, engine='轻量遥测',
                                 action='terminated' if chain or stopped else 'reported',
                                 extra=f'PID:{pid} 链:{chain_desc} 详情:{detail[:150]}')
            _record_behavior(pid, name or '未知', path or '', ppid, '遥测规则拦截',
                             f'{rule} {kind} {detail} {note}')
            # EDR 记分: 命中拦截规则 = 违规操作 +10
            _edr_add_event(pid, name or 'Unknown.exe', path or '', 'violation', 10,
                           'Telemetry rule hit [{}] {} {}'.format(rule, kind, detail))
            if ppid and ppid != pid:
                _record_behavior(ppid, proc_name or '未知', proc_path or '', 0,
                                 '攻击链父进程终止', f'遥测规则: {rule}')
                _edr_add_event(ppid, proc_name or 'Unknown.exe', proc_path or '', 'violation', 10,
                               'Child hit telemetry rule [{}]'.format(rule))
            # 回滚该链落盘文件
            try:
                with _g_behavior_lock, _g_edr_scores_lock:
                    rec = _g_edr_scores.get(root_of(_g_behavior_tree,pid)) or {}
                    responded = identity and rec.get('enforced')
                if rm and not responded and hasattr(rm, '_rollback_chain_drops'):
                    members = {pid,ppid} if not identity else {pid,*(t[1] for t in chain)}
                    rb = rm._rollback_chain_drops(members)
                    if rb:
                        _log(f"[遥测拦截-回滚] 已删除落盘文件 {len(rb)} 个")
            except Exception:
                pass
            done = threading.Event()
            _gui_queue.put(lambda: self._show_alert(pid, name, path or detail, severity,
                                                    [f"{rule}: {note or detail}"], done))
            # 修复阻塞: 旧代码 done.wait(timeout=60) 让告警处理线程同步等GUI通知完成,
            # 告警洪峰时大量线程堆在wait上(每告警一条线程, 最长阻塞60s)。
            # 拦截动作在本函数前面已全部完成, 通知纯属提示, 无需同步等待。
        else:
            # log类规则:仅记录行为链; 敏感注册表/任务计划类命中计入 EDR 评分(+5/+10)
            _record_behavior(pid, name or proc_name or '未知', path or proc_path or '', ppid,
                             rule, f'{kind} {detail}'[:200])
            try:
                _k = (kind or '').lower()
                if _k.startswith('registry') and severity >= 50:
                    # 敏感注册表操作(非敏感不计入)
                    _edr_add_event(pid, name or proc_name or 'Unknown.exe', path or proc_path or '',
                                   'registry_sensitive', 10,
                                   'Sensitive registry: {} {}'.format(rule, detail))
                elif _k.startswith('process') and severity >= 60 and re.search(
                        r'schtasks|taskschd|reg\s+add|regedit|vssadmin|bcdedit|wbadmin|cipher\s+/w',
                        (detail or '').lower()):
                    _edr_add_event(pid, name or proc_name or 'Unknown.exe', path or proc_path or '',
                                   'task_sched', 15,
                                   'Persistence/system op: {}'.format(detail))
            except Exception:
                pass

    def _show_alert(self, pid, name, path, score, reasons, done_event):
        """托盘模式:遥测拦截通知(与主防拦截一致), 拦截动作已在 _handle_alert 完成。"""
        try:
            _notify("Threat Alert", "Threat Alert {}".format(name or 'Unknown.exe'),
                    pid=pid, name=name or 'Unknown.exe', path=path)
            _queue_chain_report(pid, name or 'Unknown.exe', path or '',
                              [('Telemetry rule hit', int(score or 0))] + [
                                  (str(r), 0) for r in (reasons or [])[:10]],
                              action='blocked')
        except Exception as e:
            _log(f"[遥测拦截] 通知异常: {e}")
        done_event.set()


class MemoryGuard:
    """内存行为监控(企业级EDR核心能力, 用户态实现):
    每5秒枚举系统全局句柄表(SystemExtendedHandleInformation, 纯用户态API), 检测:
    1) LSASS/关键系统进程读取(mimikatz式凭据窃取) -> lsass_access +15
    2) 跨进程 VM写/远程线程 句柄(注入前兆) -> injection +10
    不读目标内存, 纯观测句柄表; 命中即入EDR账本参与链式判决。"""
    _CRITICAL_TARGETS = {'lsass.exe', 'csrss.exe', 'winlogon.exe', 'services.exe', 'wininit.exe', 'lsm.exe'}
    # 不做进程名白名单(恶意软件可伪装名称)。豁免只看结构关系:
    #   同一exe文件路径(浏览器/IDE多进程) / 父子进程(创建时自然持有句柄) / 系统目录归属(路径非名称)
    _SYSTEM_OWNER_NAMES = set()  # 已弃用名称豁免, 保留空集兼容
    # 进程句柄访问权限掩码
    _VM_READ, _VM_WRITE, _VM_OP, _CREATE_THREAD = 0x10, 0x20, 0x08, 0x02

    def __init__(self, parent_window):
        self._parent = parent_window
        self._stop = threading.Event()
        self._thr = None
        self._flagged = {}          # (owner_pid, target_pid) -> ts
        self._flagged_lock = threading.Lock()
        self._proc_type_idx = None  # 校准出的 PsProcessType 索引

    def start(self):
        if self._thr and self._thr.is_alive():
            return
        self._stop.clear()
        self._thr = threading.Thread(target=self._loop, daemon=True, name='MemoryGuard')
        self._thr.start()
        _hollow_worker_start(self._parent)   # 镂空取证 worker(惰性, 只启一次)
        _log("[内存防护] MemoryGuard 已启动(句柄表轮询: LSASS/注入检测)")
        _endpoint_log("MemoryGuard started")

    def stop(self):
        self._stop.set()

    def _loop(self):
        # 等待系统句柄稳定
        time.sleep(5)
        while not self._stop.is_set():
            try:
                t0 = time.time()
                self._scan_once()
                _dt = time.time() - t0
                if _dt > 1.5:
                    _log("[内存防护] 单轮扫描耗时 {:.1f}s, 略慢".format(_dt))
            except Exception as e:
                _log("[内存防护] 轮询异常: {}".format(e))
            self._stop.wait(5.0)   # 0.3s -> 5s: 全局句柄表枚举单轮达秒级, 0.3s 间隔占空比近100%吃满一核

    # ---------- NT API ----------
    # 句柄表条目布局: 经典文档版 vs Win11新版(实测字段重排), 启动时按字段合法性自动探测
    _LAYOUTS = (
        # (type_off, type_size, pid_off, handle_off, handle_size, acc_off)  esz=40
        {'name': 'classic', 'type': (30, 2), 'pid': 8, 'handle': (16, 8), 'acc': 24},
        {'name': 'win11',   'type': (2, 2),  'pid': 20, 'handle': (28, 4), 'acc': 36},
    )

    def _query_handle_table(self, nt):
        """返回 [(owner_pid, handle_value, granted_access, obj_type_idx)], 失败返回 None。
        esz 由 (need-4)/count 推导; 布局自动探测一次后缓存。"""
        buf = ctypes.create_string_buffer(1 << 22)
        ret_len = ctypes.c_ulong(0)
        rc = 0
        for _ in range(4):
            rc = nt.NtQuerySystemInformation(64, buf, ctypes.sizeof(buf), ctypes.byref(ret_len))
            rc &= 0xFFFFFFFF  # NTSTATUS 以无符号比较(c_long 有符号返回)
            if rc == 0:
                break
            if rc == 0xC0000004:  # STATUS_INFO_LENGTH_MISMATCH
                buf = ctypes.create_string_buffer(min(ret_len.value * 2, 1 << 26))
                continue
            return None
        if rc != 0:
            return None
        raw = buf.raw
        count = int.from_bytes(raw[0:4], 'little')
        ret = ret_len.value
        if count <= 0 or ret <= 4:
            return None
        esz = (ret - 4) // count
        if esz not in (24, 32, 40, 48):
            return None
        layout = getattr(self, '_layout', None)
        if layout is None:
            # 自动探测: 合法(pid 4..500000 且 handle 4字节对齐)比例最高的布局胜出
            best, best_ratio = None, 0.0
            n_probe = min(count, 8000)
            for lay in self._LAYOUTS:
                to_, ts = lay['type']
                ho, hs = lay['handle']
                ok = 0
                for i in range(n_probe):
                    off = 4 + i * esz
                    try:
                        pid, = struct.unpack_from('<I', raw, off + lay['pid'])
                        h, = struct.unpack_from('<Q' if hs == 8 else '<I', raw, off + ho)
                        ti, = struct.unpack_from('<H' if ts == 2 else '<I', raw, off + to_)
                        acc, = struct.unpack_from('<I', raw, off + lay['acc'])
                    except Exception:
                        break
                    if 4 <= pid <= 500000 and h != 0 and (h % 4) == 0 and h < (1 << 32) and ti > 0 and ti < 256 and acc <= 0x1FFFFFF:
                        ok += 1
                ratio = ok / max(1, n_probe)
                if ratio > best_ratio:
                    best, best_ratio = lay, ratio
            self._layout = best or self._LAYOUTS[0]
            _log("[内存防护] 句柄表布局探测: {} (匹配率{:.0%}, esz={})".format(
                self._layout['name'], best_ratio, esz))
        layout = self._layout
        to_, ts = layout['type']
        ho, hs = layout['handle']
        hfmt = '<Q' if hs == 8 else '<I'
        out = []
        for i in range(count):
            off = 4 + i * esz
            try:
                pid, = struct.unpack_from('<I', raw, off + layout['pid'])
                h, = struct.unpack_from(hfmt, raw, off + ho)
                ti, = struct.unpack_from('<H' if ts == 2 else '<I', raw, off + to_)
                acc, = struct.unpack_from('<I', raw, off + layout['acc'])
            except Exception:
                break
            out.append((pid, h, acc, ti))
        return out

    def _calibrate_type_index(self, entries, k32, self_pid):
        """自校准 PsProcessType 的 ObjectTypeIndex: 复制自身伪句柄为真句柄后,
        重新取一次句柄表快照(必须在复制之后取, 否则新句柄不在表里), 在表里找到它。"""
        try:
            k32.DuplicateHandle.restype = ctypes.c_bool
            k32.DuplicateHandle.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
                                            ctypes.POINTER(ctypes.c_void_p), ctypes.c_ulong,
                                            ctypes.c_bool, ctypes.c_ulong]
            k32.GetCurrentProcess.restype = ctypes.c_void_p
            h_cur = k32.GetCurrentProcess()
            dup = ctypes.c_void_p()
            if not k32.DuplicateHandle(h_cur, ctypes.c_void_p(0xFFFFFFFFFFFFFFFF), h_cur,
                                       ctypes.byref(dup), 0, False, 2):
                return None
            hv = dup.value or 0
            nt = ctypes.windll.ntdll
            nt.NtQuerySystemInformation.restype = ctypes.c_long
            fresh = self._query_handle_table(nt) or entries
            k32.CloseHandle(dup)
            for pid, h, acc, ti in fresh:
                if pid == self_pid and (h or 0) == hv:
                    return ti
        except Exception:
            pass
        return None

    def _proc_name_map(self, k32):
        """Toolhelp32 快照: 返回 (pid->image name 小写, pid->ppid)。"""
        class _PROCE32(ctypes.Structure):
            _fields_ = [("dwSize", ctypes.c_ulong), ("cntUsage", ctypes.c_ulong),
                        ("th32ProcessID", ctypes.c_ulong), ("th32DefaultHeap", ctypes.c_void_p),
                        ("th32ModuleID", ctypes.c_ulong), ("cntThreads", ctypes.c_ulong),
                        ("th32ParentProcessID", ctypes.c_ulong), ("pcPriClassBase", ctypes.c_long),
                        ("dwFlags", ctypes.c_ulong), ("szExeFile", ctypes.c_char * 260)]
        k32.CreateToolhelp32Snapshot.restype = ctypes.c_void_p
        snap = k32.CreateToolhelp32Snapshot(0x2, 0)  # TH32CS_SNAPPROCESS
        names, parents = {}, {}
        if not snap or snap == ctypes.c_void_p(-1).value:
            return names, parents
        try:
            pe = _PROCE32()
            pe.dwSize = ctypes.sizeof(_PROCE32)
            k32.Process32First.restype = ctypes.c_bool
            k32.Process32Next.restype = ctypes.c_bool
            ok = k32.Process32First(ctypes.c_void_p(snap), ctypes.byref(pe))
            while ok:
                try:
                    names[pe.th32ProcessID] = pe.szExeFile.decode('utf-8', 'ignore').lower()
                    parents[pe.th32ProcessID] = pe.th32ParentProcessID
                except Exception:
                    pass
                ok = k32.Process32Next(ctypes.c_void_p(snap), ctypes.byref(pe))
        finally:
            k32.CloseHandle(ctypes.c_void_p(snap))
        return names, parents

    def _flag_dedup(self, owner, target):
        key = (owner, target)
        now = time.time()
        with self._flagged_lock:
            if now - self._flagged.get(key, 0) < 600:
                return False
            self._flagged[key] = now
            if len(self._flagged) > 2000:
                self._flagged = {k: t for k, t in self._flagged.items() if now - t < 1800}
            return True

    def _scan_once(self):
        """全表扫描: 只对可疑访问(VM_READ/VM_WRITE/CREATE_THREAD)的进程句柄做
        DuplicateHandle(所有者)->GetProcessId 识别目标, 命中 LSASS/注入即入账本。"""
        nt = ctypes.windll.ntdll
        k32 = ctypes.windll.kernel32
        nt.NtQuerySystemInformation.restype = ctypes.c_long
        k32.OpenProcess.restype = ctypes.c_void_p
        k32.GetProcessId.restype = ctypes.c_ulong
        k32.GetProcessId.argtypes = [ctypes.c_void_p]
        k32.DuplicateHandle.restype = ctypes.c_bool
        k32.DuplicateHandle.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
                                        ctypes.POINTER(ctypes.c_void_p), ctypes.c_ulong,
                                        ctypes.c_bool, ctypes.c_ulong]
        k32.CloseHandle.argtypes = [ctypes.c_void_p]
        k32.GetCurrentProcess.restype = ctypes.c_void_p
        entries = self._query_handle_table(nt)
        if not entries:
            return
        if self._proc_type_idx is None:
            self._proc_type_idx = self._calibrate_type_index(entries, k32, os.getpid())
            if self._proc_type_idx is None:
                return
            _log("[内存防护] 进程对象类型索引校准完成: {}".format(self._proc_type_idx))
            _endpoint_log("MemoryGuard type-index calibrated: {}".format(self._proc_type_idx))
        names, parents = self._proc_name_map(k32)
        self_pid = os.getpid()
        h_cur = k32.GetCurrentProcess()
        # 可疑访问掩码: VM_READ(0x10) | VM_WRITE(0x20) | CREATE_THREAD(0x2)
        SUSP_MASK = 0x32
        owner_proc_h = {}  # owner_pid -> dup handle 句柄缓存(本轮)
        owner_ok = {}      # owner_pid -> 是否通过结构性豁免(True/False)
        # 临时诊断(排查镂空触发链): 每关卡计数, 30s 节流输出一条
        _diag = dict(entries=len(entries), proc=0, susp=0, selfp=0, sysown=0,
                     openfail=0, dupfail=0, selftgt=0, child=0, sameexe=0, inj=0, lsass=0)
        try:
            for pid, h, acc, ti in entries:
                if ti != self._proc_type_idx or not h:
                    continue
                _diag['proc'] += 1
                if not (acc & SUSP_MASK):
                    continue
                _diag['susp'] += 1
                if pid == self_pid:
                    _diag['selfp'] += 1
                    continue  # 自家监控进程的句柄不算(主防开进程句柄是正常工作)
                # 结构性豁免(不看名字): owner 是否系统目录归属
                verdict = owner_ok.get(pid)
                if verdict is None:
                    oname = names.get(pid, '')
                    opath0 = self._proc_path_cached(pid, k32)
                    verdict = not (opath0 and self._is_system_path(opath0))
                    owner_ok[pid] = verdict
                if not verdict:
                    _diag['sysown'] += 1
                    continue
                oname = names.get(pid, '')
                # 打开 owner(DUPLICATE 权限) -> 复制该句柄 -> GetProcessId 识别目标
                oh = owner_proc_h.get(pid)
                if oh is None:
                    oh = k32.OpenProcess(0x0040, False, pid)  # PROCESS_DUP_HANDLE
                    if not oh:
                        owner_proc_h[pid] = False
                        _diag['openfail'] += 1
                        continue
                    owner_proc_h[pid] = oh
                if not oh:
                    continue
                dup = ctypes.c_void_p()
                if not k32.DuplicateHandle(ctypes.c_void_p(oh), ctypes.c_void_p(h), h_cur,
                                           ctypes.byref(dup), 0, False, 2):
                    _diag['dupfail'] += 1
                    continue
                tpid = 0
                try:
                    tpid = k32.GetProcessId(dup) or 0
                finally:
                    k32.CloseHandle(dup)
                if tpid in (0, pid):
                    _diag['selftgt'] += 1
                    continue  # 指向自己/无效: 正常
                tname = names.get(tpid, '')
                # ---- LSASS/关键系统进程访问 ----
                if tname in self._CRITICAL_TARGETS and (acc & (self._VM_READ | self._VM_WRITE)):
                    if self._flag_dedup(pid, tpid):
                        _diag['lsass'] += 1
                        opath = self._proc_path_cached(pid, k32)
                        _edr_add_event(pid, oname or 'Unknown.exe', opath, 'lsass_access', 15,
                                       'Handle to {} with VM access 0x{:x} (credential access)'.format(tname, acc))
                        _endpoint_log("LSASS-ACCESS owner={}({}) -> {}({}) acc=0x{:x}".format(
                            oname, pid, tname, tpid, acc))
                        _notify("Threat Alert", "Threat Alert {}".format(oname or 'Unknown.exe'),
                                pid=pid, name=oname or 'Unknown.exe')
                # ---- 跨进程内存写入/远程线程 ----
                elif (acc & (self._VM_WRITE | self._CREATE_THREAD)) and tname and \
                        tname not in self._CRITICAL_TARGETS:
                    # 结构性豁免(不看名称, 伪装名称无法绕过):
                    # 1) 父->子 / 子->父: 进程创建时自然持有句柄(crashpad/webview2/子进程继承)
                    if parents.get(tpid) == pid or parents.get(pid) == tpid:
                        _diag['child'] += 1
                        continue
                    # 2) 同一exe文件路径(浏览器/IDE多进程协作, 比对路径而非名称)
                    opath = self._proc_path_cached(pid, k32)
                    tpath = self._proc_path_cached(tpid, k32)
                    if opath and tpath and os.path.normcase(opath) == os.path.normcase(tpath):
                        _diag['sameexe'] += 1
                        continue
                    if self._flag_dedup(pid, tpid):
                        _diag['inj'] += 1
                        # 行为打分: 持有VM写/远程线程句柄 = 注入观察信号(+5),
                        # 与链上其他行为(落盘/违规/脚本/LSASS)累积达判决线;
                        # 单凭句柄不直接拦截(crashpad/webview2等合法持有者零误杀)
                        _edr_add_event(pid, oname or 'Unknown.exe', opath or '', 'injection', 5,
                                       'VM-write/thread handle to {}({}) acc=0x{:x} (injection telemetry)'.format(
                                           tname, tpid, acc))
                        _endpoint_log("INJECTION-TELEMETRY owner={}({}) -> {}({}) acc=0x{:x} (+5 观察)".format(
                            oname, pid, tname, tpid, acc))
                        # 镂空防护挂钩: 目标被非父子/非同exe进程持 VM 写句柄 -> 队列延迟内存取证
                        _hollow_note_target(tpid, tname, pid, oname, opath or '')
        finally:
            now = time.time()
            if _diag['proc'] and now - getattr(self, '_diag_ts', 0) > 30:
                self._diag_ts = now
                _endpoint_log("HSCAN-DIAG " + " ".join("{}={}".format(k, v) for k, v in _diag.items()))
            for oh in owner_proc_h.values():
                if oh:
                    try:
                        k32.CloseHandle(ctypes.c_void_p(oh))
                    except Exception:
                        pass

    @staticmethod
    def _is_system_path(p):
        """路径是否系统目录(结构判定, 非名称)。"""
        try:
            pl = os.path.normcase(os.path.abspath(p))
            windir = os.path.normcase(os.environ.get('SystemRoot', 'C:\\Windows'))
            return pl.startswith(windir + os.sep)
        except Exception:
            return False

    def _proc_path_cached(self, pid, k32):
        """owner 进程路径(带缓存), 供账本记录。"""
        cache = getattr(self, '_path_cache', None)
        if cache is None:
            cache = self._path_cache = {}
        ent = cache.get(pid)
        now = time.time()
        if ent and now - ent[1] < 30:
            return ent[0]
        path = ''
        try:
            k32.OpenProcess.restype = ctypes.c_void_p
            k32.QueryFullProcessImageNameW.restype = ctypes.c_bool
            k32.QueryFullProcessImageNameW.argtypes = [ctypes.c_void_p, ctypes.c_ulong,
                                                       ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_ulong)]
            h = k32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
            if h:
                buf = ctypes.create_unicode_buffer(520)
                size = ctypes.c_ulong(520)
                if k32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(size)):
                    path = buf.value or ''
                k32.CloseHandle(h)
        except Exception:
            pass
        if len(cache) > 2048:
            cache.clear()
        cache[pid] = (path, now)
        return path


class MBRGuard:
    """MBR保护:对 \\\\.\\PhysicalDrive0 前512字节做基线快照并周期校验。
    检测到篡改(引导型病毒/勒索软件/恶意驱动)立即告警,支持一键从基线恢复。
    基线仅在首次成功读取时建立,之后不随磁盘内容变化而更新。"""

    def __init__(self, parent_window):
        self._parent = parent_window
        self._stop = threading.Event()
        self._thread = None
        self._baseline = None
        self._baseline_lock = threading.Lock()
        self._alerted = False
        base_dir = os.path.join(BASE_DIR, 'Engine')
        try:
            os.makedirs(base_dir, exist_ok=True)
        except Exception:
            pass
        self._baseline_path = os.path.join(base_dir, 'mbr_guard.bak')

    # ---------------- 底层磁盘读写 ----------------
    def _open_disk(self, access):
        import ctypes
        from ctypes import wintypes
        GENERIC_READ = 0x80000000
        GENERIC_WRITE = 0x40000000
        FILE_SHARE_READ = 0x00000001
        FILE_SHARE_WRITE = 0x00000002
        OPEN_EXISTING = 3
        k32 = ctypes.windll.kernel32
        k32.CreateFileW.restype = wintypes.HANDLE
        k32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                                    ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        h = k32.CreateFileW("\\\\.\\PhysicalDrive0", access, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            None, OPEN_EXISTING, 0, None)
        if not h or h == ctypes.c_void_p(-1).value:
            return None, k32
        return h, k32

    def _read_mbr(self):
        import ctypes
        from ctypes import wintypes
        h, k32 = self._open_disk(0x80000000)
        if not h:
            return None
        try:
            buf = ctypes.create_string_buffer(512)
            read = wintypes.DWORD(0)
            k32.ReadFile.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD,
                                     ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p]
            if not k32.ReadFile(h, buf, 512, ctypes.byref(read), None) or read.value != 512:
                return None
            return buf.raw[:512]
        finally:
            try:
                k32.CloseHandle(h)
            except Exception:
                pass

    def _write_mbr(self, data):
        import ctypes
        from ctypes import wintypes
        h, k32 = self._open_disk(0x40000000)
        if not h:
            return False
        try:
            buf = ctypes.create_string_buffer(bytes(data), 512)
            written = wintypes.DWORD(0)
            k32.WriteFile.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD,
                                      ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p]
            if not k32.WriteFile(h, buf, 512, ctypes.byref(written), None) or written.value != 512:
                return False
            try:
                k32.FlushFileBuffers(h)
            except Exception:
                pass
            return True
        finally:
            try:
                k32.CloseHandle(h)
            except Exception:
                pass

    # ---------------- 基线管理 ----------------
    def _load_or_create_baseline(self):
        with self._baseline_lock:
            if self._baseline is not None:
                return self._baseline
            try:
                if os.path.exists(self._baseline_path):
                    with open(self._baseline_path, 'rb') as f:
                        data = f.read(512)
                    if len(data) == 512:
                        self._baseline = data
                        return data
            except Exception:
                pass
            cur = self._read_mbr()
            if cur is None:
                return None
            self._baseline = cur
            try:
                with open(self._baseline_path, 'wb') as f:
                    f.write(cur)
                _log("[MBR保护] 已建立MBR基线快照")
            except Exception as e:
                _log(f"[MBR保护] 基线保存失败: {e}")
            return cur

    # ---------------- 主循环 ----------------
    def start(self):
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, daemon=True, name='MBRGuard')
        self._thread.start()
        _log("[MBR保护] MBR防护已启动")

    def stop(self):
        self._stop.set()

    def _loop(self):
        fail_count = 0
        while not self._stop.is_set():
            try:
                baseline = self._load_or_create_baseline()
                if baseline is None:
                    # 无管理员权限或磁盘打开失败,降频重试
                    fail_count += 1
                    self._stop.wait(min(300, 30 * fail_count))
                    continue
                fail_count = 0
                cur = self._read_mbr()
                if cur is None:
                    self._stop.wait(60)
                    continue
                if cur != baseline:
                    self._handle_tamper(cur)
            except Exception:
                pass
            self._stop.wait(15)

    def _handle_tamper(self, cur):
        if self._alerted:
            return
        self._alerted = True
        cur_sha = hashlib.sha256(cur).hexdigest()[:16]
        _log(f"[MBR保护] 检测到MBR被篡改! 当前摘要:{cur_sha}")
        _record_interception('MBR保护', 'PhysicalDrive0 (MBR)', '', threat_type='Bootkit/MBR Tampering',
                             confidence=100, engine='MBRGuard', action='alerted',
                             extra='主引导记录被篡改,可能为勒索软件或引导型木马')
        _record_behavior(0, 'MBR篡改', '\\\\.\\PhysicalDrive0', 0, 'MBR被篡改', f'摘要:{cur_sha}')
        # 托盘模式: 自动从安全基线恢复 MBR, 不再弹窗询问
        with self._baseline_lock:
            data = self._baseline
        restored = False
        if data:
            restored = self._write_mbr(data)
        if restored:
            _log("[MBR保护] MBR已从基线自动恢复")
            _record_interception('MBR保护', 'PhysicalDrive0 (MBR)', '', threat_type='Bootkit/MBR Tampering',
                                 confidence=100, engine='MBRGuard', action='restored',
                                 extra='已从安全基线自动恢复MBR')
            _record_behavior(0, 'MBR篡改', '\\\\.\\PhysicalDrive0', 0, 'MBR已恢复', '已从基线恢复主引导记录')
        else:
            _log("[MBR保护] MBR自动恢复失败(需要管理员权限)")
        try:
            _name = _mbr_suspect_name()
            if restored:
                _notify("Threat Alert", "Threat Alert {}, MBR 操作已回滚".format(_name),
                        name=_name)
            else:
                _notify("Threat Alert", "Threat Alert {}, MBR 回滚失败(需要管理员)".format(_name),
                        name=_name)
        except Exception:
            pass


def _mbr_suspect_name():
    """尽力定位最近的可疑活动进程名(MBR 篡改源), 找不到则 Unknown.exe。"""
    try:
        with _g_behavior_lock:
            best, best_ts = None, 0.0
            for node in _g_behavior_tree.values():
                if not node.get('alive'):
                    continue
                nm = (node.get('name') or '').lower()
                p = (node.get('path') or '')
                if not nm or nm in EDR_EXEMPT_NAMES:
                    continue
                if p and is_system_path(p):
                    continue
                if node.get('last_seen', 0) > best_ts:
                    best, best_ts = node.get('name'), node.get('last_seen', 0)
        if best:
            return best
    except Exception:
        pass
    return 'Unknown.exe'


class RealtimeMonitor:
    def __init__(self, parent_window):
        self._parent = parent_window
        self._stop_flag = threading.Event()
        self._threads = []
        self._worker_script = None
        self._known_pids = set()
        self._known_births = {}
        self._start_queue = queue.PriorityQueue(maxsize=512)
        self._chain_pool = ThreadPoolExecutor(max_workers=6,thread_name_prefix='ChainStop')
        self._snapshot_source = None
        self._snapshot_warn_at = 0.0
        self._self_pid = os.getpid()
        self._scan_exts = {'.exe', '.dll', '.sys', '.vbs', '.ps1', '.js', '.bat', '.cmd', '.py', '.pyw', '.scr', '.com', '.ocx', '.msi'}
        self._recent_scanned = {}
        self._dedup_lock = threading.Lock()
        # 已拦截路径登记(重复启动防线): OrderedDict + 上限FIFO回收。
        # 修复: 原为 set 只增不减, 恶意样本每轮换新路径导致无限累积、长跑内存持续增长。
        self._terminated_paths = OrderedDict()
        self._terminated_lock = threading.Lock()
        self._scan_inflight = {}  # path_lower -> 判决开始时间(判决进行中僵尸分支不预杀同胞实例)
        self._edr = None  # 由 PASWWindow 注入 BehaviorEDR 引用
        self._msi_scanned = {}  # msi路径 -> 上次分析时间(防重复扫描内嵌实例)
        self._copy_burst = CopyBurst()
        self._user_allowed = {}  # 用户在扫描弹窗放行的路径 -> 时间(会话内信任1小时)
        self._spawn_queue = queue.Queue()  # 专门Worker: 主循环只投递, 开线程由其统一负责
        self._proc_sem = threading.BoundedSemaphore(64)  # 处理线程并发上限(fork炸弹背压)
        # 挂起扫描: pid -> (handle, monotonic time, path, creation FILETIME)。
        # 句柄必须由本对象持有并兜底释放, 否则进程会被永久冻结。
        self._suspended = {}
        self._suspended_lock = threading.Lock()
        self._no_resume = set()   # 判恶 pid: 只许终止, 永远不许恢复运行
        # 沙箱豁免 (2026-11-28): SevenSandbox 调用器把沙箱内进程 PID 上报到 127.0.0.1:19777,
        # 主防收集后全线豁免 —— 沙箱内是"已被虚拟化运行"的实例, 主防不得击杀(否则沙箱和主防互杀)
        self._sandbox_pids = {}  # pid -> 登记时间
        self._sandbox_pids_lock = threading.Lock()
        self._sandbox_listen_port = 19777  # SevenSandbox 默认上报端口(未用 -p 覆盖)
        self._virtualized_paths = set()  # 已虚拟化运行的文件路径(lower)
        self._sandbox_exempt_logged = set()  # 豁免日志去重(pid)
        self._vz_sessions = {}  # path_lower -> {'pids':set, 't':启动时间}: 沙箱实例会话(PID全退出->解除豁免)
        self._vz_sessions_lock = threading.Lock()
        self._init_native()
        self._seed_known_processes()

    def _spawn_worker(self):
        """专门Worker: 统一为每个新进程创建处理线程(主循环只入队, 不在轮询里直接开线程)。
        背压: 最多同时64个处理线程(fork炸弹防线), 超出的任务在队列排队等槽位释放。"""
        while not self._stop_flag.is_set():
            try:
                item = self._spawn_queue.get(timeout=0.5)
            except Exception:
                continue
            if item is None:
                break
            while not self._proc_sem.acquire(timeout=0.5):
                if self._stop_flag.is_set():
                    self._spawn_queue.put(item)
                    return
            try:
                threading.Thread(target=self._on_new_process_slot, args=item, daemon=True).start()
            except Exception:
                self._proc_sem.release()

    def _on_new_process_slot(self, pid, name, path, ppid, ppinfo, born=0):
        try:
            if born and self._known_births.get(pid,born)!=born:
                return
            self._on_new_process(pid, name, path, ppid, ppinfo, born)
        finally:
            self._proc_sem.release()
            # 兜底: 处理链任何异常都不能让挂起进程永久冻结
            self._release_suspended(pid,resume=True,born=born)

    def _init_native(self):
        self._native_ok = False
        try:
            import ctypes
            from ctypes import wintypes
            self._k32 = ctypes.windll.kernel32
            self._ntdll = ctypes.windll.ntdll
            self._k32.OpenProcess.restype = wintypes.HANDLE
            self._k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
            self._k32.CloseHandle.argtypes = [wintypes.HANDLE]
            self._k32.TerminateProcess.restype = wintypes.BOOL
            self._k32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
            self._k32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
            self._k32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
            self._k32.Process32FirstW.restype = wintypes.BOOL
            self._k32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
            self._k32.Process32NextW.restype = wintypes.BOOL
            self._k32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
            self._k32.QueryFullProcessImageNameW.restype = wintypes.BOOL
            self._k32.QueryFullProcessImageNameW.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]
            self._ntdll.NtSuspendProcess.restype = ctypes.c_long
            self._ntdll.NtSuspendProcess.argtypes = [wintypes.HANDLE]
            self._ntdll.NtResumeProcess.restype = ctypes.c_long
            self._ntdll.NtResumeProcess.argtypes = [wintypes.HANDLE]
            self._ntdll.NtQueryInformationProcess.restype = ctypes.c_long
            self._ntdll.NtQueryInformationProcess.argtypes = [wintypes.HANDLE, ctypes.c_ulong, ctypes.c_void_p, ctypes.c_ulong, ctypes.POINTER(ctypes.c_ulong)]
            self._k32.ReadProcessMemory.restype = wintypes.BOOL
            self._k32.ReadProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
            self._k32.IsWow64Process.restype = wintypes.BOOL
            self._k32.IsWow64Process.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.BOOL)]
            class _PE32(ctypes.Structure):
                _fields_ = [("dwSize", wintypes.DWORD),
                            ("cntUsage", wintypes.DWORD),
                            ("th32ProcessID", wintypes.DWORD),
                            ("th32DefaultHeapID", ctypes.POINTER(ctypes.c_ulong)),
                            ("th32ModuleID", wintypes.DWORD),
                            ("cntThreads", wintypes.DWORD),
                            ("th32ParentProcessID", wintypes.DWORD),
                            ("pcPriClassBase", ctypes.c_long),
                            ("dwFlags", wintypes.DWORD),
                            ("szExeFile", wintypes.WCHAR * 260)]
            self._PE32 = _PE32
            try:
                self._k32.OpenProcessToken.restype = wintypes.BOOL
                self._k32.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
                self._advapi32 = ctypes.windll.advapi32
                self._advapi32.LookupPrivilegeValueW.restype = wintypes.BOOL
                self._advapi32.LookupPrivilegeValueW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_longlong)]
                self._advapi32.AdjustTokenPrivileges.restype = wintypes.BOOL
                self._advapi32.AdjustTokenPrivileges.argtypes = [wintypes.HANDLE, wintypes.BOOL, ctypes.c_void_p, wintypes.DWORD, wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
                self._advapi32.DuplicateTokenEx.restype = wintypes.BOOL
                self._advapi32.DuplicateTokenEx.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
                self._k32.SetThreadToken.restype = wintypes.BOOL
                self._k32.SetThreadToken.argtypes = [ctypes.POINTER(wintypes.HANDLE), wintypes.HANDLE]
                class _LUID(ctypes.Structure):
                    _fields_ = [("LowPart", wintypes.DWORD), ("HighPart", ctypes.c_long)]
                class _TOKEN_PRIVILEGES(ctypes.Structure):
                    _fields_ = [("PrivilegeCount", wintypes.DWORD),
                                ("Luid", _LUID),
                                ("Attributes", wintypes.DWORD)]
                hToken = wintypes.HANDLE()
                if self._k32.OpenProcessToken(self._k32.GetCurrentProcess(), 0x0020, ctypes.byref(hToken)):
                    luid = _LUID()
                    if self._advapi32.LookupPrivilegeValueW(None, "SeDebugPrivilege", ctypes.byref(luid)):
                        tp = _TOKEN_PRIVILEGES()
                        tp.PrivilegeCount = 1
                        tp.Luid = luid
                        tp.Attributes = 0x00000002
                        self._advapi32.AdjustTokenPrivileges(hToken, False, ctypes.byref(tp), ctypes.sizeof(tp), None, None)
                    self._k32.CloseHandle(hToken)
            except:
                pass
            self._system_token = None
            try:
                snap = self._k32.CreateToolhelp32Snapshot(0x00000002, 0)
                _pe32 = self._PE32()
                _pe32.dwSize = ctypes.sizeof(self._PE32)
                _wl_pid = 0
                if self._k32.Process32FirstW(snap, ctypes.byref(_pe32)):
                    while True:
                        _n = _pe32.szExeFile
                        if _n and _n.lower() == 'winlogon.exe':
                            _wl_pid = _pe32.th32ProcessID
                            break
                        if not self._k32.Process32NextW(snap, ctypes.byref(_pe32)):
                            break
                self._k32.CloseHandle(snap)
                if _wl_pid:
                    _h_wl = self._k32.OpenProcess(0x0400, False, _wl_pid)
                    if _h_wl:
                        _h_tok = wintypes.HANDLE()
                        if self._k32.OpenProcessToken(_h_wl, 0x0002, ctypes.byref(_h_tok)):
                            _h_dup = wintypes.HANDLE()
                            if self._advapi32.DuplicateTokenEx(_h_tok, 0x0200, None, 2, 2, ctypes.byref(_h_dup)):
                                self._system_token = _h_dup.value
                            self._k32.CloseHandle(_h_tok)
                        self._k32.CloseHandle(_h_wl)
            except:
                pass
            self._native_ok = True
        except Exception:
            self._native_ok = False

    def _seed_known_processes(self):
        self._process_delta(self._enum_processes_lite())

    def _enum_processes(self):
        rows = self._enum_processes_lite()
        return {pid:(name,self._get_process_path(pid),ppid)
                for pid,(name,_,ppid) in rows.items()}

    def _enum_processes_lite(self):
        if not self._native_ok:
            return {}
        try:
            return process_snapshot()
        except (OSError,ValueError):
            return {}

    def _process_delta(self, current):
        # A failed read is not a mass exit. Seed the first complete pass without
        # treating the whole desktop as newly launched.
        if not current:
            return set()
        pids = set(current)
        initial = self._snapshot_source is None
        if self._snapshot_source != current.source:
            self._snapshot_source = current.source
            _endpoint_log(f'PROCESS-SNAPSHOT source={current.source} rows={len(pids)}')
        reused = current.reused(self._known_births)
        exited = (self._known_pids - pids) | reused
        new = (pids - self._known_pids) | reused
        for pid in exited:
            _mark_process_exited(pid)
        self._known_pids = pids
        self._known_births = current.births
        if initial:
            return set()
        return new

    def _get_process_path(self, pid, *, born=0):
        try:
            h = self._k32.OpenProcess(0x1000, False, pid)
            if not h:
                return ""
            try:
                if not _same_process_birth(h,born):
                    return ""
                buf = ctypes.create_unicode_buffer(32768)
                size = ctypes.c_ulong(len(buf))
                return buf.value if self._k32.QueryFullProcessImageNameW(h,0,buf,ctypes.byref(size)) else ""
            finally:
                self._k32.CloseHandle(h)
        except Exception:
            return ""

    _CMDLINE_SCRIPT_NAMES = {'powershell.exe', 'pwsh.exe', 'cmd.exe', 'powershell_ise.exe'}
    _CMDLINE_SCRIPT_EXTS = {'.bat', '.cmd', '.ps1', '.vbs', '.js'}
    _DANGEROUS_EXE_NAMES = {
        'reg.exe', 'regedit.exe', 'taskkill.exe', 'diskpart.exe',
        'dism.exe', 'bcdedit.exe', 'bcdboot.exe', 'vssadmin.exe',
        'wbadmin.exe', 'fsutil.exe', 'format.com', 'cipher.exe',
        'takeown.exe', 'icacls.exe', 'netsh.exe',
        'at.exe', 'regsvr32.exe', 'rundll32.exe',
        'mshta.exe', 'certutil.exe', 'bitsadmin.exe', 'wmic.exe',
        'shutdown.exe', 'attrib.exe', 'erase.exe',
    }  # sc.exe/schtasks.exe 为系统合法管理工具, 不再列入终止判定(一直误报)

    _DANGEROUS_CMDS = [
        'taskkill', 'reg ', 'reg.exe', 'dism', 'bcdedit', 'bcdboot',
        'efi', 'diskpart', 'clean', 'del ', 'del/', 'rmdir', 'rd ',
        'rd/', 'remove-item', 'ri ', 'erase', 'format', 'cipher /w',
        'cipher/w', 'vssadmin', 'wbadmin', 'fsutil', 'takeown',
        'icacls', 'attrib', 'netsh',
        'at ', 'crontab', 'regsvr32', 'rundll32', 'mshta', 'certutil',
        'bitsadmin', 'wmic', 'shutdown', 'reg add', 'reg delete',
        'reg import', 'reg load', 'reg restore', 'reg save',
    ]  # 同上: sc/schtasks 命令行不再触发终止判定

    _DANGEROUS_PATTERNS = [
        'registry', 'autorun', 'startup', 'currentversion\\run',
        'currentversion/run', 'hklm', 'hkcu', 'hkey_',
        'inject', 'reflective', 'assembly::load', 'iex(',
        'invoke-expression', 'downloadstring', 'downloadfile',
        'start-process', 'hidden', '-enc ', '-encodedcommand',
        '-e ', '-w hidden', 'bypass', 'noprofile', 'exec',
        'frombase64string', ' decompress', 'gzstream', 'deflate',
    ]  # schtask/schedule/task scheduler/at 模式一并移除, 同为误报源

    # 命令行/注册表/组策略/PowerShell/系统工具 → 行为链分类
    _OP_CATEGORY = {
        'cmd.exe': '命令行解释器', 'command.com': '命令行解释器',
        'powershell.exe': 'PowerShell执行', 'pwsh.exe': 'PowerShell执行',
        'powershell_ise.exe': 'PowerShell执行', 'wscript.exe': '脚本解释器',
        'cscript.exe': '脚本解释器', 'mshta.exe': 'HTA执行',
        'rundll32.exe': 'DLL调用', 'regsvr32.exe': 'DLL注册',
        'reg.exe': '注册表操作', 'regedit.exe': '注册表操作', 'regedt32.exe': '注册表操作',
        'regini.exe': '注册表操作',
        'schtasks.exe': '计划任务操作', 'at.exe': '计划任务操作',
        'sc.exe': '系统服务操作', 'net.exe': '系统服务操作', 'net1.exe': '系统服务操作',
        'netsh.exe': '网络配置操作', 'wmic.exe': 'WMI系统操作',
        'taskkill.exe': '进程终止操作', 'tskill.exe': '进程终止操作',
        'bcdedit.exe': '引导配置操作', 'bcdboot.exe': '引导配置操作',
        'diskpart.exe': '磁盘操作', 'vssadmin.exe': '卷影副本操作',
        'wbadmin.exe': '备份/恢复操作', 'fsutil.exe': '文件系统操作',
        'cipher.exe': '文件加密操作', 'format.com': '格式化操作',
        'shutdown.exe': '系统关机操作',
        'gpupdate.exe': '组策略操作', 'gpresult.exe': '组策略操作',
        'secedit.exe': '组策略/安全策略操作', 'lgpo.exe': '组策略操作',
        'certutil.exe': '证书工具操作', 'certreq.exe': '证书工具操作',
        'bitsadmin.exe': '后台传输操作', 'attrib.exe': '文件属性操作',
        'icacls.exe': 'ACL权限操作', 'takeown.exe': '所有权操作',
        'curl.exe': '网络下载操作', 'wget.exe': '网络下载操作',
    }

    def _classify_proc_op(self, name, path, pid, cmdline=None):
        """识别cmd/powershell/注册表/组策略/系统工具类操作,返回(动作名, 详情)或None。"""
        try:
            n = (name or os.path.basename(path or '')).lower()
            cat = self._OP_CATEGORY.get(n)
            if not cat:
                return None
            cmdline = cmdline or self._get_process_cmdline(pid)
            detail = cmdline[:300] if cmdline else f'路径: {path}'
            return (cat, detail)
        except Exception:
            return None

    def _get_process_cmdline(self, pid):
        try:
            import ctypes
            from ctypes import wintypes
            PROCESS_QUERY_INFORMATION = 0x0400
            PROCESS_VM_READ = 0x0010
            h = self._k32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid)
            if not h:
                return ""
            try:
                is_wow64 = wintypes.BOOL(0)
                self._k32.IsWow64Process(h, ctypes.byref(is_wow64))
                if is_wow64.value:
                    wow64_peb = ctypes.c_void_p()
                    status = self._ntdll.NtQueryInformationProcess(
                        h, 26, ctypes.byref(wow64_peb), ctypes.sizeof(wow64_peb), None)
                    if status != 0 or not wow64_peb.value:
                        return ""
                    peb_addr = wow64_peb.value
                    proc_params_addr = peb_addr + 0x10
                    params_ptr = ctypes.c_uint32()
                    if not self._k32.ReadProcessMemory(h, ctypes.c_void_p(proc_params_addr),
                                                        ctypes.byref(params_ptr), ctypes.sizeof(params_ptr), None):
                        return ""
                    if not params_ptr.value:
                        return ""
                    cmd_len_addr = params_ptr.value + 0x40
                    cmd_buf_ptr_addr = params_ptr.value + 0x44
                    cmd_len = ctypes.c_ushort()
                    if not self._k32.ReadProcessMemory(h, ctypes.c_void_p(cmd_len_addr),
                                                        ctypes.byref(cmd_len), ctypes.sizeof(cmd_len), None):
                        return ""
                    if cmd_len.value == 0 or cmd_len.value > 32768:
                        return ""
                    cmd_buf_ptr = ctypes.c_uint32()
                    if not self._k32.ReadProcessMemory(h, ctypes.c_void_p(cmd_buf_ptr_addr),
                                                        ctypes.byref(cmd_buf_ptr), ctypes.sizeof(cmd_buf_ptr), None):
                        return ""
                    if not cmd_buf_ptr.value:
                        return ""
                    cmd_buf = ctypes.create_unicode_buffer(cmd_len.value // 2 + 1)
                    if not self._k32.ReadProcessMemory(h, ctypes.c_void_p(cmd_buf_ptr.value),
                                                        cmd_buf, cmd_len.value, None):
                        return ""
                    result = cmd_buf.value
                else:
                    class _PROCESS_BASIC_INFORMATION(ctypes.Structure):
                        _fields_ = [("Reserved1", ctypes.c_void_p),
                                    ("PebBaseAddress", ctypes.c_void_p),
                                    ("Reserved2_0", ctypes.c_void_p),
                                    ("Reserved2_1", ctypes.c_void_p),
                                    ("UniqueProcessId", ctypes.c_void_p),
                                    ("Reserved3", ctypes.c_void_p)]
                    pbi = _PROCESS_BASIC_INFORMATION()
                    status = self._ntdll.NtQueryInformationProcess(
                        h, 0, ctypes.byref(pbi), ctypes.sizeof(pbi), None)
                    if status != 0 or not pbi.PebBaseAddress:
                        return ""
                    peb_addr = pbi.PebBaseAddress
                    proc_params_addr = peb_addr + 0x20
                    params_ptr = ctypes.c_void_p()
                    if not self._k32.ReadProcessMemory(h, ctypes.c_void_p(proc_params_addr),
                                                        ctypes.byref(params_ptr), ctypes.sizeof(params_ptr), None):
                        return ""
                    if not params_ptr.value:
                        return ""
                    cmd_len_addr = params_ptr.value + 0x70
                    cmd_buf_addr = params_ptr.value + 0x78
                    cmd_len = ctypes.c_ushort()
                    if not self._k32.ReadProcessMemory(h, ctypes.c_void_p(cmd_len_addr),
                                                        ctypes.byref(cmd_len), ctypes.sizeof(cmd_len), None):
                        return ""
                    if cmd_len.value == 0 or cmd_len.value > 32768:
                        return ""
                    # The x64 UNICODE_STRING stores a pointer here, not inline text.
                    cmd_ptr = ctypes.c_void_p()
                    if (cmd_len.value % 2 or not self._k32.ReadProcessMemory(
                            h, ctypes.c_void_p(cmd_buf_addr), ctypes.byref(cmd_ptr),
                            ctypes.sizeof(cmd_ptr), None) or not cmd_ptr.value):
                        return ""
                    cmd_buf = ctypes.create_unicode_buffer(cmd_len.value // 2 + 1)
                    if not self._k32.ReadProcessMemory(h, cmd_ptr, cmd_buf, cmd_len.value, None):
                        return ""
                    result = cmd_buf.value
                if result:
                    printable = sum(1 for c in result if c.isprintable() or c in '\t\r\n')
                    if len(result) > 0 and printable / len(result) < 0.5:
                        return ""
                return result
            finally:
                self._k32.CloseHandle(h)
        except:
            return ""

    def _cmd_hit_benign(self, hit, cl):
        """命中后的上下文白名单: 只读子命令/无强破坏标志不判危险(降误杀)。
        返回 True=放行(False positive), False=仍按危险处置。"""
        try:
            h = (hit or '').lower()
            if h.startswith('reg'):
                # reg query/compare 只读放行; 出现任意写子命令仍判危险
                if re.search(r'\breg(\.exe)?\s+(query|compare)\b', cl) and \
                        not re.search(r'\breg(\.exe)?\s+(add|delete|import|load|restore|save|unload|copy)\b', cl):
                    return True
            if h in ('del', 'rmdir', 'rd', 'erase'):
                # 无递归/静默标志的单文件删除不杀(用户正常 del a.txt)
                if not re.search(r'(\s|/)+(s|q)\b|/-s\b|recurse|-force', cl):
                    return True
            if h == 'at':
                # 仅 'at' 位于命令起始/分隔符后且带参数才算计划任务持久化
                if not re.search(r'(^|[&|>;]\s*)at(\.exe)?\s+\S', cl):
                    return True
        except Exception:
            return False
        return False

    def _check_dangerous_command(self, cmdline):
        if not cmdline:
            return None
        cl = cmdline.lower().strip()
        cl_no_space = cl.replace(' ', '').replace('\t', '')
        cl_deobf = cl.replace('^', '').replace('`', '').replace('"', '').replace("'", "")
        cl_deobf = re.sub(r'[{}\[\]()]', '', cl_deobf)
        checks = [cl, cl_no_space, cl_deobf, cl_deobf.replace(' ', '')]
        for check in checks:
            for cmd in self._DANGEROUS_CMDS:
                if cmd in check:
                    # 命中后做上下文白名单复核(reg query/无标志del/非起始at放行)
                    if cmd.strip() and self._cmd_hit_benign(cmd, cl):
                        continue
                    return cmd.strip()
            for pat in self._DANGEROUS_PATTERNS:
                if pat in check:
                    return pat
        return None

    def _suspend_process(self, pid):
        try:
            h = self._k32.OpenProcess(0x0800, False, pid)
            if h:
                self._ntdll.NtSuspendProcess(h)
                self._k32.CloseHandle(h)
                return True
        except:
            pass
        return False

    def _resume_process(self, pid):
        try:
            h = self._k32.OpenProcess(0x0800, False, pid)
            if h:
                self._ntdll.NtResumeProcess(h)
                self._k32.CloseHandle(h)
        except:
            pass

    def _pid_in_snapshot(self, pid):
        """进程是否还在系统快照里 (OpenProcess 对沙箱内进程会返回 err87, 用 Toolhelp 判定)。"""
        try:
            pid = int(pid)
            snap = self._k32.CreateToolhelp32Snapshot(0x2, 0)
            if not snap or snap == ctypes.c_void_p(-1).value:
                return True  # 快照失败: 保守当活着, 不误解除豁免
            class _PE(ctypes.Structure):
                _fields_ = [("dwSize", ctypes.c_uint32), ("cntUsage", ctypes.c_uint32),
                            ("th32ProcessID", ctypes.c_uint32), ("th32DefaultHeapID", ctypes.c_size_t),
                            ("th32ModuleID", ctypes.c_uint32), ("cntThreads", ctypes.c_uint32),
                            ("th32ParentProcessID", ctypes.c_uint32), ("pcPriClassBase", ctypes.c_int32),
                            ("dwFlags", ctypes.c_uint32), ("szExeFile", ctypes.c_wchar * 260)]
            pe = _PE()
            pe.dwSize = ctypes.sizeof(pe)
            found = False
            try:
                ok = self._k32.Process32FirstW(ctypes.c_void_p(snap), ctypes.byref(pe))
                while ok:
                    if pe.th32ProcessID == pid:
                        found = True
                        break
                    ok = self._k32.Process32NextW(ctypes.c_void_p(snap), ctypes.byref(pe))
            finally:
                self._k32.CloseHandle(ctypes.c_void_p(snap))
            return found
        except Exception:
            return True  # 异常保守当活着

    def _vz_session_watch_loop(self):
        """虚拟化会话守护: session 里全部沙箱 PID 退出 -> 解除该路径豁免+拦截+扫描去重,
        下次运行重新评分虚拟化 (2026-11-28 用户要求: 沙箱PID退出后再启动再次沙箱)。"""
        while not self._stop_flag.is_set():
            try:
                with self._vz_sessions_lock:
                    done = [p for p, s in self._vz_sessions.items()
                            if s.get('pids') and not any(self._pid_in_snapshot(q) for q in s['pids'])]
                    for p in done:
                        self._vz_sessions.pop(p, None)
                for p in done:
                    with self._terminated_lock:
                        self._virtualized_paths.discard(p)
                        self._terminated_paths.pop(p, None)
                    with self._dedup_lock:
                        # _recent_scanned 的键是原始大小写路径, session 键是 lower; 全量匹配清除
                        for _sk in [k for k in self._recent_scanned if str(k).lower() == p]:
                            self._recent_scanned.pop(_sk, None)
                    _log("[虚拟化] 沙箱实例已全部退出, 解除 {} 豁免 (下次运行将再次虚拟化)".format(p))
            except Exception:
                pass
            self._stop_flag.wait(2)

    def _pid_alive(self, pid):
        """进程是否仍存活(SYNCHRONIZE + WaitForSingleObject 0)。"""
        try:
            SYNCHRONIZE = 0x00100000
            QUERY_LIMITED = 0x1000
            WAIT_TIMEOUT = 0x00000102
            h = self._k32.OpenProcess(SYNCHRONIZE | QUERY_LIMITED, False, int(pid))
            if not h:
                return False
            try:
                return self._k32.WaitForSingleObject(h, 0) == WAIT_TIMEOUT
            finally:
                self._k32.CloseHandle(h)
        except Exception:
            return False

    def _endpoint_secondary_check(self, path, name='', pid=0, ppid=0):
        """端点二次研判:引擎判白后端点仍独立检查, 不做单点判决。
        返回 None=放行; (reason, score)=端点拦截。
        受信签名直接放行; EDR静态评分>=70拦截; 40~69记入事件账本参与链式累积。"""
        try:
            if not path or not os.path.exists(path):
                return None
            signer = None
            try:
                signer = _extract_signer(path)
            except Exception:
                signer = None
            if signer:
                _sl = signer.lower()
                if any(t in _sl for t in _TRUSTED_SIGNER_TOKENS):
                    return None
            _edr = self._edr
            score, reasons = 0, []
            if _edr is not None:
                try:
                    score, reasons = _edr.score_quick(int(pid or 0), name or os.path.basename(path), path, int(ppid or 0))
                except Exception:
                    score, reasons = 0, []
            if score >= EDR_SCORE_THRESHOLD:
                reason = 'Endpoint secondary verdict: score={} | {}'.format(score, ' | '.join(str(r) for r in reasons[:5]))
                _log("[端点研判] 引擎判白但端点独立研判拦截: {} 评分{} {}".format(
                    os.path.basename(path), score, reasons[:5]))
                _endpoint_log("SECONDARY-BLOCK {}({}) score={} | {}".format(
                    name or os.path.basename(path), pid, score, ' | '.join(str(r) for r in reasons[:5])))
                return reason, score
            if score >= 40:
                # 未达拦截线: 记入事件账本, 链式累积仍可能触发回滚(不放行也不拦截)
                _edr_add_event(int(pid or 0), name or os.path.basename(path), path, 'violation', 5,
                               'Endpoint static score {} ({})'.format(score, '; '.join(str(r) for r in reasons[:3])))
                _endpoint_log("SECONDARY-SUSPICIOUS {}({}) score={} 记入账本 | {}".format(
                    name or os.path.basename(path), pid, score, ' | '.join(str(r) for r in reasons[:3])))
            return None
        except Exception as e:
            _log("[端点研判] 异常: {}".format(e))
            return None

    def _is_sandbox_pid(self, pid):
        """SevenSandbox 上报的沙箱内进程 -> 主防全线豁免(登记24小时后过期防PID复用)。"""
        try:
            pid = int(pid)
        except Exception:
            return False
        try:
            with self._sandbox_pids_lock:
                t = self._sandbox_pids.get(pid)
            if t is None:
                return False
            if time.time() - t > 86400:
                with self._sandbox_pids_lock:
                    self._sandbox_pids.pop(pid, None)
                return False
            return True
        except Exception:
            return False

    def _sandbox_pid_listener(self):
        """监听 SevenSandbox 上报端口(默认19777): 每个沙箱内进程启动后发一行一个 PID。
        收到的 PID 进入 _sandbox_pids -> _terminate_process/_process_loop 全线豁免。"""
        import socket
        port = getattr(self, '_sandbox_listen_port', 19777)
        while not self._stop_flag.is_set():
            srv = None
            try:
                srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                srv.bind(('127.0.0.1', port))
                srv.listen(8)
                srv.settimeout(1.0)
                _log("[沙箱] PID 上报监听已启动 127.0.0.1:{} (沙箱内进程全线豁免)".format(port))
                while not self._stop_flag.is_set():
                    try:
                        conn, _addr = srv.accept()
                    except socket.timeout:
                        continue
                    except OSError:
                        break
                    try:
                        conn.settimeout(2)
                        buf = b''
                        while len(buf) < 4096:
                            chunk = conn.recv(1024)
                            if not chunk:
                                break
                            buf += chunk
                            if b'\n' in buf:
                                break
                        for line in buf.decode('ascii', 'ignore').splitlines():
                            line = line.strip()
                            if line.isdigit():
                                spid = int(line)
                                with self._sandbox_pids_lock:
                                    self._sandbox_pids[spid] = time.time()
                                    if len(self._sandbox_pids) > 512:
                                        for _old, _t in sorted(self._sandbox_pids.items(),
                                                               key=lambda x: x[1])[:len(self._sandbox_pids) - 384]:
                                            self._sandbox_pids.pop(_old, None)
                                _log("[沙箱] 沙箱进程 PID={} 已登记豁免".format(spid))
                    except Exception:
                        pass
                    finally:
                        try:
                            conn.close()
                        except Exception:
                            pass
                srv.close()
            except Exception as e:
                _log("[沙箱] PID 监听异常: {} (5s后重试)".format(e))
                try:
                    if srv:
                        srv.close()
                except Exception:
                    pass
                self._stop_flag.wait(5)

    def _terminate_process(self, pid, *, born=0):
        _impersonated = False
        try:
            # 沙箱豁免(中心收口): SevenSandbox 上报的沙箱内进程一律不终止,
            # 覆盖所有调用方(僵尸击杀/快速拦截/链终止/看门狗/威胁标签) —— 主防不与沙箱对抗
            if self._is_sandbox_pid(pid):
                if pid not in self._sandbox_exempt_logged:
                    self._sandbox_exempt_logged.add(pid)
                    if len(self._sandbox_exempt_logged) > 256:
                        self._sandbox_exempt_logged.clear()
                    _log("[沙箱] 豁免沙箱进程 PID={} (虚拟化实例不终止)".format(pid))
                return False, 0
            # Sandboxie 服务/基础设施强制豁免 (SBIE2204 根因: RpcSs/DcomLaunch 被连坐击杀)
            try:
                _sbp = self._get_process_path(int(pid))
                if _is_sandboxie_critical(_sbp):
                    if pid not in self._sandbox_exempt_logged:
                        self._sandbox_exempt_logged.add(pid)
                        if len(self._sandbox_exempt_logged) > 256:
                            self._sandbox_exempt_logged.clear()
                        _log("[沙箱] 豁免 Sandboxie 基础设施 PID={} [{}] (服务强制保留)".format(pid, _sbp))
                    return False, 0
                if _is_boxed_path(_sbp):
                    _log("[沙箱] 豁免盒子内进程 PID={} [{}] (虚拟化实例路径豁免)".format(pid, _sbp))
                    return False, 0
            except Exception:
                pass
            _impersonated = False
            if self._system_token:
                _impersonated = self._k32.SetThreadToken(None, self._system_token)
            _used_access = 0x1001 if born else 0x0001
            h = self._k32.OpenProcess(_used_access, False, pid)
            if not h:
                h = self._k32.OpenProcess(0x0401, False, pid)
                _used_access = 0x0401
            if _impersonated:
                self._k32.SetThreadToken(None, None)
            if not h:
                return False, 0
            try:
                if not _same_process_birth(h,born):
                    return False, 0
                return bool(self._k32.TerminateProcess(h, 1)), _used_access
            finally:
                self._k32.CloseHandle(h)
        except:
            if _impersonated:
                try: self._k32.SetThreadToken(None, None)
                except: pass
            return False, 0

    _CHAIN_STOP_NAMES = {'explorer.exe','cmd.exe','powershell.exe','pwsh.exe','services.exe','lsass.exe','wininit.exe','csrss.exe','smss.exe','winlogon.exe','conhost.exe','sihost.exe','taskhostw.exe','userinit.exe','dwm.exe','fontdrvhost.exe','runtimebroker.exe','applicationframehost.exe','shellexperiencehost.exe','searchhost.exe','startmenuexperiencehost.exe','textinputhost.exe'}

    # _terminated_paths 上限: 超出按插入序淘汰最旧条目(每轮换新路径的恶意样本撑不爆内存,
    # 正常场景下 4096 个已拦截路径足够覆盖会话内全部重复启动防线)
    _TERMINATED_PATHS_MAX = 4096

    # full模式(银狐式整链拦截)仅豁免真·系统核心进程; cmd/powershell等解释器视为攻击链一环
    _SYS_CORE_STOP_NAMES = {'system', 'smss.exe', 'csrss.exe', 'wininit.exe', 'services.exe',
                            'lsass.exe', 'winlogon.exe', 'explorer.exe', 'sihost.exe',
                            'taskhostw.exe', 'userinit.exe', 'dwm.exe', 'ctfmon.exe',
                            'fontdrvhost.exe'}

    _IDE_NAMES = {'code.exe', 'code - insiders.exe', 'devenv.exe', 'idea64.exe',
                  'idea.exe', 'pycharm64.exe', 'pycharm.exe', 'webstorm64.exe',
                  'goland64.exe', 'clion64.exe', 'rider64.exe', 'phpstorm64.exe',
                  'rubymine64.exe', 'datagrip64.exe', 'studio64.exe',
                  'trae.exe', 'trae cn.exe', 'trae solo cn.exe', 'cursor.exe',
                  'windsurf.exe', 'zed.exe', 'atom.exe', 'sublime_text.exe',
                  'notepad++.exe', 'vim.exe', 'emacs.exe', 'gvim.exe'}

    # 自家产品组件(名称+产品路径双匹配才豁免,防目录名伪装绕过)
    _SELF_PRODUCT_NAMES = {'sevenengine.exe', 'sevenmain.exe', 'sevenhips.exe', 'sevenedr.exe',
                           'sevenwatch.exe', 'sevenprotect.exe', 'sevenfile.exe', 'sevensystemprotect.exe',
                           'sevenprocessprotect.exe', 'sevenendpoint.exe', 'sevenend.exe',
                           'sevenendpointsecurity.exe', 'sevenendpointui.exe', 'pedefenseserver.exe',
                           'pedefense.exe', 'drvinstall.exe', 'sevenui.exe', 'sevenscanner.exe'}
    _SELF_PATH_TOKENS = ('sevenendpointsecurity', 'sevenhips', 'sevenedr', 'sevenwatch',
                         'sevenprotect', 'sevenmain', 'sevenengine')

    # 宿主/解释器豁免(与 _handle_new_process 豁免清单保持一致, 防快速拦截误杀)
    _SELF_EXEMPT_NAMES = {'pedefenseserver.exe', 'pedefense.exe', 'pasw.exe',
                          'sevenendpointsecurity.exe', 'sevenendpoint.exe', 'sevenend.exe'}
    _PY_EXEMPT_NAMES = {'python.exe', 'pythonw.exe', 'python3.exe', 'python3.13.exe',
                        'python3.12.exe', 'python314.exe', 'python313.exe', 'python312.exe',
                        'python311.exe', 'python310.exe', 'py.exe', 'pyw.exe'}

    def _fast_kill_allowed(self, name, path, ppid, debug=False):
        """快速拦截前的廉价豁免核验(必须与 _handle_new_process 的豁免清单完全一致)。
        返回 True = 可以快速击杀。"""
        try:
            if not path:
                return False
            _pl = path.lower()
            _fname = (os.path.basename(path) or name or '').lower()
            _ext = os.path.splitext(_fname)[1].lower()
            if _ext not in self._scan_exts:
                if debug: _log("[调试] {} 否决: ext {}".format(_fname, _ext))
                return False
            if is_system_path(path):
                if debug: _log("[调试] {} 否决: system path".format(_fname))
                return False
            if _authenticode_ok(path):
                if debug: _log("[调试] {} 否决: 签名链验证通过".format(_fname))
                return False
            if self._is_self_product(name, path):
                if debug: _log("[调试] {} 否决: self product".format(_fname))
                return False
            if self._is_user_allowed(path):
                if debug: _log("[调试] {} 否决: user allowed".format(_fname))
                return False
            if _fname in self._SELF_EXEMPT_NAMES:
                if debug: _log("[调试] {} 否决: self exempt".format(_fname))
                return False
            if _fname in self._PY_EXEMPT_NAMES and verify_name_path(_fname, path):
                if debug: _log("[调试] {} 否决: py exempt".format(_fname))
                return False
            if _fname in self._IDE_NAMES and verify_name_path(_fname, path):
                if debug: _log("[调试] {} 否决: IDE".format(_fname))
                return False
            if ppid == self._self_pid:
                if debug: _log("[调试] {} 否决: own child".format(_fname))
                return False
            if _pl.startswith(SEVENGINE_DIR.lower()):
                if debug: _log("[调试] {} 否决: enginedir".format(_fname))
                return False
            try:
                if os.path.normpath(path).lower() == os.path.normpath(sys.executable).lower():
                    if debug: _log("[调试] {} 否决: sys.executable".format(_fname))
                    return False
            except Exception:
                pass
            if g_scanner is not None and g_scanner.whitelist.contains(path):
                if debug: _log("[调试] {} 否决: whitelist".format(_fname))
                return False
            if debug: _log("[调试] {} 通过全部豁免 -> 允许快速拦截".format(_fname))
            return True
        except Exception as e:
            if debug: _log("[调试] fast_kill异常: {}".format(e))
            return False

    # 正常启动来源(父进程为这些时,系统工具不按名称击杀,走正常扫描弹窗流程)
    _NORMAL_LAUNCHER_NAMES = {'cmd.exe', 'powershell.exe', 'pwsh.exe', 'conhost.exe',
                              'openconsole.exe', 'windowsterminal.exe', 'wt.exe', 'explorer.exe',
                              'bash.exe', 'wsl.exe', 'userinit.exe', 'code.exe', 'rundll32.exe',
                              'sihost.exe', 'taskhostw.exe'}

    # 命令行中出现这些token => 无论来源直接击杀(针对安全组件的操作)
    _SELF_KILL_TOKENS = ('sevenendpoint', 'sevenengine', 'sevenmain', 'sevenhips', 'sevenedr',
                         'sevenwatch', 'sevenprotect', 'sevenfile', 'pedefense', 'msmpeng',
                         'mssense', 'nissrv', 'securityhealth')

    def _is_self_product(self, name, path):
        """自家产品组件判定:可执行名 ∈ 产品名集合 且 路径含产品目录token。"""
        try:
            n = (name or os.path.basename(path or '')).lower()
            if n not in self._SELF_PRODUCT_NAMES:
                return False
            p = (path or '').lower().replace('/', '\\')
            if not p:
                return False
            return any(tok in p for tok in self._SELF_PATH_TOKENS)
        except Exception:
            return False

    @staticmethod
    def _cmdline_plausible(cmd, tool_name):
        """Reject broken buffers, while allowing Unicode in executable paths and arguments."""
        if not isinstance(cmd,str) or not cmd.strip() or len(cmd)>32768:
            return False
        if any((ord(c)<32 and c not in '\t\r\n') or c=='\ufffd' or
               0xd800<=ord(c)<=0xdfff for c in cmd):
            return False
        first = cmd.lstrip().lstrip('"\'')
        # A partial read containing only random high characters is not a command line.
        return bool(first) and (ntpath.isabs(first) or
                (tool_name and first.casefold().startswith(tool_name.casefold())) or
                any(c.isascii() and c.isalnum() for c in first[:8]))


    def _mark_terminated_path(self, path_lower):
        """登记已拦截路径(重复启动防线)。带回收: 超上限按插入序淘汰最旧条目,
        且再次命中会刷新其在回收队列中的位置(活跃威胁不易被淘汰)。"""
        if not path_lower or _system_service_controller(path_lower):
            return
        with self._terminated_lock:
            self._terminated_paths.pop(path_lower, None)
            self._terminated_paths[path_lower] = time.time()
            while len(self._terminated_paths) > self._TERMINATED_PATHS_MAX:
                self._terminated_paths.popitem(last=False)

    def _stop_member(self, job):
        """Only a confirmed copy or a child of a verified, stopped instance reaches here."""
        pid,born,expected = job
        try:
            if not born or self._stop_flag.is_set() or g_settings.get('DefenseMode',False):
                return None
            identity = _SevenAgentHost._silvox_identity(pid)
            if (not identity or (identity[0]<<32 | identity[1])!=born
                    or (expected and expected!=identity)):
                return None
            path = identity[2]
            name = ntpath.basename(path)
            if (not path or path in self._virtualized_paths or _expand_short_path(path) in self._virtualized_paths
                    or is_system_path(path)
                    or name.lower() in self._NORMAL_LAUNCHER_NAMES | self._IDE_NAMES
                    or _drv_protected_process(pid,name,path,self) or not _event_allowed(path)
                    or (_g_seven_agent and _g_seven_agent._agent_pid_exempt(pid,path))
                    or (not expected and _authenticode_ok(path))):
                return None
            ok,access = self._terminate_process(pid,born=born)
            if ok:
                return name,pid,path,access
        except Exception as exc:
            _edr_log(f'CHAIN-ERROR pid={pid} {exc}')
        return None

    def _sweep_chain(self, anchors, *, copies=(), snapshot=None):
        """Expand only across live PPID edges with ordered creation times.
        A protected or unverified process is a boundary. Never expand by report group or path.
        """
        if self._stop_flag.is_set() or g_settings.get('DefenseMode',False):
            return []
        roots = {p:b for p,b in anchors.items() if p>4 and b}
        stopped = []
        if copies:
            jobs = [(p,(i[0]<<32 | i[1]),i) for p,i in copies]
            for job,result in zip(jobs,self._chain_pool.map(self._stop_member,jobs)):
                if result:
                    roots[job[0]] = job[1]
                    stopped.append(result)
        if not roots:
            return stopped
        for turn in range(2):
            table = snapshot if not turn and snapshot is not None else self._enum_processes_lite()
            if not table:
                continue
            # A process may have already exited. Never follow a parent PID that has reappeared.
            frontier = {p:b for p,b in roots.items() if p not in table or table.births.get(p)==b}
            children = {}
            for child,(_,_,parent) in table.items():
                if child>4 and child not in roots and child!=parent and child in table.births:
                    children.setdefault(parent,[]).append(child)
            while frontier:
                jobs = [(p,table.births[p],None) for parent,b in frontier.items()
                        for p in children.get(parent,()) if table.births[p]>=b]
                frontier = {}
                for job,result in zip(jobs,self._chain_pool.map(self._stop_member,jobs)):
                    if result:
                        roots[job[0]] = frontier[job[0]] = job[1]
                        stopped.append(result)
            # A second fresh snapshot covers children created during the first response.
            self._remember_stops(stopped,table,roots)
        return stopped

    def _remember_stops(self, results, table, anchors):
        """Bind successful stops to their original lifetime, including children seen before polling."""
        for name,pid,path,access in results:
            born = getattr(table,"births",{}).get(pid)
            if not born or anchors.get(pid,born)!=born:
                continue
            identity = (born>>32,born & 0xffffffff,ntpath.normcase(path))
            with _g_behavior_lock:
                node = _g_behavior_tree.get(pid)
                if node and node.get('chain_stopped')==identity:
                    continue
            if not node:
                ppid = table[pid][2]
                _record_behavior(pid,name,path,ppid,'链内进程终止',f'权限:0x{access:04x}',observed=identity)
            with _g_behavior_lock:
                node = _g_behavior_tree.get(pid)
                if not node or local_path(node.get('path'))!=local_path(path):
                    continue
                known = node.get('cmd_identity') or node.get('observed_identity')
                if known and known!=identity:
                    continue
                node['chain_stopped'] = node['observed_identity'] = identity
                node['chain_stop_at'] = node['observed_at'] = time.time()
                node['chain_anchor'] = pid in anchors
                node['alive'] = False
                node['exit_time'] = time.time()

    def _chain_stopped(self, pid, path):
        with _g_behavior_lock:
            node = _g_behavior_tree.get(pid) or {}
            identity = node.get('chain_stopped')
            return bool(identity and identity[2]==ntpath.normcase(path) and
                        identity==(node.get('cmd_identity') or node.get('observed_identity')))

    def _terminate_chain(self, pid, name, path, full=False, driver_guard=False, *, expected=None):
        """终止进程链。full=True:银狐式整链拦截——父进程链全部视为攻击链,
        仅在真·系统核心进程/IDE/自身处停手;否则沿用保守停手名单。"""
        started = time.monotonic()
        terminated = []
        stop_names = self._SYS_CORE_STOP_NAMES if full else self._CHAIN_STOP_NAMES
        if name and name.lower() in self._IDE_NAMES and verify_name_path(name.lower(), path):
            _log("[拦截-文件] 拒绝终止IDE进程: {}({})".format(name, pid))
            return terminated
        procs = self._enum_processes_lite()
        births = getattr(procs,'births',{})
        birth = births.get(pid,0)
        if expected:
            if (birth and birth!=(expected[0]<<32 | expected[1])) or ntpath.normcase(path)!=expected[2]:
                return []
            birth = expected[0]<<32 | expected[1]
        anchors = {}
        my_pid = os.getpid()
        my_info = procs.get(my_pid)
        my_parent = my_info[2] if my_info else 0
        cur_pid = pid
        cur_name = name
        cur_path = path
        visited = set()
        for _ in range(6):
            if cur_pid in visited or cur_pid == 0:
                break
            if cur_pid == my_pid or cur_pid == my_parent:
                break
            if (driver_guard or full) and _drv_protected_process(cur_pid, cur_name, cur_path, self):
                break
            if cur_pid!=pid and (self._is_user_allowed(cur_path) or
                    cur_path.lower() in self._virtualized_paths or
                    (full and (cur_name.lower() in self._NORMAL_LAUNCHER_NAMES or _authenticode_ok(cur_path))) or
                    (g_scanner is not None and g_scanner.whitelist.contains(cur_path))):
                break
            if cur_name and cur_name.lower() in self._IDE_NAMES and verify_name_path(cur_name.lower(), cur_path):
                break
            if cur_name and cur_name.lower() in stop_names and verify_name_path(cur_name.lower(), cur_path):
                break
            visited.add(cur_pid)
            born = birth if cur_pid==pid else births.get(cur_pid,0)
            _ok, _access = self._terminate_process(cur_pid,born=born)
            if _ok:
                terminated.append((cur_name, cur_pid, cur_path, _access))
                if full and born and cur_path and not is_system_path(cur_path):
                    # Only expand sideways through an actual copy of the offender. A generic
                    # launcher can own unrelated applications, even in the same report.
                    if cur_pid==pid or ntpath.normcase(cur_path)==ntpath.normcase(path):
                        anchors[cur_pid] = born
                    elif len(visited)==2 and path:
                        try:
                            if identical(cur_path,path):
                                anchors[cur_pid] = born
                        except OSError:
                            pass
            info = procs.get(cur_pid)
            if not info:
                break
            ppid = info[2]
            if ppid == 0 or ppid == cur_pid:
                break
            pinfo = procs.get(ppid)
            if not pinfo:
                break
            p_name, p_path, _ = pinfo
            if not born or not births.get(ppid) or births[ppid]>born:
                break
            p_path = p_path or self._get_process_path(ppid,born=births[ppid])
            if not p_path or is_system_path(p_path):
                break
            if p_name.lower() in stop_names:
                break
            cur_pid = ppid
            cur_name = p_name
            cur_path = p_path
        primary = list(terminated)
        if full and terminated:
            self._remember_stops(primary,procs,anchors)
        if anchors:
            terminated.extend(self._sweep_chain(anchors,snapshot=procs))
        if full and terminated:
            _endpoint_log(f'CHAIN-STOP origin={pid} stopped={[t[1] for t in terminated]} '
                          f'elapsed_ms={(time.monotonic()-started)*1000:.1f}')
        for cur_name,_,cur_path,_ in primary:
            if cur_path and not is_system_path(cur_path):
                _tag_threat_path(cur_path, '拦截终止: {}'.format(name or cur_name or 'unknown'))
        return terminated

    def _chain_kill_and_rollback(self, pid, name='', path='', born=0):
        """重复启动已终止，核验并处置其子孙，回滚已确认成员的落盘文件。"""
        try:
            kill_pids = {int(pid or 0)}
            # The repeat offender has already been terminated. Only follow its original lifetime.
            chain = self._sweep_chain({pid:born})
            for t in chain:
                kill_pids.add(t[1])
                _endpoint_log("CHAIN-TERMINATE {}({}) acc=0x{:04x}".format(t[0], t[1], t[3]))
            # 回滚整链落盘(驱动/DLL判毒隔离, 其余删除)
            try:
                rb = self._rollback_chain_drops(kill_pids)
                _log("[链终止] 整链回滚完成, 触及进程 {} 个".format(len(kill_pids)))
                _endpoint_log("CHAIN-ROLLBACK pids={} rolled_back={}".format(len(kill_pids), len(rb or [])))
            except Exception as e:
                _log("[链终止] 回滚失败: {}".format(e))
        except Exception as e:
            _log("[链终止] 异常: {}".format(e))

    def _rollback_chain_drops(self, pids, *, targets=None):
        """攻击链回滚: 驱动/DLL判毒(威胁->隔离不删除), 其余落盘直接删除。"""
        removed = []
        try:
            if targets is None:
                targets = set()
                with _g_dropped_files_lock:
                    for p in list(pids):
                        try:
                            targets |= set(_g_dropped_files.get(int(p), ()))
                        except Exception:
                            continue
            for fp in targets:
                try:
                    if (fp and os.path.isfile(fp) and not is_system_path(fp)
                            and not _in_engine_dir(fp) and not _in_infrasonic_dir(fp)):
                        fname = os.path.basename(fp)
                        if os.path.splitext(fp)[1].lower() not in _QUAR_JUDGE_EXTS:
                            # 非驱动/DLL: 不判毒, 直接回滚删除
                            try:
                                os.remove(fp)
                                removed.append(fp)
                            except Exception:
                                pass
                            continue
                        verdict = "CLEAN"
                        _t = ""
                        try:
                            if g_scanner:
                                verdict, _c, _t = g_scanner.scan_file(fp)
                        except Exception:
                            verdict = "CLEAN"
                        if verdict.startswith("MALICIOUS"):
                            # 链内威胁: 隔离(不删除)并通知
                            dest = _quarantine_file(fp, _t or 'Threat')
                            if dest:
                                _record_interception('攻击链文件隔离', fname, fp, threat_type=(_t or 'Threat'),
                                                     action='quarantined', extra=verdict)
                                _notify("Threat Alert", "Threat Alert {}".format(fname))
                                _log(f"[回滚-隔离] {fp} [{_t}]")
                            else:
                                _log(f"[回滚] 隔离失败 {fp}")
                        else:
                            # 纵深防御: 引擎判白后端点仍独立研判, 可疑则隔离而非删除
                            _sec = None
                            try:
                                _sec = self._endpoint_secondary_check(fp, fname, 0, 0)
                            except Exception:
                                _sec = None
                            if _sec:
                                dest = _quarantine_file(fp, 'Suspicious Behavior')
                                if dest:
                                    _record_interception('攻击链文件隔离(端点研判)', fname, fp, threat_type='Suspicious Behavior',
                                                         confidence=int(_sec[1]), engine='Endpoint-Secondary',
                                                         action='quarantined', extra=_sec[0])
                                    _log(f"[回滚-隔离(端点研判)] {fp}")
                            else:
                                os.remove(fp)
                                removed.append(fp)
                except Exception:
                    continue
        except Exception:
            pass
        return removed

    def start(self):
        if self._threads:
            return
        self._stop_flag.clear()
        if self._native_ok:
            # Keep path/signature lookups and suspend deadlines off the snapshot reader.
            for index in range(6):
                worker = threading.Thread(target=self._start_worker, daemon=True, name=f'ProcStart-{index}')
                worker.start()
                self._threads.append(worker)
            t = threading.Thread(target=self._process_loop, daemon=True, name='ProcSnapshot')
            t.start()
            self._threads.append(t)
            tsb = threading.Thread(target=self._sandbox_pid_listener, daemon=True)
            tsb.start()
            self._threads.append(tsb)
            vz = threading.Thread(target=self._vz_session_watch_loop, daemon=True)
            vz.start()
            self._threads.append(vz)
            tw = threading.Thread(target=self._threat_watch_loop, daemon=True)
            tw.start()
            self._threads.append(tw)
            t2 = threading.Thread(target=self._sensitive_op_loop, daemon=True)
            t2.start()
            self._threads.append(t2)
            # 专门的开线程Worker: 统一创建 _on_new_process 处理线程
            t3 = threading.Thread(target=self._spawn_worker, daemon=True, name='ProcSpawnWorker')
            t3.start()
            self._threads.append(t3)
            # 挂起扫描兜底: 研判线程异常时不让进程永久冻结(超时终止)
            tsus = threading.Thread(target=self._suspend_watchdog, daemon=True, name='SuspendWatchdog')
            tsus.start()
            self._threads.append(tsus)
            # _task_pool_prewarm warms the realtime and background routes together.
        else:
            _log("[实时防护] native初始化失败, 进程监控循环未启动!")
        _log("[实时防护] 进程监控循环启动状态: native_ok={}".format(self._native_ok))

    def stop(self):
        self._stop_flag.set()
        # 退出前必须恢复所有挂起进程, 否则它们会被永久冻结(句柄随进程退出消失, 挂起状态不消失)
        self._resume_all_suspended()
        self._chain_pool.shutdown(wait=False)

    # ===== PYAS 式挂起扫描 =====
    def _suspend_for_scan(self, pid, path, budget=0.20, *, born=0):
        """冻结进程等待研判, 返回 True=已挂起。
        NtSuspendProcess 对处于内核态等待的线程会同步阻塞调用方, 直接在15ms主循环里
        调用会把整个进程监控拖停(样本和主防一起"卡死"); 这里放到独立线程并限时:
        超预算就放弃挂起、回退快速终止; 后到的挂起由该线程自己补偿恢复, 不留永久冻结。"""
        if not g_settings.get('suspend_scan', True):
            return False
        with self._suspended_lock:
            if self._stop_flag.is_set():
                return False
            if pid in self._suspended:
                return not born or self._suspended[pid][3]==born
        box, done, cancel = {}, threading.Event(), {'v': False}
        def _do():
            h = _suspend_process_for_scan(pid,born)
            with self._suspended_lock:
                if cancel['v'] or not h or self._stop_flag.is_set() or pid in self._suspended:
                    if h:
                        _nt_resume_process(h)
                        _close_process_handle(h)
                    return done.set()
                self._suspended[pid] = box['item'] = (h, time.monotonic(), path or '', born)
                box['h'] = h
            done.set()
        threading.Thread(target=_do, daemon=True, name='SuspendDo').start()
        if done.wait(budget):
            return box.get('h') is not None
        with self._suspended_lock:
            cancel['v'] = True
            item = self._suspended.pop(pid,None) if (box.get('h') and
                    self._suspended.get(pid) is box.get('item')) else None
        if item:
            _nt_resume_process(item[0])
            _close_process_handle(item[0])
        return False

    def _is_suspended(self, pid, born=0):
        with self._suspended_lock:
            item = self._suspended.get(pid)
            return bool(item and (not born or item[3]==born))

    def _release_suspended(self, pid, resume=True, *, born=0):
        """恢复并释放该 pid 的挂起句柄(允许重复调用)。
        判恶 pid(_no_resume) 绝不恢复; 若终止失败则保持挂起, 交给 watchdog 继续终止。"""
        with self._suspended_lock:
            item = self._suspended.get(pid)
            blocked = pid in self._no_resume
        if not item or (born and born!=item[3]):
            return
        h, _ts, _pa, _born = item
        if blocked:
            resume = False
        if not resume and self._pid_alive(pid):
            return   # 恶意但没杀掉: 保持冻结, 不归还运行权, 等 watchdog 重试终止
        with self._suspended_lock:
            if self._suspended.get(pid) is not item or (resume and pid in self._no_resume):
                return
            self._suspended.pop(pid, None)
            self._no_resume.discard(pid)
        if resume:
            _nt_resume_process(h)
        _close_process_handle(h)

    def _resume_all_suspended(self):
        with self._suspended_lock:
            items = list(self._suspended.items())
            self._suspended.clear()
            blocked = set(self._no_resume)
            self._no_resume.clear()
        for pid, (h, _ts, pa, _born) in items:
            if pid not in blocked:
                _nt_resume_process(h)   # 判恶 pid 不恢复(保持冻结)
            _close_process_handle(h)
            if pa:
                try:
                    _endpoint_log('SUSPEND-RESUME {}({}) {} (shutdown)'.format(
                        os.path.basename(pa), pid, pa))
                except Exception:
                    pass

    def _suspend_watchdog(self):
        """Retry confirmed failures promptly. Keep the full 30 s deadline for undecided scans."""
        retry_at = {}
        while not self._stop_flag.wait(.5):
            now = time.monotonic()
            with self._suspended_lock:
                candidates = [(p,item,p in self._no_resume) for p,item in self._suspended.items()
                              if now-item[1] >= (0.5 if p in self._no_resume else 30)]
            retry_at = {key:t for key,t in retry_at.items() if t>now}
            for p,item,blocked in candidates:
                h,ts,pa,born = item
                if (p,ts) in retry_at:
                    continue
                with self._suspended_lock:
                    if self._suspended.get(p) is not item:
                        continue
                ok = not self._pid_alive(p) or self._terminate_process(p,born=born)[0]
                with self._suspended_lock:
                    if self._suspended.get(p) is not item:
                        continue
                    blocked = blocked or p in self._no_resume
                    if blocked and not ok:
                        retry_at[p,ts] = now + (1 if now-ts<5 else 5)
                    else:
                        self._suspended.pop(p,None)
                        self._no_resume.discard(p)
                if not blocked or ok:
                    if not blocked and not ok:
                        _nt_resume_process(h)
                    _close_process_handle(h)
                status = 'terminated' if ok else ('frozen-retry' if blocked else 'resume-only')
                _endpoint_log(f'SUSPEND-WATCH {os.path.basename(pa) or "unknown"}({p}) '
                              f'blocked={int(blocked)} result={status}')

    def _scan_file_subprocess(self, filepath, quick=False, timeout=8, bg=False):
        return _SCAN_WORKER_POOL.scan(filepath,quick=quick,timeout=timeout,realtime=not bg)

    def _sensitive_op_loop(self):
        _SENSITIVE_EXTS = {'.exe', '.dll', '.sys', '.ocx', '.scr', '.cpl', '.drv', '.msi', '.com', '.pif', '.tmp'}
        _DRIVER_EXTS = {'.sys', '.drv'}
        _drop_tracker = {}
        _drop_lock = threading.Lock()
        _last_scan_time = {}
        _driver_asked = set()
        # 落盘扫描Worker: 扫描请求入队, 最多16个并发(_scan_dropped_file单次可达30s, 防解压风暴打爆线程)
        _drop_scan_queue = queue.Queue()
        # 主进程 FileMonitor 按 _rm._drop_scan_queue 转交新落盘；必须是实例属性。
        self._drop_scan_queue = _drop_scan_queue
        _drop_scan_sem = threading.BoundedSemaphore(16)

        def _drop_scan_worker():
            while not self._stop_flag.is_set():
                try:
                    fp = _drop_scan_queue.get(timeout=0.5)
                except Exception:
                    continue
                if fp is None:
                    break
                while not _drop_scan_sem.acquire(timeout=0.5):
                    if self._stop_flag.is_set():
                        return
                def _task(f=fp):
                    try:
                        _scan_dropped_file(f)
                    finally:
                        _drop_scan_sem.release()
                threading.Thread(target=_task, daemon=True).start()
        threading.Thread(target=_drop_scan_worker, daemon=True, name='DropScanWorker').start()

        def _get_watch_dirs():
            # 兼容列表不再触发目录枚举；新增事件直接进统一扫描队列。
            # 全目录监控: 所有本地固定盘 + 可移动盘(U盘) 盘根 + 用户高危深目录。
            # 轮询非递归(只扫第一层), 深层目录(TEMP/Desktop/Downloads)必须单独列出;
            # file-monitor 对这些目录有降噪跳过名单(appdata\local\temp 等), 兜底轮询是它们唯一的第二道覆盖。
            dirs = set()
            try:
                import ctypes as _ct
                import string as _string
                for drv in _string.ascii_uppercase:
                    d = drv + ':\\'
                    if os.path.exists(d) and os.path.isdir(d):
                        try:
                            dt = _ct.windll.kernel32.GetDriveTypeW(d)
                            if dt == 3 or dt == 2:   # DRIVE_FIXED + DRIVE_REMOVABLE(所有本地/U盘盘符)
                                dirs.add(d)
                        except Exception:
                            pass
            except Exception:
                pass
            for env_key in ('TEMP', 'TMP', 'APPDATA', 'LOCALAPPDATA', 'USERPROFILE', 'PROGRAMDATA'):
                val = os.environ.get(env_key)
                if val:
                    dirs.add(os.path.normpath(val))
            dirs.add(os.path.normpath(os.path.join(os.environ.get('USERPROFILE', ''), 'Desktop')))
            dirs.add(os.path.normpath(os.path.join(os.environ.get('USERPROFILE', ''), 'Downloads')))
            with self._terminated_lock:
                for tp in list(self._terminated_paths):
                    d = os.path.dirname(tp)
                    if d:
                        dirs.add(os.path.normpath(d))
            result = []
            for d in dirs:
                # 已安装软件目录(AppData\Local\Programs / Program Files)不入监控:
                # 那里是正规软件的文件, 扫描会误杀正规DLL/EXE(曾把LosstaSentry整个目录当释放扫)
                dl = d.lower()
                if '\\programs\\' in dl or 'program files' in dl:
                    continue
                if os.path.isdir(d):
                    result.append(d)
            return result
        def _find_parent_process(filepath):
            try:
                if _is_root_dir_path(filepath):
                    return None   # 盘根落盘(如 C:\pagefile.sys): 前缀归因无价值, 拒绝归因(曾误杀 pyw.exe)
                file_dir = os.path.dirname(filepath).lower()
                procs = self._enum_processes()
                candidates = []
                for pid, info in procs.items():
                    if pid in (0, 4, self._self_pid):
                        continue
                    try:
                        name, path, ppid = info
                    except:
                        continue
                    if not path:
                        continue
                    pl = path.lower()
                    if pl.startswith(file_dir) and not is_system_path(path):
                        fname_lower = name.lower() if name else ''
                        if fname_lower in {'explorer.exe', 'sihost.exe', 'taskhostw.exe', 'ctfmon.exe', 'dwm.exe'}:
                            continue
                        candidates.append((pid, name, path, ppid))
                if candidates:
                    candidates.sort(key=lambda x: x[0], reverse=True)
                    return candidates[0]
            except:
                pass
            return None
        def _ask_driver_install(filepath):
            fkey = filepath.lower()
            if fkey in _driver_asked:
                return 'log'
            _driver_asked.add(fkey)
            fname = os.path.basename(filepath)
            _drop_ledger_register(filepath)   # 释放台账: .sys 落盘也登记(归因后更新)
            # 先扫描判毒, 确认恶意才拦截/终止(用户指定: 扫描后确认恶意再拦, 不暂停不提前终止)
            verdict, _vc, _vt = "CLEAN", 0, ""
            try:
                if g_scanner:
                    verdict, _vc, _vt = g_scanner.scan_file(filepath)
            except Exception:
                verdict = "CLEAN"
            if not verdict.startswith("MALICIOUS"):
                # 干净/白名单: 不拦截不终止只留痕(pagefile.sys 类误报根治于此)
                _log(f"[拦截-文件] 驱动落盘扫描 CLEAN 放行: {fname} ({filepath})")
                return 'log'
            parent = _find_parent_process(filepath)
            if parent:
                _drop_ledger_register(filepath, parent[0], parent[1], parent[2])  # 台账归因更新
            _log(f"[拦截-文件] 检测到恶意驱动文件释放: {fname} ({filepath}) [{_vt}]")
            parent = _find_parent_process(filepath)
            parent_info = ''
            if parent:
                ppid, pname, ppath, _ = parent
                parent_info = f'来源进程: {pname}(PID:{ppid}) {ppath}'
                _record_behavior(ppid, pname, ppath, 0, '释放恶意驱动', filepath)
                _edr_add_event(ppid, pname, ppath, 'driver_drop', 15,
                               'Dropped malicious driver: {}'.format(filepath))
            _record_interception('敏感操作(驱动安装)', fname, filepath, threat_type='Driver Drop',
                                 action='blocked', extra=f'恶意驱动已拦截 {parent_info}')
            _quar_ok = False
            dest = _quarantine_file(filepath, _vt or 'Driver Threat')
            if dest:
                _quar_ok = True
                _log(f"[拦截-文件] 恶意驱动判毒隔离: {fname} [{_vt}]")
            else:
                try:
                    os.remove(filepath)
                    _log(f"[拦截-文件] 恶意驱动隔离失败已删除: {fname}")
                except Exception:
                    _log(f"[拦截-文件] 恶意驱动隔离失败: {fname}")
            _notify("Threat Alert",
                    "Threat Alert {}".format(fname),
                    name=fname, path=filepath)
            if parent:
                ppid, pname, ppath, _ = parent
                _ok, _acc = self._terminate_process(ppid)
                if _ok:
                    _log(f"[拦截-进程] 终止恶意驱动释放进程: {pname}({ppid}) 权限:0x{_acc:04x}")
                _queue_chain_report(ppid, pname, ppath,
                                  [('Dropped malicious driver: {}'.format(fname), 15),
                                   ('Malicious driver quarantined' if _quar_ok
                                    else 'Malicious driver quarantine failed, removed', 10)],
                                  action='quarantined' if _quar_ok else 'blocked')
            else:
                _queue_chain_report(0, fname, filepath,
                                  [('Dropped malicious driver: {}'.format(fname), 15),
                                   ('Malicious driver quarantined', 10)],
                                  action='quarantined')
            return 'block'
        def _scan_dropped_file(filepath):
            try:
                # 系统自生成文件绝不进落盘拦截管线(pagefile.sys 曾误判驱动释放并误杀归因进程)
                if _is_sys_generated_file(filepath):
                    return
                # 已安装软件目录硬保护: Programs/Program Files 下的文件绝不扫描/删除(正规软件DLL曾误杀)
                _fl = filepath.lower()
                if '\\programs\\' in _fl or 'program files' in _fl:
                    return
                if _in_engine_dir(filepath):
                    return
                if _in_infrasonic_dir(filepath):
                    return
                if os.path.getsize(filepath) < 64:
                    return
            except:
                return
            ext = os.path.splitext(filepath)[1].lower()
            if ext in _DRIVER_EXTS:
                _ask_driver_install(filepath)
                return
            now = time.time()
            with _drop_lock:
                last = _last_scan_time.get(filepath, 0)
                if now - last < 30:
                    return
                _last_scan_time[filepath] = now
                parent_dir = os.path.dirname(filepath)
                _drop_tracker.setdefault(parent_dir, []).append(now)
                _drop_tracker[parent_dir] = [t for t in _drop_tracker[parent_dir] if now - t < 10]
                drop_count = len(_drop_tracker[parent_dir])
                _mass_logged = getattr(_scan_dropped_file, '_mass_log_ts', {})
                if drop_count >= 3 and now - _mass_logged.get(parent_dir, 0) < 60:
                    drop_count = 0  # 60s内同一目录只报一次, 防日志刷屏
                elif drop_count >= 3:
                    _scan_dropped_file._mass_log_ts = getattr(_scan_dropped_file, '_mass_log_ts', {})
                    _scan_dropped_file._mass_log_ts[parent_dir] = now
            if drop_count >= 3:
                fname = os.path.basename(filepath)
                _log(f"[拦截-文件] 检测到批量文件释放: {parent_dir} 近10秒释放{drop_count}个可执行文件")
                _record_interception('敏感操作(批量释放)', fname, filepath, threat_type='Mass Drop', action='blocked', extra=f'目录: {parent_dir} 10秒内释放{drop_count}个文件')
                _record_behavior(0, fname, filepath, 0, '批量释放文件', f'{parent_dir} ({drop_count}个)')
            parent = _find_parent_process(filepath)
            # 释放台账登记(方案1+2): 无论判毒结果, 落盘 PE 均记录(归因尽力)
            if parent:
                _drop_ledger_register(filepath, parent[0], parent[1], parent[2])
            else:
                _drop_ledger_register(filepath)
            if parent:
                ppid, pname, ppath, _ = parent
                _record_behavior(ppid, pname, ppath, 0, '文件落盘', f'释放: {filepath}')
                _record_dropped_file(ppid, filepath)
                # EDR 记分: DLL释放 +5, 其他落盘 +5; 白加黑行为判定(系统DLL副本) +15
                _drop_ext = os.path.splitext(filepath)[1].lower()
                _drop_is_proxy = (_drop_ext == '.dll' and _is_system_dll_replica(filepath))
                _edr_add_event(ppid, pname, ppath,
                               'dll_drop' if _drop_ext == '.dll' else 'file_op',
                               15 if _drop_is_proxy else 5,
                               '{}: {}'.format('System DLL replica drop (sideload staging)' if _drop_is_proxy else 'Dropped file', filepath))
                try:
                    pres, pconf, pvt = self._scan_file_subprocess(ppath, quick=True, timeout=15, bg=True)
                    if pres.startswith("MALICIOUS"):
                        _log(f"[拦截-文件] 释放源进程检测为恶意: {pname} [{pvt}] {pconf}%")
                        _record_interception('敏感操作(恶意源进程)', pname, ppath, threat_type=pvt, confidence=pconf, action='terminated', extra=f'PID:{ppid} 释放: {filepath}')
                        _edr_add_event(ppid, pname, ppath, 'mal_drop', 20,
                                       'Malicious dropper process: {} [{}]'.format(ppath, pvt))
                        # 终止释放源 + 整条行为链, 并回滚其全部落盘文件
                        _chain = []
                        try:
                            _chain = self._terminate_chain(ppid, pname, ppath, full=True)
                        except Exception:
                            pass
                        if _chain:
                            _log(f"[拦截-进程] 已终止恶意释放源整链: {pname}({ppid}) 共{len(_chain)}个进程")
                        try:
                            self._rollback_chain_drops({ppid})
                        except Exception:
                            pass
                        _queue_chain_report(ppid, pname, ppath,
                                          [('Dropped malicious file: {}'.format(os.path.basename(filepath)), 20),
                                           ('Dropper process malicious [{}]'.format(pvt), 15)],
                                          action='blocked')
                        _quarantine_new_drop(filepath, pvt, enforce=True)
                        return
                except:
                    pass
            try:
                # EICAR 标准测试特征预检(非PE, 模型不判): 命中即按恶意处置, 不进模型
                res = conf = vt = None
                try:
                    with open(filepath, 'rb') as _ef:
                        if b'EICAR-STANDARD-ANTIVIRUS-TEST-FILE' in _ef.read(512):
                            res, conf, vt = "MALICIOUS|EICAR", 100, "EICAR"
                            _log("[拦截-文件] EICAR 测试特征命中: {}".format(os.path.basename(filepath)))
                except Exception:
                    pass
                if res is None:
                    res, conf, vt = self._scan_file_subprocess(filepath, quick=False, timeout=30, bg=True)
                if res.startswith("MALICIOUS"):
                    fname = os.path.basename(filepath)
                    _log(f"[拦截-文件] 释放文件检测为恶意: {fname} [{vt}] {conf}%")
                    _record_interception('敏感操作(释放恶意文件)', fname, filepath, threat_type=vt, confidence=conf, action='blocked', extra=f'释放路径: {filepath}')
                    if parent:
                        ppid, pname, ppath, _ = parent
                        _record_behavior(ppid, pname, ppath, 0, '文件落盘检出恶意', f'{fname} [{vt}] {conf}%')
                        _edr_add_event(ppid, pname, ppath, 'mal_drop', 20,
                                       'Dropped malicious file: {} [{}]'.format(filepath, vt))
                        # 同时终止释放文件的进程整链(系统/白名单进程除外防误杀) + 回滚 + 溯源报告
                        _kill_chain = not ((pname or '').lower() in EDR_EXEMPT_NAMES
                                           or (ppath and is_system_path(ppath)))
                        _chain = []
                        if _kill_chain:
                            try:
                                _chain = self._terminate_chain(ppid, pname, ppath, full=True)
                            except Exception:
                                pass
                            if _chain:
                                _log(f"[拦截-进程] 已终止释放恶意文件的进程链: {pname}({ppid}) 共{len(_chain)}个进程")
                            try:
                                self._rollback_chain_drops({ppid})
                            except Exception:
                                pass
                        _queue_chain_report(ppid, pname or fname, ppath or filepath,
                                          [('Dropped malicious file: {} [{}]'.format(fname, vt), 20),
                                           ('Source chain terminated' if _chain else 'Source chain exempt', 10)],
                                          action='blocked')
                    else:
                        _record_behavior(0, fname, filepath, 0, '释放恶意文件', f'{vt} {conf}%')
                        _queue_chain_report(0, fname, filepath,
                                          [('Dropped malicious file: {} [{}]'.format(fname, vt), 20)],
                                          action='blocked')
                    _quarantine_new_drop(filepath, vt, enforce=True)
                else:
                    # 纵深防御: 引擎判白后端点仍独立研判
                    _sec = None
                    try:
                        _sec = self._endpoint_secondary_check(
                            filepath, (parent[1] if parent else ''), (parent[0] if parent else 0), 0)
                    except Exception:
                        _sec = None
                    if _sec:
                        fname = os.path.basename(filepath)
                        _log(f"[拦截-文件] 引擎判白但端点研判拦截释放文件: {fname} {_sec[1]}分")
                        _record_interception('敏感操作(端点二次研判)', fname, filepath, threat_type='Suspicious Behavior',
                                             confidence=int(_sec[1]), engine='Endpoint-Secondary',
                                             action='blocked', extra=_sec[0])
                        if parent:
                            _record_behavior(parent[0], parent[1], parent[2], 0, '端点研判拦截落盘', f'{fname} 评分{_sec[1]}')
                        _qsec = _quarantine_new_drop(filepath, 'Endpoint-Secondary: {}'.format(_sec[0]), enforce=True)
                        if _qsec == 'quarantined':
                            _queue_chain_report(parent[0] if parent else 0,
                                              parent[1] if parent else fname,
                                              parent[2] if parent else filepath,
                                              [('Dropped file flagged by endpoint-secondary: {} ({})'.format(fname, _sec[0]), 10),
                                               ('File quarantined', 0)],
                                              action='quarantined')
            except:
                pass

    def _process_timing(self, pid, observed, snapshot_ms):
        born = self._known_births.get(pid)
        age = max(0, (time.time_ns()//100 + 116444736000000000 - born)//10000) if born else -1
        return (f' age_ms={age} snapshot_ms={snapshot_ms:.1f}'
                f' after_snapshot_ms={(time.monotonic()-observed)*1000:.1f}')

    def _process_loop(self):
        heartbeat = time.monotonic()
        while not self._stop_flag.is_set():
            started = time.monotonic()
            if started-heartbeat > 60:
                heartbeat = started
                _log("[实时防护][心跳] loop alive, known={}".format(len(self._known_pids)))
            only = bool(g_settings.get("DefenseMode",False))
            try:
                if not only and not g_settings.get("process_protect",True):
                    self._stop_flag.wait(0.015)
                    continue
                current = self._enum_processes_lite()
                observed = time.monotonic()
                snapshot_ms = (observed-started)*1000
                new_pids = self._process_delta(current)
                if new_pids:
                    with self._terminated_lock:
                        repeats = {ntpath.basename(p) for p in self._terminated_paths}
                    for pid in new_pids:
                        if pid in (0,self._self_pid):
                            continue
                        info = current[pid]
                        # The basename only affects ordering. Never retain the entire process table.
                        item = (int(info[0].lower() not in repeats),observed,pid,info,
                                current.get(info[2]),current.births.get(pid,0),snapshot_ms,only)
                        while not self._stop_flag.is_set():
                            try:
                                self._start_queue.put(item,timeout=.05)
                                break
                            except queue.Full:
                                continue
                elapsed = time.monotonic()-started
                if (not current or elapsed>0.25) and started-self._snapshot_warn_at>5:
                    self._snapshot_warn_at = started
                    _endpoint_log(f'PROCESS-LOOP source={self._snapshot_source} rows={len(current)} '
                                  f'new={len(new_pids)} snapshot_ms={snapshot_ms:.1f} pass_ms={elapsed*1000:.1f}')
            except Exception:
                _log("[进程循环] 异常: {}".format(traceback.format_exc()[-400:]))
            self._stop_flag.wait(0.015)

    def _start_worker(self):
        while not self._stop_flag.is_set():
            try:
                item = self._start_queue.get(timeout=.25)
            except queue.Empty:
                continue
            try:
                self._process_start(*item)
            except Exception:
                _log("[进程循环] PID={} 异常: {}".format(item[2],traceback.format_exc()[-400:]))
            finally:
                self._start_queue.task_done()

    def _process_start(self, priority, observed, pid, info, ppinfo, born, snapshot_ms, only):
        queue_time = f' queue_ms={(time.monotonic()-observed)*1000:.1f}'
        name,path,ppid = info
        if not only and self._is_sandbox_pid(pid):
            return
        for attempt in range(4):
            if (self._stop_flag.is_set() or pid not in self._known_pids or
                    (born and self._known_births.get(pid,born)!=born)):
                return
            path = path or self._get_process_path(pid,born=born)
            if path or attempt==3:
                break
            self._stop_flag.wait(.015)
        if self._stop_flag.is_set() or pid not in self._known_pids:
            return
        identity = (born>>32,born & 0xffffffff,ntpath.normcase(path)) if born and path else None
        if only or g_settings.get("DefenseMode",False):
            path = path or name
            if _record_behavior(pid,name,path,ppid,'进程启动',f'路径: {path}',observed=identity) is not False:
                self._spawn_queue.put((pid,name,path,ppid,ppinfo,born))
            return
        if not g_settings.get("process_protect",True):
            return
        if path:
            # 盒子内实例(路径判定): 未上报PID的虚拟化子进程不扫描/不计分/不击杀/不递归虚拟化
            if _is_boxed_path(path):
                return
            # 虚拟化路径全线豁免 (2026-11-28 纠正): Sandboxie 只重定向文件访问,
            # 不改进程 ImagePathName -> 沙箱内进程解析出的仍是原始路径, 主防无法用
            # 路径区分沙箱内外。既然本程序已发出"已被虚拟化运行"通知, 该路径
            # 一律放行: 不扫描/不计分/不击杀 (沙箱实例由 19777 PID 上报二次豁免)。
            if path.lower() in self._virtualized_paths:
                return
            # 自家工具与沙箱组件不参与进程拦截，清除旧拦截标记。
            if _in_infrasonic_dir(path) or _in_engine_dir(path) or _is_sandboxie_critical(path):
                # Sandboxie 基础设施(服务/界面/Start)与自家工具同待遇:
                # 不进spawn队列(否则被扫描->放行->os.startfile误重启SbieSvc)
                with self._terminated_lock:
                    self._terminated_paths.pop(path.lower(), None)
                return
            if _record_behavior(pid,name,path,ppid,'进程启动',f'路径: {path}',observed=identity) is False:
                return
            with self._terminated_lock:
                is_zombie = path.lower() in self._terminated_paths
                _inflight = (time.time() - self._scan_inflight.get(path.lower(), 0)) < 180
                _is_virtualized = path.lower() in self._virtualized_paths
            if _is_virtualized:
                # 虚拟化路径兜底豁免 (正常在上面已 continue; 这里防竞态:
                # 标记与豁免判断之间路径刚被加入 virtualized)。
                with self._terminated_lock:
                    self._terminated_paths.pop(path.lower(), None)
                return
            if is_zombie and (self._is_self_product(name, path) or self._is_user_allowed(path)):
                # 自家组件/用户放行的程序曾被误标记:解除拦截标记,不击杀
                with self._terminated_lock:
                    self._terminated_paths.pop(path.lower(), None)
            elif is_zombie and _inflight:
                # 引擎判决进行中: 不预杀同胞实例(判恶->看门狗接管, 判白->解除标记), 拦截权在判决
                pass
            elif is_zombie and is_system_path(path):
                # 系统目录工具(netsh/reg等)永不重复击杀, 清除历史误标记 (乱杀修复)
                with self._terminated_lock:
                    self._terminated_paths.pop(path.lower(), None)
            elif is_zombie:
                _z_ok, _z_access = self._terminate_process(pid,born=born)
                timing = self._process_timing(pid,observed,snapshot_ms) + queue_time
                if _z_ok:
                    threading.Thread(target=self._chain_kill_and_rollback,
                                     args=(pid,name,path,born),daemon=True).start()
                    _log(f"[拦截-进程] 恶意程序拦截 {name}({pid}) {path} 权限：0x{_z_access:04x}")
                    _endpoint_log("REPEAT-BLOCK {}({}) {} acc=0x{:04x}".format(name, pid, path, _z_access) + timing)
                    _record_interception('进程拦截(重复启动)', name, path, action='terminated', extra=f'PID:{pid} 权限:0x{_z_access:04x}')
                    _record_behavior(pid, name, path, ppid, '重复启动拦截', f'权限:0x{_z_access:04x}')
                    # 重复拦截通知: Threat Block {exe}
                    _notify("Threat Alert", "Threat Alert {}".format(name or 'Unknown.exe'),
                            pid=pid, name=name or 'Unknown.exe', path=path)
            else:
                _fname_lower = name.lower()
                _ext = os.path.splitext(path)[1].lower()
                _is_cmd_proc = _fname_lower in self._CMDLINE_SCRIPT_NAMES or _ext in self._CMDLINE_SCRIPT_EXTS
                _is_dangerous_exe = _fname_lower in self._DANGEROUS_EXE_NAMES
                if _is_cmd_proc or _is_dangerous_exe:
                    _ppname = ''
                    _ppinfo = ppinfo
                    if _ppinfo:
                        _ppname = (_ppinfo[0] or '').lower()
                    _pp_is_sys = _ppname in _SYS_PROC_NAMES or (_ppinfo and _ppinfo[1] and is_system_path(_ppinfo[1]))
                    _cmdline = self._get_process_cmdline(pid)
                    _danger = None
                    # PEB乱码读取(如'淲秙Ǿ')视为不可读,避免误判
                    if _cmdline and not self._cmdline_plausible(_cmdline, _fname_lower):
                        _cmdline = ''
                    if _cmdline:
                        _danger = self._check_dangerous_command(_cmdline)
                    if not _danger and _ext in self._CMDLINE_SCRIPT_EXTS:
                        try:
                            _script_content = None
                            for _enc in ('utf-8', 'gbk', 'latin-1'):
                                try:
                                    with open(path, 'r', encoding=_enc, errors='ignore') as _f:
                                        _script_content = _f.read()
                                    break
                                except:
                                    continue
                            if _script_content:
                                _danger = self._check_dangerous_command(_script_content)
                                if _danger:
                                    _cmdline = f'(script) {_script_content[:300]}'
                        except:
                            pass
                    if not _danger and _fname_lower in self._CMDLINE_SCRIPT_NAMES and _cmdline:
                        _script_paths = re.findall(r'[^\s"]+\.bat\b|[^\s"]+\.cmd\b|[^\s"]+\.ps1\b', _cmdline, re.IGNORECASE)
                        for _arg in _script_paths:
                            _arg = _arg.strip().strip('"').strip("'")
                            if not os.path.isabs(_arg):
                                try:
                                    _ppinfo2 = ppinfo
                                    _ppdir = os.path.dirname(_ppinfo2[1]) if _ppinfo2 and _ppinfo2[1] else os.getcwd()
                                    _arg = os.path.join(_ppdir, _arg)
                                except:
                                    pass
                            if os.path.isfile(_arg):
                                try:
                                    _script_content = None
                                    for _enc in ('utf-8', 'gbk', 'latin-1'):
                                        try:
                                            with open(_arg, 'r', encoding=_enc, errors='ignore') as _f:
                                                _script_content = _f.read()
                                            break
                                        except:
                                            continue
                                    if _script_content:
                                        _danger = self._check_dangerous_command(_script_content)
                                        if _danger:
                                            _cmdline = f'(script:{_arg}) {_script_content[:300]}'
                                            break
                                except:
                                    pass
                    if _is_dangerous_exe and not _danger:
                        # 名称击杀仅在"父进程来源不可判正常"时执行:
                        # 父进程=系统/shell等正常来源 -> 不按名称杀,走扫描弹窗流程;
                        # 父进程未知(已退出/伪装)或可疑 -> 击杀。
                        # 命令行针对安全组件 -> 无论如何击杀。
                        _cmd_ok = self._cmdline_plausible(_cmdline, _fname_lower)
                        _parent_norm = _pp_is_sys or (_ppname in self._NORMAL_LAUNCHER_NAMES)
                        if _cmd_ok and _cmdline and any(t in _cmdline.lower() for t in self._SELF_KILL_TOKENS):
                            _danger = _fname_lower + '(针对安全组件)'
                        elif not _parent_norm and _cmd_ok and _cmdline and not is_system_path(path):
                            # 名称击杀必须有可读命令行证据, 且不针对系统目录工具:
                            # (no cmdline) 的 netsh/reg 被无辜击杀的乱杀修复。
                            _danger = _fname_lower
                            if not _cmdline:
                                _cmdline = f'(no cmdline) {name}'
                    if _danger:
                        _ok, _access = self._terminate_process(pid,born=born)
                        if _ok:
                            _log(f"[拦截-命令] 危险命令拦截 {name}({pid}) 触发:{_danger} 命令:{_cmdline[:200]} 权限:0x{_access:04x}")
                            _record_interception('命令拦截', name, path, threat_type='Dangerous Command', confidence=100, action='terminated', extra=f'PID:{pid} 触发:{_danger} 命令:{_cmdline[:150]}')
                            _record_behavior(pid, name, path, ppid, '危险命令终止', f'触发:{_danger}')
                            # 系统目录工具不进重复启动黑名单 (netsh/reg 乱杀修复)
                            if not is_system_path(path):
                                self._mark_terminated_path(path.lower())
                            return
                    if not _danger and not is_system_path(path):
                        # EDR: 任何脚本运行(cmd/bat/ps1/js/vbs/命令行) +5, 记录其命令
                        _edr_add_event(pid, name, path, 'script_run', 5,
                                       'Script execution: {}'.format((_cmdline or path)[:180]))
                # PYAS 式挂起优先(2026-12-13): 可疑新进程第一眼先冻结,
                # Worker 扫描判白则恢复运行, 判恶才终止; 挂起失败回退立即击杀。
                # 日志保留(UIdebug/Endpointlog), 只去掉 UI 拦截记录/通知。
                if self._fast_kill_allowed(name, path, ppid):
                    if not _is_threat_tagged(path) and self._suspend_for_scan(pid,path,born=born):
                        timing = self._process_timing(pid,observed,snapshot_ms) + queue_time
                        # 已知静态特征(EICAR 无害测试串): 不等扫描队列, 同一轮直接
                        # 终止"仍处于挂起状态"的进程, 绝不先恢复再拦。
                        try:
                            with open(path, 'rb') as _pf:
                                _hit_eicar = b'EICAR-STANDARD-ANTIVIRUS-TEST-FILE' in _pf.read(4096)
                            if _hit_eicar:
                                with self._suspended_lock:
                                    self._no_resume.add(pid)
                                _ok2, _acc2 = self._terminate_process(pid,born=born)
                                self._mark_terminated_path(path.lower())
                                _endpoint_log('SUSPEND-EICAR-BLOCK {}({}) {} killed={} acc=0x{:04x}'.format(
                                    name, pid, path, 1 if _ok2 else 0, _acc2))
                                _log(f"[拦截-进程] EICAR 静态命中, 直接终止挂起进程 {name}({pid})")
                                _record_interception('静态特征拦截(EICAR)', name, path,
                                                     threat_type='EICAR', confidence=100,
                                                     action='terminated', extra=f'PID:{pid}')
                                _notify("Threat Alert", "Threat Alert {}".format(name or 'Unknown.exe'),
                                        pid=pid, name=name or 'Unknown.exe', path=path)
                        except Exception:
                            pass
                        self._spawn_queue.put((pid,name,path,ppid,ppinfo,born))
                        _log(f"[拦截-进程] 已挂起待研判 {name}({pid}) {path}")
                        _endpoint_log('SUSPEND-START {}({}) {}'.format(name, pid, path) + timing)
                        return
                    elif not self._stop_flag.is_set() and not g_settings.get("DefenseMode",False):
                        _fk, _fa = self._terminate_process(pid,born=born)
                        if _fk:
                            _log(f"[拦截-进程] 快速拦截 {name}({pid}) {path} 权限:0x{_fa:04x}")
                # Only Defense 保留进程拓扑与行为采集；入口统一跳过映像扫描。
                self._spawn_queue.put((pid, name, path, ppid, ppinfo, born))

    def _copy_guard(self, pid, path, ppid, snapshot=None):
        if (not path or pid<=4 or ppid<=4 or pid==ppid or not path.lower().endswith('.exe')
                or not _event_allowed(local_path(path)) or _is_own_chain_pid(pid)):
            return False
        if snapshot:
            child,parent,cmd = snapshot
        else:
            child = _SevenAgentHost._silvox_identity(pid)
            parent = _SevenAgentHost._silvox_identity(ppid)
            cmd = ''
        if (not child or not parent or child[2]!=local_path(path) or parent[:2]>child[:2]
                or not _event_allowed(parent[2]) or not _g_seven_agent):
            return False
        if child[2]!=parent[2] and not any(x in child[2] for x in
                ('\\users\\','\\desktop\\','\\temp\\','\\downloads\\','\\appdata\\','\\documents\\','\\music\\')):
            return False
        if child[2]==parent[2] and ntpath.basename(path).lower() in self._IDE_NAMES:
            return False
        if child[2]!=parent[2] and os.path.getsize(child[2])!=os.path.getsize(parent[2]):
            return False
        if not cmd and snapshot and _SevenAgentHost._silvox_identity(pid)!=child:
            return False
        cmd = cmd or self._get_process_cmdline(pid) or ''
        if not cmd:
            try:
                import psutil
                cmd = subprocess.list2cmdline(psutil.Process(pid).cmdline())
            except Exception:
                pass
        signal = _g_seven_agent._strong_signal(cmd)
        if child[2]==parent[2] and not signal:
            return False
        digest = identical(parent[2],child[2])
        if not digest or _authenticode_ok(parent[2]) or _authenticode_ok(child[2]):
            return False
        for who,identity in ((pid,child),(ppid,parent)):
            if (_g_seven_agent._agent_pid_exempt(who,identity[2]) or
                    _drv_protected_process(who,ntpath.basename(identity[2]),identity[2],self)):
                return False
        if (child[2]!=parent[2] and '\\temp\\' in child[2] and '\\temp\\' not in parent[2]
                and ntpath.basename(parent[2])==ntpath.basename(child[2]) and self._edr):
            score, reasons = self._edr.score_quick(pid,ntpath.basename(path),path,ppid)
            if score>=50 and '可疑API链(屏幕监控)' in reasons:
                signal = 'capture_copy'
        rule, members = self._copy_burst.add((ppid,parent),(pid,child),digest,signal)
        _event_offer(pid,path,'CopyChain',signal or 'Same content as parent under a different name')
        if not rule:
            return False
        return self._respond_copy_chain(rule,members,pid)

    def _respond_copy_chain(self, rule, members, pid):
        ppid,parent = members[0]
        current = _SevenAgentHost._silvox_identity(ppid)
        verified = current==parent or (current is None and _recent_observation(ppid,parent))
        bound = verified and _record_behavior(ppid,ntpath.basename(parent[2]),parent[2],0,
                                               'CopyChain',rule,instance=parent)
        table = self._enum_processes_lite()
        chain = self._sweep_chain({},copies=members,snapshot=table)
        killed = [item[1] for item in chain]
        action='terminated' if killed else 'reported'
        detail=f'{rule} | verified members={len(members)} | stopped={killed}'
        _endpoint_log(detail)
        _record_interception('Behavior correlation',ntpath.basename(parent[2]),parent[2],
                             threat_type=rule,confidence=90,engine='SevenAgent',action=action,
                             extra=f'PID:{ppid} {detail}')
        if bound:
            _post_block_event(ppid,parent,'copy_chain',80,detail,
                              [(who,image) for _,who,image,_ in chain])
        else:
            _edr_log(f'[CopyChain] unverified parent pid={ppid} {detail}')
        _queue_chain_report(ppid,ntpath.basename(parent[2]),parent[2],[],action=action,refresh=True)
        return pid in killed

    def _on_new_process(self, pid, name, path, ppid, ppinfo, born=0):
        """工作线程:命令行/注册表/组策略/PowerShell/系统操作分类入链 + 终止处理。"""
        # Capture once so a fast block leaves the original classification and copy evidence intact.
        snapshot = captured = None
        try:
            if g_settings.get("etw_telemetry", True):
                _tm = getattr(g_window, '_etw_monitor', None)
                if _tm and hasattr(_tm, 'on_new_process'):
                    parent = _observe_process_identity(ppid) if ppid and ppid>4 else None
                    captured = _tm.on_new_process(pid, name, path, ppid,(ppinfo[1] if ppinfo else '') or '')
                    if captured and captured[0] and parent:
                        snapshot = (captured[0],parent,captured[1])
        except Exception:
            pass
        try:
            # 命令行/注册表/组策略/PowerShell/系统操作分类入链
            _op = self._classify_proc_op(name, path, pid, captured[1] if captured else None)
            if _op:
                _record_behavior(pid, name, path, ppid, _op[0], _op[1])
                if ppid and ppid not in (0, self._self_pid) and ppinfo:
                    _record_behavior(ppid, ppinfo[0], ppinfo[1], 0, '派生子进程操作', f'{name} → {_op[0]}')
        except Exception:
            pass
        try:
            if self._copy_guard(pid,path,ppid,snapshot):
                return
        except (OSError, ValueError):
            pass
        except Exception as exc:
            _log('[CopyChain] '+str(exc))
        # Keep telemetry/correlation even on a quick stop, but never rescan or relaunch it.
        if self._chain_stopped(pid,path):
            return
        # MSI安装拦截:msiexec启动时提取MSI路径做EDR级分析,恶意则终止安装
        try:
            self._handle_msiexec_install(pid, name, path)
        except Exception:
            pass
        self._handle_new_process(pid, name, path, ppid, born)

    def _threat_watch_loop(self):
        """威胁标签快速击杀线程(15ms): 按映像名预过滤的轻量快照, 命中即杀;
        同时连坐其父进程(重生驱动) —— 打断重生循环, 而不是只杀重生体。
        2026-12-01: 快照顺带维护 _g_tag_alive_paths(WebUI Detected Threats 存活判定, 零额外开销);
        Remove Tag 会话豁免路径跳过击杀。"""
        global _g_tag_alive_paths
        while not self._stop_flag.is_set():
            try:
                if not _g_threat_tags:
                    _g_tag_alive_paths = set()
                    self._stop_flag.wait(0.05)
                    continue
                tag_names = {os.path.basename(p).lower() for p in _g_threat_tags}
                if not tag_names:
                    _g_tag_alive_paths = set()
                    self._stop_flag.wait(0.05)
                    continue
                rows = self._enum_processes_lite()
                pairs = {p:(n.lower(),pp) for p,(n,_,pp) in rows.items() if n.lower() in tag_names}
                alive = set()
                for pid, (nm, ppid) in pairs.items():
                    if pid in (0, self._self_pid):
                        continue
                    born = rows.births.get(pid,0)
                    path = self._get_process_path(pid,born=born)
                    if not path or not _is_threat_tagged(path):
                        continue
                    np = os.path.normcase(os.path.normpath(path))
                    if np in _g_tag_exempt:
                        # Remove Tag 会话豁免: 不再击杀
                        continue
                    if _is_sandboxie_critical(path):
                        # 双保险: 即使历史误打了标签, 沙箱基础设施也绝不进入循环击杀
                        _g_threat_tags.pop(os.path.normcase(os.path.normpath(path)), None)
                        continue
                    alive.add(np)
                    _ok, _acc = self._terminate_process(pid,born=born)
                    if _ok:
                        self._remember_stops([(nm,pid,path,_acc)],rows,{pid:born})
                        _log("[威胁标签] 15ms快速击杀: {}({}) [{}]".format(nm, pid, path))
                        _record_interception('威胁标签循环击杀', nm, path,
                                             threat_type=_g_threat_tags.get(os.path.normcase(os.path.normpath(path)), 'Threat'),
                                             confidence=100, engine='威胁标签', action='terminated',
                                             extra='重生进程循环击杀 PID:{}'.format(pid))
                        _notify("Threat Alert", "Threat Alert {}".format(nm or os.path.basename(path)),
                                pid=pid, name=nm, path=path)
                    # 连坐父进程(重生驱动): 非系统/非自家 -> 标记+终止, 打断重生循环
                    parent_birth = rows.births.get(ppid,0)
                    if _ok and ppid!=self._self_pid and 0<parent_birth<=born:
                        ppath = self._get_process_path(ppid,born=parent_birth)
                        if ppath and not is_system_path(ppath) \
                                and not _drv_protected_process(ppid,ntpath.basename(ppath),ppath,self) \
                                and self._fast_kill_allowed(ntpath.basename(ppath),ppath,0) \
                                and not _in_engine_dir(ppath) and not _in_infrasonic_dir(ppath) \
                                and not _is_threat_tagged(ppath):
                            pok, pacc = self._terminate_process(ppid,born=parent_birth)
                            if pok:
                                _tag_threat_path(ppath, '重生驱动: {}'.format(nm))
                                _log("[威胁标签] 已连坐终止重生驱动: {}({}) -> {}".format(
                                    os.path.basename(ppath), ppid, nm))
                                _record_interception('威胁标签循环击杀', os.path.basename(ppath), ppath,
                                                     threat_type='Respawn Driver', confidence=100,
                                                     engine='威胁标签', action='terminated',
                                                     extra='连坐终止重生驱动 PID:{} -> {}'.format(ppid, nm))
                                _notify("Threat Alert", "Threat Alert {}".format(os.path.basename(ppath)),
                                        pid=ppid, name=os.path.basename(ppath), path=ppath)
                _g_tag_alive_paths = alive
            except Exception:
                pass
            # 威胁标签循环击杀: 15ms 一轮(用户要求 2026-12-01)
            self._stop_flag.wait(0.015)

    def _handle_msiexec_install(self, pid, name, path):
        """msiexec启动MSI:提取.msi路径→引擎全量分析→恶意终止msiexec并告警。"""
        try:
            if g_settings.get("DefenseMode", False):
                return  # Only Defense 不做进程/安装映像扫描，链追踪照常。
            if (name or '').lower() != 'msiexec.exe':
                return
            cmdline = self._get_process_cmdline(pid)
            if not cmdline:
                return
            m = re.search(r'([A-Za-z]:\\[^"\']*?\.(?:msi|msp))', cmdline, re.IGNORECASE)
            if not m:
                return  # /V、-Embedding等服务实例无MSI路径
            msi_path = m.group(1).strip().rstrip('"')
            if not os.path.isfile(msi_path):
                return
            now = time.time()
            with self._dedup_lock:
                last = self._msi_scanned.get(msi_path.lower(), 0)
                if now - last < 60:
                    return
                self._msi_scanned[msi_path.lower()] = now
                if len(self._msi_scanned) > 200:
                    self._msi_scanned = {k: t for k, t in self._msi_scanned.items() if now - t < 300}
            ppid = 0
            try:
                info = self._enum_processes_lite().get(pid)
                if info:
                    ppid = info[2]
            except Exception:
                pass
            _record_behavior(pid, name, path, ppid, 'MSI安装分析', f'目标: {msi_path}')
            # 可疑目录携带的安装包(用户目录/Temp/Public): 预先计入行为分(非拦截判决)
            try:
                _msi_dir = os.path.dirname(msi_path).lower().replace('/', '\\')
                if any(d in _msi_dir for d in ('\\temp\\', '\\appdata\\', '\\programdata\\', '\\users\\public\\', '\\downloads\\')):
                    _edr_add_event(pid, name, path, 'file_op', 5,
                                   'Installer from suspicious dir: {}'.format(msi_path))
            except Exception:
                pass
            res, conf, vt = self._scan_file_subprocess(msi_path, quick=False, timeout=45, bg=True)
            if res.startswith("MALICIOUS"):
                _log(f"[拦截-MSI] 恶意MSI安装已终止: {msi_path} [{vt}] {conf}%")
                _scan_log(f"[拦截-MSI] {msi_path} [{vt}] {conf}%")
                _record_interception('MSI拦截', os.path.basename(msi_path), msi_path, threat_type=vt,
                                     confidence=conf, engine='MSI-EDR', action='terminated',
                                     extra=f'PID:{pid} 恶意安装包,msiexec整链已终止')
                _record_behavior(pid, name, path, ppid, 'MSI检出恶意', f'{vt} {conf}%')
                _edr_add_event(pid, name, path, 'mal_drop', 20,
                               'Malicious installer package: {} [{}]'.format(msi_path, vt))
                # 终止 msiexec 整链(自定义动作子进程一并终止) + 回滚其落盘
                _chain = []
                try:
                    _chain = self._terminate_chain(pid, name, path, full=True)
                except Exception:
                    pass
                if _chain:
                    _log(f"[拦截-MSI] 已终止msiexec整链 共{len(_chain)}个进程")
                try:
                    self._rollback_chain_drops({pid, ppid})
                except Exception:
                    pass
                done = threading.Event()
                _gui_queue.put(lambda: self._show_msi_alert(pid, msi_path, conf,
                                                            [f'{vt}（置信度 {conf}%）'], done))
                done.wait(timeout=60)
            else:
                _record_behavior(pid, name, path, ppid, 'MSI安装', f'分析结果: {res}')
        except Exception:
            pass

    def _show_msi_alert(self, pid, msi_path, score, reasons, done_event):
        """托盘模式:MSI拦截通知(动作已在 _handle_msiexec_install 完成)。"""
        try:
            _notify("Threat Alert", "Threat Alert {}".format(os.path.basename(msi_path) or 'Unknown.exe'),
                    pid=pid, name=os.path.basename(msi_path) or 'Unknown.exe', path=msi_path)
            _queue_chain_report(pid, os.path.basename(msi_path) or 'Unknown.exe', msi_path,
                              [('Malicious MSI package', int(score or 0))] + [
                                  (str(r), 0) for r in (reasons or [])[:10]],
                              action='blocked')
        except Exception:
            pass
        done_event.set()

    def _is_user_allowed(self, path):
        """用户在扫描弹窗点过'启动程序'的路径:1小时内不再拦截其重复启动。"""
        try:
            with self._dedup_lock:
                ts = self._user_allowed.get((path or '').lower(), 0)
            return ts and time.time() - ts < 3600
        except Exception:
            return False

    def _mark_user_allowed(self, path):
        try:
            with self._dedup_lock:
                self._user_allowed[(path or '').lower()] = time.time()
                if len(self._user_allowed) > 300:
                    now = time.time()
                    self._user_allowed = {k: t for k, t in self._user_allowed.items()
                                          if now - t < 3600}
        except Exception:
            pass
        # 用户放行 = 信任该程序所在目录: 文件监控停看此目录(该目录下的写盘属程序自身正常行为)
        try:
            fm = getattr(self._parent, '_file_monitor', None)
            _d = os.path.dirname(os.path.abspath(path or ''))
            if fm and _d and not is_system_path(_d) and _d.lower() not in fm._trusted_dirs:
                fm._trusted_dirs.add(_d.lower())
                fm._send_command({"cmd": "trust_dir", "dir": _d})
        except Exception:
            pass

    def _handle_new_process(self, pid, name, path, ppid, born=0):
        """PYAS 式挂起扫描入口: 无论走哪条分支, 退出前必须恢复/释放挂起句柄,
        否则进程永久冻结; 终止分支里进程已死, resume 是无害 no-op。"""
        try:
            self._handle_new_process_impl(pid, name, path, ppid, born)
        finally:
            self._release_suspended(pid,resume=True,born=born)

    def _handle_new_process_impl(self, pid, name, path, ppid, born=0):
        try:
            if g_settings.get("DefenseMode", False):
                return  # 只跳过进程映像扫描，链追踪与文件扫描不受影响。
            if born and self._known_births.get(pid,born)!=born:
                return
            global g_scanner
            if g_scanner is not None and g_scanner.whitelist.contains(path):
                return
            now = time.time()
            # 扫描判恶已拦截的路径再次启动: 直接击杀 + Threat Block 通知, 不再重复扫描流程
            with self._terminated_lock:
                _rep_blocked = path.lower() in self._terminated_paths
            if _rep_blocked and is_system_path(path):
                # 系统目录工具从不重复击杀, 清除历史误标记 (乱杀修复)
                with self._terminated_lock:
                    self._terminated_paths.pop(path.lower(), None)
                _rep_blocked = False
            if _rep_blocked:
                if self._is_suspended(pid,born):
                    with self._suspended_lock:
                        self._no_resume.add(pid)   # 已知恶意: 终止失败也不许恢复
                _ok, _acc = self._terminate_process(pid,born=born)
                if _ok:
                    _log(f"[拦截-进程] 重复启动拦截 {name}({pid}) {path}")
                    _endpoint_log("REPEAT-BLOCK {}({}) {} acc=0x{:04x}".format(name, pid, path, _acc))
                    _record_interception('进程拦截(重复启动)', name, path, action='terminated', extra=f'PID:{pid} 权限:0x{_acc:04x}')
                    _record_behavior(pid, name, path, ppid, '重复启动拦截', f'权限:0x{_acc:04x}')
                    _notify("Threat Alert", "Threat Alert {}".format(name or 'Unknown.exe'),
                            pid=pid, name=name or 'Unknown.exe', path=path)
                return
            with self._dedup_lock:
                last = self._recent_scanned.get(path, 0)
                if now - last < 60:
                    with self._terminated_lock:
                        if path.lower() not in self._terminated_paths:
                            # 同路径60s内重复启动: 保持旧的"直接击杀"语义(挂起态直接终止,
                            # 不能恢复, 否则同路径恶意实例会在研判期间继续运行)
                            if self._is_suspended(pid,born):
                                with self._suspended_lock:
                                    self._no_resume.add(pid)
                                try:
                                    self._terminate_process(pid,born=born)
                                except Exception:
                                    pass
                            return
                self._recent_scanned[path] = now
                if len(self._recent_scanned) > 1000:
                    _cutoff = now - 300
                    self._recent_scanned = {p: t for p, t in self._recent_scanned.items() if t > _cutoff}
            fname_lower = os.path.basename(path).lower()
            # 自家产品组件(名称+产品路径双匹配)完全豁免拦截
            if self._is_self_product(name, path):
                return
            # 用户在扫描弹窗放行过的程序:会话内信任,不再拦截其重复启动
            if self._is_user_allowed(path):
                _record_behavior(pid, name, path, ppid, '用户放行启动', '')
                return
            _self_exempt = self._SELF_EXEMPT_NAMES
            _py_exempt = self._PY_EXEMPT_NAMES
            if fname_lower in _self_exempt:
                return
            if fname_lower in _py_exempt and verify_name_path(fname_lower, path):
                return
            if fname_lower in self._IDE_NAMES and verify_name_path(fname_lower, path):
                return
            if ppid == self._self_pid:
                return
            if is_system_path(path):
                return
            try:
                if os.path.samefile(path, sys.executable):
                    return
            except:
                if os.path.normpath(path).lower() == os.path.normpath(sys.executable).lower():
                    return
            try:
                main_script = sys.executable if getattr(sys, 'frozen', False) else os.path.abspath(__file__)
                if os.path.normpath(path).lower() == os.path.normpath(main_script).lower():
                    return
            except:
                pass
            ext = os.path.splitext(path)[1].lower()
            if ext not in self._scan_exts:
                return
            try:
                if os.path.getsize(path) < 1:
                    return
            except:
                return
            # 可信签名快速放行(商业EDR标准):微软等受信厂商签名的程序不终止、不弹窗
            try:
                _sig_name = _extract_signer(path)
            except Exception:
                _sig_name = None
            if not _sig_name:
                # pefile 缺失/读取失败时, 用 WinVerifyTrust 全链验证兜底:
                # 修复 OneDrive/FileCoAuth 等受信签名程序被 kill-first 误杀。
                try:
                    if _authenticode_ok(path):
                        _sig_name = 'AuthenticodeTrusted'
                except Exception:
                    pass
            if _sig_name:
                _sl = _sig_name.lower()
                if any(t in _sl for t in _TRUSTED_SIGNER_TOKENS):
                    _record_behavior(pid, name, path, ppid, '可信签名放行', f'签名者: {_sig_name}')
                    # 快速拦截可能已在主循环将其击杀: 核验为受信签名后自动重新拉起
                    try:
                        if not self._pid_alive(pid):
                            with self._dedup_lock:
                                self._recent_scanned[path] = time.time()
                            os.startfile(path)
                            _log(f"[拦截-进程] 受信签名程序已重新拉起: {name} {path}")
                    except Exception as e:
                        _log(f"[拦截-进程] 受信签名重拉失败 {path}: {e}")
                    return
            terminated_all = []
            # ===== PYAS 式挂起研判 (2026-12-13): 冻结 -> 扫描 -> 判白恢复 / 判恶终止 =====
            _scanned_suspended = False
            _is_sus = self._is_suspended(pid,born)
            if (self._pid_alive(pid) and not _is_sus
                    and g_settings.get('suspend_scan', True) and not _is_threat_tagged(path)):
                # 非快速拦截路径进来的(WMI/EDR/其它调用方): 这里补挂起。
                # 已打威胁标签=已判恶, 不再冻结样本等扫描, 直接走下方终止。
                _is_sus = self._suspend_for_scan(pid,path,born=born)
            if _is_sus:
                _s_done = threading.Event()
                _s_box = {}
                # 直接在本 Worker 线程启动扫描: 原来经 _gui_queue 排队, GUI 一忙
                # 判决回调就迟迟不执行, 被挂起的进程会被冻结到 120s 超时。
                try:
                    self._parent._show_scan_dialog(pid, name, path, self, _s_done, _s_box)
                except Exception:
                    _s_done.set()
                _s_done.wait(timeout=30)
                _s_act = str(_s_box.get('action', ''))
                if _s_act=='stopped' or self._chain_stopped(pid,path):
                    return
                _scanned_suspended = True
                if _s_act == 'allow':
                    # 判白: 取消挂起, 进程继续运行; 日志保留, 但不写 UI 拦截记录/通知
                    # A clean file verdict must not become an explicit user exception.
                    with self._dedup_lock:
                        self._recent_scanned[path] = time.time()
                    _log(f"[挂起研判] 判白恢复运行: {name}({pid}) {path}")
                    return
                # 判恶: 挂起态直接终止(绝不恢复运行), 失败重试; 重复启动走 _terminated_paths 拦截
                if born and self._known_births.get(pid,born)!=born:
                    return
                with self._suspended_lock:
                    if pid not in self._suspended or (born and self._suspended[pid][3]!=born):
                        return
                    self._no_resume.add(pid)
                self._mark_terminated_path(path.lower())
                # Stop the exact suspended instance first. No report I/O or score pass in between.
                for _rk in range(3):
                    if not self._pid_alive(pid):
                        break
                    try:
                        ok,access = self._terminate_process(pid,born=born)
                        if ok:
                            terminated_all.append((name,pid,path,access))
                            break
                    except Exception:
                        pass
                    if _rk < 2:
                        time.sleep(0.05)
                if born:
                    terminated_all.extend(self._sweep_chain({pid:born}))
                try:
                    _endpoint_log('SUSPEND-BLOCK {}({}) {} alive={}'.format(
                        name, pid, path, 1 if self._pid_alive(pid) else 0))
                except Exception:
                    pass
            # 主循环快速拦截可能已将进程击杀: 此时不再重复终止,仅保留链清理/回滚/扫描分支
            if self._pid_alive(pid):
                _main_ok, _main_access = self._terminate_process(pid,born=born)
            else:
                _main_ok, _main_access = False, 0
            if _main_ok:
                terminated_all.append((name, pid, path, _main_access))
                _endpoint_log("TERMINATE {}({}) {} ppid={} acc=0x{:04x}".format(name, pid, path, ppid, _main_access))
                _record_behavior(pid, name, path, ppid, '进程终止', f'权限:0x{_main_access:04x}')
            # EDR行为评分(覆盖所有新启动的分支子进程):
            # 放在终止之后执行——拦截零延迟,评分只影响记录与告警
            _edr = self._edr
            if _edr is not None and g_settings.get("edr_protect", True):
                try:
                    _score, _reasons = _edr.score_quick(pid, name, path, ppid)
                    if _score >= EDR_SCORE_THRESHOLD:
                        _rj = '、'.join(_reasons[:6]) if _reasons else '行为评分超限'
                        _record_interception('EDR评分拦截', name, path, threat_type='Suspicious Behavior',
                                             confidence=_score, engine='行为EDR-新进程', action='terminated',
                                             extra=f'PID:{pid} 原因:{_rj}')
                        _record_behavior(pid, name, path, ppid, 'EDR高分拦截', f'评分:{_score} {_rj}')
                        _scan_log(f"[EDR] 新进程高分拦截 {name}({pid}) 评分:{_score} {_rj}")
                except Exception:
                    pass
            if not _scanned_suspended and born:
                terminated_all.extend(self._sweep_chain({pid:born}))
            for _t in terminated_all:
                _tn, _tp, _tpa, _ta = _t
                _log(f"[拦截-进程] 已终止 {_tn}({_tp}) {_tpa} 权限：0x{_ta:04x}")
                if _tp != pid:
                    _record_behavior(_tp, _tn, _tpa, 0, '攻击链成员终止', f'权限:0x{_ta:04x}')
            if not terminated_all and self._pid_alive(pid):
                _log(f"[拦截-进程] 终止失败(权限不足或进程保护) {name}({pid}) {path}")
            # 银狐式攻击链回滚:删除整条链释放的落盘文件
            try:
                _chain_pids = {pid} | {t[1] for t in terminated_all}
                _rb = self._rollback_chain_drops(_chain_pids)
                if _rb:
                    _log(f"[拦截-回滚] 攻击链回滚: 已删除落盘文件 {len(_rb)} 个: {'; '.join(_rb[:4])}")
                    _scan_log(f"[拦截-回滚] 攻击链回滚 {len(_rb)} 个落盘文件")
                    _record_interception('攻击链回滚', name, path, threat_type='Chain Rollback',
                                         confidence=0, engine='攻击链回滚', action='rolled_back',
                                         extra=f'PID:{pid} 回滚{len(_rb)}个落盘文件: {"; ".join(_rb[:3])}')
            except Exception:
                pass
            path_lower = path.lower()
            # 修复: 遗留set的.add()在OrderedDict下抛AttributeError, 杀死处理线程,
            # 导致终止整链后的Process Scan弹窗/引擎扫描流程永不执行
            self._mark_terminated_path(path_lower)
            with self._terminated_lock:
                self._scan_inflight[path_lower] = time.time()
            stop_watchdog = threading.Event()
            _wd_killed = set()
            def _watchdog():
                while not stop_watchdog.is_set():
                    try:
                        procs = self._enum_processes_lite()
                        for wpid, winfo in procs.items():
                            if wpid in (0, os.getpid()):
                                continue
                            try:
                                wn, wp, _ = winfo
                            except:
                                continue
                            if not wp and wn.lower()==ntpath.basename(path_lower):
                                wp = self._get_process_path(wpid)
                            if wp and wp.lower() == path_lower:
                                # 虚拟化路径豁免: 沙箱内进程路径仍是原始路径, 别杀虚拟化实例
                                if wp.lower() in self._virtualized_paths or self._is_sandbox_pid(wpid):
                                    continue
                                _w_ok, _w_access = self._terminate_process(wpid)
                                if _w_ok:
                                    if wpid not in _wd_killed:
                                        _wd_killed.add(wpid)
                                        _log(f"[拦截-进程] 恶意程序拦截 {wn}({wpid}) {wp} 权限：0x{_w_access:04x}")
                                        _record_interception('进程拦截(看门狗)', wn, wp, action='terminated', extra=f'PID:{wpid} 权限:0x{_w_access:04x}')
                        # 注意:不再清理 _terminated_paths 中"当前无活进程"的路径。
                        # 否则其他进程的看门狗会把本恶意路径从黑名单中移除,
                        # 导致用户选择拦截/忽略后,重复启动被放行。
                    except:
                        pass
                    stop_watchdog.wait(0.1)
            wd_thread = threading.Thread(target=_watchdog, daemon=True)
            wd_thread.start()
            if not _scanned_suspended:
                done_event = threading.Event()
                result_box = {}
                try:
                    self._parent._show_scan_dialog(pid, name, path, self, done_event, result_box)
                except Exception:
                    done_event.set()
                done_event.wait(timeout=30)
                if not done_event.is_set():
                    _log(f"[拦截-进程] 扫描通知超时，保持终止: {name} {path}")
                stop_watchdog.set()
                action = result_box.get('action', '')
            else:
                # 挂起研判已经判恶并终止过, 不重复扫描、不重启
                stop_watchdog.set()
                action = 'block'
            with self._terminated_lock:
                self._scan_inflight.pop(path_lower, None)
            if action == 'allow':
                with self._terminated_lock:
                    self._terminated_paths.pop(path_lower, None)
                # Static approval covers this launch, not subsequent behavior.
                _log(f"[拦截-进程] 扫描无威胁已放行: {name} {path}")
                # 放行 = 重新启动该进程(先解除拦截标记再重启, 避免看门狗竞态)
                try:
                    with self._dedup_lock:
                        self._recent_scanned[path] = time.time()
                    os.startfile(path)
                    _log(f"[拦截-进程] 重新启动放行程序: {path}")
                except Exception as e:
                    _log(f"[拦截-进程] 重新启动失败 {path}: {e}")
        except:
            pass


# ============================ 轻量行为EDR ============================
# 设计目标:对新进程 + 定时轮询全进程做行为评分,>=EDR_SCORE_THRESHOLD 终止进程链;
# DLL侧载/内存注入拦截;通过白名单避开系统/日常应用,降低误报。
# 绝不自动隔离/删除文件;仅告警+终止进程,文件原地不动。
EDR_SCORE_THRESHOLD = 70


class BehaviorEDR:
    """轻量行为EDR:对新进程+定时轮询全进程做行为评分,DLL侧载/注入拦截。
    复用 RealtimeMonitor._enum_processes / _terminate_chain,纯ctypes无新依赖。"""

    def __init__(self, parent_window):
        self._parent = parent_window
        self._realtime = None
        self._stop = threading.Event()
        self._thread = None
        self._k32 = ctypes.windll.kernel32
        self._dedup = {}            # pid -> 上次评分时间(避免反复终止)
        self._dedup_lock = threading.Lock()
        self._inj_alerted = {}      # pid -> 已告警的DLL注入指纹(避免重复弹窗)
        self._inj_lock = threading.Lock()
        self._alert_active = False  # 弹窗并发保护
        self._alert_lock = threading.Lock()
        self._init_module_api()

    def set_realtime(self, mon):
        self._realtime = mon

    def start(self):
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._poll_loop, daemon=True, name='BehaviorEDR')
        self._thread.start()
        _log("[EDR] 行为防护已启动")

    def stop(self):
        self._stop.set()

    def _init_module_api(self):
        try:
            self._k32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
            self._k32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
            self._k32.Module32FirstW.restype = wintypes.BOOL
            self._k32.Module32FirstW.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
            self._k32.Module32NextW.restype = wintypes.BOOL
            self._k32.Module32NextW.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
            self._k32.CloseHandle.argtypes = [wintypes.HANDLE]
            class _ME32W(ctypes.Structure):
                _fields_ = [("dwSize", wintypes.DWORD),
                            ("th32ModuleID", wintypes.DWORD),
                            ("th32ProcessID", wintypes.DWORD),
                            ("GlblcntUsage", wintypes.DWORD),
                            ("ProccntUsage", wintypes.DWORD),
                            ("modBaseAddr", ctypes.POINTER(ctypes.c_byte)),
                            ("modBaseSize", wintypes.DWORD),
                            ("hModule", wintypes.HMODULE),
                            ("szModule", wintypes.WCHAR * 256),
                            ("szExePath", wintypes.WCHAR * 260)]
            self._ME32W = _ME32W
            self._module_ok = True
        except Exception:
            self._module_ok = False

    def _poll_loop(self):
        """定时轮询全进程(5s/次),仅做轻量路径/名称检查。
        PE解析和签名提取等重计算只在 score_quick(新进程入口)执行,避免轮询卡顿。"""
        while not self._stop.is_set():
            try:
                if (g_settings.get("edr_protect", True) and self._realtime
                        and getattr(self._realtime, '_native_ok', False)):
                    procs = self._realtime._enum_processes()
                    self_pid = self._realtime._self_pid
                    for pid, info in procs.items():
                        if pid in (0, 4) or pid == self_pid:
                            continue
                        try:
                            name, path, ppid = info
                        except Exception:
                            continue
                        if not path:
                            continue
                        fname_lower = (name or '').lower()
                        if fname_lower in EDR_EXEMPT_NAMES:
                            # 名字豁免进程仍查黑DLL被注入加载(explorer/浏览器/Office等银狐惯用宿主)
                            if fname_lower in EDR_SYS_PROC_FOR_INJECTION:
                                try:
                                    self._check_module_sideload(pid, name, path)
                                except Exception:
                                    pass
                            continue
                        # 自家产品组件豁免
                        try:
                            if self._realtime._is_self_product(name, path):
                                continue
                        except Exception:
                            pass
                        # 安装目录内的自家组件不参与侧载判定。
                        try:
                            if _in_infrasonic_dir(path) or _in_engine_dir(path):
                                continue
                        except Exception:
                            pass
                        try:
                            if is_system_path(path):
                                continue
                        except Exception:
                            pass
                        now = time.time()
                        with self._dedup_lock:
                            last = self._dedup.get(pid, 0)
                            if now - last < 60:
                                continue
                            self._dedup[pid] = now
                        # 黑DLL被调用/注入检测: 非常规目录加载系统DLL名(白加黑/注入后加载)
                        try:
                            self._check_module_sideload(pid, name, path)
                        except Exception:
                            pass
                        pl = path.lower().replace('/', '\\')
                        if any(tok in pl for tok in EDR_SUSPICIOUS_DIR_TOKENS):
                            try:
                                score, reasons = self._calc_score(path, name)
                                if score >= EDR_SCORE_THRESHOLD:
                                    self._handle_threat(pid, name, path, score, reasons, "行为EDR-轮询")
                            except Exception:
                                pass
            except Exception:
                pass
            self._stop.wait(5)

    def _check_module_sideload(self, pid, name, path):
        """黑DLL'被调用/注入'检测: 枚举进程模块, 系统DLL名(白加黑名单)落在非常规目录
        (非Windows目录且非宿主exe目录) = 侧载/注入加载 -> EDR计分 + 终止进程链。
        新落盘黑DLL由文件监控Worker全盘拦截, 此处补'已在盘上被加载'的面。"""
        if not getattr(self, '_module_ok', False):
            return
        try:
            k32 = self._k32
            snap = k32.CreateToolhelp32Snapshot(0x8 | 0x10, pid)  # SNAPMODULE|SNAPMODULE32
            if not snap or snap == ctypes.c_void_p(-1).value:
                return
            me = self._ME32W()
            me.dwSize = ctypes.sizeof(self._ME32W)
            try:
                exe_dir = os.path.dirname(path or '').lower().replace('/', '\\')
            except Exception:
                exe_dir = ''
            windir = os.path.normcase(os.environ.get('SystemRoot', 'C:\\Windows')).lower().rstrip('\\')
            hit = None
            ok = k32.Module32FirstW(ctypes.c_void_p(snap), ctypes.byref(me))
            while ok:
                try:
                    mp = (me.szExePath or '').strip()
                    if mp:
                        mpl = os.path.normcase(mp).lower().replace('/', '\\')
                        # Win32 扩展路径前缀 \\?\ / \\?\UNC\ 必须剥掉, 否则
                        # \\?\C:\Windows\System32\xxx.dll 不 startswith('c:\windows')
                        # -> 系统 DLL 被误判"非常规目录侧载" -> 误杀 explorer.exe (2026-11-28)
                        if mpl.startswith('\\\\?\\unc\\'):
                            mpl = '\\\\' + mpl[8:]
                        elif mpl.startswith('\\\\?\\'):
                            mpl = mpl[4:]
                        # Windows 安全中心 ProxyStub 在版本化 SecurityHealth 子目录，
                        # explorer 正常加载；显式豁免避免组件更新路径变化再误报
                        if ('\\system32\\securityhealth\\' in mpl
                                or '\\syswow64\\securityhealth\\' in mpl):
                            continue
                        in_sys = mpl.startswith(windir)
                        in_exe_dir = exe_dir and mpl.startswith(exe_dir)
                        if not in_sys and not in_exe_dir:
                            mn = (me.szModule or '').lower()
                            if mn.endswith('.dll') and _dup_system_dll_name(mn):
                                hit = '{} <- {}'.format(mn, mp)
                                break
                except Exception:
                    pass
                ok = k32.Module32NextW(ctypes.c_void_p(snap), ctypes.byref(me))
            k32.CloseHandle(ctypes.c_void_p(snap))
            if not hit:
                return
            with self._inj_lock:
                fp = (pid, hit)
                now = time.time()
                if now - self._inj_alerted.get(fp, 0) < 600:
                    return
                self._inj_alerted[fp] = now
                if len(self._inj_alerted) > 1000:
                    self._inj_alerted = {k: t for k, t in self._inj_alerted.items() if now - t < 1800}
            _log("[EDR] 黑DLL被调用/注入: {}({}) {}".format(name, pid, hit))
            _endpoint_log("SIDELOAD-DLL-LOAD pid={} {}".format(pid, hit))
            _edr_add_event(pid, name, path, 'injection', 15,
                           'Sideload black DLL loaded: {}'.format(hit))
            self._handle_threat(pid, name, path, EDR_SCORE_THRESHOLD,
                                ['黑DLL侧载加载: ' + hit], "行为EDR-侧载DLL")
        except Exception:
            pass

    # ---------------- 单进程打分 ----------------
    def _score_one(self, pid, name, path, ppid, from_poll=False):
        # 1) 去重:同pid 30s内只评一次
        now = time.time()
        with self._dedup_lock:
            last = self._dedup.get(pid, 0)
            if now - last < 30:
                # 即使跳过评分,也要做注入监控(对关键进程)
                self._maybe_check_injection(pid, name, path)
                return
            self._dedup[pid] = now
        # 清理过期去重项(防内存增长)
        if len(self._dedup) > 500:
            with self._dedup_lock:
                cutoff = now - 120
                self._dedup = {p: t for p, t in self._dedup.items() if t > cutoff}

        fname_lower = name.lower() if name else ''
        # 2) 系统路径直接豁免(保护 Windows/Program Files)
        try:
            if is_system_path(path):
                self._maybe_check_injection(pid, name, path)
                return
        except Exception:
            pass
        # 3) 名字白名单豁免(但关键进程仍检查注入) - 必须验证路径防改名逃逸
        if fname_lower in EDR_EXEMPT_NAMES and verify_name_path(fname_lower, path):
            self._maybe_check_injection(pid, name, path)
            return
        # 4) 可信签名者直接0分
        try:
            signer = _extract_signer(path)
            if signer:
                sl = signer.lower()
                TRUSTED = {'microsoft', 'google', 'apple', 'intel', 'nvidia', 'amd',
                           'oracle', 'adobe', 'tencent', 'alibaba', 'baidu', '360',
                           'kingsoft', 'wps', 'huawei', 'xiaomi', 'mozilla', 'opera',
                           'valve', 'epic', 'github', 'slack', 'zoom', 'dropbox',
                           'atlassian', 'discord', 'lenovo', 'realtek', 'samsung',
                           'vmware', 'citrix', 'kaspersky', 'symantec', 'mcafee',
                           ' sophos', 'trend micro'}
                if any(t in sl for t in TRUSTED):
                    self._maybe_check_injection(pid, name, path)
                    return
        except Exception:
            pass
        # 5) 计分
        score, reasons = self._calc_score(path, name)
        if score > 0:
            _log(f"[EDR] 评分 {name}({pid}) {path} = {score} [{', '.join(reasons)}]")
        if score >= EDR_SCORE_THRESHOLD:
            self._handle_threat(pid, name, path, score, reasons, "行为EDR")
        # 6) 注入监控(对关键/常用进程)
        self._maybe_check_injection(pid, name, path)

    def _calc_score(self, path, name):
        """组合各加分项,返回 (score, reasons)。单因素上限 EDR_MAX_SINGLE_FACTOR。"""
        score = 0
        reasons = []
        fname_lower = (name or os.path.basename(path)).lower()
        try:
            pl = path.lower().replace('/', '\\')
        except Exception:
            pl = ''
        ext = os.path.splitext(path)[1].lower()

        # (a) 偏僻位置
        in_suspicious_dir = any(tok in pl for tok in EDR_SUSPICIOUS_DIR_TOKENS)
        if in_suspicious_dir:
            score += 20
            reasons.append("落地于偏僻/可疑目录")

        # (b) 持久化位置(仅Startup自启动目录,不泛化AppData Roaming避免微信等误报)
        persistent = ('\\startup\\' in pl or '\\start menu\\programs\\startup' in pl
                      or '\\users\\public\\' in pl)
        if persistent:
            score += 25
            reasons.append("位于持久化/自启动位置")

        # (c) 文件名伪装(scvhost/svch0st/系统名落在非系统目录)
        try:
            is_non_sys_path = not is_system_path(path)
        except Exception:
            is_non_sys_path = True
        disguise_names = {'svchost.exe', 'csrss.exe', 'lsass.exe', 'explorer.exe',
                          'winlogon.exe', 'services.exe', 'spoolsv.exe', 'rundll32.exe',
                          'chrome.exe', 'msedge.exe'}
        fname_base = os.path.basename(pl)
        if is_non_sys_path and fname_base in disguise_names:
            score += 25
            reasons.append("系统进程名落在非系统目录(伪装)")
        # 拼写陷阱
        for trap in ('scvhost', 'svch0st', 'csrsv', 'lsas', 'iexplore.exe'):
            if trap in fname_lower and trap != fname_base:
                score += 25
                reasons.append("可疑拼写陷阱")
                break

        # (d) 双扩展(.exe.exe / .pdf.exe / .jpg.exe)
        if fname_lower.endswith(('.exe.exe', '.scr.scr', '.bat.bat', '.cmd.cmd')):
            score += 20
            reasons.append("双扩展名")
        elif re.search(r'\.(pdf|docx?|xlsx?|jpg|jpeg|png|txt|zip|mp3|mp4)\.exe$', fname_lower):
            score += 25
            reasons.append("文档/图片伪装成可执行")

        # (e) DLL->SYS / .sys 落在偏僻目录(银狐DLL转SYS持久化)
        if ext == '.sys' and in_suspicious_dir:
            score += 30
            reasons.append("驱动文件落于可疑目录")
        if fname_lower.endswith('.dll') and in_suspicious_dir:
            score += 15
            reasons.append("DLL落于可疑目录")

        # (f) 可疑API链(PE导入) - 仅对PE文件
        if ext in ('.exe', '.dll', '.sys', '.scr', '.ocx', '.com'):
            try:
                pe_info = _parse_pe_all(path)
                apis = set(pe_info.get('apis', []) or [])
                apis_lower = {a.lower() for a in apis}
                if apis:
                    for chain_name, chain_apis, weight in EDR_API_CHAINS:
                        chain_lower = {a.lower() for a in chain_apis}
                        if chain_lower.issubset(apis_lower):
                            score += weight
                            reasons.append(f"可疑API链({chain_name})")
                            break  # 只计最重的一条链
                    # 加壳段(高熵)
                    sections = pe_info.get('sections', []) or []
                    for (sname, sentropy, ssize, schar) in sections:
                        try:
                            if sentropy > 7.2 and ssize > 4096:
                                score += 15
                                reasons.append(f"高熵加壳段({sname})")
                                break
                        except Exception:
                            pass
                # 未签名PE
                signer = pe_info.get('signer')
                if not signer:
                    score += 15
                    reasons.append("PE未签名")
            except Exception:
                # _parse_pe_all 失败也算未签名嫌疑
                score += 10
                reasons.append("PE解析异常(疑似加壳/损坏)")

        # (f2) MSI内嵌PE分析(EDR评分覆盖.msi)
        if ext == '.msi':
            try:
                if os.path.isfile(path):
                    msi_info = _analyze_msi_embedded(path)
                    if msi_info:
                        if msi_info['injection_apis']:
                            score += 25
                            reasons.append("MSI内嵌注入API")
                        if msi_info['obfuscated_pe_count'] > 0:
                            score += 30
                            reasons.append("MSI内嵌混淆PE")
                        if msi_info.get('packed_section_count', 0) > 0:
                            score += 30
                            reasons.append("MSI内嵌加壳PE")
                        if msi_info.get('zero_import_pe_count', 0) > 0 and msi_info['total_apis'] <= 5:
                            score += 25
                            reasons.append("MSI内嵌零导入PE")
                    try:
                        if not _extract_msi_signer(path):
                            score += 10
                            reasons.append("MSI未签名")
                    except Exception:
                        pass
            except Exception:
                pass

        # (g) 文件时间过新 + 未签名 + 偏僻目录
        try:
            mtime = os.path.getmtime(path)
            if (now := time.time()) - mtime < 7 * 86400 and in_suspicious_dir:
                # 仅当前面已判定未签名才加分(避免对刚下载的合法安装包误报)
                if "未签名" in ' '.join(reasons):
                    score += 15
                    reasons.append("近期落地")
        except Exception:
            pass

        # 单因素上限:若只有一类因素,封顶EDR_MAX_SINGLE_FACTOR
        # (用 reasons 数量近似;若所有reasons都来自同一类则压分)
        return min(score, 100), reasons

    # ---------------- DLL侧载/注入检测 ----------------
    def _maybe_check_injection(self, pid, name, path):
        if not g_settings.get("dll_sideload_protect", True):
            return
        if not getattr(self, '_module_ok', False):
            return
        fname_lower = (name or '').lower()
        if fname_lower not in EDR_SYS_PROC_FOR_INJECTION:
            return
        try:
            self._check_sideload_injection(pid, name, path)
        except Exception:
            pass

    def _enum_modules(self, pid):
        """枚举pid进程加载的所有模块,返回 [(modname, modpath), ...]。纯ctypes。"""
        result = []
        TH32CS_SNAPMODULE = 0x00000008
        TH32CS_SNAPMODULE32 = 0x00000010
        h = self._k32.CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid)
        if not h or h == ctypes.c_void_p(-1).value:
            return result
        try:
            me = self._ME32W()
            me.dwSize = ctypes.sizeof(self._ME32W)
            if self._k32.Module32FirstW(h, ctypes.byref(me)):
                while True:
                    try:
                        modpath = me.szExePath or ''
                        modname = me.szModule or ''
                        if modpath:
                            result.append((modname, modpath))
                    except Exception:
                        pass
                    if not self._k32.Module32NextW(h, ctypes.byref(me)):
                        break
        finally:
            try:
                self._k32.CloseHandle(h)
            except Exception:
                pass
        return result

    def _check_sideload_injection(self, pid, name, path):
        """检测系统/关键进程是否加载了可疑DLL(侧载/注入)。
        判定需多重命中(降低误报):未签名DLL + 非系统目录 + 伪装名/偏僻位置。"""
        mods = self._enum_modules(pid)
        if not mods:
            return
        suspicious_dlls = []
        for modname, modpath in mods:
            mname = (modname or '').lower()
            mpl = modpath.lower().replace('/', '\\')
            # 跳过系统目录的DLL
            try:
                if is_system_path(modpath):
                    continue
            except Exception:
                pass
            # 跳过宿主自身目录的同级DLL(DLL planting的经典,但合法软件常用,保守)
            # 只关注落在可疑目录 或 伪装系统DLL名 的模块
            in_susp = any(tok in mpl for tok in EDR_SUSPICIOUS_DIR_TOKENS)
            is_system_dll_name = mname.endswith('.dll') and _dup_system_dll_name(mname)
            if not (in_susp or is_system_dll_name):
                continue
            # 检查签名
            try:
                signer = _extract_signer(modpath)
            except Exception:
                signer = None
            if signer:
                continue  # 已签名DLL放过
            suspicious_dlls.append((modname, modpath, in_susp, is_system_dll_name))

        if not suspicious_dlls:
            return

        # 去重指纹(避免同一组可疑DLL反复弹窗)
        fp = tuple(sorted(d[1].lower() for d in suspicious_dlls))
        with self._inj_lock:
            last = self._inj_alerted.get((pid, fp), 0)
            if time.time() - last < 300:
                return
            self._inj_alerted[(pid, fp)] = time.time()
        # 清理
        if len(self._inj_alerted) > 200:
            with self._inj_lock:
                cutoff = time.time() - 600
                self._inj_alerted = {k: t for k, t in self._inj_alerted.items() if t > cutoff}

        # 构造原因
        reasons = []
        for (mn, mp, insusp, issys) in suspicious_dlls[:4]:
            tag = []
            if issys:
                tag.append("系统DLL伪装名")
            if insusp:
                tag.append("可疑目录")
            tag.append("未签名")
            reasons.append(f"{mn}({'+'.join(tag)})")
        reason_str = f"DLL侧载/注入: {'; '.join(reasons)}"
        _log(f"[EDR-注入] {name}({pid}) 加载可疑DLL: {[d[1] for d in suspicious_dlls]}")
        # 注入类威胁:终止宿主进程链并告警(不删DLL文件)
        self._handle_threat(pid, name, path, 75, [reason_str], "DLL侧载拦截")

    # ---------------- 威胁处理 ----------------
    def _handle_threat(self, pid, name, path, score, reasons, engine):
        """终止进程链 + 回滚落盘 + 溯源HTML + 托盘通知(阈值70还原所有操作)。"""
        # 并发保护:同时只处理一个EDR告警
        with self._alert_lock:
            if self._alert_active:
                _log(f"[EDR] 已有告警在处理,本次仅终止: {name}({pid})")
                self._terminate_only(pid, name, path)
                return
            self._alert_active = True
        try:
            # 终止进程链(已有方法,带 _CHAIN_STOP_NAMES 上限保护)
            mon = self._realtime
            if mon:
                chain = mon._terminate_chain(pid, name, path, full=True)
                # _terminate_chain 返回 4 元组 (name, pid, path, access): 修复此处曾用
                # 3 元解包抛 ValueError 被外层吞掉, 导致回滚/告警分支整体跳过的问题
                chain_desc = " -> ".join(f"{n}({p})" for n, p, _tp, _ta in chain) if len(chain) > 1 else name
                _log(f"[EDR-拦截] {chain_desc} {path} 评分={score} [{engine}]")
                _scan_log(f"[EDR-拦截] {name} {path} 评分={score} [{engine}]")
                reason_txt = "、".join(reasons[:6]) if reasons else engine
                ttype = classify_threat(path, rule_name="EDR", heuristic=True)
                _scan_log(f"[EDR] 类型={ttype} 原因={reason_txt}")
                _record_interception('EDR行为拦截', name, path, threat_type=ttype, confidence=score, engine=engine, action='terminated', extra=f'PID:{pid} 链:{chain_desc} 原因:{reason_txt}')
                _record_behavior(pid, name, path, 0, 'EDR拦截', f'评分:{score} 原因:{reason_txt}')
                # 还原攻击链: 回滚整链落盘(链内威胁文件会被隔离并通知)
                try:
                    mon._rollback_chain_drops({pid})
                except Exception as e:
                    _log(f"[EDR] 回滚异常: {e}")
            # 托盘通知 + 溯源报告(非阻塞)
            done = threading.Event()
            _gui_queue.put(lambda: self._show_alert(pid, name, path, score, reasons, done))
            done.wait(timeout=10)
        finally:
            with self._alert_lock:
                self._alert_active = False

    def _terminate_only(self, pid, name, path):
        """无弹窗仅终止(并发时降级)。"""
        mon = self._realtime
        if mon:
            try:
                mon._terminate_chain(pid, name, path)
                _log(f"[EDR-拦截] {name}({pid}) {path} (静默终止)")
            except Exception:
                pass

    def _show_alert(self, pid, name, path, score, reasons, done_event):
        """托盘模式:EDR 拦截通知(终止/回滚动作已在 _handle_threat 完成)。"""
        try:
            _notify("Threat Alert", "Threat Alert {}".format(name or 'Unknown.exe'),
                    pid=pid, name=name or 'Unknown.exe', path=path)
            _queue_chain_report(pid, name or 'Unknown.exe', path or '',
                              [('EDR behavior score {}'.format(int(score or 0)), int(score or 0))] + [
                                  (str(r), 0) for r in (reasons or [])[:10]],
                              action='blocked')
        except Exception as e:
            _log(f"[EDR] 通知异常: {e}")
        done_event.set()

    # ---------------- 供 RealtimeMonitor 新进程入口调用 ----------------
    def score_quick(self, pid, name, path, ppid):
        """新进程入口的快速评分(不复用30s去重,因为入口已做过path去重)。
        返回 (score, reasons)。仅评分,不终止。"""
        fname_lower = (name or '').lower()
        try:
            if is_system_path(path):
                return 0, []
        except Exception:
            pass
        # 自家产品组件豁免EDR评分
        try:
            if self._realtime is not None and self._realtime._is_self_product(name, path):
                return 0, []
        except Exception:
            pass
        if fname_lower in EDR_EXEMPT_NAMES and verify_name_path(fname_lower, path):
            return 0, []
        # 可信签名豁免
        try:
            signer = _extract_signer(path)
            if signer:
                sl = signer.lower()
                TRUSTED = {'microsoft', 'google', 'apple', 'intel', 'nvidia', 'amd',
                           'oracle', 'adobe', 'tencent', 'alibaba', 'baidu', '360',
                           'kingsoft', 'wps', 'huawei', 'xiaomi', 'mozilla', 'opera',
                           'valve', 'epic', 'github', 'slack', 'zoom', 'dropbox',
                           'atlassian', 'discord', 'lenovo', 'realtek', 'samsung',
                           'vmware', 'citrix', 'kaspersky', 'symantec', 'mcafee',
                           'sophos', 'trend micro'}
                if any(t in sl for t in TRUSTED):
                    return 0, []
        except Exception:
            pass
        return self._calc_score(path, name)


class NotificationCenterPage(ScrollPage):
    def __init__(self, parent=None):
        super().__init__(parent)
        th = get_theme()
        header_card = CardWidget()
        header_card.setFixedHeight(80)
        hl = QHBoxLayout(header_card)
        hl.setContentsMargins(28, 16, 28, 16)
        hl.setSpacing(12)
        bell_lbl = QLabel()
        bell_lbl.setPixmap(app_icon().pixmap(32, 32))
        bell_lbl.setFixedSize(40, 40)
        bell_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        bell_lbl.setStyleSheet("background: transparent;")
        hl.addWidget(bell_lbl)
        title_col = QVBoxLayout()
        title_col.setSpacing(2)
        title = QLabel("通知中心")
        title.setFont(QFont("Microsoft YaHei", 14, QFont.Weight.Bold))
        title.setStyleSheet(f"background: transparent; color: rgb({th['text_primary'].red()},{th['text_primary'].green()},{th['text_primary'].blue()});")
        title_col.addWidget(title)
        self.count_label = QLabel("共 0 条拦截记录")
        self.count_label.setFont(QFont("Microsoft YaHei", 9))
        self.count_label.setStyleSheet(f"background: transparent; color: rgb({th['text_secondary'].red()},{th['text_secondary'].green()},{th['text_secondary'].blue()});")
        title_col.addWidget(self.count_label)
        hl.addLayout(title_col)
        hl.addStretch()
        self.refresh_btn = SvgButton("refresh", 36, 20)
        self.refresh_btn.setFixedSize(36, 36)
        self.refresh_btn.setToolTip("刷新")
        hl.addWidget(self.refresh_btn)
        self.clear_btn = SvgButton("trash", 36, 20)
        self.clear_btn.setFixedSize(36, 36)
        self.clear_btn.setToolTip("清空记录")
        hl.addWidget(self.clear_btn)
        self.addWidget(header_card)
        self.list_card = CardWidget()
        ll = QVBoxLayout(self.list_card)
        ll.setContentsMargins(0, 0, 0, 0)
        ll.setSpacing(0)
        self.list_widget = QListWidget()
        self.list_widget.setFrameShape(QFrame.Shape.NoFrame)
        self.list_widget.setFont(QFont("Microsoft YaHei", 9))
        self.list_widget.setWordWrap(True)
        self.list_widget.setStyleSheet(f"""
            QListWidget {{
                background-color: transparent;
                border: none;
                outline: none;
            }}
            QListWidget::item {{
                background: transparent;
                border-bottom: 1px solid rgb({th['border'].red()},{th['border'].green()},{th['border'].blue()});
                padding: 14px 20px;
            }}
            QListWidget::item:selected {{
                background-color: rgb({th['bg_hover'].red()},{th['bg_hover'].green()},{th['bg_hover'].blue()});
            }}
            QScrollBar:vertical {{
                background: transparent;
                width: 8px;
                margin: 4px 2px 4px 0;
            }}
            QScrollBar::handle:vertical {{
                background: rgb({th['border'].red()},{th['border'].green()},{th['border'].blue()});
                border-radius: 4px;
                min-height: 40px;
            }}
            QScrollBar::handle:vertical:hover {{
                background: rgb({th['text_secondary'].red()},{th['text_secondary'].green()},{th['text_secondary'].blue()});
            }}
            QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{
                height: 0;
            }}
            QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical {{
                background: transparent;
            }}
            QScrollBar:horizontal {{
                background: transparent;
                height: 8px;
                margin: 0 2px;
            }}
            QScrollBar::handle:horizontal {{
                background: rgb({th['border'].red()},{th['border'].green()},{th['border'].blue()});
                border-radius: 4px;
                min-width: 40px;
            }}
            QScrollBar::handle:horizontal:hover {{
                background: rgb({th['text_secondary'].red()},{th['text_secondary'].green()},{th['text_secondary'].blue()});
            }}
            QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal {{
                width: 0;
            }}
            QScrollBar::add-page:horizontal, QScrollBar::sub-page:horizontal {{
                background: transparent;
            }}
        """)
        ll.addWidget(self.list_widget)
        self.addWidget(self.list_card)
        self.addStretch()
        self.refresh_btn.clicked.connect(self.refresh)
        self.clear_btn.clicked.connect(self._clear)
        self._timer = QTimer(self)
        self._timer.timeout.connect(self.refresh)
        self._timer.start(2000)
        self.refresh()

    @staticmethod
    def _wrap_line(text, fm, max_w):
        if fm.horizontalAdvance(text) <= max_w:
            return [text]
        result = []
        current = ''
        for char in text:
            if fm.horizontalAdvance(current + char) > max_w and current:
                result.append(current)
                current = char
            else:
                current += char
        if current:
            result.append(current)
        return result

    def refresh(self):
        th = get_theme()
        with _g_intercept_lock:
            records = list(reversed(_g_intercept_records))
        self.count_label.setText(f"共 {len(records)} 条拦截记录")
        self.list_widget.setUpdatesEnabled(False)
        self.list_widget.clear()
        font = QFont("Microsoft YaHei", 9)
        fm = QFontMetrics(font)
        list_w = self.list_widget.width() - 48
        if list_w < 400:
            list_w = 600
        line_h = fm.height() + 4
        for rec in records:
            time_str = rec.get('time_str', '')
            rtype = rec.get('type', '')
            name = rec.get('name', '')
            path = rec.get('path', '')
            ttype = rec.get('threat_type', '')
            conf = rec.get('confidence', 0)
            engine = rec.get('engine', '')
            action = rec.get('action', '')
            extra = rec.get('extra', '')
            action_text = {'terminated': '已终止', 'blocked': '已阻止', 'failed': '终止失败', 'allowed': '已放行'}.get(action, action)
            conf_str = f" {conf}%" if conf else ""
            ttype_str = f" [{ttype}]" if ttype else ""
            engine_str = f" ({engine})" if engine else ""
            l1 = f"{time_str}  {rtype}"
            l2 = f"    {name}  {path}"
            l3 = f"    {action_text}{conf_str}{ttype_str}{engine_str}"
            all_lines = []
            all_lines.extend(self._wrap_line(l1, fm, list_w))
            all_lines.extend(self._wrap_line(l2, fm, list_w))
            all_lines.extend(self._wrap_line(l3, fm, list_w))
            if extra:
                all_lines.extend(self._wrap_line(f"    {extra}", fm, list_w))
            display = '\n'.join(all_lines)
            item = QListWidgetItem(display)
            item.setFont(font)
            item_h = max(70, len(all_lines) * line_h + 28)
            item.setSizeHint(QSize(0, item_h))
            if action in ('terminated', 'blocked', 'failed'):
                item.setForeground(th['danger'])
            else:
                item.setForeground(th['success'])
            self.list_widget.addItem(item)
        self.list_widget.setUpdatesEnabled(True)

    def _clear(self):
        global _g_intercept_records
        with _g_intercept_lock:
            _g_intercept_records.clear()
        self.refresh()

    def update_theme(self):
        super().update_theme()
        self.refresh()


class BehaviorChainWidget(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self._scene = QGraphicsScene(self)
        self._scene.setItemIndexMethod(QGraphicsScene.ItemIndexMethod.NoIndex)
        self._view = QGraphicsView(self._scene)
        self._view.setRenderHint(QPainter.RenderHint.Antialiasing)
        self._view.setRenderHint(QPainter.RenderHint.TextAntialiasing)
        self._view.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform)
        self._view.setBackgroundBrush(QBrush(QColor(255, 255, 255)))
        self._view.setFrameShape(QFrame.Shape.NoFrame)
        self._view.setDragMode(QGraphicsView.DragMode.ScrollHandDrag)
        self._view.setViewportUpdateMode(QGraphicsView.ViewportUpdateMode.MinimalViewportUpdate)
        self._view.setOptimizationFlag(QGraphicsView.OptimizationFlag.DontSavePainterState, True)
        self._view.setOptimizationFlag(QGraphicsView.OptimizationFlag.DontAdjustForAntialiasing, True)
        self._view.setCacheMode(QGraphicsView.CacheModeFlag.CacheBackground)
        self._view.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAsNeeded)
        self._view.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAsNeeded)
        th = get_theme()
        self._view.setStyleSheet(f"""
            QGraphicsView {{
                background-color: transparent;
                border: none;
            }}
            QScrollBar:vertical {{
                background: transparent;
                width: 8px;
                margin: 4px 2px 4px 0;
            }}
            QScrollBar::handle:vertical {{
                background: rgb({th['border'].red()},{th['border'].green()},{th['border'].blue()});
                border-radius: 4px;
                min-height: 40px;
            }}
            QScrollBar::handle:vertical:hover {{
                background: rgb({th['text_secondary'].red()},{th['text_secondary'].green()},{th['text_secondary'].blue()});
            }}
            QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{
                height: 0;
            }}
            QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical {{
                background: transparent;
            }}
            QScrollBar:horizontal {{
                background: transparent;
                height: 8px;
                margin: 0 2px;
            }}
            QScrollBar::handle:horizontal {{
                background: rgb({th['border'].red()},{th['border'].green()},{th['border'].blue()});
                border-radius: 4px;
                min-width: 40px;
            }}
            QScrollBar::handle:horizontal:hover {{
                background: rgb({th['text_secondary'].red()},{th['text_secondary'].green()},{th['text_secondary'].blue()});
            }}
            QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal {{
                width: 0;
            }}
            QScrollBar::add-page:horizontal, QScrollBar::sub-page:horizontal {{
                background: transparent;
            }}
        """)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.addWidget(self._view)
        self._selected_pid = None
        self._name_font = QFont("Microsoft YaHei", 9, QFont.Weight.Bold)
        self._path_font = QFont("Microsoft YaHei", 8)
        self._act_font = QFont("Microsoft YaHei", 8)

    def show_chain(self, pid):
        self._selected_pid = pid
        self._draw()

    @staticmethod
    def _elide_path(path, max_len=42):
        """长路径中间省略,避免节点被超长文件名撑宽撑高。"""
        if not path or len(path) <= max_len:
            return path or ''
        head = max_len * 2 // 5
        return path[:head] + '...' + path[-(max_len - head):]

    def _calc_text_height(self, text, font, max_width):
        fm = QFontMetrics(font)
        total = 0
        for line in text.split('\n'):
            br = fm.boundingRect(QRect(0, 0, max_width, 10000), int(Qt.AlignmentFlag.AlignTop | Qt.TextFlag.TextWordWrap), line)
            total += br.height() + 2
        return total

    def _calc_optimal_width(self, node, tree, visited=None):
        if visited is None:
            visited = set()
        pid = node['pid']
        if pid in visited:
            return 180
        visited.add(pid)
        padding = 12
        min_w = 180
        max_w = 320
        fm_name = QFontMetrics(self._name_font)
        fm_path = QFontMetrics(self._path_font)
        fm_act = QFontMetrics(self._act_font)
        name = node.get('name', '')
        path = node.get('path', '')
        actions = node.get('actions', [])
        path_short = self._elide_path(path)
        act_lines = [f"{a['time_str']} {a['action']}" for a in actions[-4:]]
        w = fm_name.horizontalAdvance(name)
        w = max(w, fm_name.horizontalAdvance(f"PID:{pid}"))
        w = max(w, fm_path.horizontalAdvance(path_short))
        for al in act_lines:
            w = max(w, fm_act.horizontalAdvance(al))
        optimal = max(min_w, min(w + padding * 2, max_w))
        for child in node.get('children', []):
            cpid = child['pid']
            if cpid in tree:
                optimal = max(optimal, self._calc_optimal_width(tree[cpid], tree, visited))
            else:
                cname = child.get('name', '')
                cpath = child.get('path', '')
                cw = fm_name.horizontalAdvance(cname)
                cw = max(cw, fm_name.horizontalAdvance(f"PID:{cpid}"))
                cw = max(cw, fm_path.horizontalAdvance(self._elide_path(cpath)))
                optimal = max(optimal, max(min_w, min(cw + padding * 2, max_w)))
        return optimal

    def _draw(self):
        th = get_theme()
        self._view.setUpdatesEnabled(False)
        self._scene.clear()
        if self._selected_pid is None:
            no_data = self._scene.addText("请从左侧列表选择一个被拦截的进程")
            no_data.setDefaultTextColor(QColor(130, 130, 140))
            no_data.setFont(QFont("Microsoft YaHei", 11))
            no_data.setPos(40, 40)
            self._view.setSceneRect(QRectF(0, 0, 400, 100))
            self._view.setUpdatesEnabled(True)
            return
        with _g_behavior_lock:
            tree = {k:dict(v,children=[],actions=list(v.get('actions',()))) for k,v
                    in _g_behavior_tree.items() if isinstance(k,int) and k>0}
        if self._selected_pid not in tree:
            no_data = self._scene.addText("该进程的行为链数据已过期")
            no_data.setDefaultTextColor(QColor(130, 130, 140))
            no_data.setFont(QFont("Microsoft YaHei", 11))
            no_data.setPos(40, 40)
            self._view.setSceneRect(QRectF(0, 0, 400, 100))
            self._view.setUpdatesEnabled(True)
            return
        root = root_of(tree,self._selected_pid)
        for child in tree:
            parent = parent_of(tree,child)
            if parent and child != root:
                tree[parent]['children'].append({'pid':child})
        root_node = tree[root]
        node_w = self._calc_optimal_width(root_node, tree)
        max_x = [0]
        max_y = [0]
        self._draw_horizontal(root_node, tree, 40, 40, 0, th, max_x, max_y, node_w)
        self._view.setSceneRect(QRectF(0, 0, max(max_x[0] + 60, 400), max(max_y[0] + 60, 200)))
        self._view.setUpdatesEnabled(True)
        self._view.viewport().update()

    def _draw_horizontal(self, node, tree, x, y, depth, th, max_x, max_y, node_w):
        gap_x = 50
        gap_y = 20
        padding = 10
        text_max_w = node_w - padding * 2
        pid = node['pid']
        name = node.get('name', '')
        path = node.get('path', '')
        actions = node.get('actions', [])
        alive = node.get('alive', True)
        status_txt = '' if alive else '（已退出）'
        name_text = f"{name}{status_txt}\nPID:{pid}"
        name_h = self._calc_text_height(name_text, self._name_font, text_max_w)
        path_short = self._elide_path(path)
        path_h = self._calc_text_height(path_short, self._path_font, text_max_w)
        act_lines = []
        for a in actions[-4:]:
            act_lines.append(f"{a['time_str']} {a['action']}")
        act_text = '\n'.join(act_lines) if act_lines else '无行为记录'
        act_h = self._calc_text_height(act_text, self._act_font, text_max_w)
        node_h = name_h + path_h + act_h + padding * 2 + 6
        node_h = max(node_h, 60)
        rect_item = QGraphicsRectItem(0, 0, node_w, node_h)
        rect_item.setPos(x, y)
        rect_item.setPen(QPen(th['danger'] if depth == 0 else th['accent'], 2 if depth == 0 else 1.5))
        if depth == 0:
            rect_item.setBrush(QBrush(QColor(255, 235, 235)))
        else:
            rect_item.setBrush(QBrush(QColor(240, 245, 255)))
        self._scene.addItem(rect_item)
        name_item = self._scene.addText(name_text)
        name_item.setDefaultTextColor(QColor(32, 32, 35))
        name_item.setFont(self._name_font)
        name_item.setTextWidth(text_max_w)
        name_item.setPos(x + padding, y + padding)
        path_item = self._scene.addText(path_short)
        path_item.setDefaultTextColor(QColor(130, 130, 140))
        path_item.setFont(self._path_font)
        path_item.setTextWidth(text_max_w)
        path_item.setPos(x + padding, y + padding + name_h)
        act_item = self._scene.addText(act_text)
        act_item.setDefaultTextColor(QColor(100, 100, 110))
        act_item.setFont(self._act_font)
        act_item.setTextWidth(text_max_w)
        act_item.setPos(x + padding, y + padding + name_h + path_h + 4)
        if x + node_w > max_x[0]:
            max_x[0] = x + node_w
        if y + node_h > max_y[0]:
            max_y[0] = y + node_h
        children = node.get('children', [])
        child_y = y
        for child in children:
            cpid = child['pid']
            cname = child.get('name', '')
            cpath = child.get('path', '')
            child_x = x + node_w + gap_x
            if cpid in tree:
                child_node = tree[cpid]
                child_h = self._calc_subtree_height(child_node, tree, node_w, gap_x, gap_y)
                mid_y = child_y + child_h / 2
                line = QGraphicsLineItem(x + node_w, y + node_h / 2, child_x, mid_y)
                line.setPen(QPen(QColor(200, 200, 210), 1.5))
                self._scene.addItem(line)
                self._draw_horizontal(child_node, tree, child_x, child_y, depth + 1, th, max_x, max_y, node_w)
                child_y += child_h + gap_y
            else:
                cpath_short = self._elide_path(cpath)
                c_name_text = f"{cname}\nPID:{cpid}"
                c_name_h = self._calc_text_height(c_name_text, self._name_font, text_max_w)
                c_path_h = self._calc_text_height(cpath_short, self._path_font, text_max_w)
                c_node_h = c_name_h + c_path_h + padding * 2 + 6
                c_node_h = max(c_node_h, 60)
                rect2 = QGraphicsRectItem(0, 0, node_w, c_node_h)
                rect2.setPos(child_x, child_y)
                rect2.setBrush(QBrush(QColor(255, 250, 240)))
                rect2.setPen(QPen(QColor(200, 180, 120), 1.5))
                self._scene.addItem(rect2)
                n2 = self._scene.addText(c_name_text)
                n2.setDefaultTextColor(QColor(130, 100, 50))
                n2.setFont(self._name_font)
                n2.setTextWidth(text_max_w)
                n2.setPos(child_x + padding, child_y + padding)
                n3 = self._scene.addText(cpath_short)
                n3.setDefaultTextColor(QColor(130, 100, 50))
                n3.setFont(self._path_font)
                n3.setTextWidth(text_max_w)
                n3.setPos(child_x + padding, child_y + padding + c_name_h)
                mid_y = child_y + c_node_h / 2
                line = QGraphicsLineItem(x + node_w, y + node_h / 2, child_x, mid_y)
                line.setPen(QPen(QColor(200, 200, 210), 1.5))
                self._scene.addItem(line)
                if child_x + node_w > max_x[0]:
                    max_x[0] = child_x + node_w
                if child_y + c_node_h > max_y[0]:
                    max_y[0] = child_y + c_node_h
                child_y += c_node_h + gap_y

    def _calc_subtree_height(self, node, tree, node_w, gap_x, gap_y):
        padding = 10
        text_max_w = node_w - padding * 2
        name = node.get('name', '')
        pid = node['pid']
        path = node.get('path', '')
        actions = node.get('actions', [])
        name_text = f"{name}\nPID:{pid}"
        name_h = self._calc_text_height(name_text, self._name_font, text_max_w)
        path_short = self._elide_path(path)
        path_h = self._calc_text_height(path_short, self._path_font, text_max_w)
        act_lines = [f"{a['time_str']} {a['action']}" for a in actions[-4:]]
        act_text = '\n'.join(act_lines) if act_lines else '无行为记录'
        act_h = self._calc_text_height(act_text, self._act_font, text_max_w)
        self_h = max(name_h + path_h + act_h + padding * 2 + 6, 60)
        children = node.get('children', [])
        if not children:
            return self_h
        total = 0
        for child in children:
            cpid = child['pid']
            if cpid in tree:
                total += self._calc_subtree_height(tree[cpid], tree, node_w, gap_x, gap_y) + gap_y
            else:
                cname = child.get('name', '')
                cpath = child.get('path', '')
                c_name_text = f"{cname}\nPID:{cpid}"
                c_name_h = self._calc_text_height(c_name_text, self._name_font, text_max_w)
                c_path_h = self._calc_text_height(self._elide_path(cpath), self._path_font, text_max_w)
                total += max(c_name_h + c_path_h + padding * 2 + 6, 60) + gap_y
        return max(total - gap_y, self_h)


class BehaviorChainPage(ScrollPage):
    def __init__(self, parent=None):
        super().__init__(parent)
        th = get_theme()
        header_card = CardWidget()
        header_card.setFixedHeight(70)
        hl = QHBoxLayout(header_card)
        hl.setContentsMargins(28, 16, 28, 16)
        hl.setSpacing(12)
        icon_lbl = QLabel()
        icon_lbl.setPixmap(render_svg("network", th["accent"], 28))
        icon_lbl.setFixedSize(36, 36)
        icon_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        icon_lbl.setStyleSheet("background: transparent;")
        hl.addWidget(icon_lbl)
        title_col = QVBoxLayout()
        title_col.setSpacing(2)
        title = QLabel("行为链拓扑")
        title.setFont(QFont("Microsoft YaHei", 14, QFont.Weight.Bold))
        title.setStyleSheet(f"background: transparent; color: rgb({th['text_primary'].red()},{th['text_primary'].green()},{th['text_primary'].blue()});")
        title_col.addWidget(title)
        sub = QLabel("选择被拦截的进程查看其行为链")
        sub.setFont(QFont("Microsoft YaHei", 9))
        sub.setStyleSheet(f"background: transparent; color: rgb({th['text_secondary'].red()},{th['text_secondary'].green()},{th['text_secondary'].blue()});")
        title_col.addWidget(sub)
        hl.addLayout(title_col)
        hl.addStretch()
        self.addWidget(header_card)
        main_card = CardWidget()
        main_card.setMinimumHeight(520)
        ml = QHBoxLayout(main_card)
        ml.setContentsMargins(0, 0, 0, 0)
        ml.setSpacing(0)
        list_container = QWidget()
        list_container.setFixedWidth(280)
        ll = QVBoxLayout(list_container)
        ll.setContentsMargins(0, 0, 0, 0)
        ll.setSpacing(0)
        list_header = QLabel("已拦截进程")
        list_header.setFixedHeight(36)
        list_header.setFont(QFont("Microsoft YaHei", 9, QFont.Weight.Medium))
        list_header.setStyleSheet(f"background: transparent; color: rgb({th['text_secondary'].red()},{th['text_secondary'].green()},{th['text_secondary'].blue()}); padding-left: 16px;")
        ll.addWidget(list_header)
        self.proc_list = QListWidget()
        self.proc_list.setFrameShape(QFrame.Shape.NoFrame)
        self.proc_list.setFont(QFont("Microsoft YaHei", 9))
        self.proc_list.setWordWrap(True)
        self.proc_list.setStyleSheet(f"""
            QListWidget {{
                background-color: transparent;
                border: none;
                outline: none;
            }}
            QListWidget::item {{
                background: transparent;
                border-bottom: 1px solid rgb({th['border'].red()},{th['border'].green()},{th['border'].blue()});
                padding: 14px 16px;
            }}
            QListWidget::item:selected {{
                background-color: rgb({th['bg_hover'].red()},{th['bg_hover'].green()},{th['bg_hover'].blue()});
            }}
            QScrollBar:vertical {{
                background: transparent;
                width: 8px;
                margin: 4px 2px 4px 0;
            }}
            QScrollBar::handle:vertical {{
                background: rgb({th['border'].red()},{th['border'].green()},{th['border'].blue()});
                border-radius: 4px;
                min-height: 40px;
            }}
            QScrollBar::handle:vertical:hover {{
                background: rgb({th['text_secondary'].red()},{th['text_secondary'].green()},{th['text_secondary'].blue()});
            }}
            QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{
                height: 0;
            }}
            QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical {{
                background: transparent;
            }}
            QScrollBar:horizontal {{
                background: transparent;
                height: 8px;
                margin: 0 2px;
            }}
            QScrollBar::handle:horizontal {{
                background: rgb({th['border'].red()},{th['border'].green()},{th['border'].blue()});
                border-radius: 4px;
                min-width: 40px;
            }}
            QScrollBar::handle:horizontal:hover {{
                background: rgb({th['text_secondary'].red()},{th['text_secondary'].green()},{th['text_secondary'].blue()});
            }}
            QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal {{
                width: 0;
            }}
            QScrollBar::add-page:horizontal, QScrollBar::sub-page:horizontal {{
                background: transparent;
            }}
        """)
        ll.addWidget(self.proc_list)
        ml.addWidget(list_container)
        sep = QFrame()
        sep.setFixedWidth(1)
        sep.setStyleSheet(f"background: rgb({th['border'].red()},{th['border'].green()},{th['border'].blue()});")
        ml.addWidget(sep)
        self.chain_widget = BehaviorChainWidget()
        self.chain_widget.setMinimumHeight(480)
        ml.addWidget(self.chain_widget, 1)
        main_card.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        self.addWidget(main_card)
        self.proc_list.itemClicked.connect(self._on_select)
        self._last_record_count = -1
        self._timer = QTimer(self)
        self._timer.setSingleShot(False)
        self._timer.timeout.connect(self._refresh_list_lazy)

    def showEvent(self, event):
        super().showEvent(event)
        QTimer.singleShot(50, self._refresh_list)
        self._timer.start(3000)

    def hideEvent(self, event):
        super().hideEvent(event)
        self._timer.stop()

    def _refresh_list_lazy(self):
        with _g_intercept_lock:
            count = len(_g_intercept_records)
        if count != self._last_record_count:
            self._refresh_list()

    def _refresh_list(self):
        with _g_intercept_lock:
            records = list(reversed(_g_intercept_records))
        intercept_recs = [r for r in records if '拦截' in r.get('type', '') or '敏感' in r.get('type', '')]
        self._last_record_count = len(_g_intercept_records)
        current_item = self.proc_list.currentItem()
        current_data = current_item.data(Qt.ItemDataRole.UserRole) if current_item else None
        self.proc_list.setUpdatesEnabled(False)
        self.proc_list.clear()
        font = QFont("Microsoft YaHei", 9)
        fm = QFontMetrics(font)
        list_w = self.proc_list.width() - 32
        if list_w < 200:
            list_w = 248
        line_h = fm.height() + 4
        restore_idx = -1
        for idx, rec in enumerate(intercept_recs):
            time_str = rec.get('time_str', '')
            rtype = rec.get('type', '')
            name = rec.get('name', '')
            ttype = rec.get('threat_type', '')
            conf = rec.get('confidence', 0)
            extra = rec.get('extra', '')
            pid_str = ''
            if 'PID:' in extra:
                try:
                    pid_str = extra.split('PID:')[1].split()[0].rstrip(',')
                except:
                    pass
            conf_str = f" {conf}%" if conf else ""
            ttype_str = f" [{ttype}]" if ttype else ""
            l1 = f"{time_str}  {rtype}"
            l2 = f"    {name}{ttype_str}{conf_str}"
            l3 = f"    PID:{pid_str}" if pid_str else ""
            all_lines = []
            for seg in [l1, l2, l3]:
                if not seg:
                    continue
                if fm.horizontalAdvance(seg) <= list_w:
                    all_lines.append(seg)
                else:
                    cur = ''
                    for ch in seg:
                        if fm.horizontalAdvance(cur + ch) > list_w and cur:
                            all_lines.append(cur)
                            cur = ch
                        else:
                            cur += ch
                    if cur:
                        all_lines.append(cur)
            display = '\n'.join(all_lines)
            item = QListWidgetItem(display)
            item.setFont(font)
            item.setData(Qt.ItemDataRole.UserRole, rec)
            item_h = max(60, len(all_lines) * line_h + 24)
            item.setSizeHint(QSize(0, item_h))
            self.proc_list.addItem(item)
            if current_data and rec == current_data:
                restore_idx = idx
        self.proc_list.setUpdatesEnabled(True)
        if restore_idx >= 0:
            self.proc_list.setCurrentRow(restore_idx)

    def _on_select(self, item):
        rec = item.data(Qt.ItemDataRole.UserRole)
        if not rec:
            return
        extra = rec.get('extra', '')
        pid = 0
        match = re.search(r'\bPID[:=]\s*(\d+)',str(extra),re.I)
        if match:
            pid = int(match[1])
        with _g_behavior_lock:
            tree = {k:dict(v) for k,v in _g_behavior_tree.items() if isinstance(k,int) and k>0}
        if not pid:
            pid = resolve_owner(tree,rec.get('path',''))
        if pid in tree and rec.get('time') and rec['time'] < tree[pid]['first_seen']-1:
            pid = 0
        self.chain_widget.show_chain(pid)

    def update_theme(self):
        super().update_theme()
        self._refresh_list()


class SevenEndPointWindow(QWidget):
    def __init__(self):
        super().__init__()
        self.setWindowFlags(Qt.WindowType.FramelessWindowHint)
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground, True)
        self.setMinimumSize(900, 600)
        self.resize(960, 640)
        self._drag_offset = None
        self._maximized = False
        self._normal_geometry = None
        self._window_radius = 10
        screen = QApplication.primaryScreen().geometry()
        self.move((screen.width() - self.width()) // 2, (screen.height() - self.height()) // 2)
        self.setWindowTitle("SevenEndPointSecurity")
        self.setWindowIcon(app_icon())
        self._shadow_margin = 24
        self._root_widget = QWidget(self)
        self._root_layout = QVBoxLayout(self._root_widget)
        self._root_layout.setContentsMargins(0, 0, 0, 0)
        self._root_layout.setSpacing(0)
        self._shadow_effect = QGraphicsDropShadowEffect(self._root_widget)
        self._shadow_effect.setBlurRadius(30)
        self._shadow_effect.setColor(QColor(0, 0, 0, 55))
        self._shadow_effect.setOffset(0, 2)
        self._root_widget.setGraphicsEffect(self._shadow_effect)
        # 窗口焦点阴影:聚焦=深阴影,失焦=浅阴影(深↔淡平滑过渡)
        self._shadow_focused = {'blur': 46, 'alpha': 115, 'dy': 7}
        self._shadow_defocus = {'blur': 18, 'alpha': 36, 'dy': 2}
        self._shadow_anim = QVariantAnimation(self)
        self._shadow_anim.setDuration(280)
        self._shadow_anim.setEasingCurve(QEasingCurve.Type.OutCubic)
        self._shadow_anim.valueChanged.connect(self._apply_shadow_t)
        self._apply_shadow_t(1.0)  # 初始为聚焦深阴影
        self.title_bar = TitleBar(self._root_widget)
        self._root_layout.addWidget(self.title_bar)
        body_layout = QHBoxLayout()
        body_layout.setContentsMargins(0, 0, 0, 0)
        body_layout.setSpacing(0)
        self.sidebar = Sidebar(self._root_widget)
        body_layout.addWidget(self.sidebar)
        self.stacked = AnimatedStackedWidget()
        self.stacked.setStyleSheet("background: transparent;")
        body_layout.addWidget(self.stacked, 1)
        self._root_layout.addLayout(body_layout, 1)
        self.home_page = HomePage(self._root_widget)
        self.scan_page = ScanPage(self._root_widget)
        self.notify_page = NotificationCenterPage(self._root_widget)
        self.behavior_page = BehaviorChainPage(self._root_widget)
        self.settings_page = SettingsPage(self._root_widget)
        self.tool_page = ToolPage(self._root_widget)
        self.about_page = AboutPage(self._root_widget)
        self.about_page._main = self
        self.pages = {
            "home": self.home_page,
            "scan": self.scan_page,
            "notify": self.notify_page,
            "behavior": self.behavior_page,
            "settings": self.settings_page,
            "tool": self.tool_page,
            "about": self.about_page,
        }
        for page in self.pages.values():
            self.stacked.addWidget(page)
        self.sidebar.navClicked.connect(self.navigateTo)
        self.title_bar.min_btn.clicked.connect(self.showMinimized)
        self.title_bar.close_btn.clicked.connect(self._on_close)
        self.scan_page.scanRequested.connect(self._start_scan)
        self.scan_page.stopRequested.connect(self._stop_scan)
        self.scan_page.customScanRequested.connect(self._custom_scan)
        self.scan_page.view_result_btn.clicked.connect(self._show_full_report)
        self.scan_page.batch_quarantine_btn.clicked.connect(self._batch_quarantine)
        self.scan_page.batch_delete_btn.clicked.connect(self._batch_delete)
        self.scan_page.batch_ignore_btn.clicked.connect(self._batch_ignore)
        self.sidebar.setActive("home")
        self._apply_theme()
        self._scanning = False
        self._stop_requested = False
        self._scanned_count = 0
        self._threat_count = 0
        self._threat_list = []
        self._last_ui_update = 0
        self._current_nav = "home"
        self._realtime_monitor = None
        self._edr = None  # BehaviorEDR 实例(由 _start_realtime_monitor 创建)
        self._file_monitor = None
        self._mbr_guard = None
        self._etw_monitor = None
        self._memory_guard = None
        self._scan_dialog_active = False
        self._gui_timer = QTimer(self)
        self._gui_timer.timeout.connect(_exec_gui)
        self._gui_timer.start(50)
        QTimer.singleShot(500, self._init_engine)

    def navigateTo(self, target):
        if target in self.pages:
            self.stacked.setCurrentWidget(self.pages[target])
            self.sidebar.setActive(target)
            self._current_nav = target

    def _custom_scan(self):
        from PyQt6.QtWidgets import QFileDialog
        path = QFileDialog.getExistingDirectory(self, "选择扫描目录")
        if path:
            self._start_scan(path)

    def _start_scan(self, mode):
        global g_scanner
        if self._scanning:
            return
        if not g_scanner:
            self.scan_page.progress_label.setText("引擎未就绪，请稍候")
            _log("[扫描] 引擎未就绪")
            return
        self._scanning = True
        self._stop_requested = False
        self._scanned_count = 0
        self._threat_count = 0
        self._threat_list = []
        self._last_ui_update = 0
        self.scan_page._scanning = True
        self.scan_page._scan_start_time = time.time()
        self.scan_page.btn_stop.setVisible(True)
        self.scan_page.progress_label.setText("扫描中...")
        self.scan_page.progress_bar.setValue(0)
        self.scan_page.start_timer()
        self._clear_virus_list()
        _scan_log(f"=== 开始扫描 ({mode}) ===")
        _log(f"[扫描] 开始扫描 ({mode})")
        threading.Thread(target=self._run_scan, args=(mode,), daemon=True).start()

    def _stop_scan(self):
        if self._scanning:
            self._stop_requested = True
            self.scan_page.progress_label.setText("正在停止...")

    def _run_scan(self, mode_or_path):
        global g_scanner
        try:
            if mode_or_path == "quick":
                dirs = ['C:\\Program Files', 'C:\\Program Files (x86)',
                        os.path.join(os.environ.get("USERPROFILE", ""), 'Downloads'),
                        os.path.join(os.environ.get("USERPROFILE", ""), 'Desktop')]
            elif mode_or_path == "full":
                import string
                dirs = [f"{c}:\\" for c in string.ascii_uppercase if os.path.exists(f"{c}:\\")]
            elif os.path.isdir(mode_or_path):
                dirs = [mode_or_path]
            elif os.path.isfile(mode_or_path):
                dirs = []
                self._scan_single_file(mode_or_path)
            else:
                dirs = []
            for d in dirs:
                if self._stop_requested:
                    break
                if os.path.isdir(d):
                    self._scan_dir(d)
        except Exception as e:
            _gui_queue.put(lambda: self.scan_page.progress_label.setText("扫描错误"))
            _log(f"[扫描] 错误: {e}")
        finally:
            self._scanning = False
            _gui_queue.put(lambda: self.scan_page._set_scanning_done(self._threat_count))
            _scan_log(f"=== 扫描结束: {self._scanned_count} 文件, {self._threat_count} 威胁 ===")
            _log(f"[扫描] 完成: {self._scanned_count} 文件, {self._threat_count} 威胁")

    def _scan_dir(self, dpath):
        norm_path = os.path.normpath(dpath).lower().replace('/', '\\')
        system_roots = ['c:\\windows', 'c:\\$recycle.bin', 'c:\\system volume information']
        for sr in system_roots:
            if norm_path == sr or norm_path.startswith(sr + '\\'):
                _log(f"[扫描] 跳过系统目录: {dpath}")
                return
        _skip_dir_names = {
            '$recycle.bin', 'system volume information', 'winsxs',
            'inetcache', 'assembly', 'pasw', 'pedefense',
            '__pycache__', 'node_modules', '.git', '.svn',
            'esd', 'drvpath', 'drivers', 'driverstore',
            '$windows.~ws', '$windows.~q', 'windows.old',
            'programdata', 'windows defender', 'avast software',
        }
        _skip_path_parts = {
            'windows\\system32', 'windows\\syswow64', 'windows\\assembly',
            'windows\\installer', 'windows\\winsxs', 'windows\\servicing',
            'windows\\softwaredistribution', 'windows\\temp',
            'program files\\windowsapps', 'program files (x86)\\windowsapps',
            'appdata\\local\\temp', 'appdata\\local\\microsoft\\windows\\inetcache',
            'appdata\\local\\microsoft\\windows\\webcache',
            'appdata\\local\\packages',
            'esd\\', 'drvpath\\', 'drivers\\', 'driverstore\\',
            '$windows.~ws\\', '$windows.~q\\', 'windows.old\\',
            'programdata\\', 'windows defender\\', 'avast software\\',
            os.path.normpath(SEVENGINE_DIR).lower().replace('/', '\\') + '\\',
            'sevenengine\\',
            os.path.normpath(INFRASONIC_DIR).lower().replace('/', '\\') + '\\',
            'infrasonic\\',
        }
        scan_exts = {'.exe', '.dll', '.sys', '.vbs', '.ps1', '.js', '.bat', '.cmd', '.py', '.pyw', '.msi', '.com'}
        import queue as _queue_mod
        # Match directory consumer count to background capacity. Realtime is reserved.
        _n_workers = _SCAN_WORKER_POOL.background_count
        _file_q = _queue_mod.Queue(maxsize=500)
        _stop_flag = threading.Event()
        _lock = threading.Lock()

        def _walk_producer():
            try:
                for root, dirs, files in os.walk(dpath):
                    if self._stop_requested or _stop_flag.is_set():
                        break
                    pruned = []
                    for d in dirs:
                        dl = d.lower()
                        if dl in _skip_dir_names:
                            continue
                        full = os.path.normpath(os.path.join(root, d)).lower().replace('/', '\\')
                        if any(sp in full for sp in _skip_path_parts):
                            continue
                        pruned.append(d)
                    dirs[:] = pruned
                    for f in files:
                        if self._stop_requested:
                            break
                        ext = os.path.splitext(f)[1].lower()
                        if ext not in scan_exts:
                            continue
                        fp = os.path.join(root, f)
                        # 白名单：不入队扫描（覆盖整目录白名单与单文件白名单）
                        try:
                            if g_scanner is not None and g_scanner.whitelist.contains(fp):
                                continue
                        except Exception:
                            pass
                        while not _stop_flag.is_set() and not self._stop_requested:
                            try:
                                _file_q.put(fp,timeout=0.2)
                                break
                            except _queue_mod.Full:
                                continue
            finally:
                for _ in range(_n_workers):
                    while not _stop_flag.is_set():
                        try:
                            _file_q.put(None,timeout=0.2)
                            break
                        except _queue_mod.Full:
                            continue

        def _manage_worker(idx):
            while not _stop_flag.is_set():
                try:
                    fp = _file_q.get(timeout=0.2)
                except _queue_mod.Empty:
                    continue
                if fp is None or self._stop_requested:
                    return
                try:
                    res, conf, vt = _SCAN_WORKER_POOL.scan(fp, quick=False, timeout=120)
                except Exception as exc:
                    _log(f"[扫描] 调用失败 {fp}: {exc}")
                    res, conf, vt = "ERROR", 0, ""
                if self._stop_requested or _stop_flag.is_set():
                    return
                if res.startswith('ERROR'):
                    _scan_log(f"[扫描失败] {fp}")
                    continue
                with _lock:
                    self._scanned_count += 1
                _update_ui = (time.time() - self._last_ui_update >= 0.05)
                if _update_ui:
                    self._last_ui_update = time.time()
                    _gui_queue.put(lambda p=fp: self.scan_page.current_file_label.setText(
                        QFontMetrics(self.scan_page.current_file_label.font()).elidedText(
                            p, Qt.TextElideMode.ElideMiddle, max(200, self.scan_page.current_file_label.width() - 8))))
                if res.startswith("MALICIOUS"):
                    with _lock:
                        self._threat_count += 1
                    _gui_queue.put(lambda c=self._scanned_count, t=self._threat_count: self.scan_page.stat_label.setText(f"已扫描: {c}  |  威胁: {t}"))
                    _scan_log(f"[!] 发现威胁: {fp} [{vt}] {conf}%")
                    _log(f"[威胁] {os.path.basename(fp)} [{vt}] {conf}%")
                    self._add_threat_item(os.path.basename(fp), vt, conf, fp)
                if _update_ui:
                    _gui_queue.put(lambda c=self._scanned_count, t=self._threat_count: self.scan_page.stat_label.setText(f"已扫描: {c}  |  威胁: {t}"))

        _walk_t = threading.Thread(target=_walk_producer, daemon=True)
        _walk_t.start()
        _mgr_threads = []
        for i in range(_n_workers):
            _t = threading.Thread(target=_manage_worker, args=(i,), daemon=True)
            _t.start()
            _mgr_threads.append(_t)
        try:
            while True:
                if self._stop_requested:
                    _stop_flag.set()
                    break
                _walk_alive = _walk_t.is_alive()
                _mgr_alive = any(t.is_alive() for t in _mgr_threads)
                if not _walk_alive and not _mgr_alive:
                    break
                time.sleep(0.1)
        finally:
            _stop_flag.set()
            while not _file_q.empty():
                try: _file_q.get_nowait()
                except: break
            for _ in range(_n_workers):
                try: _file_q.put_nowait(None)
                except: pass
            _walk_t.join(timeout=0.5)
            for _t in _mgr_threads:
                _t.join(timeout=0.5)

    def _scan_single_file(self, fp):
        global g_scanner
        try:
            # 白名单：跳过扫描，不计入已扫描数、不弹威胁
            if g_scanner is not None and g_scanner.whitelist.contains(fp):
                _scan_log(f"[白名单-跳过] {fp}")
                return
            _gui_queue.put(lambda p=fp: self.scan_page.current_file_label.setText(
                QFontMetrics(self.scan_page.current_file_label.font()).elidedText(
                    p, Qt.TextElideMode.ElideMiddle, max(200, self.scan_page.current_file_label.width() - 8))))
            res, conf, vt = g_scanner.scan_file(fp)
            if res.startswith('ERROR'):
                _scan_log(f"[扫描失败] {fp}")
                return
            self._scanned_count += 1
            _gui_queue.put(lambda c=self._scanned_count, t=self._threat_count: self.scan_page.stat_label.setText(f"已扫描: {c}  |  威胁: {t}"))
            _gui_queue.put(lambda v=100: self.scan_page.progress_bar.setValue(v))
            if res.startswith("MALICIOUS"):
                self._threat_count += 1
                _gui_queue.put(lambda c=self._scanned_count, t=self._threat_count: self.scan_page.stat_label.setText(f"已扫描: {c}  |  威胁: {t}"))
                _scan_log(f"[!] 发现威胁: {fp} [{vt}] {conf}%")
                _log(f"[威胁] {os.path.basename(fp)} [{vt}] {conf}%")
                self._add_threat_item(os.path.basename(fp), vt, conf, fp)
            else:
                _scan_log(f"[安全] {fp}")
        except Exception as _ex:
            _log(f"[扫描异常] {fp}: {_ex}")

    def _clear_virus_list(self):
        _gui_queue.put(self._do_clear_virus_list)

    def _do_clear_virus_list(self):
        for i in reversed(range(self.scan_page.virus_list_layout.count())):
            w = self.scan_page.virus_list_layout.itemAt(i).widget()
            if w and w != self.scan_page._placeholder:
                w.setParent(None)
                w.deleteLater()
        self.scan_page._placeholder.setText("暂无威胁发现")
        self.scan_page._placeholder.setVisible(True)

    def _add_threat_item(self, name, vt, conf, path):
        _gui_queue.put(lambda n=name, v=vt, c=conf, p=path: self._do_add_threat_item(n, v, c, p))

    def _do_add_threat_item(self, name, vt, conf, path):
        self.scan_page._placeholder.setVisible(False)
        self._threat_list.append((name, vt, conf, path))
        th = get_theme()
        row = CardWidget()
        row.setClickable(True)
        row.setFixedHeight(52)
        row._threat_path = path
        row._selected = False
        row._checkbox = QCheckBox()
        row._checkbox.setStyleSheet("background: transparent;")
        row._checkbox.toggled.connect(lambda c, r=row: self._on_threat_check(r, c))
        layout = QHBoxLayout(row)
        layout.setContentsMargins(16, 8, 16, 8)
        layout.setSpacing(12)
        layout.addWidget(row._checkbox)
        name_label = QLabel(name[:35] + ("..." if len(name) > 35 else ""))
        name_label.setFont(QFont("Microsoft YaHei", 9))
        name_label.setStyleSheet(f"background: transparent; color: rgb({th['text_primary'].red()},{th['text_primary'].green()},{th['text_primary'].blue()});")
        name_label.setFixedWidth(200)
        layout.addWidget(name_label)
        vt_label = QLabel(f"[{vt or '未知'}] {conf}%")
        vt_label.setFont(QFont("Microsoft YaHei", 9))
        vt_label.setStyleSheet(f"background: transparent; color: rgb({th['danger'].red()},{th['danger'].green()},{th['danger'].blue()});")
        layout.addWidget(vt_label, 1)
        quarantine_btn = QPushButton("隔离")
        quarantine_btn.setFixedSize(52, 26)
        quarantine_btn.setFont(QFont("Microsoft YaHei", 8))
        quarantine_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        quarantine_btn.clicked.connect(lambda checked, p=path, r=row: self._quarantine_file(p, r))
        layout.addWidget(quarantine_btn)
        delete_btn = QPushButton("删除")
        delete_btn.setFixedSize(52, 26)
        delete_btn.setFont(QFont("Microsoft YaHei", 8))
        delete_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        delete_btn.clicked.connect(lambda checked, p=path, r=row: self._delete_threat(p, r))
        layout.addWidget(delete_btn)
        ignore_btn = QPushButton("忽略")
        ignore_btn.setFixedSize(52, 26)
        ignore_btn.setFont(QFont("Microsoft YaHei", 8))
        ignore_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        ignore_btn.clicked.connect(lambda checked, r=row: self._ignore_threat(r))
        layout.addWidget(ignore_btn)
        self.scan_page.virus_list_layout.addWidget(row)

    def _remove_threat_row(self, row):
        try:
            self.scan_page.virus_list_layout.removeWidget(row)
            row.setParent(None)
            row.deleteLater()
        except:
            pass
        self.scan_page._update_batch_buttons()

    def _on_threat_check(self, row, checked):
        row._selected = checked
        self.scan_page._update_batch_buttons()

    def _quarantine_file(self, path, row=None):
        try:
            os.makedirs(QUARANTINE_DIR, exist_ok=True)
            dest = os.path.join(QUARANTINE_DIR, os.path.basename(path) + ".quarantine")
            shutil.move(path, dest)
            _scan_log(f"[已隔离] {path}")
            _log(f"[隔离] {path} -> {dest}")
            if row:
                self._remove_threat_row(row)
        except Exception as e:
            _log(f"[隔离失败] {path}: {e}")
            QMessageBox.warning(self, "隔离失败", str(e))

    def _delete_threat(self, path, row=None):
        try:
            os.remove(path)
            _scan_log(f"[已删除] {path}")
            _log(f"[删除] {path}")
            if row:
                self._remove_threat_row(row)
        except Exception as e:
            _log(f"[删除失败] {path}: {e}")
            QMessageBox.warning(self, "删除失败", str(e))

    def _ignore_threat(self, row=None):
        _scan_log(f"[已忽略] 威胁项")
        _log(f"[忽略] 威胁项")
        if row:
            self._remove_threat_row(row)

    def _get_selected_rows(self):
        rows = []
        for i in range(self.scan_page.virus_list_layout.count()):
            w = self.scan_page.virus_list_layout.itemAt(i).widget()
            if w and hasattr(w, '_selected') and w._selected:
                rows.append(w)
        return rows

    def _batch_quarantine(self):
        rows = self._get_selected_rows()
        if not rows:
            return
        reply = QMessageBox.question(self, "批量隔离", f"确认隔离 {len(rows)} 个威胁文件？",
                                      QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No)
        if reply != QMessageBox.StandardButton.Yes:
            return
        success = 0
        for row in rows:
            path = getattr(row, '_threat_path', None)
            if path:
                try:
                    os.makedirs(QUARANTINE_DIR, exist_ok=True)
                    dest = os.path.join(QUARANTINE_DIR, os.path.basename(path) + ".quarantine")
                    shutil.move(path, dest)
                    _scan_log(f"[已隔离] {path}")
                    success += 1
                except Exception as e:
                    _log(f"[隔离失败] {path}: {e}")
            self._remove_threat_row(row)
        _log(f"[批量操作] 隔离 {success}/{len(rows)} 个文件")

    def _batch_delete(self):
        rows = self._get_selected_rows()
        if not rows:
            return
        reply = QMessageBox.question(self, "批量删除", f"确认永久删除 {len(rows)} 个威胁文件？\n此操作不可恢复！",
                                      QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No)
        if reply != QMessageBox.StandardButton.Yes:
            return
        success = 0
        for row in rows:
            path = getattr(row, '_threat_path', None)
            if path:
                try:
                    os.remove(path)
                    _scan_log(f"[已删除] {path}")
                    success += 1
                except Exception as e:
                    _log(f"[删除失败] {path}: {e}")
            self._remove_threat_row(row)
        _log(f"[批量操作] 删除 {success}/{len(rows)} 个文件")

    def _batch_ignore(self):
        rows = self._get_selected_rows()
        if not rows:
            return
        for row in rows:
            _scan_log(f"[已忽略] {getattr(row, '_threat_path', '?')}")
            self._remove_threat_row(row)
        _log(f"[批量操作] 忽略 {len(rows)} 个文件")
        self.scan_page.select_all_chk.blockSignals(True)
        self.scan_page.select_all_chk.setChecked(False)
        self.scan_page.select_all_chk.blockSignals(False)

    def _show_full_report(self):
        if not self._threat_list:
            QMessageBox.information(self, "扫描结果", "未发现威胁")
            return
        report = f"扫描完成\n已扫描: {self._scanned_count} 文件\n发现威胁: {self._threat_count} 个\n\n"
        for i, (name, vt, conf, path) in enumerate(self._threat_list, 1):
            report += f"{i}. {name}\n   类型: {vt or '未知'}\n   置信度: {conf}%\n   路径: {path}\n\n"
        _show_log_dialog("扫描结果报告", [report])

    def _apply_theme(self):
        th = get_theme()
        bg = f"rgb({th['bg_window'].red()},{th['bg_window'].green()},{th['bg_window'].blue()})"
        self.setStyleSheet("background: transparent;")
        self._root_widget.setObjectName("_root")
        radius = 0 if self._maximized else self._window_radius
        self._root_widget.setStyleSheet(
            f"QWidget#_root {{ background-color: {bg}; border-radius: {radius}px; "
            f"border: 1px solid rgb({th['border'].red()},{th['border'].green()},{th['border'].blue()}); }}"
        )
        self.title_bar.update_theme()
        self.sidebar.update_theme()
        for page in self.pages.values():
            page.update_theme()
        self.scan_page.view_result_btn.setStyleSheet(f"""
            QPushButton {{
                background: transparent;
                border: 1px solid rgb({th['border'].red()},{th['border'].green()},{th['border'].blue()});
                border-radius: 8px;
                color: rgb({th['text_secondary'].red()},{th['text_secondary'].green()},{th['text_secondary'].blue()});
                font-family: "Microsoft YaHei";
            }}
            QPushButton:hover {{
                border-color: rgb({th['accent'].red()},{th['accent'].green()},{th['accent'].blue()});
                color: rgb({th['accent'].red()},{th['accent'].green()},{th['accent'].blue()});
            }}
        """)

    def _apply_shadow_t(self, t):
        """t: 0.0=失焦浅阴影 → 1.0=聚焦深阴影(平滑过渡)。"""
        try:
            t = max(0.0, min(1.0, float(t)))
            f, u = self._shadow_focused, self._shadow_defocus
            self._shadow_effect.setBlurRadius(u['blur'] + (f['blur'] - u['blur']) * t)
            self._shadow_effect.setOffset(0, u['dy'] + (f['dy'] - u['dy']) * t)
            self._shadow_effect.setColor(QColor(0, 0, 0, int(u['alpha'] + (f['alpha'] - u['alpha']) * t)))
        except Exception:
            pass

    def _set_window_focused(self, focused):
        try:
            self._shadow_anim.stop()
            cur = self._shadow_anim.currentValue()
            start = float(cur) if cur is not None else (1.0 if focused else 0.0)
            self._shadow_anim.setStartValue(start)
            self._shadow_anim.setEndValue(1.0 if focused else 0.0)
            self._shadow_anim.start()
        except Exception:
            self._apply_shadow_t(1.0 if focused else 0.0)

    def changeEvent(self, event):
        try:
            if event.type() == QEvent.Type.ActivationChange:
                self._set_window_focused(self.isActiveWindow())
        except Exception:
            pass
        super().changeEvent(event)

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        if self._maximized:
            th = get_theme()
            painter.fillRect(self.rect(), th["bg_window"])

    def resizeEvent(self, event):
        super().resizeEvent(event)
        if hasattr(self, '_root_widget'):
            m = self._shadow_margin if not self._maximized else 0
            self._root_widget.setGeometry(m, m, self.width() - 2 * m, self.height() - 2 * m)

    def mousePressEvent(self, event):
        if event.button() == Qt.MouseButton.LeftButton:
            self._drag_offset = event.globalPosition().toPoint() - self.pos()

    def mouseMoveEvent(self, event):
        if self._drag_offset is not None and event.buttons() & Qt.MouseButton.LeftButton:
            if self._maximized:
                self._maximized = False
                if self._normal_geometry:
                    self.setGeometry(self._normal_geometry)
            self.move(event.globalPosition().toPoint() - self._drag_offset)

    def mouseReleaseEvent(self, event):
        self._drag_offset = None

    def _init_engine(self):
        global g_scanner, g_status
        _log(">>> 正在初始化扫描引擎...")
        self.home_page.update_status(False, "init")
        threading.Thread(target=self._init_worker, daemon=True).start()

    def _init_worker(self):
        global g_scanner, g_status
        try:
            _gui_queue.put(lambda: self.home_page.update_engine("正在连接服务器..."))
            _gui_queue.put(lambda: self.home_page.update_engine_progress(0.1))
            server_ok = False
            try:
                t = ApiClient.get_status()
                if t:
                    g_status = {"ok": True, "msg": "服务器已连接"}
                    server_ok = True
                    _log(">>> [API] 服务器已运行")
            except:
                pass
            _gui_queue.put(lambda: self.home_page.update_engine("正在加载引擎组件..."))
            _gui_queue.put(lambda: self.home_page.update_engine_progress(0.3))
            _log(">>> [引擎] 特征库就绪 (SevenEngine)")
            _gui_queue.put(lambda: self.home_page.update_engine("正在初始化扫描引擎..."))
            _gui_queue.put(lambda: self.home_page.update_engine_progress(0.6))
            g_scanner = Scanner()
            _log(">>> [引擎] 扫描引擎就绪")
            _gui_queue.put(lambda: self.home_page.update_engine("扫描引擎就绪"))
            _gui_queue.put(lambda: self.home_page.update_engine_progress(1.0))
            if server_ok:
                _gui_queue.put(lambda: self.home_page.update_status(True, "server"))
            else:
                _gui_queue.put(lambda: self.home_page.update_status(True, "noserver"))
            _log(">>> [引擎] 防护已生效")
            _gui_queue.put(lambda: self._start_server_monitor(server_ok))
            _gui_queue.put(lambda: self._start_realtime_monitor())
        except Exception as e:
            _log(f">>> [引擎] 初始化失败: {e}")
            _gui_queue.put(lambda: self.home_page.update_status(False))

    def _start_realtime_monitor(self):
        # 自身防护先行: 实时监控同步启动, 不受后续并行启动影响
        if self._realtime_monitor:
            self._realtime_monitor.stop()
        if self._edr:
            try:
                self._edr.stop()
            except Exception:
                pass
        self._realtime_monitor = RealtimeMonitor(self)
        self._realtime_monitor.start()
        # 其余防护Worker各自独立线程并行启动: 谁快谁先就绪, 启动完线程即结束移除
        _t0 = time.time()
        def _task_edr():
            try:
                edr = BehaviorEDR(self)
                self._realtime_monitor._edr = edr
                edr.set_realtime(self._realtime_monitor)
                edr.start()
                self._edr = edr
            except Exception as e:
                _log(f"[EDR] 启动失败(实时监控仍正常运行): {e}")
                self._edr = None
        def _task_file():
            try:
                if self._file_monitor:
                    self._file_monitor.stop()
                fm = FileMonitor(self)
                fm.start()
                self._file_monitor = fm
            except Exception as e:
                _log(f"[文件监控] 启动失败: {e}")
                self._file_monitor = None
        def _task_mbr():
            try:
                if self._mbr_guard:
                    self._mbr_guard.stop()
                mg = MBRGuard(self)
                mg.start()
                self._mbr_guard = mg
            except Exception as e:
                _log(f"[MBR保护] 启动失败: {e}")
                self._mbr_guard = None
        def _task_memory():
            try:
                if self._memory_guard:
                    self._memory_guard.stop()
                mgu = MemoryGuard(self)
                mgu.start()
                self._memory_guard = mgu
            except Exception as e:
                _log(f"[内存防护] 启动失败: {e}")
                self._memory_guard = None
        def _task_etw():
            try:
                # 注册表/Hosts 回滚是核心主防能力, 不再受 etw_telemetry 开关门控
                # (2026-10-25 事故: 发行版该开关为 false -> 回滚全停)
                if self._etw_monitor:
                    self._etw_monitor.stop()
                em = LightTelemetryMonitor(self)
                em.start()
                self._etw_monitor = em
            except Exception as e:
                _log(f"[遥测拦截] 启动失败: {e}")
        def _task_wsc():
            try:
                if g_settings.get("wsc_takeover", False):
                    _wsc_takeover(True)
            except Exception as e:
                _log(f"[安全中心] 启动重注册失败: {e}")
        def _task_pool_prewarm():
            try:
                ready = _SCAN_WORKER_POOL.prewarm()
                ws = _SCAN_WORKER_POOL._workers
                _log(f"[ScanPool] ready={ready}/{len(ws)} realtime=1 background={len(ws)-1} "
                     f"backends={[w._kind for w in ws]} event_scans=independent")
            except Exception as e:
                _log(f"[ScanPool] Worker池预热失败: {e}")
        def _task_console():
            try:
                _console_start()
            except Exception as e:
                _log(f"[控制台] 启动失败: {e}")
            try:
                _ui_launch()   # 可选 UI 模块: 控制台就绪后立即拉起
            except Exception as e:
                _log(f"[UI模块] 启动失败: {e}")
        def _task_drv():
            try:
                behavior_driver_start()
            except Exception as e:
                _log(f"[驱动] 启动失败: {e}")
        _threads = []
        for _task in (_task_edr, _task_file, _task_mbr, _task_memory, _task_etw, _task_wsc,
                      _task_pool_prewarm, _task_console, _task_drv):
            _t = threading.Thread(target=_task, daemon=True)
            _t.start()
            _threads.append(_t)
        # join移入后台Worker: 本函数经_gui_queue在GUI线程执行, 同步join(最长30s)会卡死界面
        def _join_worker():
            for _t in _threads:
                _t.join(timeout=30)   # 等全部Worker就绪; 启动线程随任务完成自然结束移除
            _log(f"[防护] 全部防护Worker并行启动完成 ({time.time() - _t0:.1f}s)")
        threading.Thread(target=_join_worker, daemon=True, name='ProtectStartJoiner').start()

    def _show_scan_dialog(self, pid, name, path, monitor, done_event, result_box):
        """托盘模式: 后台扫描 -> 仅扫描完成后通知(Threat Alert Blocked)。
        扫描前不再发 Process Scan 预通知(用户要求: 扫描前不通知, 只报扫描结果)。"""
        self._scan_dialog_active = True
        try:
            def _work():
                _t0 = time.time()
                res, conf, vt = "ERROR", 0, ""
                try:
                    # EICAR 标准测试特征静态预检(完全无害的行业标准测试串):
                    # V3 模型不判 EICAR, 进程扫描这里直接按恶意处置, 保证"无害样本也能静态拦截"。
                    with open(path, 'rb') as _ef:
                        if b'EICAR-STANDARD-ANTIVIRUS-TEST-FILE' in _ef.read(4096):
                            res, conf, vt = "MALICIOUS|EICAR", 100, "EICAR"
                            _log("[挂起研判] EICAR 测试特征命中: {}".format(os.path.basename(path)))
                except Exception:
                    pass
                _t_eicar = time.time()
                if res == "ERROR":
                    try:
                        # Keep the engine deadline inside the 30 s suspension watchdog.
                        res, conf, vt = monitor._scan_file_subprocess(path, quick=False, timeout=28)
                    except Exception:
                        pass
                _t_scan = time.time()
                try:
                    # 挂起窗口分段计时: 定位"挂起慢"到底慢在引擎还是端点二次研判
                    _endpoint_log('SUSPEND-TIMING {}({}) eicar={:.2f}s engine={:.2f}s verdict={}'.format(
                        os.path.basename(path or '') or name, pid,
                        _t_eicar - _t0, _t_scan - _t_eicar, str(res)[:24]))
                except Exception:
                    pass

                def _finish():
                    try:
                        self._scan_dialog_active = False
                        if monitor._chain_stopped(pid,path):
                            result_box.update(resume=False,action='stopped')
                            done_event.set()
                            return
                        # 可疑文件虚拟化 (2026-11-28): 进程防护开启且 DefenseMode 关闭时,
                        # 进程扫描评分 >85 且 <99 → 终止真实进程后用 SevenSandbox 虚拟化运行;
                        # >=99 → 走下方既有拦截分支 (用户规则: >85虚拟化, >=99拦截)
                        try:
                            _vz_gate = (g_settings.get("process_protect", True)
                                        and not bool(g_settings.get("DefenseMode", False)))
                        except Exception:
                            _vz_gate = True
                        try:
                            _score_i = int(conf or 0)
                        except Exception:
                            _score_i = 0
                        _sb = os.path.join(BASE_DIR, 'Infrasonic', 'Sandbox', 'SevenSandbox.exe')
                        if (_vz_gate and 85 < _score_i < 99 and path
                                and os.path.isfile(path) and os.path.isfile(_sb)):
                            try:
                                if pid and monitor._pid_alive(int(pid)):
                                    monitor._terminate_process(int(pid))
                            except Exception:
                                pass
                            # 先登记虚拟化路径/重复拦截标记, 再拉起沙箱 —— 沙箱进程启动后
                            # 主防15ms轮询立刻可见, 豁免必须早于它生效 (2026-11-28 竞态修复)
                            monitor._virtualized_paths.add(path.lower())
                            _vz_t0 = time.time()
                            _vz_before = set(monitor._sandbox_pids.keys())
                            try:
                                _vz_proc = subprocess.Popen([_sb, path], cwd=os.path.dirname(_sb),
                                                            creationflags=0x08000000)
                            except Exception as e:
                                _vz_proc = None
                                _log(f"[虚拟化] SevenSandbox 启动失败 {path}: {e}")
                            with monitor._dedup_lock:
                                monitor._recent_scanned[path] = time.time()
                            monitor._mark_terminated_path(path.lower())
                            with monitor._vz_sessions_lock:
                                monitor._vz_sessions[path.lower()] = {'pids': set(), 't': time.time()}
                            _log(f"[虚拟化] {path} 已被虚拟化运行 (该路径沙箱实例全线豁免, 不扫描不击杀)")
                            _notify("Virtualization",
                                    "{} has been run in a virtualized environment".format(
                                        os.path.basename(path) or 'Unknown.exe'))
                            _record_interception('可疑文件虚拟化', name, path,
                                                 threat_type=vt or 'Suspicious',
                                                 confidence=_score_i, engine='SevenSandbox',
                                                 action='virtualized',
                                                 extra='score={} sandbox={}'.format(_score_i, _sb))
                            _scan_log(f"[虚拟化] 评分{_score_i} {name} {path} -> SevenSandbox 虚拟化运行")

                            # 异步验收: SevenSandbox 退出(约15s)后核对是否真的产生了沙箱实例。
                            # 失败 = 可疑文件没进成沙箱 -> 直接终止该路径全部实例, 绝不漏杀
                            # (2026-11-28 用户要求: 虚拟化失败直接终止, 不可漏杀)
                            def _vz_verify(_proc=_vz_proc, _pl=path.lower(), _nm=name):
                                _rc = None
                                try:
                                    if _proc is not None:
                                        _rc = _proc.wait(timeout=30)
                                except Exception:
                                    _rc = None
                                try:
                                    _new = [p for p in monitor._sandbox_pids if p not in _vz_before]
                                    if _rc == 0 and _new:
                                        with monitor._vz_sessions_lock:
                                            _sess = monitor._vz_sessions.setdefault(_pl, {'pids': set(), 't': time.time()})
                                            _sess['pids'].update(int(p) for p in _new)
                                        _log("[虚拟化] 沙箱实例确认运行: {} (PID:{})".format(
                                            _nm, ','.join(str(p) for p in _new[:8])))
                                        return
                                    # 失败: 撤销豁免 + 保留拦截标记 + 主动扫杀该路径全部进程
                                    with monitor._terminated_lock:
                                        monitor._virtualized_paths.discard(_pl)
                                        # _terminated_paths 保留 -> 再次启动直接被 zombie 分支击杀
                                    with monitor._vz_sessions_lock:
                                        monitor._vz_sessions.pop(_pl, None)
                                    _killed = []
                                    for _round in range(3):
                                        try:
                                            for _vp, _vinfo in monitor._enum_processes().items():
                                                try:
                                                    _vn, _vpath, _ = _vinfo
                                                except Exception:
                                                    continue
                                                if _vpath and _vpath.lower() == _pl:
                                                    _ok, _acc = monitor._terminate_process(_vp)
                                                    if _ok:
                                                        _killed.append('{}({})'.format(_vn, _vp))
                                        except Exception:
                                            pass
                                        if _round < 2:
                                            time.sleep(0.15)
                                    _log("[虚拟化] 沙箱启动失败 (SevenSandbox rc={}, 未上报沙箱PID): "
                                         "{} 已终止该路径进程 {} (保留拦截标记, 不可漏杀)".format(
                                             _rc, _nm, ','.join(_killed[:8]) or '(无存活实例)'))
                                    _notify("Virtualization Failed",
                                            "{} sandbox failed - processes terminated".format(_nm or 'Unknown.exe'))
                                    _record_interception('虚拟化失败终止', _nm, path,
                                                         threat_type=vt or 'Suspicious',
                                                         confidence=_score_i, engine='SevenSandbox-FailBlock',
                                                         action='blocked',
                                                         extra='SevenSandbox rc={} sandbox_pids=0 killed={}'.format(
                                                             _rc, ','.join(_killed[:8])))
                                except Exception as e:
                                    _log("[虚拟化] 验收异常: {}".format(e))
                            threading.Thread(target=_vz_verify, daemon=True).start()
                            result_box['resume'] = False
                            result_box['action'] = 'block'
                            done_event.set()
                            return
                        if res.startswith("MALICIOUS"):
                            result_box['resume'] = False
                            result_box['action'] = 'block'
                            done_event.set()
                            try:
                                _notify("Threat Alert", "Threat Alert {}".format(name))
                                _record_interception('实时扫描拦截', name, path, threat_type=vt or 'Suspicious',
                                                     action='blocked', extra=vt or res)
                                _queue_chain_report(pid, name or 'Unknown.exe', path or '',
                                                  [('Engine verdict: {} ({}%)'.format(vt or res, conf), 20)],
                                                  action='blocked')
                            except Exception as e:
                                _log(f"[扫描通知] 记录失败: {e}")
                        elif res.startswith("CLEAN") or res == "WHITELIST":
                            # 引擎判白(含 CLEAN|LightGBM-White / WHITELIST) -> 端点二次研判后放行
                            # 纵深防御: 引擎判白后端点仍独立研判, 不做单点判决
                            _sec = None
                            try:
                                _sec = monitor._endpoint_secondary_check(path, name, pid, 0)
                            except Exception as e:
                                _log(f"[端点研判] 调用异常: {e}")
                            # 已打威胁标签(EDR/IOA/Silvox 判过恶)的路径绝不判白恢复:
                            # 否则挂起研判放行后 15ms 拦截循环再杀, 样本表现为"卡一下又死"。
                            if not _sec and _is_threat_tagged(path):
                                _sec = ('Threat tag already assigned: {}'.format(path), 90)
                                _log("[挂起研判] 已判恶路径拒绝判白恢复: {}".format(path))
                            if _sec:
                                result_box['resume'] = False
                                result_box['action'] = 'block'
                                done_event.set()
                                try:
                                    _notify("Threat Alert", "Threat Alert {}".format(name))
                                    _record_interception('端点二次研判拦截', name, path, threat_type='Suspicious Behavior',
                                                         confidence=int(_sec[1]), engine='Endpoint-Secondary',
                                                         action='blocked', extra=_sec[0])
                                    _queue_chain_report(pid, name or 'Unknown.exe', path or '',
                                                      [('Endpoint secondary verdict: {}'.format(_sec[0]), 0)],
                                                      action='blocked')
                                except Exception as e:
                                    _log(f"[扫描通知] 记录失败: {e}")
                            else:
                                result_box['resume'] = True
                                result_box['action'] = 'allow'
                                # 判白放行完全静默: 不写事件流/拦截记录/通知
                                # (用户 2026-12-13: 只有扫出恶意终止才写入并通知)
                        else:
                            # 扫描超时/错误: 保守拦截
                            result_box['resume'] = False
                            result_box['action'] = 'block'
                            done_event.set()
                            try:
                                _notify("Threat Alert", "Threat Alert {}".format(name))
                                _record_interception('实时扫描拦截', name, path, threat_type='Unknown',
                                                     action='blocked', extra='scan error: {}'.format(res))
                                _queue_chain_report(pid, name or 'Unknown.exe', path or '',
                                                  [('Scan failed, conservative block: {}'.format(res), 10)],
                                                  action='blocked')
                            except Exception as e:
                                _log(f"[扫描通知] 记录失败: {e}")
                        done_event.set()
                    except Exception as e:
                        _log(f"[扫描通知] 处理异常: {e}")
                        result_box['resume'] = False
                        result_box['action'] = 'block'
                        done_event.set()

                # 判决收尾必须在本线程立即执行: 走 _gui_queue 时 UI 一卡,
                # done_event 迟迟不 set, 被挂起进程就一直冻结(用户报"卡死")。
                _finish()

            threading.Thread(target=_work, daemon=True, name='ScanNotify').start()
        except Exception as e:
            _log(f"[扫描通知] 异常: {e}")
            result_box['resume'] = True
            result_box['action'] = 'allow'
            self._scan_dialog_active = False
            done_event.set()

    def _tray_show(self, title, msg):
        if hasattr(self, '_tray') and self._tray:
            try:
                # 通知气泡统一使用应用新图标(替代系统/旧SVG图标)
                self._tray.showMessage(title, msg, app_icon(), 2000)
            except Exception:
                try:
                    self._tray.showMessage(title, msg, QSystemTrayIcon.MessageIcon.Warning, 2000)
                except Exception:
                    pass

    def _start_server_monitor(self, initial_state):
        self._last_server_ok = initial_state
        if hasattr(self, '_server_check_timer'):
            self._server_check_timer.stop()
        self._server_check_timer = QTimer(self)
        self._server_check_timer.timeout.connect(self._check_server_status)
        self._server_check_timer.start(3000)

    def _check_server_status(self):
        def _do_check():
            ok = False
            try:
                t = ApiClient.get_status()
                if t:
                    ok = True
            except:
                pass
            if not ok:
                try:
                    result = subprocess.run(['tasklist', '/FI', 'IMAGENAME eq pedefenseserver.exe', '/NH'],
                                          capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=5,
                                          creationflags=subprocess.CREATE_NO_WINDOW)
                    if 'pedefenseserver.exe' in result.stdout.lower():
                        ok = True
                except:
                    pass
            if ok != self._last_server_ok:
                self._last_server_ok = ok
                if ok:
                    _log(">>> [API] 服务器已连接")
                    _gui_queue.put(lambda: self.home_page.update_status(True, "server"))
                else:
                    _log(">>> [API] 服务器已断开")
                    _gui_queue.put(lambda: self.home_page.update_status(True, "noserver"))
        threading.Thread(target=_do_check, daemon=True).start()

    def _on_close(self):
        if hasattr(self, '_tray') and self._tray:
            self.hide()
            self._tray.show()
            self._tray_show("SevenEndPointSecurity", "程序已最小化到托盘，右键托盘图标可退出")
        else:
            _on_app_exit(self)

    def closeEvent(self, event):
        if hasattr(self, '_tray') and self._tray:
            event.ignore()
            self.hide()
            self._tray.show()
            self._tray_show("SevenEndPointSecurity", "程序已最小化到托盘，右键托盘图标可退出")
        else:
            event.accept()
            _on_app_exit(self)


def _setup_tray(app, window):
    try:
        tray_icon = app_icon()
        if tray_icon.isNull():
            icon_pix = QPixmap(64, 64)
            icon_pix.fill(Qt.GlobalColor.transparent)
            painter = QPainter(icon_pix)
            painter.setRenderHint(QPainter.RenderHint.Antialiasing)
            th = get_theme()
            painter.setBrush(th["accent"])
            painter.setPen(Qt.PenStyle.NoPen)
            painter.drawEllipse(2, 2, 60, 60)
            painter.setBrush(QColor("white"))
            pts = [QPoint(32, 14), QPoint(18, 46), QPoint(46, 46)]
            painter.drawPolygon(QPolygon(pts))
            painter.end()
            tray_icon = QIcon(icon_pix)
        tray = QSystemTrayIcon(tray_icon, window)
        tray.setToolTip("SevenEndPointSecurity")
        global _g_tray
        _g_tray = tray
        menu = QMenu()
        menu.aboutToShow.connect(lambda: _build_tray_menu(menu, window))   # 动态检测 UI 模块
        _build_tray_menu(menu, window)
        tray.setContextMenu(menu)
        try:
            tray.messageClicked.connect(_on_tray_message_clicked)
        except Exception:
            pass
        tray.activated.connect(lambda reason: _show_about(window) if reason == QSystemTrayIcon.ActivationReason.DoubleClick else None)
        tray.show()
        window._tray = tray
    except Exception as e:
        _log(f"[托盘] 初始化失败: {e}")


def _tray_open_quarantine(window):
    try:
        QuarantineDialog(window).exec()
    except Exception as e:
        _log(f"[托盘] 打开隔离区失败: {e}")


def _tray_open_console():
    try:
        import webbrowser
        webbrowser.open("http://127.0.0.1:{}".format(_g_console_port[0] or _CONSOLE_PORT_BASE))
    except Exception as e:
        _log(f"[托盘] 打开控制台失败: {e}")


def _build_tray_menu(menu, window):
    """托盘菜单: 每次弹出前重建 —— 检测到可选 UI 模块(Infrasonic\\UI\\UIMain.exe)时
    才出现"打开主界面"; 无 UI 文件时没有该按钮。控制台与主界面并存(用户 12-04 定)。"""
    try:
        menu.clear()
        act_about = QAction("关于 SevenEndPointSecurity", menu)
        act_about.triggered.connect(lambda: _show_about(window))
        menu.addAction(act_about)
        act_quar = QAction("隔离区", menu)
        act_quar.triggered.connect(lambda: _tray_open_quarantine(window))
        menu.addAction(act_quar)
        if _ui_main_exe():
            act_ui = QAction("打开主界面", menu)
            act_ui.triggered.connect(_tray_open_ui)
            menu.addAction(act_ui)
        act_console = QAction("控制台", menu)
        act_console.triggered.connect(_tray_open_console)
        menu.addAction(act_console)
        menu.addSeparator()
        act_exit = QAction("退出程序", menu)
        act_exit.triggered.connect(lambda: _on_app_exit(window, _g_tray))
        menu.addAction(act_exit)
    except Exception as e:
        _log(f"[托盘] 菜单构建失败: {e}")


def _show_about(window=None):
    try:
        dlg = QDialog()
        dlg.setWindowTitle("About SevenEndPointSecurity")
        dlg.resize(660, 600)
        lay = QVBoxLayout(dlg)
        lay.setContentsMargins(0, 0, 0, 0)
        page = AboutPage(dlg)
        page._main = window
        lay.addWidget(page, 1)
        btn_row = QHBoxLayout()
        btn_row.addStretch()
        close_btn = QPushButton("关闭")
        close_btn.clicked.connect(dlg.accept)
        btn_row.addWidget(close_btn)
        btn_row.setContentsMargins(12, 6, 12, 10)
        lay.addLayout(btn_row)
        dlg.exec()
    except Exception:
        try:
            QMessageBox.information(
                None, "SevenEndPointSecurity",
                "SevenEndPointSecurity v3.0.0\n"
                "EDR / Anti-Virus\n\n"
                "Scan Engine: SevenEngine (LightGBM)\n"
                "Protection: Realtime + Light Telemetry + Behavior EDR + MBR Guard\n\n"
                "Copyright 2024-2026 NewEra Studio")
        except Exception:
            pass


def _on_app_exit(window=None, tray=None):
    try:
        if window and hasattr(window, '_edr') and window._edr:
            window._edr.stop()
    except:
        pass
    try:
        if window and hasattr(window, '_realtime_monitor') and window._realtime_monitor:
            window._realtime_monitor.stop()
    except:
        pass
    try:
        if window and hasattr(window, '_file_monitor') and window._file_monitor:
            window._file_monitor.stop()
    except:
        pass
    try:
        if window and hasattr(window, '_mbr_guard') and window._mbr_guard:
            window._mbr_guard.stop()
    except:
        pass
    try:
        if window and hasattr(window, '_etw_monitor') and window._etw_monitor:
            window._etw_monitor.stop()
    except:
        pass
    try:
        if tray:
            tray.hide()
    except:
        pass
    _cleanup_on_exit()
    QApplication.quit()


# ============================ BehaviorDriver 内核驱动接入 ============================
# SevenEDRDriver.sys (minifilter+内核回调) + SevenDriverAgent.exe worker (TCP 47652 JSONL)。
# TCP 客户端统一消费事件；驱动威胁进入公共行为账本，不独立升级处置。
# 生命周期: 防护启动时 worker 自动装驱动并连接; 退出时杀 worker + unload 驱动。
BEHAVIOR_DRIVER_DIR = os.path.join(INFRASONIC_DIR, 'BehaviorDriver')
DRV_AGENT_EXE = os.path.join(BEHAVIOR_DRIVER_DIR, 'SevenDriverAgent.exe')
DRV_SYS_PATH = os.path.join(BEHAVIOR_DRIVER_DIR, 'SevenEDRDriver.sys')
DRV_AGENT_PORT = 47652

_g_drv_status = {'installed': False, 'worker': False, 'connected': False,
                 'events': 0, 'blocks': 0, 'recv': 0}
_g_drv_agent_proc = None
_g_drv_client_thread_started = False
_g_drv_lock = threading.Lock()
_g_drv_lifecycle = threading.Lock()
_g_drv_shutdown = threading.Event()


_DRV_NEVER_KILL_NAMES = {
    'system', 'idle', 'smss.exe', 'csrss.exe', 'wininit.exe', 'winlogon.exe',
    'services.exe', 'lsass.exe', 'svchost.exe', 'explorer.exe', 'runtimebroker.exe',
    'sandboxierpcss.exe', 'sandboxiedcomlaunch.exe', 'sandman.exe', 'sbiesvc.exe',
    'sbiectrl.exe', 'start.exe',
    'sevenendpointsecurity.exe', 'sevenendpoint.exe', 'sevenagent.exe',
    'sevendriveragent.exe', 'sevensandbox.exe', 'sevenengine.exe',
    'pythons.exe'}


def _drv_own_names():
    """自家进程名(豁免自己和 Infrasonic): 主程序/Agent/引擎/驱动Worker。"""
    names = set(_DRV_NEVER_KILL_NAMES)
    try:
        names.add(os.path.basename(sys.executable or '').lower())
        names.add(os.path.basename(sys.argv[0] or '').lower())
    except Exception:
        pass
    return names


def _drv_own_directory(path):
    # 内核设备路径、DOS 路径均按目录分量比较；最后一个分量是映像文件名。
    dirs = ntpath.dirname(ntpath.normpath(path)).casefold().split('\\')
    return 'sevenendpointsecurity' in dirs or 'testui' in dirs


def _drv_protected_process(pid, name, path, monitor):
    names = _drv_own_names()
    return (pid <= 4 or _is_own_chain_pid(pid) or name.lower() in names
            or ntpath.basename(path).lower() in names or _drv_own_directory(path)
            or _in_infrasonic_dir(path) or _in_engine_dir(path)
            or _is_sandboxie_critical(path) or _is_boxed_path(path)
            or (monitor and (monitor._is_self_product(name, path) or monitor._is_sandbox_pid(pid)
                             or (name.lower() in monitor._SYS_CORE_STOP_NAMES | monitor._IDE_NAMES
                                 and verify_name_path(name.lower(), path)))))


def _drv_norm_log(evt):
    """驱动事件 -> Endpointlog 文件行(UI 主日志的统一格式由 worker stdout reader 负责,
    这里只写文件, 避免 reader/client 双路径重复打印)。"""
    try:
        _endpoint_log('DRIVER pid={} {} {} {} {} obj={}'.format(
            evt.get('pid'), evt.get('action', '?'), evt.get('rule_id', '-'),
            evt.get('process_name', '?'),
            evt.get('rule_class') or evt.get('behavior_name') or '-',
            (evt.get('object_path') or '-')))
    except Exception:
        pass


def _drv_consume_event(evt):
    """TCP 是驱动事件流、计数和行为账本的唯一入口；stdout 只记录日志。"""
    if not isinstance(evt, dict) or evt.get('type', 'event') != 'event':
        return
    try:
        with _g_drv_lock:
            _g_drv_status['recv'] += 1
        _drv_norm_log(evt)
        path = str(evt.get('process_path') or '')
        # health 是健康遥测；log 是处置动作，不表示无威胁。
        threat = evt.get('category') != 'health'
        if threat and _drv_own_directory(path):
            return
        raw_pid = evt.get('pid')
        pid = int(raw_pid) if (type(raw_pid) is int or
                               isinstance(raw_pid, str) and re.fullmatch(r'[0-9]{1,10}', raw_pid)) else 0
        name = str(evt.get('process_name') or ntpath.basename(path))
        action = evt.get('action') or 'log'
        is_block = action in ('block', 'strip')
        behavior = evt.get('behavior') or evt.get('category') or 'event'
        detail = '{} {} · rule {} {} · {} · obj {}'.format(
            behavior, evt.get('behavior_name') or '-', evt.get('rule_id') or '-',
            evt.get('rule_class') or '-', action, evt.get('object_path') or '-')
        scored = threat and 0 < pid <= 0xFFFFFFFF
        score = EDR_EVENT_POINTS['driver_behavior'] if scored else evt.get('score') or 0
        if threat or is_block:
            _event_offer(pid, path, 'Kernel-' + str(behavior), detail)
            _event_offer(pid, evt.get('object_path'), 'Kernel target', detail)
        _record_agent_event('Kernel-' + str(behavior), detail, pid=pid,
                            score=score, blocked=is_block, module=name or path,
                            source='driver', action='blocked' if is_block else 'reported')
        with _g_drv_lock:
            _g_drv_status['events'] += 1
            if is_block:
                _g_drv_status['blocks'] += 1
        if scored:
            _edr_add_event(pid, name, path, 'driver_behavior', detail=detail)
    except Exception as e:
        _log('[驱动] 事件消费异常: {}'.format(e))


def _behavior_driver_client():
    """TCP 客户端: 连 127.0.0.1:47652 读 JSONL, 断线 5s 重连。
    连接建立/断开均写日志; 断开同时弹通知(终止也要通知); 收到的每条事件计入 recv。"""
    import socket as _socket
    while not _g_drv_shutdown.is_set():
        try:
            with _socket.create_connection(('127.0.0.1', DRV_AGENT_PORT), timeout=3) as sock:
                sock.settimeout(1.0)
                with _g_drv_lock:
                    _g_drv_status['connected'] = True
                _log('[驱动] 已连接 BehaviorDriver Agent 127.0.0.1:{}'.format(DRV_AGENT_PORT))
                _endpoint_log('DRVCONN connected host=127.0.0.1 port={}'.format(DRV_AGENT_PORT))
                buf = b''
                while not _g_drv_shutdown.is_set():
                    try:
                        chunk = sock.recv(65536)
                    except _socket.timeout:
                        continue
                    if not chunk:
                        break
                    buf += chunk
                    while b'\n' in buf:
                        line, buf = buf.split(b'\n', 1)
                        line = line.strip()
                        if not line:
                            continue
                        try:
                            evt = json.loads(line.decode('utf-8', 'ignore'))
                        except Exception:
                            continue
                        _drv_consume_event(evt)
                with _g_drv_lock:
                    _g_drv_status['connected'] = False
                if _g_drv_shutdown.is_set():
                    return
                _log('[驱动] Agent 连接断开(worker终止或套接字关闭), 5s 后重连')
                _endpoint_log('DRVCONN disconnected reconnect=5s')
                # 终止也要通知: 连接终止立即告知用户
                _notify('Driver Monitor', 'BehaviorDriver 事件连接断开, 5s后自动重连')
        except Exception as e:
            with _g_drv_lock:
                _g_drv_status['connected'] = False
            if _g_drv_shutdown.is_set():
                return
            _log('[驱动] 连接失败(127.0.0.1:{} 未就绪或被占用): {}, 5s 后重试'.format(
                DRV_AGENT_PORT, e))
        _g_drv_shutdown.wait(5)


def _drv_format_line(evt):
    """驱动事件 -> 统一 [驱动] INFO 单行格式(JSON转统一格式的唯一出口)。"""
    try:
        return '[驱动] pid={} {} {} {} {} obj={} detail={}'.format(
            evt.get('pid'), evt.get('process_name', '?'),
            evt.get('action', '?'), evt.get('rule_id', '-'),
            evt.get('rule_class') or evt.get('behavior_name') or evt.get('behavior', ''),
            (evt.get('object_path') or '-'),
            (evt.get('detail') or evt.get('process_path') or '-'))
    except Exception:
        return '[驱动] (unformattable driver event)'


def _behavior_driver_agent_reader(pipe):
    """Agent worker stdout -> 主日志。JSON 事件行解析后转统一 [驱动] 格式打印
    (不是藏掉: 即使 TCP 客户端没消费, UI 日志也保证每条事件一行);
    非JSON状态行([TCP]/[OK]/stats/[FAIL])原样带[驱动Agent]前缀。
    2026-12-13: 相同状态行 60s 去重 —— 1072 删除挂起期间 worker 会循环失败刷屏。"""
    try:
        _seen = {}
        for raw in iter(pipe.readline, b''):
            try:
                line = raw.decode('utf-8', 'ignore').rstrip()
            except Exception:
                continue
            if not line:
                continue
            stripped = line.lstrip()
            if stripped.startswith('{"type":'):
                try:
                    evt = json.loads(stripped)
                except Exception:
                    evt = None
                if isinstance(evt, dict) and evt.get('type', 'event') == 'event':
                    _log(_drv_format_line(evt)[:600])
                continue
            key = line[:120]
            now = time.time()
            if _seen.get(key, 0) + 60 > now:
                continue
            _seen[key] = now
            if len(_seen) > 64:
                _seen.clear()
            _log('[驱动Agent] {}'.format(line[:400]))
    except Exception:
        pass


def _behavior_driver_watchdog():
    """Worker 守护+统计上报: 每30s把 recv/events/blocks/连接/worker状态 写进 Endpointlog
    (修复'事件数没变化/日志没写'不可观测), worker 进程死亡自动重拉(连通性增强)。"""
    global _g_drv_agent_proc
    while not _g_drv_shutdown.wait(30):
        try:
            with _g_drv_lock:
                s = dict(_g_drv_status)
                alive = _g_drv_agent_proc is not None and _g_drv_agent_proc.poll() is None
            _endpoint_log('DRVSTATS recv={} events={} blocks={} conn={} worker={}'.format(
                s.get('recv', 0), s.get('events', 0), s.get('blocks', 0),
                s.get('connected', False), alive))
            if s.get('installed') and not alive:
                now = time.time()
                if getattr(_behavior_driver_watchdog, '_last_respawn', 0) + 60 > now:
                    continue
                _behavior_driver_watchdog._last_respawn = now
                _log('[驱动] Agent worker 已退出, 守护线程自动重拉')
                _endpoint_log('DRVSTATS worker respawn')
                behavior_driver_start(respawn=True)
        except Exception:
            pass


def _drv_service_state():
    """Read only SevenEDRDriver status. No localized command output or subprocess."""
    try:
        api = ctypes.WinDLL('advapi32', use_last_error=True)
        api.OpenSCManagerW.argtypes = [wintypes.LPCWSTR,wintypes.LPCWSTR,wintypes.DWORD]
        api.OpenSCManagerW.restype = wintypes.HANDLE
        api.OpenServiceW.argtypes = [wintypes.HANDLE,wintypes.LPCWSTR,wintypes.DWORD]
        api.OpenServiceW.restype = wintypes.HANDLE
        api.QueryServiceStatus.argtypes = [wintypes.HANDLE,ctypes.POINTER(wintypes.DWORD)]
        api.QueryServiceStatus.restype = wintypes.BOOL
        api.CloseServiceHandle.argtypes = [wintypes.HANDLE]
        api.CloseServiceHandle.restype = wintypes.BOOL
        scm = api.OpenSCManagerW(None,None,0x0001)  # SC_MANAGER_CONNECT
        if not scm:
            return 'unknown'
        try:
            service = api.OpenServiceW(scm,'SevenEDRDriver',0x0004)  # SERVICE_QUERY_STATUS
            if not service:
                return {1060:'absent',1072:'deleting'}.get(ctypes.get_last_error(),'unknown')
            try:
                status = (wintypes.DWORD * 7)()  # SERVICE_STATUS.dwCurrentState is the second DWORD.
                if api.QueryServiceStatus(service,status):
                    return {1:'stopped',2:'pending',3:'pending',4:'running',
                            5:'pending',6:'pending'}.get(status[1],'unknown')
                return 'unknown'
            finally:
                api.CloseServiceHandle(service)
        finally:
            api.CloseServiceHandle(scm)
    except OSError:
        return 'unknown'


def _drv_service_image():
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                            r'SYSTEM\CurrentControlSet\Services\SevenEDRDriver') as key:
            image,kind = winreg.QueryValueEx(key,'ImagePath')
            return os.path.expandvars(image) if kind in (winreg.REG_SZ,winreg.REG_EXPAND_SZ) else ''
    except OSError:
        return ''


def _drv_norm_image(p):
    p = (p or '').strip().strip('"')
    if p.lower().startswith('\\??\\'):
        p = p[4:]
    try:
        return ntpath.normcase(ntpath.normpath(p))
    except Exception:
        return p.lower()


def _drv_wait_stable(timeout):
    end = time.monotonic()+timeout
    state = _drv_service_state()
    while state in ('pending','deleting') and time.monotonic()<end:
        time.sleep(.25)
        state = _drv_service_state()
    return state


def _drv_unload(timeout):
    """Use the packaged driver's own unload command once. Never force-delete a pending service."""
    state = _drv_wait_stable(timeout)
    if state=='absent':
        return True
    if state not in ('running','stopped'):
        _log(f'[驱动] SevenEDRDriver 状态 {state}，暂缓卸载')
        return False
    image = _drv_norm_image(_drv_service_image())
    if ntpath.basename(image)!='sevenedrdriver.sys' or not os.path.isfile(DRV_AGENT_EXE):
        _log('[驱动] 无法确认 SevenEDRDriver 映像或卸载组件，保留当前服务')
        return False
    result = subprocess.run([DRV_AGENT_EXE,'unload'],cwd=BEHAVIOR_DRIVER_DIR,
                            capture_output=True,timeout=10,creationflags=0x08000000)
    state = _drv_wait_stable(timeout)
    _log(f'[驱动] SevenEDRDriver 卸载 rc={result.returncode} state={state}')
    return state=='absent' or (state=='stopped' and image==_drv_norm_image(DRV_SYS_PATH))


def _drv_service_cleanup():
    state = _drv_wait_stable(20)
    if state=='absent':
        return True
    if state not in ('running','stopped'):
        _log(f'[驱动] SevenEDRDriver 状态 {state}，本轮等待服务稳定')
        return False
    if _drv_norm_image(_drv_service_image())==_drv_norm_image(DRV_SYS_PATH):
        return True
    return _drv_unload(20)


def behavior_driver_start(respawn=False):
    """Serialize startup, watchdog recovery and shutdown of the behavior driver."""
    with _g_drv_lifecycle:
        if _g_drv_shutdown.is_set():
            return
        if _g_drv_agent_proc is not None and _g_drv_agent_proc.poll() is None:
            return
        _start_behavior_driver_locked(respawn)


def _start_behavior_driver_locked(respawn):
    global _g_drv_agent_proc, _g_drv_client_thread_started
    try:
        if not os.path.isfile(DRV_AGENT_EXE) or not os.path.isfile(DRV_SYS_PATH):
            _log('[驱动] BehaviorDriver 组件缺失 ({}), 内核驱动防护未启用'.format(BEHAVIOR_DRIVER_DIR))
            return
        # --- 清场: 杀掉所有残留 worker(自家组件, 安全) ---
        try:
            subprocess.run(['taskkill', '/f', '/im', 'SevenDriverAgent.exe'],
                           capture_output=True, timeout=6, creationflags=0x08000000)
        except Exception:
            pass
        # 残留 worker 未死 => 它占着驱动句柄, 驱动会卡在 STOP_PENDING; 明确告知一次
        try:
            tr = subprocess.run(['tasklist', '/fi', 'IMAGENAME eq SevenDriverAgent.exe', '/nh'],
                                capture_output=True, timeout=6, creationflags=0x08000000)
            tout = (tr.stdout or b'').decode('gbk', 'ignore')
            if 'SevenDriverAgent' in tout and not getattr(behavior_driver_start, '_leftover_warned', False):
                behavior_driver_start._leftover_warned = True
                _log('[驱动] 仍有残留 SevenDriverAgent.exe 占用驱动，等待释放')
        except Exception:
            pass
        # 已安装的同路径驱动直接复用，状态未稳定时交由守护线程重试。
        with _g_drv_lock:
            _g_drv_status['installed'] = True
        if not respawn and not _g_drv_client_thread_started:
            _g_drv_client_thread_started = True
            threading.Thread(target=_behavior_driver_client, daemon=True).start()
        if not respawn and not getattr(behavior_driver_start, '_watchdog_started', False):
            behavior_driver_start._watchdog_started = True
            threading.Thread(target=_behavior_driver_watchdog, daemon=True).start()
        if not _drv_service_cleanup() or _g_drv_shutdown.is_set():
            return
        args = [DRV_AGENT_EXE, 'worker', '--driver', DRV_SYS_PATH,
                '--trust', str(os.getpid()), '--port', str(DRV_AGENT_PORT)]
        creation = 0x08000000  # CREATE_NO_WINDOW
        _g_drv_agent_proc = subprocess.Popen(args, cwd=BEHAVIOR_DRIVER_DIR,
                                             stdout=subprocess.PIPE,
                                             stderr=subprocess.STDOUT,
                                             creationflags=creation)
        with _g_drv_lock:
            _g_drv_status['worker'] = True
        _log('[驱动] BehaviorDriver worker 已启动 pid={} (自动装驱动+信任主程序PID树)'.format(
            _g_drv_agent_proc.pid))
        threading.Thread(target=_behavior_driver_agent_reader,
                         args=(_g_drv_agent_proc.stdout,), daemon=True).start()
    except Exception as e:
        _log('[驱动] 启动失败: {}'.format(e))


def behavior_driver_stop():
    """Exit and Qt aboutToQuit may both request cleanup. Never restart the worker during shutdown."""
    global _g_drv_agent_proc
    _g_drv_shutdown.set()
    with _g_drv_lifecycle:
        with _g_drv_lock:
            if not _g_drv_status['installed'] and _g_drv_agent_proc is None:
                return
            _g_drv_status.update(installed=False,worker=False,connected=False)
        proc, _g_drv_agent_proc = _g_drv_agent_proc, None
        try:
            if proc is not None and proc.poll() is None:
                proc.kill()
                proc.wait(timeout=6)
            if not _drv_unload(5):
                _log('[驱动] BehaviorDriver 卸载未完成，保留服务状态供下次启动检查')
        except Exception as exc:
            _log(f'[驱动] 卸载异常: {exc}')


def _event_worker():
    worker = _ScanWorkerFacade()
    return FlashWorker(_XDOWS_EXE, worker, _edr_log)


def _expand_short_path(path):
    # Expand 8.3 aliases only. GetLongPathNameW does not follow a reparse point;
    # _event_allowed must still reject junctions/symlinks via the realpath comparison.
    if '~' not in path or os.name!='nt':
        return path
    buf = ctypes.create_unicode_buffer(32768)
    n = ctypes.windll.kernel32.GetLongPathNameW(path,buf,len(buf))
    return local_path(buf.value) if 0<n<len(buf) else path


def _event_allowed(path):
    mon = getattr(g_window, '_realtime_monitor', None)
    if not mon or mon._stop_flag.is_set() or not path:
        return False
    expanded = _expand_short_path(path)
    if expanded!=path and not _event_allowed(expanded):
        return False
    if (ctypes.windll.kernel32.GetDriveTypeW(path[:3]) not in (2, 3)
            or is_system_path(path) or _is_sys_generated_file(path)
            or _in_engine_dir(path) or _in_infrasonic_dir(path) or _drv_own_directory(path)
            or _is_boxed_path(path) or _is_sandboxie_critical(path)
            or '\\programs\\' in path or path.startswith(local_path(QUARANTINE_DIR) + '\\')
            or mon._is_self_product(ntpath.basename(path), path)
            or _is_tag_exempt(path) or mon._is_user_allowed(path)
            or (g_scanner is not None and g_scanner.whitelist.contains(path))):
        return False
    # Reject links, junction redirects and non-local resolutions.
    return local_path(os.path.realpath(path)) == expanded


def _event_verdict(path, owners, version, threat, confidence, elapsed):
    mon = getattr(g_window, '_realtime_monitor', None)
    if not mon or not _event_allowed(path) or fingerprint(path) != version:
        return
    name = ntpath.basename(path)
    action = 'reported'
    live = [x for x in owners if x > 4]
    pid = live[0] if len(live) == 1 else 0
    # Originators of writes and hosts of flagged DLLs are not the detected executable.
    protected = (_authenticode_ok(path) or 'suspicious' in threat.lower()
                 or (_g_seven_agent and _g_seven_agent._agent_pid_exempt(0, path))
                 or path.endswith(('.sys', '.drv')) or g_settings.get('DefenseMode', False))
    if not protected and _event_allowed(path) and fingerprint(path) == version:
        stopped = {}
        for owner in owners:
            if owner <= 4 or not path.endswith(('.exe', '.com', '.scr', '.pif')):
                continue
            identity = _SevenAgentHost._silvox_identity(owner)
            if (not identity or local_path(identity[2]) != path or
                    _drv_protected_process(owner, name, path, mon) or
                    (_g_seven_agent and _g_seven_agent._agent_pid_exempt(owner, path)) or
                    not mon._fast_kill_allowed(name, path, 0)):
                continue
            if _SevenAgentHost._silvox_identity(owner) == identity and fingerprint(path) == version:
                born = identity[0]<<32 | identity[1]
                if born and mon._terminate_process(owner,born=born)[0]:
                    action, pid = 'terminated', owner
                    stopped[owner] = born
        if stopped:
            # A file write, unloaded module, path-only finding or suspicious verdict never authorizes this.
            related = mon._sweep_chain(stopped)
            _edr_log(f'[EventScan] stopped={list(stopped)} descendants={[t[1] for t in related]}')
        try:
            if _event_allowed(path) and fingerprint(path) == version:
                if _quarantine_file(path, threat, retro=False):
                    action = 'quarantined'
        except FileNotFoundError:
            pass
    detail = '{} | {} | {} ms'.format(threat, path, elapsed)
    _record_interception('Event Scan', name, path, threat_type=threat, confidence=confidence,
                         engine='EventScan', action=action, extra='PID:{} {}'.format(pid, detail))
    _edr_log('[EventScan] {} {}'.format(action, detail))
    image = mon._get_process_path(pid) if pid else ''
    _queue_chain_report(pid,ntpath.basename(image) or name,image or path,[('EventScan '+detail,0)],
                        action=action,refresh=True,owners=tuple(live))


def _cleanup_on_exit():
    if _event_scans is not None:
        _event_scans.stop()
    _SCAN_WORKER_POOL.close()
    try:
        _stop_seven_agent()
    except Exception as e:
        _log('[SevenAgent] shutdown exception: {}'.format(e))
    try:
        behavior_driver_stop()   # BehaviorDriver: 杀worker+unload驱动 (退出自动卸载)
    except Exception as e:
        _log('[驱动] shutdown exception: {}'.format(e))
    try:
        with open(QUIT_SIGNAL, 'w') as f:
            f.write("quit")
    except:
        pass
    try:
        import subprocess as _sp
        _si = _sp.STARTUPINFO()
        _si.dwFlags |= _sp.STARTF_USESHOWWINDOW
        _sp.run(["taskkill", "/f", "/im", "Pedefenseserver.exe"], capture_output=True, timeout=3, startupinfo=_si, creationflags=_sp.CREATE_NO_WINDOW)
    except:
        pass


def _ensure_admin_relaunch():
    """非管理员运行则经UAC重新拉起自己(EDR必须管理员: 终止进程/驱动防护/句柄表枚举都依赖)。
    用户取消UAC则继续以低权限运行(功能降级, 杀进程与部分监控不可用)。返回True=已是管理员或已重拉。"""
    try:
        if ctypes.windll.shell32.IsUserAnAdmin():
            return True
    except Exception:
        return True
    # 子进程模式不提权(worker等由主进程拉起)
    if any(a in sys.argv for a in ('--worker', '--file-monitor')):
        return True
    try:
        if getattr(sys, 'frozen', False):
            exe, params = sys.executable, ' '.join('"{}"'.format(a) for a in sys.argv[1:])
        else:
            exe = sys.executable
            params = '"{}" {}'.format(os.path.abspath(__file__),
                                      ' '.join('"{}"'.format(a) for a in sys.argv[1:]))
        rc = ctypes.windll.shell32.ShellExecuteW(None, 'runas', exe, params, None, 1)
        if rc > 32:
            _log("[启动] 非管理员运行, 已请求UAC重新拉起(原实例退出)")
            return False   # 本实例退出
        _log("[启动] UAC被取消, 以非管理员继续(进程终止/部分监控将不可用!)")
        _file_log(_ENDPOINT_LOG_FILE, "WARN running NON-ADMIN, terminate/monitor disabled")
        return True
    except Exception as e:
        _log("[启动] 提权失败: {} (以非管理员继续)".format(e))
        return True

def main():
    if not _ensure_admin_relaunch():
        sys.exit(0)
    # 从终端启动时: 附加父控制台, 全部运行日志实时回显到终端
    _cli_attach_console()
    # 高DPI:按实际缩放因子渲染,保证文字/图标清晰
    try:
        QApplication.setHighDpiScaleFactorRoundingPolicy(Qt.HighDpiScaleFactorRoundingPolicy.PassThrough)
    except Exception:
        pass
    # 日志控件的 Fixedsys 是点阵字体, DirectWrite 建字体面必然失败并自动回退;
    # 该 qt.qpa.fonts 警告纯属噪音, 关掉这一类别的日志输出
    os.environ.setdefault('QT_LOGGING_RULES', 'qt.qpa.fonts.*=false')
    app = QApplication(sys.argv)
    app.setApplicationName("SevenEndPointSecurity")
    app.setWindowIcon(app_icon())
    app.setQuitOnLastWindowClosed(False)
    _load_settings_json()
    _load_monitor_mode()   # 默认全事件流(WMI+PEB 与 ETW 同时启用)
    _apply_autostart(bool(g_settings.get('autostart_enabled', False)))
    window = SevenEndPointWindow()
    window.hide()   # 纯托盘模式: 不显示任何窗口, 只保留 Qt6 托盘 + 通知
    global g_window
    g_window = window
    global _event_scans
    _event_scans = EventScans(_event_worker, _event_allowed, _event_verdict, _event_evidence, _edr_log)
    try:
        _event_scans.start()
    except Exception as exc:
        _event_scans.stop()
        _event_scans = None
        _log('[EventScan] startup failed: {}'.format(exc))
    if g_etw_enabled:
        _log('[模式] ETW=1, 启动 SevenAgent 内核监控')
        _start_seven_agent(window)
    else:
        _log('[模式] ETW=0, SevenAgent 以 hook-fallback 模式启动(RegNotify注册表 + RDCW文件 + WMI/PEB命令行 + 模块映像)')
        _start_seven_agent(window, hook_only=True)
    _setup_tray(app, window)
    _notify("SevenEndPointSecurity", "Realtime protection active")
    app.aboutToQuit.connect(lambda: _cleanup_on_exit())
    sys.exit(app.exec())


def _run_engine_worker_mode():
    """V3 引擎常驻Worker: 加载一次模型, stdin JSON 行协议与 _ResidentScanWorker 对接。
    (V3 exe 无 --WORKER 协议, 常驻快路径由本Worker承担)"""
    _real_stdout = sys.stdout
    sys.stdout = sys.stderr
    _se_mod = None
    _model = None
    try:
        if SEVENGINE_DIR not in sys.path:
            sys.path.insert(0, SEVENGINE_DIR)
        import SevenEngine as _se
        _model = _se.load_model()
        _se_mod = _se
    except Exception:
        traceback.print_exc()
        sys.exit(1)
    finally:
        sys.stdout = _real_stdout
    try:
        _real_stdout.reconfigure(line_buffering=True, encoding='utf-8')
    except Exception:
        pass
    def _reply(fp, res, conf, vt):
        try:
            _real_stdout.write(json.dumps({"path": fp, "result": res, "conf": conf, "vt": vt},
                                          ensure_ascii=False) + "\n")
            _real_stdout.flush()
        except Exception:
            return False
        return True
    def _stdin_loop():
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            try:
                req = json.loads(line)
            except Exception:
                continue
            fp = req.get("path")
            if fp is None:
                return
            if fp == "__warmup__":
                _reply(fp, "CLEAN", 0, "")
                continue
            try:
                st, score = _se_mod.scan_file(fp, _model)
            except Exception:
                st, score = "error", None
            if st == "malware":
                _reply(fp, "MALICIOUS|Gen.Malware|ML", int(score or 0), "ML:Gen.Malware")
            elif st == "clean":
                _reply(fp, "CLEAN", int(score or 0), "")
            else:
                _reply(fp, "ERROR", 0, "")
    # 独立存活: stdin断开(管道意外中断)不退出, 仅当主进程真正退出时跟随退出
    threading.Thread(target=_stdin_loop, daemon=True, name='EngineWorkerStdin').start()
    _main_pid = int(os.environ.get('SEVEN_MAIN_PID') or 0) or os.getppid()
    while _main_alive(_main_pid):
        time.sleep(2)
    os._exit(0)


def _run_worker_mode():
    _real_stdout = sys.stdout
    sys.stdout = sys.stderr
    try:
        scanner = Scanner()
    except Exception:
        traceback.print_exc()
        sys.exit(1)
    finally:
        sys.stdout = _real_stdout
    try:
        _real_stdout.reconfigure(line_buffering=True, encoding='utf-8')
    except Exception:
        pass
    def _stdin_loop():
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            try:
                req = json.loads(line)
            except Exception:
                continue
            fp = req.get("path")
            if fp is None:
                return
            quick = req.get("quick", False)
            try:
                if quick and hasattr(scanner, "scan_file_quick"):
                    res, conf, vt = scanner.scan_file_quick(fp)
                else:
                    res, conf, vt = scanner.scan_file(fp)
            except Exception:
                res, conf, vt = "ERROR", 0, ""
            out = {"path": fp, "result": res, "conf": conf, "vt": vt}
            try:
                _real_stdout.write(json.dumps(out, ensure_ascii=False) + "\n")
                _real_stdout.flush()
            except Exception:
                return
    threading.Thread(target=_stdin_loop, daemon=True, name='WorkerStdin').start()
    _main_pid = int(os.environ.get('SEVEN_MAIN_PID') or 0) or os.getppid()
    while _main_alive(_main_pid):
        time.sleep(2)
    os._exit(0)


def _run_file_monitor_mode():
    import ctypes
    from ctypes import wintypes

    FILE_LIST_DIRECTORY = 0x0001
    FILE_SHARE_READ = 0x00000001
    FILE_SHARE_WRITE = 0x00000002
    OPEN_EXISTING = 3
    FILE_FLAG_BACKUP_SEMANTICS = 0x02000000

    FILE_NOTIFY_CHANGE_FILE_NAME = 0x00000001
    FILE_NOTIFY_CHANGE_SIZE = 0x00000008
    FILE_NOTIFY_CHANGE_LAST_WRITE = 0x00000010

    FILE_ACTION_ADDED = 0x00000001
    FILE_ACTION_REMOVED = 0x00000002
    FILE_ACTION_MODIFIED = 0x00000003
    FILE_ACTION_RENAMED_OLD_NAME = 0x00000004
    FILE_ACTION_RENAMED_NEW_NAME = 0x00000005

    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

    class _FILE_NOTIFY_INFORMATION(ctypes.Structure):
        _fields_ = [("NextEntryOffset", wintypes.DWORD),
                    ("Action", wintypes.DWORD),
                    ("FileNameLength", wintypes.DWORD),
                    ("FileName", wintypes.WCHAR * 1)]

    k32 = ctypes.windll.kernel32
    k32.CreateFileW.restype = wintypes.HANDLE
    k32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                                ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    k32.ReadDirectoryChangesW.restype = wintypes.BOOL
    k32.ReadDirectoryChangesW.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD,
                                          wintypes.BOOL, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
                                          ctypes.c_void_p, ctypes.c_void_p]
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    k32.OpenProcess.restype = wintypes.HANDLE
    k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    k32.QueryFullProcessImageNameW.restype = wintypes.BOOL
    k32.QueryFullProcessImageNameW.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]
    k32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    k32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    k32.Process32FirstW.restype = wintypes.BOOL
    k32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
    k32.Process32NextW.restype = wintypes.BOOL
    k32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
    ntdll = ctypes.windll.ntdll
    ntdll.NtSuspendProcess.restype = wintypes.LONG
    ntdll.NtResumeProcess.restype = wintypes.LONG

    _rm_ok = False
    try:
        _fm_admin = ctypes.windll.shell32.IsUserAnAdmin() != 0
        sys.stderr.write("[file-monitor] process elevated(admin)={}\n".format(_fm_admin))
        sys.stderr.flush()
    except Exception:
        pass
    try:
        rstrtmgr = ctypes.WinDLL('rstrtmgr.dll')
        rstrtmgr.RmStartSession.restype = wintypes.DWORD
        rstrtmgr.RmStartSession.argtypes = [ctypes.POINTER(wintypes.DWORD), wintypes.DWORD, ctypes.c_wchar_p]
        rstrtmgr.RmRegisterResources.restype = wintypes.DWORD
        rstrtmgr.RmRegisterResources.argtypes = [wintypes.DWORD, wintypes.UINT, ctypes.POINTER(ctypes.c_wchar_p),
                                                  wintypes.UINT, ctypes.POINTER(wintypes.DWORD),
                                                  wintypes.UINT, ctypes.POINTER(ctypes.c_wchar_p)]
        rstrtmgr.RmGetList.restype = wintypes.DWORD
        rstrtmgr.RmGetList.argtypes = [wintypes.DWORD, ctypes.POINTER(wintypes.UINT), ctypes.POINTER(wintypes.UINT),
                                        ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD)]
        rstrtmgr.RmEndSession.restype = wintypes.DWORD
        rstrtmgr.RmEndSession.argtypes = [wintypes.DWORD]
        _rm_ok = True
    except Exception:
        pass

    class _RM_UNIQUE_PROCESS(ctypes.Structure):
        _fields_ = [("dwProcessId", wintypes.DWORD), ("ProcessStartTime", wintypes.FILETIME)]
    class _RM_PROCESS_INFO(ctypes.Structure):
        _fields_ = [("Process", _RM_UNIQUE_PROCESS), ("strAppName", wintypes.WCHAR * 256),
                    ("strServiceShortName", wintypes.WCHAR * 64), ("ApplicationType", wintypes.DWORD),
                    ("AppStatus", wintypes.DWORD), ("TSSessionId", wintypes.DWORD), ("bRestartable", wintypes.BOOL)]

    import tempfile
    backup_dir = os.path.join(tempfile.gettempdir(), "pedefense_rollback")
    try:
        os.makedirs(backup_dir, exist_ok=True)
    except Exception:
        pass
    home = os.path.expanduser("~")
    # 全盘监控: 所有固定磁盘根目录(ReadDirectoryChangesW递归) —— 桌面/文档/下载/Program Files/
    # ProgramData/重定向用户目录/其他盘全覆盖, 勒索在哪加密、马往哪释放都在监控内。
    # 性能由 _MONITOR_SKIP_SUBDIRS 剔除高噪声系统目录保证。
    watch_dirs = []
    try:
        _drv_buf = ctypes.create_unicode_buffer(512)
        if k32.GetLogicalDriveStringsW(511, _drv_buf):
            for _drv in _drv_buf.value.split('\x00'):
                if _drv and k32.GetDriveTypeW(_drv) in (2, 3, 4):
                    watch_dirs.append(os.path.normpath(_drv))
    except Exception:
        pass

    def _known_folder_paths():
        """SHGetKnownFolderPath: 重定向后的真实用户目录。
        本机 Desktop/Documents 实际位于 D:\\Administrator\\...; 且挂载卷/subst/VHD
        不保证出现在 GetLogicalDriveStringsW 的会话视图里 —— 卷枚举可能漏盘,
        用户数据目录绝不能漏, 用已知文件夹 API 兜底。"""
        _kf_guids = (
            ('{B4BFCC3A-DB2C-424C-B029-7FE99A87C641}',),   # Desktop
            ('{FDD39AD0-238F-46AF-ADB4-6C85480369C7}',),   # Documents
            ('{374DE290-123F-4565-9164-39C4925E467B}',),   # Downloads
            ('{F1B32785-6FBA-4FCF-9D55-7B8E7F157091}',),   # Videos
            ('{33E28130-4E1E-4676-835A-98395C3BC3BB}',),   # Pictures
            ('{4BD8D571-6D19-48D3-BE97-422220080E43}',),   # Music
        )
        out = []
        try:
            import uuid as _uuid
            _s32 = ctypes.windll.shell32
            _ole32 = ctypes.windll.ole32
            for (_g,) in _kf_guids:
                _gbytes = (ctypes.c_ubyte * 16).from_buffer_copy(_uuid.UUID(_g).bytes_le)
                _pidl = ctypes.c_void_p()
                if _s32.SHGetKnownFolderPath(_gbytes, 0, None, ctypes.byref(_pidl)) == 0 and _pidl.value:
                    _p = ctypes.wstring_at(_pidl)
                    _ole32.CoTaskMemFree(_pidl)
                    if _p and os.path.isdir(_p):
                        out.append(os.path.normpath(_p))
        except Exception:
            pass
        return out

    _known_folders = _known_folder_paths()
    _watch_lowers = {str(w).lower() for w in watch_dirs}
    for _kf in _known_folders:
        # 用户目录所在盘根可见 -> 盘根已在监控(递归覆盖); 不可见(漏枚举的挂载卷)
        # -> 直接把目录本身加入监控根(ReadDirectoryChangesW 支持任意目录递归)
        _kf_drive = os.path.splitdrive(_kf)[0] + '\\'
        if _kf_drive.lower() not in _watch_lowers and os.path.isdir(_kf_drive) \
                and k32.GetDriveTypeW(_kf_drive) == 3:
            watch_dirs.append(os.path.normpath(_kf_drive))
            _watch_lowers.add(_kf_drive.lower())
        if _kf.lower() not in _watch_lowers and \
                not any(_kf.lower().startswith(wl.rstrip('\\') + '\\') for wl in _watch_lowers):
            watch_dirs.append(_kf)
            _watch_lowers.add(_kf.lower())

    if not watch_dirs:
        # 兜底: 枚举失败退回用户目录
        for _d in ["Documents", "Desktop", "Videos", "Pictures", "Music", "Downloads"]:
            _p = os.path.join(home, _d)
            if os.path.isdir(_p):
                watch_dirs.append(_p)
    # 备份范围仍限用户文档目录(全盘备份会拖垮性能); 只要有监控全盘即可。
    # 用已知文件夹真实路径(重定向后可能在其他盘), 而非 expanduser 拼接猜测。
    _backup_roots = list(_known_folders) if _known_folders else []
    if not _backup_roots:
        for _d in ["Documents", "Desktop", "Videos", "Pictures", "Music", "Downloads"]:
            _p = os.path.join(home, _d)
            if os.path.isdir(_p):
                _backup_roots.append(_p)

    _MONITOR_SKIP_SUBDIRS = {
        'pasw\\code', 'pasw\\engines', 'pasw\\logs', 'pasw\\main',
        'tencent files', 'nt_qq', 'wechat files', 'nt_wechat',
        'appdata\\local\\temp', 'appdata\\locallow',
        '.cache', 'cache', '__pycache__', 'node_modules', '.git',
        'winxttkernel', 'crashdumps', 'minidump', 'd3dscache',
        'nvidia corporation\\dxcache', 'amd\\cn', 'packages',
        'avast software', 'avast!', 'kaspersky lab', 'windows defender',
        'mcafee', 'norton', 'avg', 'bitdefender', 'eset', 'malwarebytes',
        'sophos', 'trend micro', 'f-secure', 'comodo', '360safe', '360\\safe',
        'huorong', 'windows\\security',
        # 全盘监控下的高噪声系统/应用目录(剔除只为性能, 非信任): WinSxS/Installer为
        # 系统更新与安装器缓存(事件量巨大), Steam工作坊/包目录为高频写盘
        'windows\\winsxs', 'windows\\installer', 'windows\\softwaredistribution',
        'windows\\servicing', 'windows\\logs', 'windows\\csc',
        '$recycle.bin', 'system volume information', 'windowsapps',
        'appdata\\local\\packages', 'steamapps',
    }

    def _should_skip_path(full_path):
        pl = full_path.lower().replace('/', '\\')
        for skip in _MONITOR_SKIP_SUBDIRS:
            if skip in pl:
                return True
        with state_lock:
            if pl in state["whitelist_paths"]:
                return True
            for wd in state["whitelist_dirs"]:
                if pl.startswith(wd):
                    return True
        return False

    # ---- 勒索行为规则(按行为区分, 不按进程名) ----
    # IDE(TraeCode/VSCode等)、构建工具、包管理器批量读写的是"源代码/文本/配置"文件;
    # 勒索软件突发改写/删除/改后缀的是"文档/媒体/压缩包"等用户数据文件。
    # 前者不计入勒索突发特征 -> 仅EDR计分放行; 后者计入 -> 达拦截阈值(60)才挂起回滚。
    _SRC_TEXT_EXTS = {
        '.py', '.pyw', '.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx', '.json', '.jsonc',
        '.md', '.markdown', '.txt', '.rst', '.html', '.htm', '.xml', '.css', '.scss',
        '.less', '.rs', '.go', '.java', '.c', '.h', '.cpp', '.cc', '.cxx', '.hpp',
        '.cs', '.vb', '.rb', '.php', '.yaml', '.yml', '.toml', '.ini', '.cfg', '.conf',
        '.properties', '.vue', '.svelte', '.kt', '.kts', '.swift', '.m', '.mm', '.sh',
        '.bash', '.zsh', '.bat', '.cmd', '.ps1', '.psm1', '.psd1', '.sql', '.gradle',
        '.cmake', '.mk', '.pl', '.lua', '.r', '.jl', '.dart', '.asm', '.s', '.resx',
        '.svg', '.lock', '.map', '.plist', '.iss', '.nsi', '.nsh', '.proto', '.tf',
        '.hcl', '.twig', '.ejs', '.erb', '.hbs', '.ipynb', '.editorconfig', '.gitignore',
        '.gitattributes', '.gitmodules', '.prettierrc', '.eslintrc', '.babelrc',
    }
    # 正常程序自身高频自读写的"运行时数据"扩展名(数据库WAL/日志/临时/下载分片/崩溃转储):
    # 这些文件的突发改写/删除是软件正常行为(浏览器缓存、IDE工作区、日志滚动), 不计入勒索突发
    _CHURN_EXTS = {
        '.tmp', '.temp', '.part', '.partial', '.crdownload', '.download', '.log',
        '.ldb', '.wal', '.shm', '.vscdb', '.sqlite-wal', '.sqlite-shm', '.db-wal',
        '.db-shm', '.dmp', '.mdmp', '.etl', '.blf', '.bak', '.old', '.swp', '.swo',
        '.jrn', '.journal', '.idx', '.new', '~',
        # 浏览器/IDE 的 SQLite 库与本地历史库: 后台高频改写(Chromium Favicons/
        # History 等), 突发改写属正常 churn
        '.history', '.favicons', '.vscdb-journal',
    }
    # SQLite sidecar 后缀(-journal/-wal/-shm): .favicons-journal / .history-journal /
    # *.db-wal 等任意组合, 单独用后缀匹配(扩展名拼接组合太多枚举不完)
    #
    # 勒索目标白名单: 与黑名单(churn 豁免)相反方向 —— 计入拦截阈值必须先通过
    # churn/源码豁免, 再落在勒索真实目标类扩展名上。系统 churn (.evtx 事件日志/
    # .tmbs 缩略图缓存/.pf prefetch/无扩展名 SQLite 库/任意 sidecar) 在构造上就
    # 不可能计入, 不需要逐个枚举。扩展名集合即主流勒索软件的加密目标列表。
    _RANSOM_DOC_EXTS = {
        # 文档
        '.doc', '.docx', '.xls', '.xlsx', '.xlsm', '.xlsb', '.ppt', '.pptx',
        '.pdf', '.csv', '.rtf', '.odt', '.ods', '.odp', '.one', '.epub', '.msg',
        '.eml', '.pst', '.ost', '.xps', '.oxps', '.pages', '.numbers', '.key',
        # 图片/设计
        '.jpg', '.jpeg', '.png', '.gif', '.bmp', '.tif', '.tiff', '.webp',
        '.psd', '.ai', '.cdr', '.raw', '.cr2', '.nef', '.heic', '.svgz',
        # 音视频
        '.mp3', '.wav', '.flac', '.aac', '.ogg', '.wma', '.m4a',
        '.mp4', '.avi', '.mkv', '.mov', '.wmv', '.flv', '.webm', '.m4v', '.mpg',
        # 压缩包
        '.zip', '.rar', '.7z', '.tar', '.gz', '.bz2', '.xz', '.iso', '.cab',
        # 数据库/账密/项目工程
        '.mdb', '.accdb', '.dbf', '.kdbx', '.dwg', '.dxf', '.vedb', '.aep',
        '.prproj', '.veg', '.v2i', '.tax', '.bak2',
    }
    # 正常软件高频写盘的目录特征(缓存/日志/临时/崩溃转储): 勒索不往这些目录写
    _CHURN_PATH_TOKENS = (
        '\\cache\\', '\\caches\\', '\\code cache\\', '\\gpucache\\', '\\shadercache\\',
        '\\dawncache\\', '\\crashpad\\', '\\dawngraphitecache\\', '\\dawnwebgp\\',
        '\\temp\\', '\\tmp\\', '\\logs\\', '\\journal\\', '\\crashreports\\',
        '\\workspacedisabledd\\', '\\workspacestorage\\', '\\cacheddata\\',
        '\\session storage\\', '\\local storage\\', '\\indexeddb\\',
    )

    def _counts_toward_burst(path):
        """勒索行为规则: 该文件的突发改写/删除/改后缀是否计入"勒索突发/拦截阈值"。
        判定顺序(全部按文件行为特征, 无任何进程名豁免):
        1) 缓存/日志/临时目录 或 源码/文本/配置/churn 扩展名 或 SQLite sidecar 或
           无扩展名数据文件 -> 正常软件高频读写行为, 不计入(仅计分放行);
        2) 剩余者必须落在勒索目标类扩展名(文档/媒体/压缩包/数据库白名单) -> 计入;
        系统噪声(.evtx/.tmbs/.pf/无扩展名库文件等)在构造上不可能计入。"""
        try:
            pl = (path or '').lower().replace('/', '\\')
            for tok in _CHURN_PATH_TOKENS:
                if tok in pl:
                    return False
            base = os.path.basename(pl)
            if base.startswith('~$'):
                return False   # Office 锁文件(~$xx.docx): 编辑器 churn
            ext = os.path.splitext(pl)[1]
            if ext in _SRC_TEXT_EXTS or ext in _CHURN_EXTS:
                return False
            if ext.endswith(('-journal', '-wal', '-shm')):
                return False   # SQLite sidecar 任意组合
            if not ext:
                return False   # 无扩展名数据文件(浏览器 History/Cookies/Favicons 等
                               # SQLite 库高频 churn)
            return ext in _RANSOM_DOC_EXTS   # 勒索目标白名单
        except Exception:
            return False   # 解析异常按不计入处理(防误报优先)

    # ---- 新落盘处置(全盘, 只管新文件不扫存量) ----
    _DROP_SCAN_EXTS = {'.exe', '.dll', '.sys', '.drv', '.scr', '.com', '.ocx', '.cpl', '.msi'}
    _stdout_lock = threading.Lock()
    _drop_sent = {}
    _drop_sent_lock = threading.Lock()

    def _send_worker_msg(msg):
        try:
            with _stdout_lock:
                _real_stdout.write(json.dumps(msg, ensure_ascii=False) + "\n")
                _real_stdout.flush()
        except Exception:
            pass

    def _drop_msg_dedup(key):
        now = time.time()
        with _drop_sent_lock:
            if now - _drop_sent.get(key, 0) < 600:
                return False
            _drop_sent[key] = now
            if len(_drop_sent) > 4000:
                for k in list(_drop_sent.keys())[:2000]:
                    _drop_sent.pop(k, None)
            return True

    def _monitor_new_drop(path):
        """新落盘处置(全盘): 可执行/脚本 -> 转交主进程引擎扫描(既有Worker管线,不占主防资源);
        DLL -> 全部上报主进程做行为判定(与System32/SysWOW64同名系统DLL重复=侧载副本拦截,
        非名单制); 普通DLL由主进程转引擎扫描。"""
        try:
            # 方案1+2: 释放归因推送 -> 主进程释放台账 + dropper 计分
            # 归因来源优先级: state(方案1同步归因) -> RM即时反查一次(此刻句柄可能仍开)
            try:
                with state_lock:
                    _attr_pid = int(state.get("proc_pid") or 0)
                    _attr_name = str(state.get("proc_name") or '')
                    _attr_ppath = str(state.get("proc_path") or '')
                if not _attr_pid:
                    for pid, pname, ppath in _find_proc_using_file(path):
                        if pid != os.getpid() and ppath and not is_system_path(ppath):
                            _attr_pid, _attr_name, _attr_ppath = pid, pname, ppath
                            break
                _send_worker_msg({"type": "drop_attribution", "path": path,
                                  "pid": _attr_pid, "name": _attr_name, "ppath": _attr_ppath})
            except Exception:
                pass
            _dbg = os.environ.get('_SEP_DBG')
            ext = os.path.splitext(path)[1].lower()
            if _dbg:
                sys.stderr.write("[file-monitor] new-drop: {} (ext={})\n".format(path, ext))
                sys.stderr.flush()
            if ext == '.dll':
                if not is_system_path(path) and _drop_msg_dedup(path.lower()):
                    if _dbg:
                        sys.stderr.write("[file-monitor] DLL-DROP push: {}\n".format(path))
                        sys.stderr.flush()
                    _send_worker_msg({"type": "dll_drop", "path": path})
                return
            if ext in _DROP_SCAN_EXTS and _drop_msg_dedup(path.lower()):
                if _dbg:
                    sys.stderr.write("[file-monitor] DROP-SCAN push: {}\n".format(path))
                    sys.stderr.flush()
                _send_worker_msg({"type": "drop_scan", "path": path})
                return
        except Exception:
            pass

    notify_filter = FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_SIZE | FILE_NOTIFY_CHANGE_LAST_WRITE
    buf_size = 65536

    state_lock = threading.Lock()
    state = {"count": 0, "creates": 0, "deletes": 0, "modifies": 0, "renames": 0,
             "files": [], "ops": [], "window_start": time.time(), "last_alert": 0.0,
             "suspended_pids": set(), "backup_map": {}, "backup_done": set(),
             "backup_mem": {},   # path -> (备份时间, zlib压缩字节): 备份存程序内存, 不落盘
             "proc_name": "", "proc_pid": 0, "proc_path": "",
             "modify_times": [], "modify_burst": False, "modify_burst_ts": 0.0,
             "backup_refresh_time": 0.0,
             "modify_paths": {}, "rename_paths": {}, "delete_paths": {},
             "ransom_ops": [], "ransom_times": [],   # 勒索台账: 勒索目标类操作独立累积,
                                                     # 计分快照重置不清除, 仅拦截后清账
             "rollback_active": False, "choice_cache": {}, "choice_cache_time": {},
             "whitelist_paths": set(), "whitelist_dirs": set(),
             "rollback_end_time": 0.0, "rollback_paths": set(),
             "file_protect": True, "file_modify_monitor": True}
    stop_flag = threading.Event()
    trusted_dirs = set()
    dir_handles = {}

    _real_stdout = sys.stdout
    sys.stdout = sys.stderr
    try:
        _real_stdout.reconfigure(line_buffering=True, encoding='utf-8')
    except Exception:
        pass

    def _find_proc_using_file(filepath):
        if not _rm_ok:
            return []
        try:
            session_handle = wintypes.DWORD(0)
            session_key = (ctypes.c_wchar * 256)()
            if rstrtmgr.RmStartSession(ctypes.byref(session_handle), 0, session_key) != 0:
                return []
            try:
                paths = (ctypes.c_wchar_p * 1)(filepath)
                if rstrtmgr.RmRegisterResources(session_handle, 1, paths, 0, None, 0, None) != 0:
                    return []
                proc_count = wintypes.UINT(0)
                reason = wintypes.DWORD(0)
                rstrtmgr.RmGetList(session_handle, ctypes.byref(proc_count), ctypes.byref(proc_count), None, ctypes.byref(reason))
                if proc_count.value == 0:
                    return []
                proc_infos = (_RM_PROCESS_INFO * proc_count.value)()
                if rstrtmgr.RmGetList(session_handle, ctypes.byref(proc_count), ctypes.byref(proc_count), proc_infos, ctypes.byref(reason)) != 0:
                    return []
                result = []
                for i in range(proc_count.value):
                    pid = proc_infos[i].Process.dwProcessId
                    name = proc_infos[i].strAppName
                    path = ""
                    h = k32.OpenProcess(0x1000 | 0x0400, False, pid)
                    if h:
                        buf = ctypes.create_unicode_buffer(260)
                        size = wintypes.DWORD(260)
                        if k32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(size)):
                            path = buf.value
                        k32.CloseHandle(h)
                    result.append((pid, name, path))
                return result
            finally:
                rstrtmgr.RmEndSession(session_handle)
        except Exception:
            return []

    TH32CS_SNAPPROCESS = 0x00000002
    class _PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD),
                    ("th32ProcessID", wintypes.DWORD), ("th32DefaultHeapID", ctypes.POINTER(ctypes.c_ulong)),
                    ("th32ModuleID", wintypes.DWORD), ("cntThreads", wintypes.DWORD),
                    ("th32ParentProcessID", wintypes.DWORD), ("pcPriClassBase", ctypes.c_long),
                    ("dwFlags", wintypes.DWORD), ("szExeFile", wintypes.WCHAR * 260)]

    _watch_dirs_lower = [d.lower() for d in _backup_roots]

    def _find_proc_fallback(filepath):
        dir_match = []
        try:
            snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
            if not snap or snap == INVALID_HANDLE_VALUE:
                return []
            pe = _PROCESSENTRY32W()
            pe.dwSize = ctypes.sizeof(_PROCESSENTRY32W)
            self_pid = os.getpid()
            _exempt = {"explorer.exe", "sihost.exe", "taskhostw.exe",
                       "ctfmon.exe", "dwm.exe", "searchhost.exe",
                       "textinputhost.exe", "shellexperiencehost.exe",
                       "startmenuexperiencehost.exe", "runtimebroker.exe",
                       "applicationframehost.exe", "systemsettings.exe",
                       "conhost.exe", "fontdrvhost.exe", "dllhost.exe",
                       "svchost.exe", "spoolsv.exe", "lsass.exe",
                       "services.exe", "wininit.exe", "csrss.exe",
                       "smss.exe", "winlogon.exe", "userinit.exe"}
            file_dir_lower = os.path.dirname(filepath).lower()
            if k32.Process32FirstW(snap, ctypes.byref(pe)):
                while True:
                    pid = pe.th32ProcessID
                    if pid != self_pid and pid != 0 and pid != 4:
                        name_lower = pe.szExeFile.lower()
                        if name_lower not in _exempt and not name_lower.startswith("pedefense") and not name_lower.startswith("sevenend") and name_lower != "pasw.exe":
                            h = k32.OpenProcess(0x1000 | 0x0400, False, pid)
                            if h:
                                buf = ctypes.create_unicode_buffer(260)
                                size = wintypes.DWORD(260)
                                if k32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(size)):
                                    ppath = buf.value
                                    if ppath and not is_system_path(ppath):
                                        ppath_lower = ppath.lower()
                                        if ppath_lower.startswith(file_dir_lower):
                                            dir_match.append((pid, pe.szExeFile, ppath))
                                        else:
                                            for wd in _watch_dirs_lower:
                                                if ppath_lower.startswith(wd):
                                                    dir_match.append((pid, pe.szExeFile, ppath))
                                                    break
                                k32.CloseHandle(h)
                    if not k32.Process32NextW(snap, ctypes.byref(pe)):
                        break
            k32.CloseHandle(snap)
        except Exception:
            pass
        if dir_match:
            dir_match.sort(key=lambda x: x[0], reverse=True)
        return dir_match

    def _try_find_and_store_proc(filepath, sync=False):
        with state_lock:
            if state["proc_pid"]:
                return
        def _do_find():
            procs = _find_proc_using_file(filepath)
            if not procs:
                procs = _find_proc_fallback(filepath)
            for pid, pname, ppath in procs:
                if pid == os.getpid():
                    continue
                if ppath and not is_system_path(ppath):
                    with state_lock:
                        state["proc_name"] = pname
                        state["proc_pid"] = pid
                        state["proc_path"] = ppath
                    return
        if sync:
            # 方案1同步即时归因: 事件线程内立即反查(RmGetList), 赶在写入者"改完就跑"
            # 关句柄之前(异步线程调度延迟几十ms正是错过窗口的根因)。仅批内首个事件
            # 同步执行(几十ms), 后续事件仍异步, 不阻塞 RDCW 事件消费。
            _do_find()
        else:
            threading.Thread(target=_do_find, daemon=True).start()

    def _suspend_pid(pid):
        try:
            h = k32.OpenProcess(0x0800, False, pid)
            if h:
                ntdll.NtSuspendProcess(h)
                k32.CloseHandle(h)
                return True
        except Exception:
            pass
        return False

    def _resume_pid(pid):
        try:
            h = k32.OpenProcess(0x0800, False, pid)
            if h:
                ntdll.NtResumeProcess(h)
                k32.CloseHandle(h)
        except Exception:
            pass

    def _backup_file(filepath):
        """备份到程序内存(压缩存储): 返回原路径作为键; 文件过大/读取失败返回None。"""
        try:
            if not os.path.isfile(filepath):
                return None
            fsize = os.path.getsize(filepath)
            if fsize > _BACKUP_MAX_SIZE:
                return None
            with open(filepath, 'rb') as f:
                blob = zlib.compress(f.read(), 3)
            with state_lock:
                state["backup_mem"][filepath] = (time.time(), blob)
            return filepath
        except Exception:
            return None

    _BACKUP_MAX_SIZE = 10 * 1024 * 1024
    _BACKUP_MAX_TOTAL = 200 * 1024 * 1024
    _BACKUP_SKIP_DIRS = {'.git', 'node_modules', '__pycache__', '.venv', 'venv',
                         '.cache', 'temp', 'tmp', '$recycle.bin', 'system volume information'}
    _BACKUP_EXTENSIONS = {'.txt', '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx',
                          '.pdf', '.jpg', '.jpeg', '.png', '.bmp', '.gif', '.csv',
                          '.rtf', '.odt', '.ods', '.odp', '.md', '.zip', '.rar', '.7z'}

    def _cleanup_old_backups():
        """内存备份总量超限(压缩字节计费): 按备份时间淘汰最旧, 直到回落到预算内。"""
        try:
            with state_lock:
                mem = state["backup_mem"]
                total = sum(len(b) for _, b in mem.values())
                if total <= _BACKUP_MAX_TOTAL:
                    return
                for fp, (_ts, b) in sorted(mem.items(), key=lambda kv: kv[1][0]):
                    if total <= _BACKUP_MAX_TOTAL:
                        break
                    mem.pop(fp, None)
                    total -= len(b)
        except Exception:
            pass

    def _backup_dir_files(d):
        try:
            for root, dirs, files in os.walk(d):
                dirs[:] = [x for x in dirs if x.lower() not in _BACKUP_SKIP_DIRS]
                for item in files:
                    fp = os.path.join(root, item)
                    try:
                        if not os.path.isfile(fp):
                            continue
                        ext = os.path.splitext(fp)[1].lower()
                        if ext not in _BACKUP_EXTENSIONS:
                            continue
                        if os.path.getsize(fp) > _BACKUP_MAX_SIZE:
                            continue
                    except Exception:
                        continue
                    with state_lock:
                        if fp in state["backup_done"]:
                            continue
                        state["backup_done"].add(fp)
                    bp = _backup_file(fp)
                    if bp:
                        with state_lock:
                            state["backup_map"][fp] = bp
        except Exception:
            pass

    def _try_vss_restore(filepath):
        try:
            fp_norm = os.path.normpath(filepath).lower().replace('\\', '/')
            for _skip in ('/windows/', '/program files/', '/program files (x86)/', '/programdata/', '/$windows', '/windowsapps/'):
                if _skip in fp_norm:
                    return False
            import subprocess
            startupinfo = subprocess.STARTUPINFO()
            startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            startupinfo.wShowWindow = 0
            creationflags = 0x08000000
            result = subprocess.run(
                ['powershell', '-NoProfile', '-NonInteractive', '-WindowStyle', 'Hidden', '-Command',
                 '(Get-WmiObject Win32_ShadowCopy).DeviceObject'],
                capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=10,
                startupinfo=startupinfo, creationflags=creationflags
            )
            if result.returncode != 0 or not result.stdout.strip():
                return False
            drive = os.path.splitdrive(filepath)[0]
            rel = filepath[len(drive):].lstrip('\\')
            for line in result.stdout.strip().split('\n'):
                sc = line.strip()
                if sc:
                    vss_path = sc + '\\' + rel
                    if os.path.exists(vss_path):
                        shutil.copy2(vss_path, filepath)
                        return True
            return False
        except Exception:
            return False

    def _stdin_reader():
        while not stop_flag.is_set():
            try:
                line = sys.stdin.readline()
            except Exception:
                break
            if not line:
                # stdin断开(管道意外中断)不退出: 独立存活, 由主进程存活检测决定生命周期
                while not stop_flag.is_set():
                    time.sleep(2)
                break
            line = line.strip()
            if not line:
                continue
            try:
                cmd = json.loads(line)
            except Exception:
                continue
            if cmd.get("cmd") == "trust_dir":
                d = cmd.get("dir", "")
                if d:
                    trusted_dirs.add(d.lower())
                    h = dir_handles.pop(d, None)
                    if h:
                        try:
                            k32.CloseHandle(h)
                        except Exception:
                            pass
            elif cmd.get("cmd") == "set_whitelist":
                wl_paths = cmd.get("paths", [])
                with state_lock:
                    state["whitelist_paths"] = set(p.lower() for p in wl_paths)
                    state["whitelist_dirs"] = set(p.lower() for p in wl_paths if not os.path.splitext(p)[1])
            elif cmd.get("cmd") == "set_config":
                _cfg_key = cmd.get("key", "")
                _cfg_val = cmd.get("value", True)
                if _cfg_key in ("file_protect", "file_modify_monitor"):
                    with state_lock:
                        state[_cfg_key] = _cfg_val
                    sys.stderr.write("[file-monitor] config: {}={}\n".format(_cfg_key, _cfg_val))
                    sys.stderr.flush()
            elif cmd.get("cmd") == "cache_choice":
                sig = cmd.get("sig", "")
                choice = cmd.get("choice", "")
                if sig and choice:
                    with state_lock:
                        state["choice_cache"][sig] = choice
                        state["choice_cache_time"][sig] = time.time()
            elif cmd.get("cmd") == "rollback":
                ops = cmd.get("ops", [])
                _rb_paths = set(o.get("path", "") for o in ops)
                with state_lock:
                    state["rollback_active"] = True
                    state["rollback_paths"] = _rb_paths
                rolled_back = 0
                failed_list = []
                created_paths = set()
                for o in ops:
                    if o.get("action") in ("create", "create_delete"):
                        created_paths.add(o.get("path", ""))
                for op in reversed(ops):
                    try:
                        action = op.get("action", "")
                        path = op.get("path", "")
                        old_path = op.get("old_path", "")
                        if action in ("create", "create_delete"):
                            if os.path.exists(path):
                                os.remove(path)
                                rolled_back += 1
                                sys.stderr.write("[rollback] deleted created file: {}\n".format(path))
                            else:
                                sys.stderr.write("[rollback] create file already gone: {}\n".format(path))
                        elif action == "rename_new":
                            if os.path.exists(path) and old_path:
                                os.rename(path, old_path)
                                rolled_back += 1
                                sys.stderr.write("[rollback] renamed back: {} -> {}\n".format(path, old_path))
                        elif action in ("modify", "delete"):
                            if path in created_paths:
                                if os.path.exists(path):
                                    os.remove(path)
                                    rolled_back += 1
                                    sys.stderr.write("[rollback] deleted modified created file: {}\n".format(path))
                                else:
                                    sys.stderr.write("[rollback] modified created file already gone: {}\n".format(path))
                            else:
                                with state_lock:
                                    _bk = state["backup_mem"].get(path)
                                if _bk is not None:
                                    try:
                                        with open(path, 'wb') as _f:
                                            _f.write(zlib.decompress(_bk[1]))
                                        rolled_back += 1
                                        sys.stderr.write("[rollback] restored from memory backup: {}\n".format(path))
                                    except Exception:
                                        failed_list.append(path)
                                        sys.stderr.write("[rollback] memory backup restore failed: {}\n".format(path))
                                else:
                                    sys.stderr.write("[rollback] no backup, trying VSS: {}\n".format(path))
                                    vss_ok = _try_vss_restore(path)
                                    if vss_ok:
                                        rolled_back += 1
                                        sys.stderr.write("[rollback] restored from VSS shadow copy: {}\n".format(path))
                                    else:
                                        failed_list.append(path)
                                        sys.stderr.write("[rollback] FAILED no backup and no VSS: {}\n".format(path))
                    except Exception as e:
                        failed_list.append(op.get("path", "?"))
                        sys.stderr.write("[rollback] error on {}: {}\n".format(op.get("path", "?"), e))
                        sys.stderr.flush()
                sys.stderr.write("[rollback] total rolled back: {}/{}, failed: {}\n".format(rolled_back, len(ops), len(failed_list)))
                sys.stderr.flush()
                with state_lock:
                    state["rollback_active"] = False
                    state["rollback_end_time"] = time.time()
                try:
                    _real_stdout.write(json.dumps({"type": "rollback_result", "count": rolled_back, "failed": len(failed_list), "failed_files": failed_list[:10]}, ensure_ascii=False) + "\n")
                    _real_stdout.flush()
                except Exception as e:
                    sys.stderr.write("[rollback] failed to send result: {}\n".format(e))
                    sys.stderr.flush()
            elif cmd.get("cmd") == "resume":
                with state_lock:
                    state["rollback_active"] = False
                    state["rollback_end_time"] = time.time()
                    state["rollback_paths"] = set()
                    for pid in list(state["suspended_pids"]):
                        _resume_pid(pid)
                    state["suspended_pids"].clear()
                    state["proc_pid"] = 0
                    state["proc_name"] = ""
                    state["proc_path"] = ""

    def _watch_dir(d):
        if d.lower() in trusted_dirs:
            return
        _dbg_on = os.environ.get("_SEP_DBG")
        h = k32.CreateFileW(d, FILE_LIST_DIRECTORY,
                            FILE_SHARE_READ | FILE_SHARE_WRITE,
                            None, OPEN_EXISTING,
                            FILE_FLAG_BACKUP_SEMANTICS, None)
        if not h or h == INVALID_HANDLE_VALUE:
            if _dbg_on:
                sys.stderr.write("[file-monitor] watch-root %s OPEN FAILED err=%s\n" % (d, ctypes.GetLastError()))
                sys.stderr.flush()
            return
        if _dbg_on:
            sys.stderr.write("[file-monitor] watch-root %s open ok\n" % d)
            sys.stderr.flush()
        dir_handles[d] = h
        try:
            while not stop_flag.is_set():
                if d.lower() in trusted_dirs:
                    break
                buf = (ctypes.c_char * buf_size)()
                bytes_returned = wintypes.DWORD(0)
                ok = k32.ReadDirectoryChangesW(h, buf, buf_size, True, notify_filter,
                                               ctypes.byref(bytes_returned), None, None)
                if not ok or bytes_returned.value == 0:
                    if _dbg_on:
                        sys.stderr.write("[file-monitor] watch-root %s RDCW failed ok=%s n=%s err=%s\n" % (
                            d, bool(ok), bytes_returned.value, ctypes.GetLastError()))
                        sys.stderr.flush()
                    continue
                offset = 0
                local_ops = []
                local_files = []
                rename_old = None
                batch_created = set()
                _batch_sync_used = False   # 方案1: 批内首个归因事件同步执行标记
                while offset < bytes_returned.value:
                    info = ctypes.cast(ctypes.addressof(buf) + offset,
                                       ctypes.POINTER(_FILE_NOTIFY_INFORMATION)).contents
                    action = info.Action
                    name_len = info.FileNameLength
                    name_ptr = ctypes.addressof(info) + 12
                    try:
                        name = ctypes.wstring_at(name_ptr, name_len // 2)
                    except Exception:
                        name = ""
                    full = os.path.join(d, name)
                    # 目录降噪跳过 —— 但敏感后缀(.dll/_DROP_SCAN_EXTS)永不跳过:
                    # TEMP/cache 里的恶意释放物正是检测目标(降噪只为勒索计数性能)
                    _ext_sens = (os.path.splitext(full)[1].lower() in _DROP_SCAN_EXTS
                                 or full.lower().endswith('.dll'))
                    if _should_skip_path(full) and not _ext_sens:
                        if info.NextEntryOffset == 0:
                            break
                        offset += info.NextEntryOffset
                        continue
                    with state_lock:
                        _fp_on = state["file_protect"]
                        _fmm_on = state["file_modify_monitor"]
                    if action == FILE_ACTION_ADDED:
                        if not _fp_on:
                            if info.NextEntryOffset == 0:
                                break
                            offset += info.NextEntryOffset
                            continue
                        batch_created.add(full)
                        op = {"path": full, "action": "create"}
                        if _fp_on:
                            # 新落盘处置: 可执行/脚本转交扫描, 黑DLL立即拦截(全盘, 只管新文件)
                            _monitor_new_drop(full)
                    elif action == FILE_ACTION_REMOVED:
                        if not _fp_on:
                            if info.NextEntryOffset == 0:
                                break
                            offset += info.NextEntryOffset
                            continue
                        if full in batch_created:
                            batch_created.discard(full)
                            op = {"path": full, "action": "create_delete"}
                        else:
                            op = {"path": full, "action": "delete"}
                    elif action == FILE_ACTION_MODIFIED:
                        if not _fmm_on:
                            if info.NextEntryOffset == 0:
                                break
                            offset += info.NextEntryOffset
                            continue
                        if full in batch_created:
                            offset += info.NextEntryOffset if info.NextEntryOffset else 0
                            if info.NextEntryOffset == 0:
                                break
                            continue
                        op = {"path": full, "action": "modify"}
                    elif action == FILE_ACTION_RENAMED_OLD_NAME:
                        if not _fp_on:
                            if info.NextEntryOffset == 0:
                                break
                            offset += info.NextEntryOffset
                            continue
                        rename_old = full
                        op = {"path": full, "action": "rename_old"}
                    elif action == FILE_ACTION_RENAMED_NEW_NAME:
                        if not _fp_on:
                            if info.NextEntryOffset == 0:
                                break
                            offset += info.NextEntryOffset
                            continue
                        op = {"path": full, "action": "rename_new", "old_path": rename_old or ""}
                        rename_old = None
                    else:
                        op = {"path": full, "action": "unknown"}
                    local_ops.append(op)
                    if len(local_files) < 10:
                        local_files.append(full)
                    if op["action"] in ("modify", "delete", "create", "create_delete"):
                        with state_lock:
                            _skip_proc = state["rollback_active"] or (state["rollback_end_time"] and (time.time() - state["rollback_end_time"]) < 5.0)
                        if not _skip_proc:
                            # 方案1: 批内首个归因事件同步执行(即时反查, 抢关句柄窗口), 其余异步
                            _try_find_and_store_proc(full, sync=(not _batch_sync_used))
                            _batch_sync_used = True
                    if info.NextEntryOffset == 0:
                        break
                    offset += info.NextEntryOffset
                with state_lock:
                    _rb_active = state["rollback_active"]
                    _rb_grace = (time.time() - state["rollback_end_time"]) < 5.0 if state["rollback_end_time"] else False
                    if _rb_active or _rb_grace:
                        local_ops = []
                        local_files = []
                        continue
                with state_lock:
                    _now_ts = time.time()
                    if state["count"] == 0 and local_ops:
                        for _wd in _backup_roots:
                            threading.Thread(target=_backup_dir_files, args=(_wd,), daemon=True).start()
                        state["window_start"] = _now_ts
                    _prev_sig = state.get("_last_op_sig", "")
                    for o in local_ops:
                        act = o["action"]
                        _sig = act + "|" + o.get("path", "")
                        # 去重: ReadDirectoryChangesW 对同一文件的同一操作常双发, 连续重复只记一次
                        if _sig == _prev_sig and act in ("modify", "rename_old", "rename_new", "create", "delete"):
                            continue
                        _prev_sig = _sig
                        # 修复x3计数: 一次重命名只记一次(只计 rename_new, rename_old 仅用于配对)
                        if act == "rename_old":
                            continue
                        # create 已由 ADDED 分支的 _monitor_new_drop 转发；这里只补移入的新 PE。
                        _raw_drop_path = (o.get("path", "") or "").strip()
                        if _raw_drop_path and act == "rename_new":
                            _drop_path = os.path.abspath(_raw_drop_path)
                            if (not is_system_path(_drop_path) and _drop_path.lower() not in trusted_dirs
                                    and (_drop_path.lower().endswith('.dll') or
                                         os.path.splitext(_drop_path)[1].lower() in _DROP_SCAN_EXTS)):
                                try:
                                    with open(_drop_path, 'rb') as _pe_file:
                                        _header = _pe_file.read(0x40)
                                    if len(_header) >= 0x40 and _header[:2] == b'MZ':
                                        _pe_off = int.from_bytes(_header[0x3c:0x40], 'little')
                                        if 0 <= _pe_off <= 128 * 1024 * 1024:
                                            _pe_file.seek(_pe_off)
                                            if _pe_file.read(4) == b'PE\0\0':
                                                _send_worker_msg({"type": "drop_scan", "path": _drop_path})
                                except (OSError, ValueError):
                                    pass
                        state["count"] += 1
                        if act == "create":
                            state["creates"] += 1
                        elif act == "delete":
                            state["deletes"] += 1
                            # 勒索特征: 3秒内 >=8 个不同"勒索目标类"文件被删(抹原始文件/清备份);
                            # 行为规则: 源码/文本/配置类与缓存/日志/临时目录不计入(TraeCode等
                            # IDE与浏览器的批量清理是正常行为, 不按进程名豁免、按文件行为区分)
                            if _counts_toward_burst(o.get("path", "")):
                                state.setdefault("delete_paths", {})[o.get("path", "")] = _now_ts
                                if len(state["delete_paths"]) > 200:
                                    state["delete_paths"] = {p: t for p, t in state["delete_paths"].items() if _now_ts - t <= 10.0}
                                _recent_dl = [p for p, t in state["delete_paths"].items() if _now_ts - t <= 3.0]
                                if len(_recent_dl) >= 8:
                                    state["modify_burst"] = True
                                    state["modify_burst_ts"] = _now_ts
                        elif act == "create_delete":
                            state["creates"] += 1
                            state["deletes"] += 1
                        elif act == "modify":
                            state["modifies"] += 1
                            # Text churn is supporting evidence only, never a standalone block.
                            fp = (o.get("path") or "").lower()
                            if fp.endswith(('.txt','.doc','.docx','.xlsx','.pdf','.jpg','.png')):
                                recent = state.setdefault('doc_changes', {})
                                recent[fp] = _now_ts
                                if len(recent)>512:
                                    recent.pop(next(iter(recent)))
                                if len(recent)>=16 and _now_ts-state.get('doc_hint',0)>1:
                                    root = os.path.dirname(os.path.dirname(fp))
                                    paths = [x for x,t in recent.items() if _now_ts-t<=5 and
                                             os.path.dirname(os.path.dirname(x))==root]
                                    if len(paths)>=16 and len({os.path.dirname(x) for x in paths})>=3:
                                        state['doc_hint'] = _now_ts
                                        _send_worker_msg({'type':'document_burst','directory':root})
                            # 勒索特征: 3秒内 >=5 个"不同勒索目标类"文件被改写(修复单文件双触发
                            # 导致的误报); 行为规则: 源码/文本/配置类批量改写(IDE改代码)不计入
                            if _counts_toward_burst(o.get("path", "")):
                                state.setdefault("modify_paths", {})[o.get("path", "")] = _now_ts
                                if len(state["modify_paths"]) > 200:
                                    state["modify_paths"] = {p: t for p, t in state["modify_paths"].items() if _now_ts - t <= 10.0}
                                _recent_paths = [p for p, t in state["modify_paths"].items() if _now_ts - t <= 3.0]
                                if len(_recent_paths) >= 5:
                                    state["modify_burst"] = True
                                    state["modify_burst_ts"] = _now_ts
                        elif act == "rename_new":
                            state["renames"] += 1
                            # 勒索特征: 大量重命名/移动 —— 改扩展名(加密改后缀)或跨目录(批量挪移);
                            # 行为规则: 新路径为源码/文本/配置类(IDE重构改名/移动代码文件)不计入
                            _old = o.get("old_path") or ""
                            _susp_rename = False
                            try:
                                _e_old = os.path.splitext(_old)[1].lower()
                                _e_new = os.path.splitext(o.get("path", ""))[1].lower()
                                _d_old = os.path.dirname(_old).lower()
                                _d_new = os.path.dirname(o.get("path", "")).lower()
                                if (_e_old and _e_new and _e_old != _e_new) or (_d_old and _d_old != _d_new):
                                    _susp_rename = True
                            except Exception:
                                pass
                            if _susp_rename and (_counts_toward_burst(o.get("path", ""))
                                                 or _counts_toward_burst(_old)):
                                state.setdefault("rename_paths", {})[o.get("path", "")] = _now_ts
                                if len(state["rename_paths"]) > 200:
                                    state["rename_paths"] = {p: t for p, t in state["rename_paths"].items() if _now_ts - t <= 10.0}
                                _recent_rn = [p for p, t in state["rename_paths"].items() if _now_ts - t <= 3.0]
                                if len(_recent_rn) >= 5:
                                    state["modify_burst"] = True
                                    state["modify_burst_ts"] = _now_ts
                        state["ops"].append(o)
                        if len(state["ops"]) > 200:
                            state["ops"] = state["ops"][-200:]
                        # 勒索台账: 勒索目标类操作(行为规则过滤后)独立累积, 不随计分
                        # 快照重置丢失 —— 环境噪声触发计分清零时, 真实勒索的累积仍在
                        _rn_counts = (_counts_toward_burst(o.get("path", ""))
                                      or (act == "rename_new"
                                          and _counts_toward_burst(o.get("old_path") or "")))
                        if _rn_counts:
                            state["ransom_ops"].append({"action": o.get("action", ""),
                                                        "path": o.get("path", ""),
                                                        "old_path": o.get("old_path", ""),
                                                        "ts": _now_ts})
                            state["ransom_times"].append(_now_ts)
                            if len(state["ransom_ops"]) > 240:
                                state["ransom_ops"] = state["ransom_ops"][-240:]
                            if len(state["ransom_times"]) > 4096:
                                state["ransom_times"] = state["ransom_times"][-4096:]
                    state["_last_op_sig"] = _prev_sig
                    state["files"].extend(local_files)
                    if len(state["files"]) > 10:
                        state["files"] = state["files"][-10:]
        finally:
            try:
                k32.CloseHandle(h)
            except Exception:
                pass

    _cleanup_old_backups()

    # 初始备份与周期备份一致, 只限用户文档目录(_backup_roots) —— 与上方注释声明相符。
    # 修复: 此前误用 watch_dirs(全部固定盘符), 启动即对每个盘 os.walk, 把各盘
    # .doc/.pdf/.zip 等文件全部读入压缩进 backup_mem(首次I/O持续数十秒到数分钟,
    # 内存峰值可达数百MB), 与"备份范围限用户文档目录(全盘备份会拖垮性能)"相矛盾。
    # 全盘只保留 _watch_dir 的监控线程(见下方), 备份不再全盘铺开。
    for _d in _backup_roots:
        threading.Thread(target=_backup_dir_files, args=(_d,), daemon=True).start()

    def _periodic_backup_loop():
        while not stop_flag.is_set():
            time.sleep(600)
            _cleanup_old_backups()
            with state_lock:
                state["backup_done"] = set()
                state["backup_refresh_time"] = time.time()
            for _d in _backup_roots:
                threading.Thread(target=_backup_dir_files, args=(_d,), daemon=True).start()

    threading.Thread(target=_periodic_backup_loop, daemon=True).start()

    for _d in watch_dirs:
        _t = threading.Thread(target=_watch_dir, args=(_d,), daemon=True)
        _t.start()

    sys.stderr.write("[file-monitor] ready: watching %d roots: %s\n" % (
        len(watch_dirs), ", ".join(watch_dirs)))
    sys.stderr.flush()

    _stdin_t = threading.Thread(target=_stdin_reader, daemon=True)
    _stdin_t.start()

    _main_pid = int(os.environ.get('SEVEN_MAIN_PID') or 0)
    def _main_watch():
        # 独立存活: 仅当主进程真正退出时跟随退出(管道断开不影响)
        while not stop_flag.is_set():
            if _main_pid and not _main_alive(_main_pid):
                stop_flag.set()
                break
            time.sleep(3)
    threading.Thread(target=_main_watch, daemon=True, name='MainWatch').start()

    while not stop_flag.is_set():
        now = time.time()
        with state_lock:
            # 勒索判定(行为规则, 不按进程名): 拦截 = 勒索突发进行中(10秒内出现
            # "非源码类"文件的突发改写/删除/改后缀) 且 快照内"勒索目标类"操作达60次。
            # 仅达计分阈值(20)或未命中勒索突发特征(IDE构建/索引/解压/同步等批量写盘,
            # 源码/文本/配置类不计入突发) -> 仅EDR行为计分, 不挂起不回滚不终止。
            _score_threshold = 20   # 计分阈值: 批量文件操作累计20次 -> 仅计分
            _block_threshold = 60   # 拦截阈值: 勒索突发进行中累计60次 -> 挂起+回滚+终止整链
            _burst_active = state["modify_burst"] and (now - state.get("modify_burst_ts", 0.0)) <= 10.0
            if state["count"] >= _score_threshold:
                _rate_ok = (now - state["last_alert"]) >= 15
                # 勒索突发进行中且未达拦截阈值: 不做计分快照(清零计数会拖慢真正勒索的拦截),
                # 继续累积; 操作窗口超过15s视为停滞, 恢复计分快照, 防死锁
                _keep_accum = (_burst_active and state["count"] < _block_threshold
                               and (now - state["window_start"]) <= 15)
                # 勒索台账(30s滑窗): 只记勒索目标类操作, 独立累积, 计分快照重置不清除
                # —— 环境噪声(浏览器/IDE churn)周期性触发计分清零, 不影响真实勒索的
                # 累积。突发进行中且台账达到拦截阈值 -> 立即拦截(绕过计分15s限流),
                # 告警/回滚直接用台账内容(全是勒索目标类操作, 不混噪声)。
                state["ransom_times"] = [t for t in state["ransom_times"] if now - t <= 30.0]
                state["ransom_ops"] = [e for e in state["ransom_ops"] if e.get("ts", 0.0) >= now - 30.0]
                _ransom_block = bool(_burst_active and len(state["ransom_times"]) >= _block_threshold)
                if os.environ.get("_SEP_DBG"):
                    from collections import Counter
                    _led_top = Counter((os.path.splitext(e.get("path", ""))[1].lower() or "<noext>")
                                       for e in state["ransom_ops"]).most_common(5)
                    _led_dirs = Counter(os.path.dirname(e.get("path", "")).lower()[:60]
                                        for e in state["ransom_ops"]).most_common(3)
                    sys.stderr.write("[dbg] t=%.1f cnt=%d burst=%s ledger=%d rblock=%s rate=%s ka=%s ops=%d exts=%s dirs=%s\n" % (
                        now % 1000, state["count"], _burst_active, len(state["ransom_times"]),
                        _ransom_block, _rate_ok, _keep_accum, len(state["ops"]), _led_top, _led_dirs))
                    sys.stderr.flush()
                if _ransom_block or (_rate_ok and not _keep_accum):
                    ops_snapshot = list(state["ops"][:200])
                    files_snapshot = list(state["files"][:5])
                    proc_name = state["proc_name"]
                    proc_pid = state["proc_pid"]
                    proc_path = state["proc_path"]
                    _is_burst = _burst_active
                    # 拦截判定 = 突发进行中 && 勒索目标类操作台账(30s) >= 拦截阈值。
                    # 仅计分快照(len(ops_snapshot)>=20)与拦截彻底解耦: 快照内容里
                    # 源码/缓存类操作再多也只计分, 永不参与拦截判定。
                    _score_only = not _ransom_block
                    if _ransom_block:
                        # 拦截: 告警 ops 换成台账内容, 回滚目标即真实被加密文件
                        ops_snapshot = list(state["ransom_ops"])
                        files_snapshot = [p for p in dict.fromkeys(
                            e.get("path", "") for e in ops_snapshot) if p][:5]
                        state["ransom_ops"] = []
                        state["ransom_times"] = []
                    state["last_alert"] = now
                    state["count"] = 0
                    state["creates"] = 0
                    state["deletes"] = 0
                    state["modifies"] = 0
                    state["renames"] = 0
                    state["files"] = []
                    state["ops"] = []
                    state["modify_burst"] = False
                    state["modify_burst_ts"] = 0.0
                    state["modify_times"] = []
                    state["modify_paths"] = {}
                    state["rename_paths"] = {}
                    state["delete_paths"] = {}
                    state["window_start"] = now
                else:
                    ops_snapshot = None
            else:
                ops_snapshot = None
        if ops_snapshot is not None:
            with state_lock:
                already_suspended = proc_pid in state["suspended_pids"]
            _ops_sig = json.dumps(sorted((o.get("action", ""), os.path.dirname(o.get("path", ""))) for o in ops_snapshot[:10]), ensure_ascii=False)
            _cached_choice = None
            with state_lock:
                _cache_time = state["choice_cache_time"].get(_ops_sig, 0)
                if _cache_time and (now - _cache_time) < 300:
                    _cached_choice = state["choice_cache"].get(_ops_sig)
            if _cached_choice == "ignore":
                sys.stderr.write("[file-monitor] auto-ignore (cached choice): count={}\n".format(len(ops_snapshot)))
                sys.stderr.flush()
                continue
            if _cached_choice == "rollback":
                sys.stderr.write("[file-monitor] auto-rollback (cached choice): count={}\n".format(len(ops_snapshot)))
                sys.stderr.flush()
                _rollback_ops = list(ops_snapshot)
                _rb_paths = set(o.get("path", "") for o in _rollback_ops)
                with state_lock:
                    state["rollback_active"] = True
                    state["rollback_paths"] = _rb_paths
                rolled_back = 0
                for op in reversed(_rollback_ops):
                    try:
                        action = op.get("action", "")
                        path = op.get("path", "")
                        if action in ("create", "create_delete"):
                            if os.path.exists(path):
                                os.remove(path)
                                rolled_back += 1
                        elif action in ("modify", "delete"):
                            with state_lock:
                                _bk = state["backup_mem"].get(path)
                            if _bk is not None:
                                try:
                                    with open(path, 'wb') as _f:
                                        _f.write(zlib.decompress(_bk[1]))
                                    rolled_back += 1
                                except Exception:
                                    pass
                    except Exception:
                        pass
                with state_lock:
                    state["rollback_active"] = False
                    state["rollback_end_time"] = time.time()
                sys.stderr.write("[file-monitor] auto-rollback done: {}/{}\n".format(rolled_back, len(_rollback_ops)))
                sys.stderr.flush()
                continue
            # 仅计分路径: 不挂起进程、不做回退定位(避免对正常批量写盘程序造成任何干扰)
            if (not _score_only) and proc_pid and not already_suspended:
                _suspend_pid(proc_pid)
                with state_lock:
                    state["suspended_pids"].add(proc_pid)
            if (not _score_only) and not proc_pid:
                for fp in files_snapshot:
                    procs = _find_proc_using_file(fp)
                    if not procs:
                        procs = _find_proc_fallback(fp)
                    for pid, pname, ppath in procs:
                        if pid == os.getpid():
                            continue
                        if ppath and not is_system_path(ppath):
                            _suspend_pid(pid)
                            proc_pid = pid
                            proc_name = pname
                            proc_path = ppath
                            with state_lock:
                                state["suspended_pids"].add(pid)
                                state["proc_name"] = pname
                                state["proc_pid"] = pid
                                state["proc_path"] = ppath
                            break
                    if proc_pid:
                        break
            alert = {
                "type": "file_op_alert",
                "count": len(ops_snapshot),
                "creates": sum(1 for o in ops_snapshot if o.get("action") in ("create", "create_delete")),
                "deletes": sum(1 for o in ops_snapshot if o.get("action") in ("delete", "create_delete")),
                "modifies": sum(1 for o in ops_snapshot if o.get("action") == "modify"),
                "renames": sum(1 for o in ops_snapshot if o.get("action") in ("rename_old", "rename_new")),
                "files": files_snapshot,
                "ops": ops_snapshot,
                "proc_name": proc_name,
                "proc_pid": proc_pid,
                "proc_path": proc_path,
                "ransomware": bool(_is_burst and not _score_only),
                "score_only": _score_only,
            }
            try:
                msg = json.dumps(alert, ensure_ascii=False)
                _real_stdout.write(msg + "\n")
                _real_stdout.flush()
                if _is_burst and not _score_only:
                    sys.stderr.write("[file-monitor] RANSOMWARE ALERT: rapid modify burst, count={} proc={}\n".format(len(ops_snapshot), proc_name))
                elif _score_only:
                    sys.stderr.write("[file-monitor] score-alert sent (no burst/below block threshold): count={} proc={}\n".format(len(ops_snapshot), proc_name))
                else:
                    sys.stderr.write("[file-monitor] alert sent: count={} proc={}\n".format(len(ops_snapshot), proc_name))
                sys.stderr.flush()
            except Exception as e:
                sys.stderr.write("[file-monitor] alert write failed: {}\n".format(e))
                sys.stderr.flush()
        with state_lock:
            if (now - state["window_start"]) > 10 and state["count"] < 20:
                state["count"] = 0
                state["creates"] = 0
                state["deletes"] = 0
                state["modifies"] = 0
                state["renames"] = 0
                state["files"] = []
                state["ops"] = []
                state["window_start"] = now
        time.sleep(0.2)



# ===== SevenAgent isolated ETW host (single-file integration) =====
# v5 2026-12-01: IPC 主通道切到 127.0.0.1 TCP（用户要求"pipe太不稳了"）。
# 命名管道宿主已整体移除 —— 旧 _serve 阻塞在 ConnectNamedPipe 上, agent 死后
# 永远等不到新连接, 重启链路卡死(WebUI 重启按钮后 Partially enabled 不恢复的根因)。
# TCP accept 带 1s 超时, 超时即巡检 agent 存活并自动拉起。
def _agent_term(command, term, mode):
    if mode != 'token':
        return term in command
    boundary = r"""[\s"'\\|&();]"""
    body = r'(?:\.EXE)?"?[ \t]+"?'.join(re.escape(word) for word in term.split(' ') if word)
    return bool(body and re.search(r'(?:^|' + boundary + ')' + body + r'(?:\.EXE)?(?=$|' + boundary + ')', command))


class _SevenAgentHost:
    PIPE = r"\\.\pipe\SevenAgentIPC"   # 兼容保留(常量), 不再创建管道宿主
    _K32 = ctypes.WinDLL('kernel32', use_last_error=True)
    def __init__(self, parent):
        self.parent = parent
        self.proc = None
        self.job = None
        self._v2 = []
        self.stop_event = threading.Event()
        self.tcp_thread = threading.Thread(target=self._tcp_serve, name='SevenAgentTcpHost', daemon=True)
        self._tcp_sock = None
        self._pending = {}
        self._pending_lock = threading.Lock()
        self._cmd_seen = {}
        self._command_lock = threading.Lock()
        self._snapshots = None
        self._silvox_seen = OrderedDict()
        self._agent_cmd_rules = []
        self._agent_exempt = []
        self._load_agent_cmd_rules()

    def start(self):
        if not self.tcp_thread.is_alive():
            self.tcp_thread.start()

    def stop(self):
        self.stop_event.set()
        try:
            if self.job:
                ctypes.windll.kernel32.CloseHandle(self.job)
                self.job = None
        except Exception:
            pass
        try:
            if self._tcp_sock:
                self._tcp_sock.close()
                self._tcp_sock = None
        except Exception:
            pass

    @staticmethod
    def _agent_rule_paths():
        base = os.path.join(BASE_DIR, 'SevenAgent')
        return [os.path.join(base, 'agent_rules.json'),
                os.path.join(base, 'Rules', 'AgentRule-CommandLine.json')]

    # The optional behavior engine uses a private child pipe, not the public TCP feed.
    _SILVOX_POINTS = {3: ('weak', 5), 1: ('suspect', 15), 2: ('high', 30)}

    @staticmethod
    def _silvox_identity(pid):
        k = ctypes.WinDLL('kernel32', use_last_error=True)
        k.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
        k.OpenProcess.restype = wintypes.HANDLE
        h = k.OpenProcess(0x1000, False, pid)
        if not h:
            return None
        handle = wintypes.HANDLE(h)
        try:
            times = [wintypes.FILETIME() for _ in range(4)]
            buf = ctypes.create_unicode_buffer(32768)
            size = wintypes.DWORD(len(buf))
            if (not k.GetProcessTimes(handle, *(ctypes.byref(t) for t in times)) or
                    not k.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(size))):
                return None
            return (times[0].dwHighDateTime, times[0].dwLowDateTime, ntpath.normcase(buf.value))
        finally:
            k.CloseHandle(handle)

    @staticmethod
    def _agent_parent(pid):
        # Read the process's own parent before a fast verdict can end its lifetime.
        with _g_behavior_lock:
            current = _g_behavior_tree.get(pid) or {}
            known = current.get('ppid') if current.get('alive') else None
        if known:
            return known
        k = ctypes.WinDLL('kernel32', use_last_error=True)
        k.OpenProcess.restype = wintypes.HANDLE
        h = k.OpenProcess(0x1000, False, pid)
        if not h:
            return 0
        try:
            info = (ctypes.c_size_t * 6)()
            status = ctypes.windll.ntdll.NtQueryInformationProcess(
                wintypes.HANDLE(h), 0, ctypes.byref(info), ctypes.sizeof(info), None)
            return int(info[5]) if status == 0 and info[4] == pid and info[5] != pid else 0
        finally:
            k.CloseHandle(wintypes.HANDLE(h))

    def _write_snapshots(self,proc,pending):
        # Only private child stdin is used. A stalled reader must not delay a block.
        try:
            with proc.stdin as stream:
                while self.proc is proc and proc.poll() is None and not self.stop_event.is_set():
                    try:
                        frame = pending.get(timeout=0.5)
                    except queue.Empty:
                        continue
                    stream.write(frame)
                    stream.flush()
        except (OSError,ValueError) as exc:
            if self.proc is proc and not self.stop_event.is_set():
                _edr_log(f'[Silvox] snapshot stream closed: {exc}')

    def _submit_snapshot(self,pid,identity,cmd):
        if not self._snapshots or not cmd:
            return
        image = identity[2].encode('utf-16-le')
        text = cmd.encode('utf-16-le',errors='replace')
        if not 0<len(image)<520 or not 0<len(text)<4096:
            _edr_log(f'[Silvox] snapshot length out of range pid={pid}')
            return
        header = struct.pack('<6I',0x31535653,pid,*identity[:2],len(image)//2,len(text)//2)
        try:
            self._snapshots.put_nowait(header+image+text)
        except queue.Full:
            _edr_log(f'[Silvox] snapshot queue full pid={pid}')

    def _silvox_pipe(self, proc):
        with proc.stdout as stream:
            for raw in stream:
                if self.proc is not proc or self.stop_event.is_set():
                    return
                try:
                    msg = json.loads(raw)
                    if isinstance(msg, dict) and msg.get('type') == 'image.v1':
                        self._image_result(msg)
                    else:
                        self._silvox_result(msg)
                except (ValueError, KeyError, TypeError, AttributeError):
                    continue
                except Exception as exc:
                    _log('[SevenAgent] behavior opinion error: {}'.format(exc))

    def _image_result(self, m):
        pid, host, module = m['pid'], m['image'], m['module']
        if (type(pid) is not int or not 4 < pid <= 0xffffffff or not ntpath.isabs(host)
                or not ntpath.isabs(module)):
            return
        ident = (m['created_hi'],m['created_lo'],ntpath.normcase(host))
        current = self._silvox_identity(pid)
        if current!=ident and (current is not None or not _recent_observation(pid,ident)):
            return
        tier = _IMAGE_POLICY.tier(host, module)
        if tier not in ('sensitive', 'sensitive_host', 'com_engine'):
            return
        name = ntpath.basename(host)
        if (self._agent_pid_exempt(pid, host) or
                _drv_protected_process(pid, name, host, getattr(self.parent, '_realtime_monitor', None))):
            return
        high = tier == 'sensitive_host' and m.get('native') == 1 and m.get('distinct') == 1
        key = ('image', pid, m['created_hi'], m['created_lo'], ntpath.basename(module).lower(), high)
        if key in self._silvox_seen:
            return
        self._silvox_seen[key] = None
        if len(self._silvox_seen) > 4096:
            self._silvox_seen.popitem(last=False)
        points, evidence = _IMAGE_POLICY.evidence(host, module, high)
        _record_agent_event('ImageLoad.SuspiciousSideload' if high else 'ImageLoad.Sensitive',
                            evidence, pid=pid, module=module, score=points, source='agent', action='reported')
        if current is None:
            if _record_behavior(pid,name,host,0,'ImageLoad',evidence,instance=ident):
                _edr_add_event(pid,name,host,'imageload',points,evidence,instance=ident)
        elif high:
            self._confirmed_sideload(pid, host, module, 'SilverFox')
        else:
            _edr_add_event(pid, name, host, 'imageload', points, evidence)

    def _confirmed_sideload(self, pid, path, module, family):
        points, evidence = _IMAGE_POLICY.evidence(path, module, True)
        reason = 'MainGuard:Behavior.SuspiciousSideload.' + ('SilverFox' if family == 'SilverFox' else 'Generic')
        rm = getattr(self.parent, '_realtime_monitor', None)
        identity = self._silvox_identity(pid)
        if not identity or identity[2]!=ntpath.normcase(path):
            return
        if not _record_behavior(pid,ntpath.basename(path),path,self._agent_parent(pid),
                                'ImageLoad',evidence,instance=identity):
            return
        chain = self._agent_terminate(pid,path,expected=identity) if rm and self._silvox_identity(pid)==identity else []
        if chain:
            self._agent_finish(pid, path, reason, chain)
        action = 'terminated' if chain else 'reported'
        _log('[SevenAgent][ImageLoad] {} PID={} {} {}'.format(action, pid, reason, evidence))
        _record_interception('主防-侧载链', ntpath.basename(path), path, threat_type=reason,
                             confidence=95, engine='SevenAgent-ETW', action=action,
                             extra='Agent.HighConfidence.SideloadChain | {} PID:{}'.format(evidence, pid))
        _post_block_event(pid,identity,'imageload',points,evidence,
                          [(who,fp) for _,who,fp,*_ in chain or ()])
        _queue_chain_report(pid,ntpath.basename(path),path,[(reason,0),(evidence,0)],action=action)

    def _silvox_result(self, m):
        if not isinstance(m, dict) or m.get('type') != 'silvox.v1':
            return
        pid, level, tag = m['pid'], m['level'], m['tag']
        if (type(pid) is not int or not 4 < pid <= 0xffffffff or type(level) is not int
                or level not in self._SILVOX_POINTS or not isinstance(tag, str)
                or not re.fullmatch(r'[A-Za-z0-9_.+\-]{1,95}', tag)):
            return
        image = m['image']
        ident = (m['created_hi'], m['created_lo'], ntpath.normcase(image))
        if not ntpath.isabs(image):
            return
        current = self._silvox_identity(pid)
        if current != ident:
            # Late results may only refer to an exact, previously observed lifetime.
            if current is not None or not _recent_observation(pid,ident):
                _edr_log(f'[Silvox] skipped stale or unverified pid={pid} tag={tag}')
                return
        key = (pid, ident[:2], tag)
        if key in self._silvox_seen:
            return
        self._silvox_seen[key] = None
        if len(self._silvox_seen) > 4096:
            self._silvox_seen.popitem(last=False)
        severity, points = self._SILVOX_POINTS[level]
        if level == 2 and m.get('hard') == 1:
            severity, points = 'high-confirmed', 45
        name = ntpath.basename(image)
        protected = (self._agent_pid_exempt(pid, image) or _drv_protected_process(
            pid, name, image, getattr(self.parent, '_realtime_monitor', None)))
        detail = 'Silvox {} [{}] | {}'.format(tag, severity, image)
        _record_agent_event('Silvox.' + tag, detail, pid=pid, module=image,
                            score=0 if protected else points, source='agent', action='reported')
        if not protected:
            if not _record_behavior(pid,name,image,self._agent_parent(pid),'Silvox',detail,instance=ident):
                return
            _edr_add_event(pid, name, image, 'silvox_behavior', points, detail,instance=ident)

    def _start_agent(self):
        path = os.path.join(BASE_DIR, 'SevenAgent', 'SevenAgent.exe')
        rules = os.path.join(BASE_DIR, 'SevenAgent', 'agent_rules.json')
        good = 0
        bad = 0
        self._v2 = []
        for rule_path in self._agent_rule_paths():
            try:
                with open(rule_path, 'r', encoding='utf-8') as f:
                    data = json.load(f)
                if not isinstance(data.get('rules'), list):
                    bad += 1
                    continue
                for r in data.get('rules', []):
                    if isinstance(r, dict) and r.get('id') and r.get('kind') == 'ImageLoad' and r.get('action') == 'report_high_confidence':
                        good += 1
                    elif isinstance(r, dict) and r.get('id') and r.get('kind') == 'ProcessCmdline' and r.get('behavior'):
                        self._v2.append({'id': r['id'], 'behavior': r['behavior'], 'level': str(r.get('level', 'suspect')), 'score': int(r.get('score', 30))})
                        good += 1
                    else:
                        bad += 1
            except Exception as e:
                bad += 1
                _log('[SevenAgent] rules load error: {} ({})'.format(e, os.path.basename(rule_path)))
        _log('[SevenAgent] rules loaded={} abnormal={} v2={}'.format(good, bad, len(self._v2)))
        if not os.path.isfile(path):
            _log('[SevenAgent] startup failed: SevenAgent.exe missing')
            return False
        env = dict(os.environ)
        env['SEVEN_PARENT_PID'] = str(os.getpid())
        env['SEVEN_AGENT_RULES'] = rules
        env['SEVEN_IMAGE_PIPE'] = '1'
        env['SEVEN_SILVOX_SNAPSHOTS'] = '1'
        if _IMAGE_POLICY.warning:
            _log('[SevenAgent] ' + _IMAGE_POLICY.warning)
        try:
            # hook_only=True (ETW=0/不可用): SevenAgent 以用户态 hook 模式启动
            # (RegNotify 注册表实时 + RDCW 文件 + WMI/PEB 命令行 + 新进程模块枚举), 不碰 ETW
            args = [path, '--HookOnly'] if getattr(self, 'hook_only', False) else [path, '--Agent']
            self.proc = subprocess.Popen(args, cwd=os.path.dirname(path), env=env,
                                         stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                         stderr=subprocess.PIPE,
                                         creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
            self._snapshots = queue.Queue(maxsize=128)
            threading.Thread(target=self._write_snapshots,args=(self.proc,self._snapshots),
                             name='SilvoxSnapshots',daemon=True).start()
            # v3 additive: C-side stderr used to be DEVNULL (rule-load failures, event counters
            # and drop reasons were invisible). Pump it into the existing _log, no new file.
            threading.Thread(target=self._silvox_pipe, args=(self.proc,),
                             name='SevenAgentBehavior', daemon=True).start()
            def _pump_agent_stderr(proc):
                try:
                    for _ln in iter(proc.stderr.readline, b''):
                        _t = _ln.decode('utf-8', 'replace').rstrip()
                        if _t:
                            _log('[SevenAgent] ' + _t)
                except Exception:
                    pass
            threading.Thread(target=_pump_agent_stderr, args=(self.proc,),
                             name='SevenAgentStderr', daemon=True).start()
            k = ctypes.windll.kernel32
            self.job = k.CreateJobObjectW(None, None)
            class _BASIC(ctypes.Structure):
                _fields_ = [('PerProcessUserTimeLimit', ctypes.c_longlong), ('PerJobUserTimeLimit', ctypes.c_longlong),
                            ('LimitFlags', wintypes.DWORD), ('MinimumWorkingSetSize', ctypes.c_size_t),
                            ('MaximumWorkingSetSize', ctypes.c_size_t), ('ActiveProcessLimit', wintypes.DWORD),
                            ('Affinity', ctypes.c_size_t), ('PriorityClass', wintypes.DWORD), ('SchedulingClass', wintypes.DWORD)]
            class _IO(ctypes.Structure):
                _fields_ = [(x, ctypes.c_ulonglong) for x in ('ReadOperationCount','WriteOperationCount','OtherOperationCount','ReadTransferCount','WriteTransferCount','OtherTransferCount')]
            class _EXT(ctypes.Structure):
                _fields_ = [('BasicLimitInformation', _BASIC), ('IoInfo', _IO), ('ProcessMemoryLimit', ctypes.c_size_t),
                            ('JobMemoryLimit', ctypes.c_size_t), ('PeakProcessMemoryUsed', ctypes.c_size_t), ('PeakJobMemoryUsed', ctypes.c_size_t)]
            lim = _EXT(); lim.BasicLimitInformation.LimitFlags = 0x2000
            if not k.SetInformationJobObject(self.job, 9, ctypes.byref(lim), ctypes.sizeof(lim)):
                raise OSError(ctypes.get_last_error(), 'SetInformationJobObject')
            if not k.AssignProcessToJobObject(self.job, wintypes.HANDLE(int(self.proc._handle))):
                raise OSError(ctypes.get_last_error(), 'AssignProcessToJobObject')
            _log('[SevenAgent] started={} pid={}'.format(self.proc.poll() is None,self.proc.pid))
            return True
        except Exception as e:
            _log('[SevenAgent] startup failed: {}'.format(e))
            return False

    # ===== v3 additive layer: localhost dual-channel / pending-chain / 2nd detection source =====
    # All inlined into this single file. Nothing below removes or rewrites an existing path.
    TCP_HOST = '127.0.0.1'
    TCP_PORT = 47821
    PEND_SCORE_TH = 50          # 异常 PID 的操作观察累计到此分数即整链终止

    def _ensure_agent_alive(self):
        """巡检 agent 存活: 未启动/已退出 -> 自动拉起。TCP 主通道的存活巡检
        (accept 1s 超时驱动, 替代旧 pipe 时代 ConnectNamedPipe 卡死后无法重启的路径)。"""
        try:
            if not self.proc or self.proc.poll() is not None:
                if self.proc:
                    _log('[SevenAgent] exited rc={}; restarting'.format(self.proc.returncode))
                return self._start_agent()
        except Exception:
            return False
        return True

    @staticmethod
    def _chain_key(image):
        """Must match SevenAgent.c make_key(): FNV-1a over UTF-16LE of lowercase basename."""
        base = os.path.basename(image or '').lower()
        h = 1469598103934665603
        for b in base.encode('utf-16-le', 'replace'):
            h ^= b
            h = (h * 1099511628211) & 0xFFFFFFFFFFFFFFFF
        return '{:08x}{:08x}'.format((h >> 32) & 0xFFFFFFFF, h & 0xFFFFFFFF)

    def _tcp_serve(self):
        """IPC 主通道(v5 2026-12-01): 127.0.0.1 回环 only, 消息走同一 _message()。
        accept 1s 超时即巡检 agent 存活 —— 死了自动拉起(重启按钮/崩溃后 1-2s 恢复)。"""
        import socket
        started_ok = False
        while not self.stop_event.is_set():
            try:
                srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                srv.bind((self.TCP_HOST, self.TCP_PORT))
                srv.listen(8)
                srv.settimeout(1.0)
                self._tcp_sock = srv
                _log('[SevenAgent] localhost IPC listening {}:{}'.format(self.TCP_HOST, self.TCP_PORT))
                # 首次启动 agent(TCP host 线程负责, 原由 pipe host 启动)
                self._ensure_agent_alive()
                started_ok = True
                while not self.stop_event.is_set():
                    try:
                        conn, _addr = srv.accept()
                    except socket.timeout:
                        # 每秒巡检: agent 退出(崩溃/被重启按钮终止)即自动重拉
                        self._ensure_agent_alive()
                        continue
                    except OSError:
                        break
                    try:
                        conn.settimeout(2.0)
                        buf = b''
                        while True:
                            chunk = conn.recv(4096)
                            if not chunk:
                                break
                            buf += chunk
                            while b'\n' in buf:
                                line, buf = buf.split(b'\n', 1)
                                self._message(line)
                    except Exception:
                        pass
                    finally:
                        try:
                            conn.close()
                        except Exception:
                            pass
            except Exception as e:
                if not self.stop_event.is_set():
                    _log('[SevenAgent] TCP listen abnormal: {}'.format(e))
                self.stop_event.wait(2)
            finally:
                try:
                    if self._tcp_sock:
                        self._tcp_sock.close()
                except Exception:
                    pass
                self._tcp_sock = None

    def _load_agent_cmd_rules(self):
        for p in self._agent_rule_paths():
            try:
                with open(p, 'r', encoding='utf-8') as f:
                    data = json.load(f)
                for r in data.get('rules', []):
                    if r.get('kind') != 'ProcessCmdline' or (r.get('level') == 'weak' and r.get('score') == 0):
                        continue
                    self._agent_cmd_rules.append({
                        'id': str(r.get('id', '')), 'behavior': str(r.get('behavior', '')),
                        'level': str(r.get('level', 'suspect')), 'score': int(r.get('score', 30)),
                        'patterns': [(str(x.get('match', '')).upper(),
                                      str(x.get('context', '') or '').upper(),
                                      str(x.get('exclude', '') or '').upper(),
                                      str(x.get('note', '')), x.get('mode', 'contains'))
                                     for x in r.get('patterns', [])]})
                for x in data.get('exemptions', []):
                    pair = x.get('image_in_dir')
                    if pair:
                        d = str(pair.get('directory_suffix') or '')
                        i = str(pair.get('image_suffix') or '')
                        if d and i:
                            self._agent_exempt.append(
                                ('pair', os.path.normcase(d), os.path.normcase(i)))
                        continue
                    kind = 'dir' if x.get('directory_suffix') else 'img'
                    suf = str(x.get('directory_suffix') or x.get('image_suffix') or '').strip()
                    if suf:
                        self._agent_exempt.append((kind, os.path.normcase(suf)))
            except Exception as e:
                _log('[SevenAgent] cmd rules load error: {} ({})'.format(e, os.path.basename(p)))
        level_rank = {'malicious': 3, 'suspect': 2, 'weak': 1}
        self._agent_cmd_rules.sort(key=lambda r: level_rank.get(r['level'], 0), reverse=True)
        _log('[SevenAgent] cmd rules loaded={} exempt={}'.format(
            len(self._agent_cmd_rules), len(self._agent_exempt)))

    def _agent_pid_exempt(self, pid, path):
        """bilibili 白规则(仅放行声明的软件): 本体/祖先进程任一命中豁免条目即豁免。
        祖先沿行为树 ppid 上溯(最多 10 层), 哔哩哔哩拉起的 powershell 子进程因此被覆盖。"""
        try:
            if not self._agent_exempt:
                return False
            cands = []
            for c in (path or '', self._image(int(pid)) if pid else ''):
                if c:
                    cands.append(os.path.normcase(c))
            try:
                cur = int(pid or 0)
                seen = set()
                for _ in range(10):
                    if cur <= 0 or cur in seen:
                        break
                    seen.add(cur)
                    with _g_behavior_lock:
                        node = _g_behavior_tree.get(cur)
                        ppid = (node.get('ppid') if node else 0) or 0
                    cur = int(ppid or 0)
                    if cur > 0:
                        img = self._image(cur)
                        if img:
                            cands.append(os.path.normcase(img))
            except Exception:
                pass
            for c in cands:
                for ent in self._agent_exempt:
                    kind, suf = ent[0], ent[1]
                    if kind == 'pair' and len(ent) >= 3:
                        if suf in c and c.endswith(ent[2]):
                            return True
                    elif kind == 'dir' and suf in c:
                        return True
                    elif kind == 'img' and c.endswith(suf):
                        return True
            return False
        except Exception:
            return False

    def _observe_agent_signal(self, m, defer=False):
        """PID not received / precursor: record; terminate once the score threshold is reached.
        defer=True: caller performs the termination itself (avoids a double kill).
        FP guard (2026-11-27): Agent.Elastic.*/Agent.Hook.* hits are observe-only fuel —
        they may accumulate score but can NEVER trigger the terminate escalation
        (Elastic rules lost their EQL parent-process conditions on migration, so their
        hits alone must not kill normal processes; only native rules grant kill rights)."""
        try:
            key = str(m.get('chain_key', '')) or self._chain_key(str(m.get('module', '')) or '<none>')
            rid = str(m.get('rule', ''))
            weak_family = rid.startswith('Agent.Elastic.') or rid.startswith('Agent.Hook.')
            fire, last_pid, image = False, 0, ''
            with self._pending_lock:
                e = self._pending.get(key)
                if not e:
                    e = {'hits': 0, 'sum': 0, 'first': time.time(),
                         'rid': str(m.get('rule', '')), 'beh': str(m.get('behavior', '')),
                         'cmd': str(m.get('cmd', ''))[:200], 'image': str(m.get('module', '')),
                         'last_pid': int(m.get('pid', 0) or 0), 'fired': False, 'force': False,
                         'killable': not weak_family}
                    self._pending[key] = e
                e['hits'] += 1
                e['sum'] += int(m.get('score', 0) or 0)
                if not weak_family:
                    e['killable'] = True
                if int(m.get('score', 0) or 0) >= 100:
                    e['force'] = True
                if int(m.get('pid', 0) or 0):
                    e['last_pid'] = int(m.get('pid', 0))
                if len(self._pending) > 256:
                    for k in list(self._pending)[:64]:
                        self._pending.pop(k, None)
                # 观察累计分 >= 50 且已拿到有效 PID 且链上有原生强规则命中 -> 一次整链终止
                if (not defer and e['sum'] >= self.PEND_SCORE_TH
                        and e['last_pid'] > 0 and not e['fired']
                        and e.get('killable', True)):
                    e['fired'] = True
                    fire, last_pid, image = True, e['last_pid'], e['image']
                elif not defer and e['sum'] >= self.PEND_SCORE_TH and not e.get('killable', True) \
                        and e['last_pid'] > 0 and not e['fired']:
                    # Elastic-only chain reached threshold: report once, never kill
                    e['fired'] = True
                    _log('[SevenAgent][OBSERVE] FP-guard: elastic-only chain key={} sum={} -> report only'.format(
                        key, e['sum']))
                    _record_agent_event('Suspicious Chain Reported',
                                        '{} · score {} · elastic observe chain (FP-guard: report only)'.format(
                                            e.get('beh', ''), e['sum']),
                                        pid=e['last_pid'], score=e['sum'],
                                        module=e.get('image', ''))
                fire_force = bool(e.get('force'))
                hits, total = e['hits'], e['sum']
            if not weak_family:
                _log('[SevenAgent][OBSERVE] key={} hits={} sum={} th={} rule={}'.format(
                    key, hits, total, self.PEND_SCORE_TH, e['rid']))
            if fire:
                _ch = self._agent_terminate(last_pid, image, force=fire_force)
                self._agent_finish(last_pid, image,
                                   'Agent.ObserveScore>={} key={}'.format(self.PEND_SCORE_TH, key), _ch)
            return e
        except Exception as e:
            _log('[SevenAgent][OBSERVE] error: {}'.format(e))
            return None

    def _link_pending(self, key, pid, image=''):
        """A later behaviour + a known precursor (or a threat-tagged image) -> link and kill once."""
        try:
            with self._pending_lock:
                e = self._pending.get(key)
                if not e or e['fired']:
                    return False
                # FP guard: elastic/hook weak chains are observe-only at any score
                # (C may still send action=terminate from an older exe — never obey it)
                if not e.get('killable', True):
                    _log('[SevenAgent][CHAIN] FP-guard: weak chain key={} action=terminate ignored'.format(key))
                    return False
                tagged = _is_threat_tagged(image) or _is_threat_tagged(e.get('image', ''))
                score_hit = e['sum'] >= self.PEND_SCORE_TH
                if e['hits'] < 2 and not tagged and not score_hit:
                    return False
                e['fired'] = True
                hits, total = e['hits'], e['sum']
            _log('[SevenAgent][CHAIN] link key={} hits={} sum={} th={} score_hit={} tagged={} -> terminate PID={}'.format(
                key, hits, total, self.PEND_SCORE_TH, score_hit, tagged, pid))
            return True
        except Exception as e:
            _log('[SevenAgent][CHAIN] error: {}'.format(e))
            return False

    def _agent_finish(self, pid, path, reason, chain):
        """统一收口: 实际终止的 PID 列表同时写日志与托盘通知(Threat Alert)。"""
        try:
            pids = []
            for t in (chain or []):
                try:
                    pids.append(int(t[1]))
                except Exception:
                    pass
            text = ','.join(str(x) for x in pids)
            _log('[SevenAgent][BLOCK] {} PID={} terminated_pids=[{}] chain={}'.format(
                reason, pid, text, len(chain or [])))
            _notify('Threat Alert',
                    'Threat Alert {}'.format(os.path.basename(path or '') or 'unknown'),
                    pid=int(pid or 0), name=os.path.basename(path or '') or 'unknown', path=path or '')
            _record_agent_event('Threat Chain Terminated',
                                '{} · PID {} · terminated {} in chain ({})'.format(
                                    reason, pid, len(chain or []), text),
                                pid=pid, blocked=True, module=path or '')
            return pids
        except Exception as e:
            _log('[SevenAgent][BLOCK] report error: {}'.format(e))
            return []

    def _agent_terminate(self, pid, path, force=False, *, expected=None):
        """SevenAgent channel exception: does NOT consult DefenseMode, kills the whole chain.
        白规则收口: 本体/祖先命中 agent_rules.json exemptions 时不终止(仅放行声明软件)。
        force=True: 恶意级(>=100)单条判定——白名单不覆盖, 照常终止(防冒名/被劫持)。"""
        try:
            if not force and self._agent_pid_exempt(int(pid or 0), path or ''):
                _log('[SevenAgent][EXEMPT] skip terminate PID={} path={}'.format(pid, path))
                return []
        except Exception:
            pass
        rm = getattr(self.parent, '_realtime_monitor', None)
        if not rm:
            return []
        try:
            return rm._terminate_chain(int(pid), os.path.basename(path or '') or 'unknown',
                                       path or '', full=True, expected=expected)
        except Exception as e:
            _log('[SevenAgent][TERMINATE] error: {}'.format(e))
            return []

    def _strong_signal(self, cmd):
        # Require a concrete action and its target, not the tool name alone.
        up = ' '.join(cmd.upper().replace('"',' ').split())
        for signal, pattern in (
            ('security_service', r'\b(?:NET|SC)(?:\.EXE)? STOP (?:WINDEFEND|MSSECSVC)\b'),
            ('security_process', r'\bTASKKILL(?:\.EXE)? .*/IM (?:MSMPENG|NISSERV)(?:\.EXE)?\b'),
            ('security_exclusion', r'\bADD-MPPREFERENCE -EXCLUSION(?:PATH|PROCESS|EXTENSION) \S'),
            ('recovery', r'\bVSSADMIN(?:\.EXE)? DELETE SHADOWS\b'),
            ('event_log', r'\bWEVTUTIL(?:\.EXE)? (?:CL|CLEAR-LOG) SECURITY\b')):
            if re.search(pattern,up):
                return signal
        return ''

    def _command_response(self, pid, image, rule, behavior, note, cmd, source, ppid, identity):
        """One confirmed command per instance, even if the fast and native feeds race."""
        name = ntpath.basename(image)
        if (not identity or identity[2]!=ntpath.normcase(image) or _is_own_chain_pid(pid)
                or _drv_protected_process(pid,name,image,getattr(self.parent,'_realtime_monitor',None))):
            return
        current = self._silvox_identity(pid)
        if current!=identity and (current is not None or not _recent_observation(pid,identity)):
            return
        reason = 'MainGuard:Agent.' + rule.rsplit('.',1)[-1]
        evidence = f'{reason} {note} | behavior: {behavior} | cmd: {cmd[:160]}'
        if not _record_behavior(pid,name,image,ppid,'Command verdict',evidence,instance=identity):
            return
        with _g_behavior_lock:
            node = _g_behavior_tree.get(pid)
            if not node or node.get('cmd_identity')!=identity or node.get('command_claimed'):
                return
            node['command_claimed'] = True
            direct = not node.get('response_claimed')
            node['command_inflight'] = direct
        # Keep the original block first. The ledger can finish after the target exits.
        chain = []
        try:
            if direct and self._silvox_identity(pid)==identity:
                chain = self._agent_terminate(pid,image,force=True,expected=identity) or []
        except Exception as exc:
            _edr_log(f'[Agent] response failed pid={pid}: {exc}')
        finally:
            with _g_behavior_lock:
                node.pop('command_inflight',None)
                pending = node.pop('pending_threshold',False)
                if chain and _g_behavior_tree.get(pid) is node:
                    node['stopped_members'] = {
                        who:n['first_seen'] for _,who,fp,*_ in chain
                        if (n:=_g_behavior_tree.get(who)) and local_path(fp)==local_path(n.get('path'))}
            state = 'terminated' if chain else 'reported'
            if source=='Telemetry':
                self._submit_snapshot(pid,identity,cmd)
            _edr_add_event(pid,name,image,'ioa',40,evidence,instance=identity)
            if pending:
                _edr_enforce_chain(pid,expected=identity)
            if source=='Telemetry':
                _record_agent_event(behavior,evidence,pid=pid,score=100,module=image)
            if chain:
                self._agent_finish(pid,image,reason,chain)
            _log(f'[SevenAgent][{source}] {state} rule={rule} PID={pid} chain={len(chain)}')
            _record_interception('主防-Agent',name,image,threat_type=behavior,confidence=90,
                                 engine='SevenAgent-'+source,action=state,
                                 extra=f'PID:{pid} rule={rule} detail={note}')
            _queue_chain_report(pid,name,image,[(reason,0),(behavior,0)],action=state)

    def match_cmdline(self, pid, name, path, cmdline, ppid=0, identity=None):
        """2nd detection source: full cmdline from light telemetry x SevenAgent rule files."""
        try:
            if not self._agent_cmd_rules or not cmdline:
                return
            pid = int(pid or 0)
            if pid <= 0:
                return
            now = time.time()
            if ntpath.normcase(cmdline.strip().strip('"')) in (ntpath.normcase(path or ''),ntpath.normcase(name or '')):
                return
            token = (pid,identity,hash(cmdline))
            with self._command_lock:
                if now - self._cmd_seen.get(token,0)<60:
                    return
                self._cmd_seen[token]=now
                if len(self._cmd_seen)>2000:
                    self._cmd_seen={k:v for k,v in self._cmd_seen.items() if now-v<60}
            h = os.path.normcase(path or '')
            if ('\\sevenagent\\' in h or '\\sevenendpointsecurity\\' in h
                    or h.endswith('\\sevenendpoint.exe')):
                return
            if self._agent_pid_exempt(pid, path or ''):
                return
            up = cmdline.upper()
            key = self._chain_key(path or name)
            for r in self._agent_cmd_rules:
                for match, ctx, exclude, note, mode in r['patterns']:
                    if (not match or mode not in ('contains', 'token') or (exclude and exclude in up)
                            or not _agent_term(up, match, mode) or (ctx and not _agent_term(up, ctx, mode))):
                        continue
                    sig = {'pid': pid, 'rule': r['id'], 'behavior': r['behavior'],
                           'detail': note, 'score': r['score'],
                           'action': 'terminate' if r['level'] == 'malicious' else 'observe',
                           'module': path or '', 'cmd': cmdline[:200],
                           'family': 'PendingChain', 'chain_key': key, 'linked': 0}
                    self._observe_agent_signal(sig, defer=(r['level'] == 'malicious'))
                    if r['level'] == 'malicious':
                        self._command_response(pid,path,r['id'],r['behavior'],note,cmdline,
                                               'Telemetry',ppid,identity or self._silvox_identity(pid))
                    return
        except Exception as e:
            _log('[SevenAgent][TELEMETRY] error: {}'.format(e))
    # ===== end v3 additive layer =====

    def _message(self, raw):
        try:
            try:
                m = json.loads(raw.decode('ascii', 'strict'))
            except (UnicodeDecodeError, ValueError):
                try:
                    m = json.loads(raw.decode('utf-8', 'replace'), strict=False)
                except ValueError:
                    # SevenAgent 旧版 alert2 可能夹未转义引号/控制字符。
                    # strict=False 只救字符串内部控制符；这里按 SevenAgent 固定字段
                    # 结构做保守兜底解析，救回字段后仍走原有白名单/行为校验。
                    txt = raw.decode('utf-8', 'replace')
                    txt = ''.join(c if ord(c) >= 0x20 or c in '\n\r\t' else ' ' for c in txt)
                    txt = txt.replace('\n', ' ').replace('\r', ' ')

                    def _string_field(key, stops):
                        tail = (r',\s*"(?:' + stops + r')"' if stops else r'\s*\}')
                        mm = re.search(
                            r'"' + key + r'"\s*:\s*"(.*?)"' + tail,
                            txt, re.S)
                        return mm.group(1) if mm else ''

                    def _int_field(key):
                        mm = re.search(r'"' + key + r'"\s*:\s*(-?\d+)', txt)
                        return int(mm.group(1)) if mm else 0

                    _known = 'pid|rule|behavior|family|module|detail|score|action|pid_unknown|chain_key|linked|cmd'
                    fb = {
                        'pid': _int_field('pid'),
                        'score': _int_field('score'),
                        'pid_unknown': _int_field('pid_unknown'),
                        'linked': _int_field('linked'),
                        'rule': _string_field('rule', _known),
                        'behavior': _string_field('behavior', _known),
                        'family': _string_field('family', _known),
                        'module': _string_field('module', _known),
                        'detail': _string_field('detail', 'score|action|pid_unknown|chain_key|linked|cmd'),
                        'action': _string_field('action', ''),
                        'chain_key': _string_field('chain_key', 'linked|cmd'),
                        'cmd': _string_field('cmd', ''),
                    }
                    if fb.get('rule'):
                        m = fb
                    else:
                        raise
            pid = int(m.get('pid', 0)); module = str(m.get('module', ''))
            rule = str(m.get('rule', '')); behavior = str(m.get('behavior', ''))
            family = str(m.get('family', 'Generic'))
            # ETW 文件模式放行记录(v6 2026-12-02, 用户定义): C 端周期 batch(action=return),
            # 主程序只增长事件数字 —— 日志/Event流/主界面全不写; 恶意才写全部三个面。
            if str(m.get('action', '')) == 'return' or rule == 'Agent.File.Return':
                try:
                    _cnt = int(m.get('count', 1) or 1)
                except Exception:
                    _cnt = 1
                if _cnt > 0:
                    _g_agent_events_total[0] += _cnt
                    _g_agent_return_total[0] += _cnt
                return
            # ETW 采集器 + 弱信号(Elastic/Hook)批量统计(2026-12-13 用户口径:
            # 可以收到消息, 但日志别一直蹦, 只加事件数量): 累加总数与 Released 计数,
            # 不进事件流/日志/通知。横幅 Released Events 用的是 rel 累计口径, 必须一起涨。
            if str(m.get('action', '')) == 'stat' or rule == 'Agent.Etw.Stat':
                try:
                    _cnt = int(m.get('count', 0) or 0)
                except Exception:
                    _cnt = 0
                if _cnt > 0:
                    with _g_agent_events_lock:
                        _g_agent_events_total[0] += _cnt
                        _g_agent_rel_total[0] += _cnt
                return
            # SevenAgent ETA 事件流: 每条 agent 消息入列(report/observe 面), 终止面由 _agent_finish 记
            # 2026-12-01 用户要求: SevenAgent 的日志全部算事件(含 Agent.Elastic.*/Agent.Hook.* 弱信号,
            # 撤销 2026-11-27 的事件流静默) —— 通知/日志的静默语义保持不变, 只放开事件流入列。
            weak_family = rule.startswith('Agent.Elastic.') or rule.startswith('Agent.Hook.')
            tid = str(m.get('technique_id', ''))
            if re.fullmatch(r'T[0-9]{4}(?:\.[0-9]{3})?', tid):
                label = '{} {}'.format(tid, str(m.get('technique_name', ''))[:80])
                m['detail'] = '{} | {}'.format(label, str(m.get('detail', '')))
            _record_agent_event(behavior or rule or family,
                                '{}rule {}{} · module {}{} · score {}'.format(
                                    '[weak] ' if weak_family else '',
                                    rule or '-',
                                    ' · ' + str(m.get('detail', '')) if m.get('detail') else '',
                                    module or '-',
                                    ' · cmd ' + str(m.get('cmd', ''))[:120] if m.get('cmd') else '',
                                    int(m.get('score', 0) or 0)),
                                pid=pid, score=int(m.get('score', 0) or 0), module=module)
            # 最小化串联: agent 事件(PID 已知)同时进行为树与 EDR 事件账本(0 分观察),
            # 与主防已有链共享同一棵树; 终止/溯源绘制时按 PID 就能带出对应行为与操作。
            if pid > 0:
                try:
                    _bname = os.path.basename(module) or behavior or rule or 'agent'
                    _pp = self._agent_parent(pid)
                    _record_behavior(pid, _bname, module, _pp,
                                     'SevenAgent:' + str(behavior or rule or family or 'event'),
                                     str(m.get('detail', '') or '')[:200])
                    _edr_add_event(pid, _bname, module,
                                   'agent_' + str(behavior or rule or 'event'), 0,
                                   str(m.get('detail', '') or '')[:200])
                except Exception:
                    pass
            # v3 additive: PID not received -> silently record, no termination (conservative)
            if pid <= 0:
                self._observe_agent_signal(m)
                return
            # v3 additive: precursor = observe; a later behaviour links the chain and kills once
            if family == 'PendingChain':
                if rule == 'Agent.HighConfidence.SideloadChain':
                    # Old hook snapshots can repeat. Never feed them into the termination counter.
                    return
                self._observe_agent_signal(
                    m, defer=(str(m.get('action', 'report')) == 'terminate'))
                if str(m.get('action', 'report')) == 'terminate' and self._link_pending(
                        str(m.get('chain_key', '')), pid, module):
                    _ch = self._agent_terminate(pid, module, force=int(m.get('score', 0) or 0) >= 100)
                    self._agent_finish(pid, module, 'Agent.Chain.' + rule, _ch)
                    _log('[SevenAgent][CHAIN][BLOCK] key={} PID={} chain={}'.format(
                        m.get('chain_key', ''), pid, len(_ch)))
                    _record_interception('主防-Agent', os.path.basename(module) or 'unknown', module,
                                         threat_type=str(m.get('behavior', 'PendingChain')),
                                         confidence=90, engine='SevenAgent-ETW',
                                         action='terminated' if _ch else 'reported',
                                         extra='rule={} linked={} PID:{}'.format(
                                             rule, m.get('linked', 0), pid))
                return
            if rule == 'Agent.HighConfidence.SideloadChain':
                if behavior != 'ImageLoad.SuspiciousSideload': raise ValueError('behavior rejected')
                if not self._eligible(pid, module): raise ValueError('mutual exemption or path policy')
                path = self._image(pid)
                if (not path or self._agent_pid_exempt(pid, path) or
                        _drv_protected_process(pid, ntpath.basename(path), path, getattr(self.parent, '_realtime_monitor', None))):
                    return
                self._confirmed_sideload(pid, path, module, family)
                return
            v2 = None
            for v in self._v2:
                if v['id'] == rule:
                    v2 = v
                    break
            if not v2: raise ValueError('rule not declared in agent_rules.json')
            if behavior != v2['behavior']: raise ValueError('behavior rejected')
            host = self._image(pid)
            h = os.path.normcase(host)
            if not host or ('\\sevenagent\\' in h or '\\sevenendpointsecurity\\' in h or h.endswith('\\sevenendpoint.exe')):
                return          # 互斥豁免/无效 pid: 静默丢弃, 不刷日志
            detail = str(m.get('detail', ''))
            score = int(m.get('score', v2['score']))
            action = str(m.get('action', 'report'))
            terminate = (v2['level'] == 'malicious' and action == 'terminate') or score >= 100
            reason = 'MainGuard:Agent.' + v2['id'].rsplit('.', 1)[-1]
            rm = getattr(self.parent, '_realtime_monitor', None)
            # DefenseMode channel exception (confirmed 2026-11-14): SevenAgent ETW alerts are
            # main-guard behaviour interception, NOT gated by "process interception disabled".
            # DefenseMode semantics for every other path stay exactly as they were.
            if terminate:
                self._command_response(pid,host,rule,behavior,detail,str(m.get('cmd','')),
                                       'ETW',self._agent_parent(pid),self._silvox_identity(pid))
                return
            _record_interception('主防-Agent',os.path.basename(host),host,threat_type=behavior,
                                 confidence=90,engine='SevenAgent-ETW',action='reported',
                                 extra=f'PID:{pid} rule={rule} detail={detail}')
            _edr_add_event(pid,os.path.basename(host),host,'ioa',min(score,40),
                           f'{reason} {detail} | behavior: {behavior}')
        except Exception as e:
            _log('[SevenAgent][REJECT] {}'.format(e))

    @staticmethod
    def _image(pid):
        h = ctypes.windll.kernel32.OpenProcess(0x1000, False, pid)
        if not h: return ''
        b = ctypes.create_unicode_buffer(32768); n = wintypes.DWORD(len(b))
        try:
            return b.value if ctypes.windll.kernel32.QueryFullProcessImageNameW(h, 0, b, ctypes.byref(n)) else ''
        finally: ctypes.windll.kernel32.CloseHandle(h)

    @classmethod
    def _eligible(cls, pid, module):
        host = cls._image(pid)
        h = os.path.normcase(host); m = os.path.normcase(module)
        if ('\\sevenagent\\' in h or '\\sevenendpointsecurity\\' in h or h.endswith('\\sevenendpoint.exe')): return False
        return _IMAGE_POLICY.tier(h, m) == 'sensitive_host'

# ===== 监控模式: ETW / WMI&PEB =====
# 事件源开关与规则筛选默认全部启用, 不再读取 config.json: 所有事件流筛选和发送
# 是默认行为, 不存在"关掉某一路"的隐式配置。两条内核监控通道同时启用: 旧 SevenAgent
# ETW 链不变, 新增 ETWImager 副进程只做加法(独立会话 + 独立管道 + 独立计分来源)。
g_etw_enabled = True
g_wmipeb_enabled = True

def _load_monitor_mode():
    """默认启用全部事件流与规则筛选(无外部配置文件)。返回 (etw_on, wmipeb_on)。"""
    global g_etw_enabled, g_wmipeb_enabled
    g_etw_enabled, g_wmipeb_enabled = True, True
    _log('[模式] 监控模式: ETW=1 WMI&PEB=1 (内置默认, 全事件流+全规则筛选)')
    return True, True

_g_seven_agent = None

def _start_seven_agent(parent, hook_only=False):
    global _g_seven_agent
    if _g_seven_agent is None:
        _g_seven_agent = _SevenAgentHost(parent)
    _g_seven_agent.hook_only = hook_only
    _g_seven_agent.start()

def _stop_seven_agent():
    if _g_seven_agent is not None:
        _g_seven_agent.stop()
# ===== end SevenAgent host =====


if __name__ == '__main__':
    if '--worker' in sys.argv:
        _run_worker_mode()
    elif '--engine-worker' in sys.argv:
        _run_engine_worker_mode()
    elif '--file-monitor' in sys.argv:
        _run_file_monitor_mode()
    elif '--quarantinelist' in sys.argv:
        _cli_attach_console()
        _cli_quarantine_list()
    elif '--quarantinedel' in sys.argv:
        _cli_attach_console()
        _i = sys.argv.index('--quarantinedel')
        _p = sys.argv[_i + 1] if len(sys.argv) > _i + 1 else ''
        sys.exit(_cli_quarantine_del(_p) if _p else (_cli_out("usage: --quarantinedel <path>") or 2))
    elif '--quarantinemove' in sys.argv:
        _cli_attach_console()
        _i = sys.argv.index('--quarantinemove')
        _p = sys.argv[_i + 1] if len(sys.argv) > _i + 1 else ''
        sys.exit(_cli_quarantine_move(_p) if _p else (_cli_out("usage: --quarantinemove <path>") or 2))
    else:
        main()
