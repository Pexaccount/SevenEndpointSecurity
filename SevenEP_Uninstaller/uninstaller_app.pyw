# -*- coding: utf-8 -*-
"""SevenEndpointSecurity 卸载程序 — 单文件 / WebView 映射 LocalHost HTTP API。
同构安装程序: 内嵌页面 + 本机 HTTP 服务 + WebView 只加载 URL(零 js_api/evaluate_js)。
功能: 删除 Program Files 与 AppData 两处安装目录 + 快捷方式 + 自启动 Run 键;
      勾选可选「删除全部数据」(settings/baseline/policy_backup/Line/Main 等)与「删除隔离区」(%APPDATA%/PASW/LockFile)。
进程处理: 检测 SevenEndPoint.exe / SevenAgent.exe(含 PPL), 列出并等待用户手动终止后再删。"""
import sys, os, shutil, subprocess, threading, ctypes, json

APP_NAME = "SevenEndpointSecurity"
WINDOW_TITLE = "SevenEndpointSecurity 卸载程序"
RUN_VALUE = "SevenEndPointSecurity"

SVG_LOGO = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" width="34" height="34">'
    '<defs><linearGradient id="g" x1="0" y1="0" x2="0" y2="1">'
    '<stop offset="0" stop-color="#22C55E"/><stop offset="1" stop-color="#16A34A"/>'
    '</linearGradient></defs>'
    '<path d="M32 4 L56 13 V31 C56 46 45 56 32 60 C19 56 8 46 8 31 V13 Z" fill="url(#g)"/>'
    '<path d="M21 33 l7 7 l15 -17" fill="none" stroke="#FFFFFF" stroke-width="6" '
    'stroke-linecap="round" stroke-linejoin="round"/></svg>')


def resource_path(p):
    return os.path.join(getattr(sys, "_MEIPASS", os.path.abspath(".")), p)


def is_admin():
    try:
        return ctypes.windll.shell32.IsUserAnAdmin()
    except Exception:
        return False


def run_as_admin():
    """UAC 提权拉起自己; 返回 ShellExecuteW 的 rc(>32=成功拉起)。"""
    if getattr(sys, "frozen", False):
        exe, params = sys.executable, ""
    else:
        exe = sys.executable
        # 脚本版: sys.argv[0] 可能是相对路径(如 python uninstaller_app.pyw),
        # 提权后工作目录变化会找不到脚本 -> 用 abspath
        argv0 = os.path.abspath(sys.argv[0])
        params = " ".join(['"%s"' % a for a in [argv0] + sys.argv[1:]])
    return ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, params, None, 1)


def _ensure_admin():
    """启动即提权。返回 True=已是管理员可继续; False=当前实例应退出
    (要么已拉起提权实例, 要么 UAC 被取消->警告)。"""
    if is_admin():
        return True
    rc = run_as_admin()
    if rc > 32:
        return False   # 已拉起提权实例, 本实例退出
    # UAC 被取消/失败: 警告后退出(windowed 程序用 MessageBox, 无控制台)
    try:
        ctypes.windll.user32.MessageBoxW(
            0,
            "卸载系统目录需要管理员权限。\n未获得授权, 卸载程序将退出。",
            "需要管理员权限", 0x10)   # MB_ICONERROR
    except Exception:
        pass
    return False


# ---- 路径 ----
def _target_dirs():
    pf = os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), APP_NAME)
    pf86 = os.environ.get("ProgramFiles(x86)")
    local = os.path.join(os.path.expanduser("~"), "AppData", "Local", "Programs", APP_NAME)
    out = []
    for p in (pf, (os.path.join(pf86, APP_NAME) if pf86 else None), local):
        if p and os.path.isdir(p) and p not in out:
            out.append(p)
    return out


def _shortcuts():
    out = []
    try:
        desktop = subprocess.run(["powershell", "-NoProfile", "-Command",
                                  "[Environment]::GetFolderPath('Desktop')"],
                                 capture_output=True, creationflags=subprocess.CREATE_NO_WINDOW
                                 ).stdout.decode("gbk", errors="ignore").strip()
        if desktop:
            out.append(os.path.join(desktop, APP_NAME + ".lnk"))
    except Exception:
        pass
    out.append(os.path.join(os.environ.get("APPDATA", ""), "Microsoft", "Windows",
                            "Start Menu", "Programs", APP_NAME, APP_NAME + ".lnk"))
    return [p for p in out if os.path.isfile(p)]


def _quarantine_dir():
    return os.path.join(os.environ.get("APPDATA", ""), "PASW", "LockFile")


def _run_key_exists():
    try:
        import winreg
        for root in (winreg.HKEY_CURRENT_USER,):
            try:
                k = winreg.OpenKey(root, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run")
                winreg.QueryValueEx(k, RUN_VALUE)
                winreg.CloseKey(k)
                return True
            except FileNotFoundError:
                try:
                    winreg.CloseKey(k)
                except Exception:
                    pass
    except Exception:
        pass
    return False


def _del_run_key():
    try:
        import winreg
        k = winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                           r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", 0, winreg.KEY_WRITE)
        winreg.DeleteValue(k, RUN_VALUE)
        winreg.CloseKey(k)
        return True
    except FileNotFoundError:
        return True   # 本来就不存在, 视为成功
    except Exception as e:
        return False


def _running_procs():
    """检测主程序与 agent 进程(PPL 可能杀不掉, 列出让主程序用户手动关)。"""
    procs = []
    try:
        out = subprocess.run(["tasklist", "/FO", "CSV", "/NH"], capture_output=True,
                             creationflags=subprocess.CREATE_NO_WINDOW
                             ).stdout.decode("gbk", errors="ignore")
        for line in out.splitlines():
            low = line.lower()
            if ("sevenendpoint.exe" in low or "sevenendpointedr" in low or "sevenagent.exe" in low):
                parts = [x.strip('"') for x in line.split('","')]
                if len(parts) >= 2:
                    procs.append({"name": parts[0].strip('"'), "pid": parts[1]})
    except Exception:
        pass
    return procs


# ---- 全局状态(线程安全) ----
_STATE = {"pct": 0, "msg": "", "running": False, "done": False, "ok": False, "err": ""}
_LOCK = threading.Lock()


def _set(**kw):
    with _LOCK:
        _STATE.update(kw)


def _get():
    with _LOCK:
        return dict(_STATE)


def _scan():
    dirs = _target_dirs()
    qd = _quarantine_dir()
    qfiles = 0
    if os.path.isdir(qd):
        try:
            qfiles = sum(len(f) for _, _, f in os.walk(qd))
        except Exception:
            pass
    return {
        "admin": bool(is_admin()),
        "dirs": dirs,
        "shortcuts": _shortcuts(),
        "run_key": _run_key_exists(),
        "quarantine": qd if os.path.isdir(qd) else "",
        "quarantine_files": qfiles,
        "procs": _running_procs(),
    }


class _UninstallJob(threading.Thread):
    def __init__(self, do_data, do_quarantine):
        super().__init__(daemon=True, name="UninstallJob")
        self.do_data = do_data
        self.do_quarantine = do_quarantine

    def run(self):
        errors = []
        try:
            # 再次检测进程(含 PPL): 不自动杀, 仍在运行就报错让用户手动关闭后重试
            _set(pct=5, msg="检测运行中进程", running=True, done=False, ok=False, err="")
            remain = _running_procs()
            if remain:
                errors.append("以下进程仍在运行(含 PPL 保护), 请手动关闭后重新卸载: " +
                              ", ".join(x["name"] + "(" + x["pid"] + ")" for x in remain))
                _set(pct=100, done=True, ok=False, running=False, err="\n".join(errors))
                return

            _set(pct=25, msg="删除快捷方式")
            for lnk in _shortcuts():
                try:
                    os.remove(lnk)
                except Exception as e:
                    errors.append("快捷方式 %s: %s" % (os.path.basename(lnk), e))

            _set(pct=40, msg="删除自启动项")
            if not _del_run_key():
                errors.append("自启动 Run 键删除失败")

            _set(pct=55, msg="删除安装目录")
            dirs = _target_dirs()
            DATA_FILES = ("settings.json", "baseline.json", "policy_backup.json",
                          "policy_backup.md5", "config.json", "policy_backup.json")
            DATA_SUBDIRS = ("Line", "Main")
            for d in dirs:
                backup = {}
                if not self.do_data:
                    # 保留数据: 先把数据文件/子目录完整复制到临时区
                    import tempfile
                    bdir = tempfile.mkdtemp(prefix="sep_uninstall_keep_")
                    try:
                        for name in DATA_FILES:
                            fp = os.path.join(d, name)
                            if os.path.isfile(fp):
                                shutil.copy2(fp, os.path.join(bdir, name))
                                backup[name] = "file"
                        for sub in DATA_SUBDIRS:
                            sd = os.path.join(d, sub)
                            if os.path.isdir(sd):
                                shutil.copytree(sd, os.path.join(bdir, sub))
                                backup[sub] = "dir"
                    except Exception as e:
                        errors.append("数据备份失败 %s: %s" % (d, e))
                try:
                    shutil.rmtree(d)
                    if backup:
                        os.makedirs(d, exist_ok=True)
                        for name, kind in backup.items():
                            src = os.path.join(bdir, name)
                            dst = os.path.join(d, name)
                            if kind == "dir":
                                shutil.copytree(src, dst)
                            else:
                                shutil.copy2(src, dst)
                        shutil.rmtree(bdir, ignore_errors=True)
                except Exception as e:
                    errors.append("目录 %s: %s" % (d, e))

            if self.do_quarantine:
                _set(pct=80, msg="删除隔离区文件")
                qd = _quarantine_dir()
                if os.path.isdir(qd):
                    try:
                        shutil.rmtree(qd)
                    except Exception as e:
                        errors.append("隔离区: %s" % e)

            _set(pct=100, msg="卸载完成", done=True, ok=not errors, running=False,
                 err="\n".join(errors))
        except Exception as e:
            _set(pct=100, done=True, ok=False, running=False, err=str(e))


def _close_window():
    try:
        u = ctypes.windll.user32
        hwnd = u.FindWindowW(None, WINDOW_TITLE)
        if not hwnd:
            PROC = ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p)
            found = []

            def cb(h, _):
                n = u.GetWindowTextLengthW(h)
                if n > 0:
                    buf = ctypes.create_unicode_buffer(n + 1)
                    u.GetWindowTextW(h, buf, n + 1)
                    if "SevenEndpointSecurity" in buf.value and ("卸载" in buf.value or "Uninstall" in buf.value):
                        found.append(h)
                        return False
                return True
            u.EnumWindows(PROC(cb), 0)
            hwnd = found[0] if found else 0
        if hwnd:
            u.PostMessageW(hwnd, 0x0010, 0, 0)   # WM_CLOSE
    except Exception:
        pass


# ---- 内嵌页面 ----
def build_html():
    return """<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>SevenEndpointSecurity 卸载程序</title>
<style>
 :root{--bg:#f5f7fa;--panel:#fff;--bd:#e3e8ef;--tx:#1f2937;--mu:#6b7280;--ac:#16a34a;--deep:#15803d;--soft:#e8f7ee;--bad:#dc2626;--ease:cubic-bezier(.2,.7,.3,1)}
 *{box-sizing:border-box;margin:0;padding:0}
 body{height:100vh;overflow:hidden;background:var(--bg);color:var(--tx);font-family:"Segoe UI","Microsoft YaHei",sans-serif;font-size:14px;display:flex;flex-direction:column}
 topbar{background:var(--panel);border-bottom:1px solid var(--bd);padding:12px 22px;display:flex;align-items:center;gap:12px;flex:none}
 .logo{width:38px;height:38px;border-radius:10px;background:var(--soft);display:flex;align-items:center;justify-content:center;animation:float 3s ease-in-out infinite}
 @keyframes float{0%,100%{transform:translateY(0)}50%{transform:translateY(-3px)}}
 .brand b{display:block;font-size:14.5px}.brand small{color:var(--mu);font-size:11px}
 .tag{margin-left:auto;background:#fee2e2;color:#b91c1c;padding:3px 12px;border-radius:10px;font-size:11.5px;font-weight:600}
 .stage{flex:1;position:relative;margin:14px 26px 0}
 .page{position:absolute;inset:0;background:var(--panel);border:1px solid var(--bd);border-radius:14px;padding:24px 30px;opacity:0;transform:translateY(12px);pointer-events:none;transition:all .36s var(--ease);overflow:auto;display:flex;flex-direction:column}
 .page.on{opacity:1;transform:none;pointer-events:auto}
 h1{font-size:18px;margin-bottom:6px}.sub{color:var(--mu);font-size:12.5px;line-height:1.7;margin-bottom:12px}
 .sec{margin-top:14px}.cap{font-size:12px;color:var(--mu);font-weight:600;margin-bottom:8px}
 .item{border:1px solid var(--bd);border-radius:9px;padding:9px 13px;margin-bottom:7px;font-size:12.5px;display:flex;align-items:center;gap:9px;word-break:break-all}
 .item svg{width:14px;height:14px;flex:none}.item .path{color:var(--mu);font-family:Consolas,monospace;font-size:11.5px}
 .pill{font-size:11px;padding:2px 9px;border-radius:9px;margin-left:auto;flex:none}
 .pill.ok{background:var(--soft);color:var(--deep)}.pill.bad{background:#fee2e2;color:#b91c1c}
 .chk{display:flex;align-items:flex-start;gap:10px;border:1.5px solid var(--bd);border-radius:10px;padding:12px 14px;cursor:pointer;transition:all .25s var(--ease);margin-top:8px}
 .chk:hover{border-color:#a7d7b6}.chk.sel{border-color:var(--ac);background:var(--soft)}
 .box{width:18px;height:18px;border-radius:5px;border:1.5px solid var(--bd);background:#fff;flex:none;display:flex;align-items:center;justify-content:center;margin-top:1px;transition:all .22s var(--ease)}
 .box:after{content:"✓";font-size:12px;color:#fff;transform:scale(0);transition:transform .22s var(--ease)}
 .chk.sel .box{background:var(--ac);border-color:var(--ac)}.chk.sel .box:after{transform:scale(1)}
 .chk b{font-size:13px;display:block;margin-bottom:3px}.chk span{font-size:11.5px;color:var(--mu);word-break:break-all}
 .warn{background:#fff7ed;border:1px solid #fed7aa;border-radius:10px;padding:12px 14px;color:#9a3412;font-size:12px;line-height:1.7;margin-top:10px}
 .pbarwrap{margin-top:20px}.pct{font-size:30px;font-weight:800;color:var(--deep);margin-bottom:10px}
 .pbar{height:10px;border-radius:6px;background:var(--soft);overflow:hidden}.pbar i{display:block;height:100%;width:0;background:linear-gradient(90deg,#22C55E,#16A34A);transition:width .5s var(--ease)}
 .phase{color:var(--mu);font-size:12.5px;margin-top:9px}
 .fin{flex:1;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:10px;text-align:center}
 .ring{width:84px;height:84px}.ring circle{stroke:var(--ac);stroke-width:5;fill:none;stroke-dasharray:260;stroke-dashoffset:260;animation:draw .7s var(--ease) forwards}
 .ring path{stroke:var(--ac);stroke-width:7;fill:none;stroke-linecap:round;stroke-linejoin:round;stroke-dasharray:60;stroke-dashoffset:60;animation:draw .5s .45s var(--ease) forwards}
 @keyframes draw{to{stroke-dashoffset:0}}
 .foot{flex:none;padding:14px 26px 16px;display:flex;gap:10px}
 .btn{border:1px solid var(--bd);border-radius:9px;padding:9px 22px;font-size:13px;font-weight:600;cursor:pointer;font-family:inherit;background:#fff;color:var(--tx);transition:all .22s var(--ease)}
 .btn:hover:not(:disabled){transform:translateY(-1.5px);box-shadow:0 4px 12px rgba(15,23,42,.1)}
 .btn.pri{background:var(--ac);border-color:var(--ac);color:#fff}.btn.pri:hover{background:var(--deep)}
 .btn.danger{background:#dc2626;border-color:#dc2626;color:#fff}.btn.danger:hover{background:#b91c1c}
 .btn:disabled{opacity:.45;cursor:not-allowed;transform:none}
 .spacer{flex:1}
 .ovl{position:fixed;inset:0;background:rgba(15,23,42,.42);display:none;align-items:center;justify-content:center;z-index:50}
 .ovl.on{display:flex}.dlg{background:var(--panel);border-radius:14px;width:400px;padding:22px 24px;box-shadow:0 18px 50px rgba(0,0,0,.28)}
 .dlg h3{font-size:15px;margin-bottom:8px}.dlg p{font-size:12.5px;color:var(--mu);line-height:1.7;white-space:pre-line;word-break:break-all;user-select:text}
 .dlg .row{display:flex;justify-content:flex-end;gap:9px;margin-top:16px}
</style></head><body>
<topbar><div class="logo">__LOGO__</div><div class="brand"><b>SevenEndpointSecurity</b><small>Uninstall Wizard</small></div><div class="tag">卸载 / Uninstall</div></topbar>
<div class="stage">
 <div class="page on" id="pg0">
  <h1>卸载 SevenEndpointSecurity</h1>
  <p class="sub">本向导将移除 SevenEndpointSecurity。请确认下方扫描结果，并选择是否删除附加数据。</p>
  <div class="sec" id="scanBox"><div class="cap">扫描结果</div><p class="sub">正在扫描安装状态…</p></div>
  <div class="sec">
   <div class="cap">附加选项</div>
   <div class="chk" id="chkData" onclick="tog('chkData')"><span class="box"></span><div><b>删除全部程序数据</b><span>settings.json / baseline.json / policy_backup / Line 报告 / Main 日志等</span></div></div>
   <div class="chk" id="chkQuar" onclick="tog('chkQuar')"><span class="box"></span><div><b>删除隔离区文件</b><span id="qpath">%APPDATA%\\PASW\\LockFile（默认不勾选，隔离文件可能含你想还原的内容）</span></div></div>
  </div>
 </div>
 <div class="page" id="pg1">
  <h1>正在卸载</h1><p class="sub">请稍候…</p>
  <div class="pbarwrap"><div class="pct" id="pct">0%</div><div class="pbar"><i id="pfill"></i></div><div class="phase" id="phase">准备</div></div>
 </div>
 <div class="page" id="pg2">
  <div class="fin"><svg class="ring" viewBox="0 0 90 90"><circle cx="45" cy="45" r="41"/><path d="M28 46 l11 11 l23 -25"/></svg><h1>卸载完成</h1><p class="sub">SevenEndpointSecurity 已从您的计算机移除。</p></div>
 </div>
</div>
<div class="foot"><button class="btn" id="bCancel" onclick="closeWin()">取消</button><div class="spacer"></div><button class="btn" id="bRescan" onclick="scan()">重新扫描</button><button class="btn danger" id="bNext" onclick="go()">开始卸载</button></div>
<div class="ovl" id="ovl"><div class="dlg"><h3 id="dlgT">提示</h3><p id="dlgP"></p><div class="row"><button class="btn" id="dlgNo" onclick="dlgClose()">否</button><button class="btn pri" id="dlgYes" onclick="dlgYes()">是</button></div></div></div>
<script>
const $=id=>document.getElementById(id);
let S={},poll=null;
async function api(p,opt){try{const r=await fetch(p,opt);return await r.json()}catch(e){dlg('连接错误',String(e),dlgClose,false);throw e}}
function post(p,o){return api(p,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(o||{})})}
function tog(id){$(id).classList.toggle('sel')}
function show(i){for(let k=0;k<3;k++)$('pg'+k).classList.toggle('on',k===i);$('bNext').style.display=i===0?'':'none';$('bRescan').style.display=i===0?'':'none'}
function ico(ok){return ok?'<span class="pill ok">存在</span>':'<span class="pill bad">无</span>'}
function scan(){
 $('scanBox').innerHTML='<div class="cap">扫描结果</div><p class="sub">正在扫描…</p>';$('bNext').disabled=true;
 api('/api/scan').then(s=>{
  S=s;
  let h='<div class="cap">扫描结果</div>';
  h+='<div class="item">安装目录 '+(s.dirs.length?ico(true):ico(false))+'</div>';
  s.dirs.forEach(d=>h+='<div class="item"><span class="path">'+d+'</span></div>');
  h+='<div class="item">快捷方式 '+ico(s.shortcuts.length)+'<span class="path">'+s.shortcuts.length+' 个</span></div>';
  h+='<div class="item">自启动项 '+ico(s.run_key)+'</div>';
  h+='<div class="item">隔离区 '+ico(!!s.quarantine)+'<span class="path">'+(s.quarantine||'未发现')+(s.quarantine_files?' ('+s.quarantine_files+' 文件)':'')+'</span></div>';
  if(s.quarantine)$('qpath').textContent=s.quarantine+'（默认不勾选）';
  if(s.procs&&s.procs.length){
   h+='<div class="warn"><b>检测到正在运行的进程（PPL 保护，请先手动关闭）：</b><br>'+s.procs.map(p=>p.name+' (PID '+p.pid+')').join('<br>')+'</div>';
  }
  $('scanBox').innerHTML=h;
  $('bNext').disabled=false;
 });
}
function go(){
 if(!S.admin&&(!confirmAdmin()))return;
 if(S.procs&&S.procs.length){dlg('请先关闭进程','以下进程仍在运行（含 PPL 保护）：\\n'+S.procs.map(p=>p.name+' ('+p.pid+')').join('\\n')+'\\n\\n请手动关闭后点「重新扫描」。',dlgClose,false);return}
 dlg('确认卸载','将删除 SevenEndpointSecurity 的安装目录、快捷方式和自启动项。\\n此操作不可撤销，确定继续？',()=>{
  post('/api/uninstall',{data:$('chkData').classList.contains('sel'),quarantine:$('chkQuar').classList.contains('sel')}).then(r=>{
   if(r&&r.ok){show(1);startPoll()}
   else dlg('无法启动卸载',(r&&r.error)||'未知错误',dlgClose,false);
  });
 },true);
}
function confirmAdmin(){dlg('需要管理员权限','卸载系统目录需要管理员权限。请以管理员身份重新运行卸载程序。',dlgClose,false);return false}
function startPoll(){
 clearInterval(poll);
 poll=setInterval(()=>api('/api/progress').then(p=>{
  if(!p)return;
  $('pct').textContent=(p.pct||0)+'%';$('pfill').style.width=(p.pct||0)+'%';$('phase').textContent=p.msg||'';
  if(p.done){clearInterval(poll);if(p.ok)show(2);else dlg('卸载未完全成功',p.err||'部分项目未能删除',dlgClose,false)}
 }),300);
}
function closeWin(){post('/api/close',{})}
let _yes=null;
function dlg(t,p,y,n){$('dlgT').textContent=t;$('dlgP').textContent=p;_yes=y;$('dlgNo').style.display=n?'':'none';$('ovl').classList.add('on')}
function dlgClose(){$('ovl').classList.remove('on')}
function dlgYes(){dlgClose();if(_yes)_yes()}
document.addEventListener('DOMContentLoaded',scan);
</script></body></html>""".replace("__LOGO__", SVG_LOGO)


def _serve_local():
    import http.server
    from urllib.parse import urlparse

    html = build_html().encode("utf-8")

    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _json(self, obj, code=200):
            data = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

        def _body(self):
            n = int(self.headers.get("Content-Length", "0") or 0)
            if not n:
                return {}
            try:
                return json.loads(self.rfile.read(n).decode("utf-8"))
            except Exception:
                return {}

        def do_GET(self):
            path = urlparse(self.path).path
            if path == "/":
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(html)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(html)
            elif path == "/api/scan":
                self._json(_scan())
            elif path == "/api/progress":
                self._json(_get())
            else:
                self._json({"error": "not found"}, 404)

        def do_POST(self):
            path = urlparse(self.path).path
            body = self._body()
            if path == "/api/uninstall":
                if _get().get("running"):
                    self._json({"ok": False, "error": "卸载正在进行中"})
                else:
                    _UninstallJob(bool(body.get("data")), bool(body.get("quarantine"))).start()
                    self._json({"ok": True})
            elif path == "/api/close":
                self._json({"ok": True})
                threading.Timer(0.3, _close_window).start()
            else:
                self._json({"error": "not found"}, 404)

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True, name="UninstallLocalHost").start()
    return srv.server_address[1]


def main():
    if not _ensure_admin():
        return   # 已拉起提权实例, 或 UAC 取消
    import webview
    port = _serve_local()
    webview.create_window(WINDOW_TITLE, url="http://127.0.0.1:%d/" % port,
                          width=760, height=560, resizable=False, frameless=False,
                          background_color="#f5f7fa")
    webview.start(gui="edgechromium")


if __name__ == "__main__":
    main()
