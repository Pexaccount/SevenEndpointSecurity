# -*- coding: utf-8 -*-
"""UIMain.py -- SevenEndpointSecurity 可选 UI 模块宿主（结构照 PYAS-main）。

PYAS 的窗口方案:
  * 内嵌 LocalHost(随机端口) serve 页面, /api/* 反代到主程序控制台 -> 页面同源
  * webview.create_window(frameless=True, easy_drag=False, js_api=WindowAPI, resizable=False)
  * window.events.before_show 钩子里 enable_native_drag(window):
        CoreWebView2.Settings.IsNonClientRegionSupportEnabled = True
    + CSS .title-bar { app-region: drag } / 按钮 { app-region: no-drag }
    => 标题栏拖动由 WebView2 运行时原生处理（含吸附），按钮点击照常

窗口固定大小（resizable=False，无最大化），只有最小化/关闭。

启动: python UIMain.py --port 26080
"""
import ctypes
import json
import os
import sys
import threading
import time
import urllib.error
import urllib.request

if getattr(sys, 'frozen', False):
    HERE = os.path.dirname(sys.executable)    # UIMain.exe directory (Infrasonic/UI)
else:
    HERE = os.path.dirname(os.path.abspath(__file__))
WIN_TITLE = 'SevenEndpoint UI'
LOG = os.path.join(HERE, 'uimain.log')
WIN_W, WIN_H = 1180, 760
_port = 26080
_token = ''
_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
CTS = {'.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8',
       '.js': 'text/javascript; charset=utf-8', '.svg': 'image/svg+xml',
       '.png': 'image/png', '.ico': 'image/x-icon', '.woff2': 'font/woff2'}
_windows = []


u32 = ctypes.WinDLL('user32', use_last_error=True)
u32.GetSystemMetrics.argtypes = [ctypes.c_int]


def log(msg):
    try:
        with open(LOG, 'a', encoding='utf-8') as f:
            f.write('%s %s\n' % (time.strftime('%H:%M:%S'), msg))
    except Exception:
        pass


# ------------------------------------------------------------ PYAS_WindowDrag
def enable_native_drag(window):
    """PYAS 的做法：让 WebView2 把 CSS app-region 区域当原生标题栏。"""
    try:
        control = window.native.webview
    except Exception as e:
        log('[wv] native webview unavailable: %s' % e)
        return

    def configure(*_a):
        try:
            control.CoreWebView2.Settings.IsNonClientRegionSupportEnabled = True
            log('[wv] IsNonClientRegionSupportEnabled = True')
        except Exception as e:
            log('[wv] enable non-client region failed: %s' % e)

    try:
        if control.CoreWebView2 is not None:
            configure()
        else:
            control.CoreWebView2InitializationCompleted += configure
    except Exception as e:
        log('[wv] native drag hook failed: %s' % e)


# ------------------------------------------------------------ window commands
def _win():
    return _windows[0] if _windows else None


def _win_min():
    w = _win()
    try:
        if w:
            w.minimize()
    except Exception as e:
        log('[win] minimize: %s' % e)


def _win_close():
    w = _win()
    try:
        if w:
            w.destroy()
    except Exception as e:
        log('[win] close: %s' % e)


def _dispatch(cmd):
    cmd = (cmd or '').strip().lower()
    try:
        w = _win()
        if cmd == 'min' and w:
            w.minimize()                     # pywebview marshals to the UI thread itself
        elif cmd == 'close' and w:
            w.destroy()
        elif cmd == 'show' and w:
            w.show()
        elif cmd == 'sysmenu':
            _sysmenu()
        else:
            return False
        return True
    except Exception as e:
        log('[win] dispatch %s: %s' % (cmd, e))
        return False


# ------------------------------------------------------------ js_api (PYAS WindowAPI)
class WindowAPI:
    """window.pywebview.api.* (official pywebview injects this namespace)."""

    def minimize(self):
        _win_min()
        return None

    def close(self):
        _win_close()
        return None

    def post(self, msg):
        m = (msg or '').strip().lower()
        log('[js] %s' % m)
        return _dispatch(m)


# ------------------------------------------------------------ main-program glue
_token = ''


def _register_retry():
    pid = os.getpid()
    body = json.dumps({'pid': pid, 'token': _token}).encode()
    for _ in range(3):
        try:
            req = urllib.request.Request(
                'http://127.0.0.1:%d/api/ui/register' % _port, data=body,
                headers={'Content-Type': 'application/json',
                         'User-Agent': 'SevenEndpointUI/1.0'})
            with _opener.open(req, timeout=3) as r:
                log('[ui] register pid=%d -> %s' % (pid, r.status))
                return
        except Exception:
            pass
        time.sleep(2)
    log('[ui] register stopped (console not accepting)')


_js_probes = [0]


def _poll_show():
    last = 0.0
    while True:
        if _js_probes[0] < 3:
            _js_probes[0] += 1
            try:
                w = _win()
                if w:
                    st = w.evaluate_js(
                        'JSON.stringify({boot:window.__uiBooted||0,'
                        'api:!!(window.pywebview&&window.pywebview.api),'
                        'ran:String(window.__ran||"no"),'
                        'err:String(window.__lastErr||"none")})')
                    log('[js-state] %s' % st)
            except Exception as e:
                log('[js-state] eval failed: %s' % e)
        try:
            req = urllib.request.Request(
                'http://127.0.0.1:%d/api/state' % _port,
                headers={'User-Agent': 'SevenEndpointUI/1.0'})
            with _opener.open(req, timeout=2) as r:
                j = json.loads(r.read().decode('utf-8', 'replace'))
            ts = float((j.get('ui') or {}).get('show_ts') or 0)
            if ts and ts != last:
                last = ts
                _dispatch('show')
        except Exception:
            pass
        time.sleep(1.5)


def main():
    global _port
    global _token
    for i, a in enumerate(sys.argv):
        if a == '--port' and i + 1 < len(sys.argv):
            _port = int(sys.argv[i + 1])
        elif a.startswith('--port='):
            _port = int(a.split('=', 1)[1])
        elif a == '--token' and i + 1 < len(sys.argv):
            _token = sys.argv[i + 1]
        elif a.startswith('--token='):
            _token = a.split('=', 1)[1]
    log('===== UIMain.py start pid=%d port=%d =====' % (os.getpid(), _port))

    import webview
    # keep WebView2 profile data inside the install tree (never Temp / _MEIPASS)
    try:
        data_dir = os.path.abspath(os.path.join(HERE, '..', '..', 'Main', 'WebView2Data'))
        os.makedirs(data_dir, exist_ok=True)
        webview.settings['WEBVIEW2_USER_DATA_FOLDER'] = data_dir
        log('[wv] user data folder = %s' % data_dir)
    except Exception as e:
        log('[wv] user data folder default: %s' % e)
    api = WindowAPI()
    pos_x = max(20, (u32.GetSystemMetrics(0) - WIN_W) // 2)
    pos_y = max(20, (u32.GetSystemMetrics(1) - WIN_H) // 2)
    window = webview.create_window(
        WIN_TITLE, url='http://127.0.0.1:%d/ui/index.html?port=%d' % (_port, _port),
        width=WIN_W, height=WIN_H, x=pos_x, y=pos_y,
        frameless=True, easy_drag=False, resizable=False,
        js_api=api, background_color='#1e1e1e')
    _windows.append(window)

    def install_window_hook():
        try:
            enable_native_drag(window)            # PYAS: app-region -> native caption
        except Exception as e:
            log('[wv] window hook failed: %s' % e)

    try:
        window.events.before_show += install_window_hook
        log('[ui] before_show hook installed')
    except Exception as e:
        log('[ui] before_show hook unavailable: %s' % e)

    threading.Thread(target=_register_retry, daemon=True, name='UIRegister').start()
    threading.Thread(target=_poll_show, daemon=True, name='UIShowPoll').start()

    webview.start(gui='edgechromium', debug=False)
    log('[ui] window closed, exit')


if __name__ == '__main__':
    main()
