# -*- coding: utf-8 -*-
"""官方登录页远程浏览器：手机号 + 验证码 / 扫码登录，登录态自动落库。

为什么需要它：豆包 passport 的短信接口对非官方应用返回「该应用无权限」，
服务端无法直接调用；只有真实浏览器访问官方登录页才能拿到会话。
这里用本机 Chromium（headless）承载官方页面，控制台把画面转发给管理员，
管理员在页面里自己输入手机号与验证码，登录成功后把 Cookie 采集回来。

仅使用标准库（Python 3.6）：自实现最小 WebSocket 客户端对接 CDP。
"""
import base64
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import threading
import time
import urllib.parse
import urllib.request

LOGIN_URLS = {
    "doubao": "https://accounts.doubao.com/?lang=zh",
    "workbuddy": "https://www.codebuddy.cn/login",
}

COOKIE_KEYS = ("sessionid", "sessionid_ss", "sid_tt", "uid_tt", "sid_guard")


class BrowserError(Exception):
    pass


# --------------------------------------------------------------- websocket

class _WS(object):
    def __init__(self, url, timeout=20):
        u = urllib.parse.urlparse(url)
        host, port = u.hostname, u.port or 80
        path = (u.path or "/") + (("?" + u.query) if u.query else "")
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.sock.settimeout(timeout)
        key = base64.b64encode(os.urandom(16)).decode()
        req = (
            "GET %s HTTP/1.1\r\nHost: %s:%d\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
            "Sec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n"
        ) % (path, host, port, key)
        self.sock.sendall(req.encode("utf-8"))
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise BrowserError("WebSocket 握手失败")
            buf += chunk
        head, _, rest = buf.partition(b"\r\n\r\n")
        if b" 101 " not in head.split(b"\r\n")[0]:
            raise BrowserError("WebSocket 握手返回异常: %s" % head.split(b"\r\n")[0])
        self._buf = rest
        self._id = 0

    def _readn(self, n):
        data = self._buf[:n]
        self._buf = self._buf[n:]
        while len(data) < n:
            chunk = self.sock.recv(n - len(data))
            if not chunk:
                raise BrowserError("WebSocket 连接已断开")
            data += chunk
        return data

    def _read_frame(self):
        b1, b2 = struct.unpack(">BB", self._readn(2))
        fin, opcode = b1 & 0x80, b1 & 0x0F
        masked, length = b2 & 0x80, b2 & 0x7F
        if length == 126:
            length = struct.unpack(">H", self._readn(2))[0]
        elif length == 127:
            length = struct.unpack(">Q", self._readn(8))[0]
        mask = self._readn(4) if masked else b""
        payload = self._readn(length) if length else b""
        if masked:
            payload = bytes(bytearray([payload[i] ^ mask[i % 4] for i in range(len(payload))]))
        return fin, opcode, payload

    def _send(self, data, opcode=0x1):
        payload = data.encode("utf-8") if isinstance(data, str) else data
        header = bytearray([0x80 | opcode])
        length = len(payload)
        if length < 126:
            header.append(0x80 | length)
        elif length < 65536:
            header.append(0x80 | 126)
            header.extend(struct.pack(">H", length))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack(">Q", length))
        mask = os.urandom(4)
        header.extend(mask)
        masked = bytes(bytearray([payload[i] ^ mask[i % 4] for i in range(len(payload))]))
        self.sock.sendall(bytes(header) + masked)

    def call(self, method, params=None, timeout_ms=20000):
        self._id += 1
        mid = self._id
        self._send(json.dumps({"id": mid, "method": method, "params": params or {}}))
        deadline = time.time() + timeout_ms / 1000.0
        while True:
            if time.time() > deadline:
                raise BrowserError("CDP 调用超时: %s" % method)
            fin, opcode, payload = self._read_frame()
            if opcode == 0x9:
                self._send(payload, 0xA)
                continue
            if opcode == 0x8:
                raise BrowserError("WebSocket 已关闭")
            if opcode not in (0x1, 0x0):
                continue
            try:
                msg = json.loads(payload.decode("utf-8", "replace"))
            except Exception:
                continue
            if msg.get("id") == mid:
                if "error" in msg:
                    raise BrowserError("CDP %s: %s" % (method, msg["error"].get("message")))
                return msg.get("result", {})

    def close(self):
        try:
            self.sock.close()
        except Exception:
            pass


# ---------------------------------------------------------------- chrome

def _http_json(url, method="GET", timeout=15):
    req = urllib.request.Request(url, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8", "replace"))


def kill_stale(port):
    """服务重启后旧的 Chromium 子进程会变成孤儿继续占用调试端口，先清掉。"""
    for pid in os.listdir("/proc"):
        if not pid.isdigit() or int(pid) == os.getpid():
            continue
        try:
            with open("/proc/%s/cmdline" % pid, "rb") as f:
                cmd = f.read().decode("utf-8", "replace")
        except Exception:
            continue
        if "remote-debugging-port=%d" % port in cmd:
            try:
                os.kill(int(pid), 15)
            except Exception:
                pass


class Chrome(object):
    """常驻的 Chromium 进程：只启动一次，后续登录只新建页面。

    每次结束都杀进程会让磁盘缓存来不及落盘，下一次首屏要重新下载约 6MB JS，
    表现为偶发 50 秒白屏；常驻进程 + 固定 profile 可以把首屏压到几秒。
    """

    def __init__(self, chrome_bin, port, base_dir):
        self.chrome_bin = chrome_bin
        self.port = port
        self.base_dir = base_dir
        self.dir = os.path.join(base_dir, "profile")
        self.proc = None
        self.launched = 0.0
        self.idle_since = time.time()

    def alive(self):
        return self.proc is not None and self.proc.poll() is None

    def ensure(self):
        if self.alive():
            return
        if not os.path.isfile(self.chrome_bin):
            raise BrowserError("服务器未安装 Chromium，无法使用页面登录")
        os.makedirs(self.dir, exist_ok=True)
        args = [
            self.chrome_bin, "--headless=new", "--no-sandbox", "--disable-gpu",
            "--disable-dev-shm-usage", "--no-first-run", "--no-default-browser-check",
            "--disable-background-networking", "--disable-sync", "--disable-extensions",
            "--lang=zh-CN", "--accept-lang=zh-CN,zh;q=0.9",
            "--window-size=820,580", "--remote-debugging-port=%d" % self.port,
            "--user-data-dir=%s" % self.dir, "about:blank",
        ]
        log = open(os.path.join(self.base_dir, "chrome.log"), "ab")
        self.proc = subprocess.Popen(args, stdout=log, stderr=log, close_fds=True)
        deadline = time.time() + 25
        while time.time() < deadline:
            try:
                _http_json("http://127.0.0.1:%d/json/version" % self.port, timeout=3)
                self.launched = time.time()
                return
            except Exception:
                time.sleep(0.4)
        raise BrowserError("Chromium 启动超时")

    def new_tab(self, url):
        return _http_json("http://127.0.0.1:%d/json/new?%s"
                          % (self.port, urllib.parse.quote(url, safe="")), method="PUT")

    def close_tab(self, tab_id):
        try:
            _http_json("http://127.0.0.1:%d/json/close/%s" % (self.port, tab_id), timeout=5)
        except Exception:
            pass

    def stop(self):
        if self.alive():
            try:
                self.proc.terminate()
                for _ in range(15):
                    if self.proc.poll() is not None:
                        break
                    time.sleep(0.2)
                if self.proc.poll() is None:
                    self.proc.kill()
            except Exception:
                pass
        self.proc = None


class Session(object):
    def __init__(self, sid, platform, label):
        self.sid = sid
        self.platform = platform
        self.label = label
        self.chrome = None
        self.tab_id = ""
        self.ws = None
        self.port = 0
        self.dir = ""
        self.created = time.time()
        self.last = time.time()
        self.url = ""
        self.title = ""

    # -------------------------------------------------------------- lifecycle
    def start(self, chrome, platform, label=None):
        self.chrome = chrome
        self.port = chrome.port
        chrome.ensure()
        target_url = LOGIN_URLS.get(self.platform, LOGIN_URLS["doubao"])
        target = chrome.new_tab(target_url)
        ws_url = target.get("webSocketDebuggerUrl")
        if not ws_url:
            raise BrowserError("无法创建浏览器页面")
        self.tab_id = target.get("id", "")
        self.ws = _WS(ws_url)
        self.ws.call("Page.enable")
        self.ws.call("Runtime.enable")
        self.ws.call("Network.enable")
        try:
            # 常驻 profile 会记住上次窗口尺寸，这里强制锁定视口，保证画面比例稳定
            self.ws.call("Emulation.setDeviceMetricsOverride",
                         {"width": 780, "height": 560, "deviceScaleFactor": 1, "mobile": False})
        except Exception:
            pass
        try:
            self.ws.call("Network.clearBrowserCookies")
        except Exception:
            pass
        try:
            self.ws.call("Page.bringToFront")
        except Exception:
            pass
        self.last = time.time()

    def ready(self):
        """页面首屏是否已渲染（避免把加载中的白屏当成登录页显示）。"""
        try:
            res = self.ws.call("Runtime.evaluate", {
                "expression": "(function(){var r=document.getElementById('root');"
                              "return document.readyState+':'+(r?r.childElementCount:0)})()",
                "returnByValue": True}, timeout_ms=4000)
            val = str(res.get("result", {}).get("value") or "")
            if val.startswith("complete"):
                return int(val.split(":")[1] or 0) > 0
        except Exception:
            pass
        return False

    def alive(self):
        return self.chrome is not None and self.chrome.alive() and self.ws is not None

    def close(self):
        try:
            if self.ws:
                self.ws.close()
        except Exception:
            pass
        self.ws = None
        if self.chrome and self.tab_id:
            self.chrome.close_tab(self.tab_id)

    # ---------------------------------------------------------------- actions
    def screenshot(self):
        res = self.ws.call("Page.captureScreenshot", {"format": "jpeg", "quality": 74,
                                                       "captureBeyondViewport": False})
        return base64.b64decode(res.get("data", ""))

    def navigate(self, url):
        self.ws.call("Page.navigate", {"url": url}, timeout_ms=15000)

    def click(self, x, y):
        self.ws.call("Input.dispatchMouseEvent", {"type": "mouseMoved", "x": x, "y": y, "button": "none"})
        for t in ("mousePressed", "mouseReleased"):
            self.ws.call("Input.dispatchMouseEvent", {
                "type": t, "x": x, "y": y, "button": "left", "clickCount": 1,
                "buttons": 1 if t == "mousePressed" else 0,
            })

    def drag(self, x1, y1, x2, y2):
        self.ws.call("Input.dispatchMouseEvent", {"type": "mouseMoved", "x": x1, "y": y1, "button": "none"})
        self.ws.call("Input.dispatchMouseEvent", {"type": "mousePressed", "x": x1, "y": y1, "button": "left",
                                                  "clickCount": 1, "buttons": 1})
        steps = 8
        for i in range(1, steps + 1):
            x = x1 + (x2 - x1) * i / steps
            y = y1 + (y2 - y1) * i / steps
            self.ws.call("Input.dispatchMouseEvent", {"type": "mouseMoved", "x": x, "y": y, "button": "left",
                                                      "buttons": 1})
            time.sleep(0.05)
        self.ws.call("Input.dispatchMouseEvent", {"type": "mouseReleased", "x": x2, "y": y2, "button": "left",
                                                  "clickCount": 1, "buttons": 0})

    def wheel(self, x, y, dy):
        self.ws.call("Input.dispatchMouseEvent", {"type": "mouseWheel", "x": x, "y": y,
                                                  "deltaX": 0, "deltaY": dy})

    def text(self, s):
        """填入文字：先走输入法注入，遇到 React 受控输入框不认时回退到原生 setter。"""
        self.ws.call("Input.insertText", {"text": s})
        time.sleep(0.15)
        try:
            res = self.ws.call("Runtime.evaluate", {"expression":
                "(function(){var e=document.activeElement;return (e&&'value' in e)?e.value:'__none__'})()",
                "returnByValue": True}, timeout_ms=4000)
            val = res.get("result", {}).get("value")
            if val == "":
                self.ws.call("Runtime.evaluate", {"expression":
                    "(function(){var e=document.activeElement;var d="
                    "Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype,'value');"
                    "d.set.call(e, %s);"
                    "e.dispatchEvent(new Event('input',{bubbles:true}));"
                    "e.dispatchEvent(new Event('change',{bubbles:true}));return e.value})()"
                    % json.dumps(s), "returnByValue": True}, timeout_ms=4000)
        except Exception:
            pass

    # ------------------------------------------------------------ 官方页内操作
    def js(self, expr, timeout_ms=8000):
        res = self.ws.call("Runtime.evaluate", {"expression": expr, "returnByValue": True},
                           timeout_ms=timeout_ms)
        return res.get("result", {}).get("value")

    _JS_HELP = (
        "function vis(e){var r=e.getBoundingClientRect();return r.width>1&&r.height>1&&"
        "getComputedStyle(e).visibility!=='hidden'}"
        "function setv(e,v){var d=Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype,'value');"
        "e.focus();d.set.call(e,v);e.dispatchEvent(new Event('input',{bubbles:true}));"
        "e.dispatchEvent(new Event('change',{bubbles:true}))}"
    )

    def submit_phone(self, phone):
        """把手机号填进官方页并点「下一步 / 获取验证码」，验证码由官方页下发。"""
        expr = (
            "(function(){%s;"
            "var ins=[].slice.call(document.querySelectorAll('input')).filter(vis);"
            "if(!ins.length)return 'no-input';"
            "setv(ins[0],%s);"
            "var cb=[].slice.call(document.querySelectorAll('input[type=checkbox]')).filter(vis);"
            "if(cb.length&&!cb[0].checked)cb[0].click();"
            "var bs=[].slice.call(document.querySelectorAll('button')).filter(vis);"
            "for(var i=0;i<bs.length;i++){var t=(bs[i].textContent||'').replace(/\\s+/g,'');"
            "if(t.indexOf('下一步')>=0||t.indexOf('获取验证码')>=0||t.indexOf('发送验证码')>=0){"
            "if(bs[i].disabled)return 'disabled:'+t;bs[i].click();"
            "setTimeout(function(){var a=[].slice.call(document.querySelectorAll('button')).filter(vis);"
            "for(var k=0;k<a.length;k++){var x=(a[k].textContent||'').replace(/\\s+/g,'');"
            "if(x==='同意'){a[k].click();break;}}},700);"
            "return 'ok:'+t}}return 'no-button'})()"
        ) % (self._JS_HELP, json.dumps(phone))
        return self.js(expr)

    def submit_code(self, code):
        """把短信验证码填进官方页并提交登录。"""
        expr = (
            "(function(){%s;"
            "var ins=[].slice.call(document.querySelectorAll('input')).filter(vis);"
            "if(!ins.length)return 'no-input';"
            "var tgt=null;"
            "ins.forEach(function(e){var h=(e.placeholder||'')+(e.name||'')+(e.className||'');"
            "if(/验证码|code/i.test(h)&&!tgt)tgt=e;});"
            "if(!tgt){ins.forEach(function(e){if(!e.value)tgt=e})}"
            "if(!tgt)tgt=ins[0];"
            "setv(tgt,%s);"
            "var bs=[].slice.call(document.querySelectorAll('button')).filter(vis);"
            "for(var i=0;i<bs.length;i++){var t=(bs[i].textContent||'').replace(/\\s+/g,'');"
            "if(t==='登录'||t==='登录/注册'||t.indexOf('立即登录')>=0){"
            "if(!bs[i].disabled)bs[i].click();return 'ok:'+t}}"
            "return 'filled'})()"
        ) % (self._JS_HELP, json.dumps(code))
        return self.js(expr)

    def key(self, name):
        codes = {"Backspace": 8, "Enter": 13, "Tab": 9, "ArrowLeft": 37, "ArrowRight": 39,
                 "ArrowUp": 38, "ArrowDown": 40, "Escape": 27}
        vk = codes.get(name, 0)
        self.ws.call("Input.dispatchKeyEvent", {"type": "keyDown", "key": name, "code": name,
                                                "windowsVirtualKeyCode": vk, "nativeVirtualKeyCode": vk})
        self.ws.call("Input.dispatchKeyEvent", {"type": "keyUp", "key": name, "code": name,
                                                "windowsVirtualKeyCode": vk, "nativeVirtualKeyCode": vk})

    def info(self):
        try:
            res = self.ws.call("Runtime.evaluate", {"expression": "JSON.stringify({u:location.href,t:document.title})",
                                                     "returnByValue": True})
            data = json.loads(res.get("result", {}).get("value") or "{}")
            self.url = data.get("u", "")
            self.title = data.get("t", "")
        except Exception:
            pass
        return self.url, self.title

    def cookies(self):
        res = self.ws.call("Network.getAllCookies")
        return res.get("cookies", [])

    def login_cookie_header(self):
        """登录成功则返回可用的 Cookie 串，否则 None。"""
        cookies = self.cookies()
        pairs = {}
        for c in cookies:
            name = c.get("name") or ""
            domain = c.get("domain") or ""
            if self.platform == "doubao" and "doubao.com" not in domain:
                continue
            if not c.get("value"):
                continue
            pairs[name] = c["value"]
        if self.platform == "doubao":
            if not pairs.get("sessionid") and not pairs.get("sessionid_ss"):
                return None
        else:
            if not pairs:
                return None
        out = []
        for k, v in pairs.items():
            if k.startswith("LARK_") or k.lower().startswith("feishu"):
                continue
            if not all(32 <= ord(ch) <= 126 for ch in v):
                continue
            out.append("%s=%s" % (k, v))
        return "; ".join(out)


class Manager(object):
    """同一时刻只保留一个登录会话，避免小内存机器被浏览器拖垮。"""

    def __init__(self, chrome_bin, port, base_dir, idle=600, lifetime=1200):
        self.chrome_bin = chrome_bin
        self.port = port
        self.base_dir = base_dir
        self.idle = idle
        self.lifetime = lifetime
        self.current = None
        self._lock = threading.Lock()
        self.chrome = Chrome(chrome_bin, port, base_dir)
        os.makedirs(base_dir, exist_ok=True)
        try:
            kill_stale(port)
        except Exception:
            pass

    def available(self):
        return os.path.isfile(self.chrome_bin)

    def start(self, platform, label):
        with self._lock:
            self._purge()
            if self.current:
                self.current.close()
                self.current = None
            sid = os.urandom(8).hex()
            sess = Session(sid, platform, label)
            sess.start(self.chrome, platform, label)
            self.current = sess
            return {"sid": sid}

    def get(self, sid):
        self._purge()
        if not self.current or self.current.sid != sid:
            raise BrowserError("登录会话不存在或已结束，请重新发起")
        if not self.current.alive():
            self.current = None
            raise BrowserError("浏览器进程已退出，请重新发起")
        self.current.last = time.time()
        return self.current

    def close(self, sid):
        with self._lock:
            if self.current and (sid is None or self.current.sid == sid):
                self.current.close()
                self.current = None
                self.chrome.idle_since = time.time()

    def _purge(self):
        now = time.time()
        if self.current:
            if (not self.current.alive()
                    or now - self.current.last > self.idle
                    or now - self.current.created > self.lifetime):
                self.current.close()
                self.current = None
                self.chrome.idle_since = now
        # 浏览器进程空闲太久就回收，省内存；下次登录会自动重新拉起
        if (not self.current and self.chrome.alive()
                and now - self.chrome.idle_since > self.idle):
            self.chrome.stop()
