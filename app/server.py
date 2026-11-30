# -*- coding: utf-8 -*-
"""Web 控制台：账号管理、OAuth 授权登录、签到调度、审计日志、后台改密。

Python 3.6 标准库实现；等保三级基线措施：口令策略、失败锁定、会话超时、
CSRF 防护、安全响应头、操作审计、凭证静态加密、敏感信息脱敏回显。
"""
import base64
import http.cookies
import json
import re
import secrets
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer

import config
import store
import runners


def fmt_time(ts):
    if not ts:
        return "-"
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(int(ts)))


def mask_credential(acc):
    c = acc.get("credential") or {}
    platform = acc.get("platform")
    info = {"method": acc.get("method")}
    if platform == "doubao":
        ck = c.get("cookie", "") or ""
        info["cookie_present"] = bool(ck)
        info["cookie_len"] = len(ck)
        m = re.search(r"sessionid(?:_ss)?=([^;]{1,6})", ck)
        info["sessionid_prefix"] = m.group(1) if m else ""
    else:
        if c.get("source") == "upstream":
            info["source"] = "upstream"
        info["has_access"] = bool(c.get("accessToken"))
        info["has_refresh"] = bool(c.get("refreshToken"))
        info["uid"] = c.get("uid", "")
        info["expiresAt"] = c.get("expiresAt")
    out = dict(acc)
    out["credential"] = info
    return out


def execute_run(acc, claim=True):
    res = runners.run_account(acc, claim=claim)
    store.add_run(acc["id"], res["started_at"], res["finished_at"],
                   1 if res["ok"] else 0, res["status"], res["summary"],
                   res.get("credits", ""), res.get("detail", ""))
    store.mark_run(acc["id"], res["status"], res["summary"], res.get("credits", ""),
                    1 if res["ok"] else 0)
    return res


def _jwt_uid(token):
    try:
        payload = token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        data = json.loads(base64.urlsafe_b64decode(payload).decode("utf-8"))
        return str(data.get("preferred_username") or data.get("uid")
                   or data.get("userId") or data.get("sub") or "workbuddy")
    except Exception:
        return "workbuddy"


class ConsoleHandler(BaseHTTPRequestHandler):
    server_version = "CheckinConsole/%s" % config.APP_VERSION

    # ------------------------------------------------------------------ utils
    def log_message(self, fmt, *args):
        return

    def client_ip(self):
        return self.client_address[0] if self.client_address else "-"

    def _read_body(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0:
            return {}
        raw = self.rfile.read(length).decode("utf-8", "replace")
        ctype = self.headers.get("Content-Type", "")
        if "json" in ctype:
            try:
                return json.loads(raw or "{}")
            except Exception:
                return {}
        parsed = urllib.parse.parse_qs(raw)
        return {k: v[0] for k, v in parsed.items()}

    def _cookie(self, name):
        header = self.headers.get("Cookie")
        if not header:
            return None
        jar = http.cookies.SimpleCookie()
        jar.load(header)
        return jar[name].value if name in jar else None

    def _session(self):
        sid = self._cookie("sid")
        if not sid:
            return None, None
        sess = getattr(self.server, "sessions", {}).get(sid)
        if not sess:
            return None, None
        now = time.time()
        if sess.get("last", 0) + config.SESSION_IDLE < now:
            return None, None
        if sess.get("created", 0) + config.SESSION_ABSOLUTE < now:
            return None, None
        sess["last"] = now
        return sid, sess

    def _send(self, code, body, ctype="text/html; charset=utf-8"):
        body = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in config.SECURITY_HEADERS.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def send_json(self, obj, code=200):
        self._send(code, json.dumps(obj, ensure_ascii=False), "application/json; charset=utf-8")

    def redirect(self, location):
        self.send_response(302)
        self.send_header("Location", location)
        self.end_headers()

    def require_auth(self, api=False):
        sid, sess = self._session()
        if sess:
            return True
        if api:
            self.send_json({"ok": False, "error": "未登录或会话已过期"}, 401)
        else:
            self.redirect("/login")
        return False

    def _check_csrf(self):
        sid, sess = self._session()
        token = self.headers.get("X-CSRF-Token", "")
        if not token or not sess or not secrets.compare_digest(token, sess.get("csrf", "")):
            self.send_json({"ok": False, "error": "CSRF 校验失败，请刷新页面重试"}, 403)
            return False
        return True

    # ------------------------------------------------------------------ GET
    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"

        if path == "/login":
            if self._session()[1]:
                self.redirect("/")
            else:
                self._send(200, LOGIN_HTML)
            return
        if path == "/logout":
            sid, _ = self._session()
            if sid:
                self.server.sessions.pop(sid, None)
            store.audit(config.ADMIN_USER, self.client_ip(), "logout", "", "ok")
            self.redirect("/login")
            return
        if not self.require_auth():
            return

        if path == "/":
            _, sess = self._session()
            html = DASHBOARD_HTML.replace("__CSRF__", sess["csrf"])
            self._send(200, html)
        elif path == "/api/accounts":
            self.send_json({"ok": True, "accounts": [mask_credential(a) for a in store.list_accounts()]})
        elif path == "/api/runs":
            q = urllib.parse.parse_qs(parsed.query)
            aid = q.get("account_id", [None])[0]
            runs = store.list_runs(int(aid) if aid else None, limit=200)
            self.send_json({"ok": True, "runs": runs})
        elif path == "/api/audit":
            self.send_json({"ok": True, "audit": store.list_audit(limit=200)})
        elif path == "/api/auth/poll":
            q = urllib.parse.parse_qs(parsed.query)
            state = q.get("state", [""])[0]
            self._poll_oauth(state)
        else:
            self.send_json({"ok": False, "error": "not found"}, 404)

    # ----------------------------------------------------------------- POST
    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"

        if path == "/login":
            self._do_login()
            return
        if not self.require_auth(api=True):
            return
        body = self._read_body()
        if not self._check_csrf():
            return

        if path == "/api/accounts":
            self._add_account(body)
            return

        m = re.match(r"^/api/accounts/(\d+)/(run|toggle|delete|update)$", path)
        if m:
            aid = int(m.group(1))
            action = m.group(2)
            acc = store.get_account(aid)
            if not acc:
                self.send_json({"ok": False, "error": "账号不存在"}, 404)
                return
            if action == "run":
                res = execute_run(acc, claim=True)
                store.audit(config.ADMIN_USER, self.client_ip(), "manual_run",
                             "账号#%d %s" % (aid, acc["label"]), "ok", res["status"])
                self.send_json({"ok": True, "result": res})
            elif action == "toggle":
                new_enabled = 0 if acc["enabled"] else 1
                store.update_account(aid, enabled=new_enabled)
                store.audit(config.ADMIN_USER, self.client_ip(), "account_toggle",
                             "账号#%d %s" % (aid, acc["label"]), "ok",
                             "启用" if new_enabled else "停用")
                self.send_json({"ok": True})
            elif action == "update":
                label = str(body.get("label", "")).strip() or acc["label"]
                note = str(body.get("note", ""))[:200]
                if len(label) > 64:
                    self.send_json({"ok": False, "error": "备注名过长（≤64 字符）"}, 400)
                    return
                store.update_account(aid, label=label, note=note)
                store.audit(config.ADMIN_USER, self.client_ip(), "account_update",
                             "账号#%d %s" % (aid, label), "ok")
                self.send_json({"ok": True})
            else:
                store.delete_account(aid)
                store.audit(config.ADMIN_USER, self.client_ip(), "account_delete",
                             "账号#%d %s" % (aid, acc["label"]), "ok")
                self.send_json({"ok": True})
            return

        if path == "/api/run/all":
            results = []
            for acc in store.list_accounts():
                if not acc["enabled"]:
                    continue
                res = execute_run(acc, claim=True)
                results.append({"id": acc["id"], "label": acc["label"], "platform": acc["platform"],
                                "ok": res["ok"], "status": res["status"], "summary": res["summary"]})
            store.audit(config.ADMIN_USER, self.client_ip(), "run_all", "", "ok",
                         "%d 个账号" % len(results))
            self.send_json({"ok": True, "results": results})
            return

        if path == "/api/auth/start":
            self._start_oauth(body)
            return

        if path == "/api/password":
            self._change_password(body)
            return

        self.send_json({"ok": False, "error": "not found"}, 404)

    # ------------------------------------------------------------- login/auth
    def _do_login(self):
        body = self._read_body()
        username = str(body.get("username", "")).strip()
        password = str(body.get("password", ""))
        ip = self.client_ip()
        lock_key = username + "|" + ip
        fails = getattr(self.server, "login_fails", {})

        if fails.get(lock_key, {}).get("locked_until", 0) > time.time():
            store.audit(username, ip, "login_fail", "", "locked", "账号已锁定")
            self.send_json({"ok": False, "error": "失败次数过多，账号已锁定，请 10 分钟后再试"}, 429)
            return

        user = store.get_user(username)
        ok = bool(user) and config.verify_password(password, user["pwd_hash"])
        if not ok:
            entry = fails.setdefault(lock_key, {"count": 0, "locked_until": 0})
            entry["count"] += 1
            if entry["count"] >= config.LOGIN_MAX_FAIL:
                entry["locked_until"] = time.time() + config.LOGIN_LOCK_SECONDS
            store.audit(username, ip, "login_fail", "", "fail", "密码错误")
            self.send_json({"ok": False, "error": "账号或密码错误"}, 401)
            return

        fails.pop(lock_key, None)
        sid = secrets.token_urlsafe(24)
        csrf = secrets.token_urlsafe(24)
        self.server.sessions[sid] = {"user": username, "created": int(time.time()),
                                      "last": int(time.time()), "csrf": csrf}
        store.audit(username, ip, "login_success", "", "ok")
        self.send_response(200)
        self.send_header("Set-Cookie", "sid=%s; HttpOnly; Path=/; SameSite=Lax" % sid)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(json.dumps({"ok": True, "csrf": csrf}))))
        self.end_headers()
        self.wfile.write(json.dumps({"ok": True, "csrf": csrf}).encode("utf-8"))

    def _change_password(self, body):
        old = str(body.get("old_password", ""))
        new = str(body.get("new_password", ""))
        confirm = str(body.get("confirm_password", ""))
        _, sess = self._session()
        user = store.get_user(sess["user"])
        if not user or not config.verify_password(old, user["pwd_hash"]):
            self.send_json({"ok": False, "error": "原密码不正确"}, 400)
            return
        if new != confirm:
            self.send_json({"ok": False, "error": "两次输入的新密码不一致"}, 400)
            return
        if not config.password_policy_ok(new):
            self.send_json({"ok": False, "error": "新密码长度≥12，需包含大小写字母、数字和符号"}, 400)
            return
        if config.verify_password(new, user["pwd_hash"]):
            self.send_json({"ok": False, "error": "新密码不能与原密码相同"}, 400)
            return
        store.set_user_password(sess["user"], config.hash_password(new))
        store.audit(sess["user"], self.client_ip(), "password_change", "", "ok")
        self.send_json({"ok": True})

    # ------------------------------------------------------------ oauth flow
    def _start_oauth(self, body):
        store.oauth_purge_expired()
        platform = str(body.get("platform", ""))
        label = str(body.get("label", "")).strip() or "未命名-WorkBuddy"
        if platform != "workbuddy":
            self.send_json({"ok": False, "error": "当前仅 WorkBuddy 支持授权登录；豆包请使用 Cookie 导入"}, 400)
            return
        state_resp = runners.http_request(
            "POST", runners.WB_AUTH + "/v2/plugin/auth/state?platform=CLI", {}, {})
        data = state_resp.get("data") or {}
        state = data.get("state")
        auth_url = data.get("authUrl")
        if not state or not auth_url:
            store.audit(config.ADMIN_USER, self.client_ip(), "oauth_start", label, "fail",
                         str(state_resp)[:200])
            self.send_json({"ok": False, "error": "授权服务暂时不可用，请稍后重试"}, 502)
            return
        store.oauth_save_state(state, platform, label)
        store.audit(config.ADMIN_USER, self.client_ip(), "oauth_start", label, "ok", state[:8])
        self.send_json({"ok": True, "state": state, "auth_url": auth_url})

    def _poll_oauth(self, state):
        rec = store.oauth_get_state(state)
        if not rec:
            self.send_json({"ok": False, "error": "授权状态不存在"}, 404)
            return
        if rec["status"] == "done" and rec.get("account_id"):
            self.send_json({"ok": True, "status": "done", "account_id": rec["account_id"]})
            return
        if int(time.time()) - rec["created_at"] > 600:
            self.send_json({"ok": True, "status": "expired"})
            return
        token_resp = runners.http_request(
            "GET", runners.WB_AUTH + "/v2/plugin/auth/token?state=" + urllib.parse.quote(state), {}, {})
        data = token_resp.get("data") or {}
        access = data.get("accessToken") or data.get("access_token")
        if not access:
            self.send_json({"ok": True, "status": "pending"})
            return
        refresh = data.get("refreshToken") or data.get("refresh_token") or ""
        expires_in = data.get("expiresIn") or data.get("expires_in") or 7 * 24 * 3600
        domain = data.get("domain", "codebuddy.cn")
        uid = _jwt_uid(access)
        cred = {"uid": uid, "accessToken": access, "refreshToken": refresh,
                "expiresAt": int(time.time()) + int(expires_in), "domain": domain}
        aid = store.add_account("workbuddy", rec["label"], "oauth", cred, "授权登录接入")
        store.oauth_set_done(state, aid, uid)
        store.audit(config.ADMIN_USER, self.client_ip(), "oauth_done", rec["label"], "ok", uid)
        self.send_json({"ok": True, "status": "done", "account_id": aid})

    # ------------------------------------------------------------- add account
    def _add_account(self, body):
        platform = str(body.get("platform", ""))
        label = str(body.get("label", "")).strip() or ("未命名-" + platform)
        method = str(body.get("method", "cookie"))
        note = str(body.get("note", ""))[:200]
        raw = str(body.get("credential", "")).strip()

        if platform not in ("doubao", "workbuddy"):
            self.send_json({"ok": False, "error": "平台必须为 doubao / workbuddy"}, 400)
            return
        if len(label) > 64:
            self.send_json({"ok": False, "error": "备注名过长（≤64 字符）"}, 400)

        credential = {}
        if platform == "doubao":
            if not raw:
                self.send_json({"ok": False, "error": "请粘贴豆包 Cookie 串（获取方法见下方说明）"}, 400)
                return
            try:
                runners._parse_cookie(raw)
            except ValueError as e:
                self.send_json({"ok": False, "error": str(e)}, 400)
                return
            credential = {"cookie": raw}
            method = "cookie"
        else:
            if method == "upstream":
                credential = {"source": "upstream"}
            elif raw.startswith("{"):
                try:
                    credential = json.loads(raw)
                except Exception:
                    self.send_json({"ok": False, "error": "WorkBuddy 令牌 JSON 解析失败"}, 400)
                    return
            else:
                token = raw.replace("Bearer ", "").strip()
                if not token:
                    self.send_json({"ok": False, "error": "请粘贴 WorkBuddy accessToken（Bearer）或令牌 JSON"}, 400)
                    return
                credential = {"accessToken": token}
            if method != "upstream" and not credential.get("accessToken"):
                self.send_json({"ok": False, "error": "缺少 accessToken"}, 400)
                return
            if method not in ("oauth", "sms", "token", "upstream"):
                method = "token"

        aid = store.add_account(platform, label, method, credential, note)
        store.audit(config.ADMIN_USER, self.client_ip(), "account_add",
                     "账号#%d %s" % (aid, label), "ok", platform)
        self.send_json({"ok": True, "id": aid})


LOGIN_HTML = """<!doctype html><html lang="zh"><head><meta charset="utf-8">
<title>签到控制台 · 登录</title><style>
body{font-family:-apple-system,"Microsoft YaHei",sans-serif;background:#f2f4f8;margin:0;display:flex;align-items:center;justify-content:center;height:100vh}
.card{background:#fff;padding:32px;border-radius:12px;box-shadow:0 4px 20px rgba(0,0,0,.08);width:320px}
h1{font-size:18px;margin:0 0 20px}
input{width:100%;padding:10px;margin:8px 0;border:1px solid #d9dce3;border-radius:8px;box-sizing:border-box}
button{width:100%;padding:11px;border:0;border-radius:8px;background:#3370ff;color:#fff;font-size:15px;cursor:pointer;margin-top:12px}
.err{color:#d83931;font-size:13px;margin-top:10px;min-height:18px}</style></head>
<body><div class="card"><h1>自动签到控制台</h1>
<form id="f"><input name="username" placeholder="账号" autocomplete="username">
<input name="password" type="password" placeholder="密码" autocomplete="current-password">
<button type="submit">登录</button><div class="err" id="err"></div></form></div>
<script>
document.getElementById('f').onsubmit=async e=>{e.preventDefault();
const b={username:f.username.value,password:f.password.value};
const r=await fetch('/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(b)});
if(r.ok){location.href='/'}else{const j=await r.json().catch(()=>({}));err.textContent=j.error||'登录失败'}};
</script></body></html>"""

DASHBOARD_HTML = """<!doctype html><html lang="zh"><head><meta charset="utf-8">
<title>自动签到控制台</title><style>
:root{--blue:#3370ff;--bg:#f2f4f8;--line:#e5e8ef}
body{font-family:-apple-system,"Microsoft YaHei",sans-serif;background:var(--bg);margin:0;color:#1f2329}
header{background:#fff;padding:14px 24px;display:flex;justify-content:space-between;align-items:center;border-bottom:1px solid var(--line)}
header b{font-size:16px}
.wrap{max-width:1100px;margin:20px auto;padding:0 16px}
.card{background:#fff;border-radius:12px;padding:20px;margin-bottom:20px;box-shadow:0 1px 4px rgba(0,0,0,.05)}
h2{font-size:15px;margin:0 0 14px}
.row{display:flex;gap:12px;flex-wrap:wrap;align-items:center}
input,select,textarea{padding:9px 10px;border:1px solid #d9dce3;border-radius:8px;font-size:14px;box-sizing:border-box}
textarea{width:100%;min-height:90px;font-family:monospace}
button{padding:9px 16px;border:0;border-radius:8px;background:var(--blue);color:#fff;font-size:14px;cursor:pointer}
button.ghost{background:#fff;color:var(--blue);border:1px solid var(--blue)}
button.danger{background:#fff;color:#d83931;border:1px solid #d83931}
table{width:100%;border-collapse:collapse;font-size:14px}
th,td{padding:10px 8px;border-bottom:1px solid var(--line);text-align:left;vertical-align:middle}
.tag{display:inline-block;padding:2px 8px;border-radius:10px;font-size:12px}
.ok{background:#e8f7ee;color:#16a34a}.bad{background:#fdecea;color:#d83931}.muted{background:#f0f1f5;color:#646a73}
.mono{font-family:monospace;font-size:12px;color:#646a73}
.detail{white-space:pre-wrap;background:#f7f8fa;border-radius:8px;padding:10px;font-size:12px;margin-top:6px}
.mt{margin-top:12px}.right{margin-left:auto}
.tabs{display:flex;gap:8px;margin-bottom:14px}
.tab{padding:8px 16px;border-radius:8px;border:1px solid var(--line);background:#fff;cursor:pointer;font-size:14px}
.tab.active{background:var(--blue);color:#fff;border-color:var(--blue)}
.hint{background:#f7f8fa;border-left:3px solid var(--blue);padding:10px 12px;border-radius:0 8px 8px 0;font-size:13px;color:#4a4f57;margin:10px 0}
details{margin:8px 0}summary{cursor:pointer;font-size:13px;color:var(--blue)}
.modal{position:fixed;inset:0;background:rgba(0,0,0,.35);display:none;align-items:center;justify-content:center}
.modal.show{display:flex}.box{background:#fff;border-radius:12px;padding:24px;width:340px}
</style></head><body>
<header><b>自动签到控制台</b><div class="row">
<button class="ghost" id="btnPwd">修改密码</button>
<a class="ghost" href="/logout" style="font-size:13px;text-decoration:none">退出登录</a></div></header>
<div class="wrap">

<div class="card">
<h2>添加账号</h2>
<div class="tabs">
<div class="tab active" data-tab="oauth">授权登录（手机号 / 验证码）</div>
<div class="tab" data-tab="cookie">Cookie / 令牌导入</div>
</div>

<div id="pane-oauth">
<div class="row">
<select id="oaPlatform"><option value="workbuddy">WorkBuddy / CodeBuddy</option></select>
<input id="oaLabel" placeholder="备注名，如 WorkBuddy-主号">
</div>
<div class="hint">流程：点击「生成授权链接」→ 在弹出的官方登录页面选择手机号验证码（或其他方式）完成登录 → 本页自动轮询并保存登录态，<b>无需粘贴 Cookie</b>。豆包官方 Web 登录受前端签名保护，暂不支持此方式，请用 Cookie 导入。</div>
<div class="row mt"><button id="oaStart">生成授权链接</button><span id="oaMsg" class="mono"></span></div>
<div id="oaLink" class="hint" style="display:none"></div>
</div>

<div id="pane-cookie" style="display:none">
<div class="row">
<select id="ckPlatform"><option value="doubao">豆包</option><option value="workbuddy">WorkBuddy / CodeBuddy</option></select>
<select id="ckMethod"><option value="cookie">Cookie 串</option><option value="token">令牌 JSON / Bearer</option><option value="upstream">复用服务器既有 WorkBuddy 凭证</option></select>
<input id="ckLabel" placeholder="备注名，如 豆包-主号">
</div>
<div class="mt"><textarea id="ckCred" placeholder="豆包：粘贴浏览器完整 Cookie 串；WorkBuddy：粘贴令牌 JSON 或 accessToken"></textarea></div>
<div class="hint">保存成功后输入框将自动清空；凭证仅加密保存在服务器，列表只展示脱敏前缀，不会回显明文。</div>
<details><summary>豆包：如何获取 Cookie</summary>
<div class="hint">1. Chrome/Edge 打开 https://www.doubao.com/chat/ 并登录；2. 按 F12 → 「网络 Network」；3. 刷新页面，任选一条发往 doubao.com 的请求，在 Request Headers 中复制完整 Cookie 整串；4. 粘贴到上方保存。</div></details>
<details><summary>WorkBuddy：令牌从哪里来</summary>
<div class="hint">推荐用上方「授权登录」自动获取；手动粘贴时填 accessToken / refreshToken 的 JSON，或直接粘贴 Bearer accessToken。</div></details>
<div class="row mt"><button id="ckSave">保存账号</button><span id="ckMsg" class="mono"></span></div>
</div>
</div>

<div class="card">
<div class="row"><h2>账号列表</h2><button class="right" id="runAll">全部立即签到</button></div>
<table><thead><tr><th>ID</th><th>平台</th><th>备注</th><th>接入方式</th><th>最近状态</th><th>最近结果</th><th>最近时间</th><th>操作</th></tr></thead>
<tbody id="accBody"></tbody></table>
</div>

<div class="card">
<div class="row"><h2>签到日志</h2><select id="logFilter"><option value="">全部账号</option></select></div>
<table><thead><tr><th>时间</th><th>状态</th><th>结果</th><th>额度</th><th>详情</th></tr></thead>
<tbody id="runBody"></tbody></table>
</div>

<div class="card">
<h2>操作审计</h2>
<table><thead><tr><th>时间</th><th>用户</th><th>来源 IP</th><th>动作</th><th>对象</th><th>结果</th></tr></thead>
<tbody id="auditBody"></tbody></table>
</div>
</div>

<div class="modal" id="pwdModal"><div class="box">
<h2>修改密码</h2>
<input id="pwdOld" type="password" placeholder="原密码" class="mt">
<input id="pwdNew" type="password" placeholder="新密码（≥12 位，含大小写/数字/符号）" class="mt">
<input id="pwdConfirm" type="password" placeholder="确认新密码" class="mt">
<div class="row mt"><button id="pwdSave">保存</button><button class="ghost" id="pwdCancel">取消</button></div>
<div class="err mono" id="pwdMsg"></div>
</div></div>

<script>
const CSRF="__CSRF__";
function esc(s){return String(s==null?'':s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
let accounts=[];
async function api(url,opts={}){
  opts.headers=Object.assign({'X-CSRF-Token':CSRF},opts.headers||{});
  const r=await fetch(url,opts);const j=await r.json();
  if(!j.ok)throw new Error(j.error||'请求失败');return j;
}
async function loadAccounts(){
  const j=await api('/api/accounts');accounts=j.accounts;
  const tb=document.getElementById('accBody');tb.innerHTML='';
  const sel=document.getElementById('logFilter');sel.innerHTML='<option value="">全部账号</option>';
  accounts.forEach(a=>{
    const tr=document.createElement('tr');
    const plat=a.platform==='doubao'?'豆包':'WorkBuddy';
    const st=a.last_status||'-';
    const cls=['签到成功','今日已签到'].includes(a.last_status)?'ok':(a.last_status?'bad':'muted');
    tr.innerHTML=`<td>${a.id}</td><td>${plat}</td><td>${esc(a.label)}</td>
      <td class="mono">${esc(a.method)}</td>
      <td><span class="tag ${cls}">${esc(st)}</span></td>
      <td class="mono">${esc(a.last_summary||'-')}</td>
      <td class="mono">${esc(a.last_run_at?new Date(a.last_run_at*1000).toLocaleString():'-')}</td>
      <td class="row">
        <button class="ghost" data-act="run" data-id="${a.id}">签到</button>
        <button class="ghost" data-act="update" data-id="${a.id}">编辑</button>
        <button class="ghost" data-act="toggle" data-id="${a.id}">${a.enabled?'停用':'启用'}</button>
        <button class="danger" data-act="delete" data-id="${a.id}">删除</button>
      </td>`;
    tb.appendChild(tr);
    const o=document.createElement('option');o.value=a.id;o.textContent=plat+' · '+a.label;sel.appendChild(o);
  });
  tb.querySelectorAll('button').forEach(b=>b.onclick=()=>act(b.dataset.act,b.dataset.id));
}
async function loadRuns(){
  const aid=document.getElementById('logFilter').value;
  const j=await api('/api/runs'+(aid?'?account_id='+aid:''));
  const tb=document.getElementById('runBody');tb.innerHTML='';
  j.runs.forEach(r=>{
    const cls=r.ok?'ok':'bad';
    const tr=document.createElement('tr');
    tr.innerHTML=`<td class="mono">${esc(new Date(r.started_at*1000).toLocaleString())}</td>
      <td><span class="tag ${cls}">${esc(r.status)}</span></td>
      <td>${esc(r.summary)}</td><td class="mono">${esc(r.credits||'-')}</td>
      <td><div class="detail">${esc(r.detail||'')}</div></td>`;
    tb.appendChild(tr);
  });
}
async function loadAudit(){
  const j=await api('/api/audit');
  const tb=document.getElementById('auditBody');tb.innerHTML='';
  j.audit.forEach(a=>{
    const tr=document.createElement('tr');
    tr.innerHTML=`<td class="mono">${esc(new Date(a.ts*1000).toLocaleString())}</td>
      <td>${esc(a.username||'-')}</td><td class="mono">${esc(a.ip||'-')}</td>
      <td>${esc(a.action)}</td><td class="mono">${esc(a.target||'-')}</td><td>${esc(a.result||'-')}</td>`;
    tb.appendChild(tr);
  });
}
async function act(act,id){
  if(act==='delete'&&!confirm('确认删除该账号及其日志？'))return;
  if(act==='update'){
    const cur=accounts.find(x=>x.id===id);
    const label=prompt('备注名',cur.label); if(label===null)return;
    const note=prompt('备注（可选）',cur.note||''); if(note===null)return;
    await api(`/api/accounts/${id}/update`,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({label,note})});
  }else{
    await api(`/api/accounts/${id}/${act}`,{method:'POST'});
  }
  loadAccounts();loadRuns();loadAudit();
}
document.getElementById('runAll').onclick=async()=>{
  const j=await api('/api/run/all',{method:'POST'});
  alert('执行完成：'+j.results.map(r=>r.platform+'/'+r.status).join('；'));
  loadAccounts();loadRuns();
};
document.getElementById('logFilter').onchange=loadRuns;

// tabs
document.querySelectorAll('.tab').forEach(t=>t.onclick=()=>{
  document.querySelectorAll('.tab').forEach(x=>x.classList.remove('active'));
  t.classList.add('active');
  document.getElementById('pane-oauth').style.display=t.dataset.tab==='oauth'?'':'none';
  document.getElementById('pane-cookie').style.display=t.dataset.tab==='cookie'?'':'none';
});

// oauth start + poll
let pollTimer=null;
document.getElementById('oaStart').onclick=async()=>{
  const label=document.getElementById('oaLabel').value.trim();
  oaMsg.textContent='正在生成授权链接...';
  try{
    const j=await api('/api/auth/start',{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({platform:'workbuddy',label:label})});
    oaMsg.textContent='请在官方页面完成登录';
    const link=document.getElementById('oaLink');
    link.style.display='block';
    link.innerHTML='授权链接：<a href="'+esc(j.auth_url)+'" target="_blank" rel="noopener noreferrer">'+esc(j.auth_url)+'</a>';
    if(pollTimer)clearInterval(pollTimer);
    pollTimer=setInterval(async()=>{
      const p=await api('/api/auth/poll?state='+encodeURIComponent(j.state));
      if(p.status==='done'){clearInterval(pollTimer);oaMsg.textContent='授权成功，已保存账号';loadAccounts();loadRuns();loadAudit();}
      else if(p.status==='expired'){clearInterval(pollTimer);oaMsg.textContent='授权链接已过期，请重新生成';}
    },3000);
  }catch(e){oaMsg.textContent=e.message}
};

// cookie save
document.getElementById('ckSave').onclick=async()=>{
  const body={platform:ckPlatform.value,label:ckLabel.value,method:ckMethod.value,credential:ckCred.value};
  try{await api('/api/accounts',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
    ckMsg.textContent='已保存';ckCred.value='';loadAccounts();loadAudit();}
  catch(e){ckMsg.textContent=e.message}
};

// password modal
document.getElementById('btnPwd').onclick=()=>{pwdModal.classList.add('show');pwdMsg.textContent='';};
document.getElementById('pwdCancel').onclick=()=>pwdModal.classList.remove('show');
document.getElementById('pwdSave').onclick=async()=>{
  try{await api('/api/password',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({old_password:pwdOld.value,new_password:pwdNew.value,confirm_password:pwdConfirm.value})});
    pwdMsg.textContent='密码已修改';pwdModal.classList.remove('show');}
  catch(e){pwdMsg.textContent=e.message}
};

loadAccounts();loadRuns();loadAudit();
</script></body></html>"""


def main():
    store.init_db()
    if not store.get_user(config.ADMIN_USER):
        store.set_user_password(config.ADMIN_USER, config.hash_password(config.ADMIN_PASSWORD))
    httpd = HTTPServer((config.HOST, config.PORT), ConsoleHandler)
    httpd.sessions = {}
    httpd.login_fails = {}
    print("Checkin console listening on %s:%d" % (config.HOST, config.PORT))
    httpd.serve_forever()


if __name__ == "__main__":
    main()
