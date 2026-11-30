# -*- coding: utf-8 -*-
"""Web 控制台：账号管理、官方页面手机号登录、签到调度、审计日志、后台改密。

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

import browser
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
        info["phone_tail"] = c.get("phone_tail", "")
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

    @property
    def browsers(self):
        return getattr(self.server, "browser", None)

    # ------------------------------------------------------------------ GET
    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        q = urllib.parse.parse_qs(parsed.query)

        if path == "/login":
            if self._session()[1]:
                self.redirect("/")
            else:
                self._send(200, LOGIN_HTML.replace("__VER__", config.APP_VERSION))
            return
        if path == "/logout":
            sid, _ = self._session()
            if sid:
                self.server.sessions.pop(sid, None)
            store.audit(config.ADMIN_USER, self.client_ip(), "logout", "", "ok")
            self.redirect("/login")
            return
        if not self.require_auth(api=path.startswith("/api")):
            return

        if path == "/":
            _, sess = self._session()
            html = DASHBOARD_HTML.replace("__CSRF__", sess["csrf"]).replace("__VER__", config.APP_VERSION)
            self._send(200, html)
        elif path == "/api/accounts":
            self.send_json({"ok": True, "accounts": [mask_credential(a) for a in store.list_accounts()]})
        elif path == "/api/runs":
            aid = q.get("account_id", [None])[0]
            runs = store.list_runs(int(aid) if aid else None, limit=200)
            self.send_json({"ok": True, "runs": runs})
        elif path == "/api/audit":
            self.send_json({"ok": True, "audit": store.list_audit(limit=200)})
        elif path == "/api/auth/poll":
            state = q.get("state", [""])[0]
            self._poll_oauth(state)
        elif path == "/api/login/browser/frame":
            self._browser_frame(q.get("sid", [""])[0])
        elif path == "/api/login/browser/status":
            self._browser_status(q.get("sid", [""])[0])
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

        if path == "/api/login/browser/start":
            self._browser_start(body)
            return
        if path == "/api/login/browser/input":
            self._browser_input(body)
            return
        if path == "/api/login/browser/finish":
            self._browser_finish(body)
            return
        if path == "/api/login/browser/close":
            self._browser_close(body)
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
        label = str(body.get("label", "")).strip() or "WorkBuddy-授权号"
        if platform != "workbuddy":
            self.send_json({"ok": False, "error": "当前仅 WorkBuddy 支持授权链接；豆包请使用手机号登录"}, 400)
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

    # ------------------------------------------------- 手机号 / 扫码 登录
    def _browser_start(self, body):
        mgr = self.browsers
        if not config.BROWSER_ENABLED or mgr is None:
            self.send_json({"ok": False, "error": "服务器未启用页面登录功能"}, 503)
            return
        if not mgr.available():
            self.send_json({"ok": False,
                            "error": "服务器未安装 Chromium，请先在服务器执行 tools/install-browser.sh"}, 503)
            return
        platform = str(body.get("platform", "doubao"))
        if platform not in ("doubao",):
            self.send_json({"ok": False, "error": "当前仅豆包支持手机号登录"}, 400)
            return
        label = str(body.get("label", "")).strip() or "豆包-手机号登录"
        try:
            res = mgr.start(platform, label)
        except browser.BrowserError as e:
            store.audit(config.ADMIN_USER, self.client_ip(), "browser_start", label, "fail", str(e))
            self.send_json({"ok": False, "error": str(e)}, 500)
            return
        store.audit(config.ADMIN_USER, self.client_ip(), "browser_start", label, "ok", res["sid"][:8])
        self.send_json({"ok": True, "sid": res["sid"], "width": 780, "height": 560})

    def _browser_frame(self, sid):
        if not sid:
            self._send(400, "缺少会话", "text/plain; charset=utf-8")
            return
        try:
            sess = self.browsers.get(sid)
            data = sess.screenshot()
        except browser.BrowserError as e:
            self._send(410, str(e), "text/plain; charset=utf-8")
            return
        except Exception as e:
            self._send(500, "截图失败: %s" % e, "text/plain; charset=utf-8")
            return
        self.send_response(200)
        self.send_header("Content-Type", "image/jpeg")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        for k, v in config.SECURITY_HEADERS.items():
            if k == "Content-Security-Policy":
                continue
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _browser_status(self, sid):
        try:
            sess = self.browsers.get(sid)
        except browser.BrowserError as e:
            self.send_json({"ok": False, "error": str(e)}, 404)
            return
        url, title = sess.info()
        logged = bool(sess.login_cookie_header())
        self.send_json({"ok": True, "url": url, "title": title, "logged_in": logged,
                        "ready": sess.ready(), "age": int(time.time() - sess.created)})

    def _browser_input(self, body):
        sid = str(body.get("sid", ""))
        ev = body.get("event") or {}
        try:
            sess = self.browsers.get(sid)
            kind = ev.get("type")
            if kind == "click":
                sess.click(float(ev.get("x", 0)), float(ev.get("y", 0)))
            elif kind == "drag":
                sess.drag(float(ev.get("x1", 0)), float(ev.get("y1", 0)),
                          float(ev.get("x2", 0)), float(ev.get("y2", 0)))
            elif kind == "wheel":
                sess.wheel(float(ev.get("x", 0)), float(ev.get("y", 0)), float(ev.get("dy", 0)))
            elif kind == "text":
                sess.text(str(ev.get("value", "")))
            elif kind == "submit_phone":
                phone = "".join(ch for ch in str(ev.get("value", "")) if ch.isdigit())[:11]
                if len(phone) != 11:
                    self.send_json({"ok": False, "error": "请输入 11 位手机号"}, 400)
                    return
                res = sess.submit_phone(phone)
                if res == "no-input":
                    self.send_json({"ok": False, "error": "页面上没找到手机号输入框，请刷新页面重试"}, 400)
                    return
                self.send_json({"ok": True, "page": res})
                return
            elif kind == "submit_code":
                code = "".join(ch for ch in str(ev.get("value", "")) if ch.isalnum())[:8]
                if not code:
                    self.send_json({"ok": False, "error": "请输入短信验证码"}, 400)
                    return
                res = sess.submit_code(code)
                if res == "no-input":
                    self.send_json({"ok": False, "error": "页面上没找到验证码输入框，请在画面中手动填写"}, 400)
                    return
                self.send_json({"ok": True, "page": res})
                return
            elif kind == "key":
                sess.key(str(ev.get("name", "Enter")))
            elif kind == "reload":
                sess.navigate(sess.url or "https://accounts.doubao.com/")
            else:
                self.send_json({"ok": False, "error": "未知操作"}, 400)
                return
        except browser.BrowserError as e:
            self.send_json({"ok": False, "error": str(e)}, 400)
            return
        self.send_json({"ok": True})

    def _browser_finish(self, body):
        sid = str(body.get("sid", ""))
        label = str(body.get("label", "")).strip()
        note = str(body.get("note", ""))[:200]
        try:
            sess = self.browsers.get(sid)
        except browser.BrowserError as e:
            self.send_json({"ok": False, "error": str(e)}, 404)
            return
        cookie = sess.login_cookie_header()
        if not cookie:
            self.send_json({"ok": False, "error": "尚未检测到登录完成，请先在页面里完成手机号验证码登录"}, 400)
            return
        if sess.platform == "doubao" and "www.doubao.com" not in (sess.url or ""):
            # 登录页在 accounts 域，先去主站让 .doubao.com 的 sessionid 真正落地再采集
            try:
                sess.navigate("https://www.doubao.com/chat/")
                time.sleep(4)
            except Exception:
                pass
            cookie = sess.login_cookie_header() or cookie
        if len(label) > 64:
            self.send_json({"ok": False, "error": "备注名过长（≤64 字符）"}, 400)
            return
        label = label or sess.label or "豆包-手机号登录"
        cred = {"cookie": cookie, "login": "sms-browser", "captured_at": int(time.time())}
        aid = store.add_account("doubao", label, "sms", cred, note or "手机号验证码登录")
        store.audit(config.ADMIN_USER, self.client_ip(), "account_add", "账号#%d %s" % (aid, label),
                     "ok", "doubao/sms")
        self.browsers.close(sid)
        self.send_json({"ok": True, "id": aid, "label": label})

    def _browser_close(self, body):
        sid = str(body.get("sid", ""))
        if self.browsers:
            self.browsers.close(sid)
        self.send_json({"ok": True})

    # ------------------------------------------------------------- add account
    def _add_account(self, body):
        platform = str(body.get("platform", ""))
        label = str(body.get("label", "")).strip() or ("豆包-新账号" if platform == "doubao" else "WorkBuddy-新账号")
        method = str(body.get("method", "cookie"))
        note = str(body.get("note", ""))[:200]
        raw = str(body.get("credential", "")).strip()

        if platform not in ("doubao", "workbuddy"):
            self.send_json({"ok": False, "error": "平台必须为 doubao / workbuddy"}, 400)
            return
        if len(label) > 64:
            self.send_json({"ok": False, "error": "备注名过长（≤64 字符）"}, 400)
            return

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
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>签到控制台 · 登录</title><style>
*{box-sizing:border-box}
:root{--bg:#05080c;--panel:#0d141d;--line:#1b2836;--text:#dfe8f2;--dim:#8fa0b5;--accent:#22d3ee;--bad:#ff7186}
body{margin:0;min-height:100vh;background:var(--bg);color:var(--text);font-family:-apple-system,"Segoe UI","Microsoft YaHei",sans-serif;display:flex;align-items:center;justify-content:center;overflow:hidden}
body:before{content:"";position:fixed;inset:-40%;background:
 radial-gradient(circle at 18% 22%,rgba(34,211,238,.13),transparent 42%),
 radial-gradient(circle at 82% 78%,rgba(14,165,183,.10),transparent 46%),
 linear-gradient(rgba(34,211,238,.035) 1px,transparent 1px),
 linear-gradient(90deg,rgba(34,211,238,.035) 1px,transparent 1px);
 background-size:auto,auto,42px 42px,42px 42px;transform:rotate(0deg);pointer-events:none}
.card{position:relative;width:372px;background:linear-gradient(180deg,#101a25,#0b121a);border:1px solid var(--line);border-radius:16px;padding:30px 28px 22px;box-shadow:0 24px 60px rgba(0,0,0,.55)}
.brand{display:flex;align-items:center;gap:9px;font-size:11px;letter-spacing:.16em;color:var(--accent);font-weight:600}
.dot{width:7px;height:7px;border-radius:50%;background:var(--accent);box-shadow:0 0 12px var(--accent)}
h1{font-size:20px;margin:16px 0 6px;font-weight:650}
.sub{font-size:12.5px;color:var(--dim);margin:0 0 22px}
label{display:block;font-size:12px;color:var(--dim);margin:14px 0 6px}
input{width:100%;padding:11px 12px;background:#080e15;border:1px solid #1e2d3d;border-radius:9px;color:var(--text);font-size:14px;outline:none}
input:focus{border-color:var(--accent);box-shadow:0 0 0 3px rgba(34,211,238,.12)}
button{width:100%;margin-top:22px;padding:11px;border:0;border-radius:9px;background:linear-gradient(135deg,#22d3ee,#0ea5b7);color:#04141a;font-size:14px;font-weight:700;letter-spacing:.04em;cursor:pointer}
button:hover{filter:brightness(1.06)}
.err{color:var(--bad);font-size:12.5px;min-height:18px;margin-top:10px}
.foot{margin-top:18px;padding-top:14px;border-top:1px solid #16212c;font-size:11px;color:#5d6b7d;display:flex;justify-content:space-between}
</style></head><body>
<div class="card">
<div class="brand"><span class="dot"></span>CHECKIN CONSOLE</div>
<h1>登录签到控制台</h1>
<p class="sub">自动签到 · 审计留痕 · 自托管</p>
<form id="f">
<label>账号</label><input name="username" autocomplete="username" placeholder="admin">
<label>密码</label><input name="password" type="password" autocomplete="current-password" placeholder="请输入密码">
<button type="submit">进入控制台</button>
<div class="err" id="err"></div>
</form>
<div class="foot"><span>v__VER__</span><span>仅限授权管理员</span></div>
</div>
<script>
var f=document.getElementById('f'),err=document.getElementById('err');
f.onsubmit=async function(e){e.preventDefault();err.textContent='';
var b={username:f.username.value,password:f.password.value};
var r=await fetch('/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(b)});
if(r.ok){location.href='/'}else{var j=await r.json().catch(function(){return{}});err.textContent=j.error||'登录失败'}};
</script></body></html>"""


DASHBOARD_HTML = """<!doctype html><html lang="zh"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>签到控制台</title><style>
*{box-sizing:border-box}
:root{--bg:#05080c;--bg2:#080d13;--panel:#0d141d;--panel2:#111a25;--line:#1b2836;--line2:#233345;
--text:#dfe8f2;--dim:#8fa0b5;--mute:#61718a;--accent:#22d3ee;--accent2:#0ea5b7;
--ok:#3ddc97;--bad:#ff7186;--warn:#f5c451}
html,body{height:100%}
body{margin:0;background:var(--bg);color:var(--text);font-family:-apple-system,"Segoe UI","Microsoft YaHei",sans-serif;font-size:14px}
a{color:inherit;text-decoration:none}
button{font-family:inherit}
.sidebar{position:fixed;left:0;top:0;bottom:0;width:228px;background:linear-gradient(180deg,#0a1219,#070c11);border-right:1px solid var(--line);padding:22px 16px;display:flex;flex-direction:column}
.brand{display:flex;align-items:center;gap:9px;padding:0 6px 20px}
.dot{width:8px;height:8px;border-radius:50%;background:var(--accent);box-shadow:0 0 12px var(--accent)}
.brand b{font-size:14px;letter-spacing:.04em}
.brand .v{font-size:10px;color:var(--mute);border:1px solid var(--line);border-radius:6px;padding:1px 5px;margin-left:auto}
.nav{display:flex;flex-direction:column;gap:3px;margin-top:6px}
.nav a{display:flex;align-items:center;gap:10px;padding:9px 11px;border-radius:9px;font-size:13px;color:var(--dim);border:1px solid transparent;cursor:pointer}
.nav a:hover{background:#0e1822;color:var(--text)}
.nav a.active{background:linear-gradient(90deg,rgba(34,211,238,.14),rgba(34,211,238,.02));border-color:rgba(34,211,238,.28);color:#d7f7ff}
.nav i{width:6px;height:6px;border-radius:2px;background:#2b3d4f;display:inline-block}
.nav a.active i{background:var(--accent);box-shadow:0 0 8px var(--accent)}
.side-foot{margin-top:auto;border-top:1px solid var(--line);padding-top:14px;font-size:12px;color:var(--mute)}
.side-foot .u{display:flex;align-items:center;gap:8px;color:var(--dim);margin-bottom:10px}
.avatar{width:26px;height:26px;border-radius:50%;background:linear-gradient(135deg,#22d3ee,#0e7490);display:flex;align-items:center;justify-content:center;font-size:12px;color:#04141a;font-weight:700}
.main{margin-left:228px;padding:26px 30px 60px}
.page{display:none}
.page.on{display:block}
.quick{display:flex;gap:10px;flex-wrap:wrap;margin-top:6px}
.top{display:flex;align-items:flex-end;justify-content:space-between;gap:16px;margin-bottom:20px}
.top h1{margin:0;font-size:22px;font-weight:650;letter-spacing:.01em}
.top p{margin:6px 0 0;color:var(--mute);font-size:12.5px}
.grid{display:grid;grid-template-columns:repeat(4,1fr);gap:14px;margin-bottom:18px}
.stat{background:linear-gradient(180deg,#101a24,#0b121a);border:1px solid var(--line);border-radius:13px;padding:15px 16px}
.stat .k{font-size:11.5px;color:var(--mute);letter-spacing:.06em}
.stat .n{font-size:26px;font-weight:650;margin-top:8px;font-variant-numeric:tabular-nums}
.stat .s{font-size:11.5px;color:var(--dim);margin-top:5px}
.stat.c1{border-color:rgba(34,211,238,.3)}.stat.c1 .n{color:#8ee9f7}
.stat.c2 .n{color:var(--ok)}.stat.c3 .n{color:var(--bad)}
.card{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:18px 20px;margin-bottom:18px}
.card h2{font-size:14.5px;margin:0 0 14px;font-weight:600;letter-spacing:.02em}
.card h2 em{font-style:normal;color:var(--mute);font-weight:400;font-size:12px;margin-left:8px}
.row{display:flex;gap:10px;align-items:center;flex-wrap:wrap}
.between{justify-content:space-between}
.right{margin-left:auto}
input,select,textarea{background:#080e15;border:1px solid #1e2d3d;color:var(--text);border-radius:9px;padding:9px 11px;font-size:13px;outline:none;font-family:inherit}
input:focus,select:focus,textarea:focus{border-color:var(--accent);box-shadow:0 0 0 3px rgba(34,211,238,.1)}
textarea{width:100%;min-height:86px;font-family:ui-monospace,Consolas,monospace;font-size:12.5px}
select{min-width:120px}
.btn{padding:9px 15px;border:1px solid transparent;border-radius:9px;background:linear-gradient(135deg,#22d3ee,#0ea5b7);color:#04141a;font-size:13px;font-weight:650;cursor:pointer}
.btn:hover{filter:brightness(1.07)}
.btn.ghost{background:#0e1822;border-color:var(--line2);color:var(--dim);font-weight:500}
.btn.ghost:hover{color:var(--text);border-color:#2d4256}
.btn.danger{background:#150d10;border-color:#5b2430;color:#ff8b9a}
.btn.sm{padding:5px 10px;font-size:12px;border-radius:7px}
.tabs{display:flex;gap:6px;background:#0a1219;border:1px solid var(--line);border-radius:11px;padding:4px;margin-bottom:14px;width:fit-content}
.tab{padding:7px 14px;border-radius:8px;font-size:12.5px;color:var(--dim);cursor:pointer;border:0;background:transparent}
.tab.active{background:rgba(34,211,238,.13);color:#a9f0fb;box-shadow:inset 0 0 0 1px rgba(34,211,238,.3)}
table{width:100%;border-collapse:collapse;font-size:13px}
th,td{padding:10px 9px;text-align:left;border-bottom:1px solid #131f2a;vertical-align:middle}
th{color:var(--mute);font-weight:500;font-size:11.5px;letter-spacing:.05em;white-space:nowrap}
tbody tr:hover{background:#0b141d}
.tag{display:inline-flex;align-items:center;gap:6px;padding:3px 9px;border-radius:999px;font-size:11.5px;border:1px solid transparent;white-space:nowrap}
.tag:before{content:"";width:5px;height:5px;border-radius:50%}
.tag.ok{background:rgba(61,220,151,.1);border-color:rgba(61,220,151,.28);color:#8bf0c2}
.tag.ok:before{background:var(--ok)}
.tag.bad{background:rgba(255,113,134,.1);border-color:rgba(255,113,134,.28);color:#ffa8b4}
.tag.bad:before{background:var(--bad)}
.tag.muted{background:#101a24;border-color:#22303f;color:var(--mute)}
.tag.muted:before{background:#3a4a5c}
.mono{font-family:ui-monospace,Consolas,monospace;font-size:12px;color:var(--dim)}
.nw{white-space:nowrap}
.hint{background:#0a1219;border-left:2px solid var(--accent);border-radius:0 9px 9px 0;padding:10px 13px;font-size:12.5px;color:#9fb0c3;line-height:1.7;margin:10px 0}
details{margin:8px 0}
summary{cursor:pointer;color:#7fd8e6;font-size:12.5px}
.detail{white-space:pre-wrap;background:#070c11;border:1px solid #14202b;border-radius:8px;padding:9px;font-size:11.5px;color:var(--mute);margin-top:4px;max-height:120px;overflow:auto}
.empty{color:var(--mute);font-size:12.5px;padding:18px 4px}
.modal{position:fixed;inset:0;background:rgba(2,5,8,.72);backdrop-filter:blur(6px);display:none;align-items:center;justify-content:center;padding:24px;z-index:50}
.modal.show{display:flex}
.box{background:linear-gradient(180deg,#101a24,#0b121a);border:1px solid var(--line2);border-radius:16px;padding:22px;width:380px;max-height:92vh;overflow:auto;box-shadow:0 30px 80px rgba(0,0,0,.6)}
.box.wide{width:min(980px,94vw)}
.steps{font-size:12px;color:var(--mute);line-height:1.8;margin-bottom:10px}
.steps b{color:#9fe9f4;font-weight:600}
.stage{position:relative;background:#04070a;border:1px solid var(--line);border-radius:10px;overflow:hidden;margin:10px 0}
.stage img{display:block;margin:0 auto;max-width:100%;max-height:calc(80vh - 170px);width:auto;height:auto;cursor:crosshair;user-select:none}
.loading{position:absolute;inset:0;display:flex;align-items:center;justify-content:center;background:#04070a;color:#61718a;font-size:12.5px}
.bwstat{font-size:11.5px;color:var(--mute);margin-top:8px;font-family:ui-monospace,Consolas,monospace;min-height:16px;word-break:break-all}
.msg{font-size:12.5px;margin-top:8px;min-height:18px}
.toast{position:fixed;right:26px;bottom:26px;z-index:80;max-width:360px;padding:11px 16px;border-radius:11px;
  background:#10202b;border:1px solid rgba(34,211,238,.35);color:#bff2fb;font-size:12.5px;
  box-shadow:0 12px 40px rgba(0,0,0,.55);opacity:0;transform:translateY(8px);transition:.18s;pointer-events:none}
.toast.show{opacity:1;transform:none}
.toast.bad{border-color:rgba(255,113,134,.45);color:#ffc2cb;background:#1b1013}
.modal-foot{display:flex;gap:10px;margin-top:14px}
</style></head><body>

<div class="sidebar">
  <div class="brand"><span class="dot"></span><b>签到控制台</b><span class="v">v__VER__</span></div>
  <div class="nav">
    <a class="active" data-sec="page-overview"><i></i>概览</a>
    <a data-sec="page-connect"><i></i>账号接入</a>
    <a data-sec="page-logs"><i></i>签到日志</a>
    <a data-sec="page-audit"><i></i>操作审计</a>
  </div>
  <div class="side-foot">
    <div class="u"><span class="avatar">A</span><span>admin</span></div>
    <div class="row"><button class="btn ghost sm" id="btnPwd">修改密码</button><button class="btn ghost sm" id="btnOut">退出</button></div>
  </div>
</div>

<div class="main">
  <section class="page on" id="page-overview">
    <div class="top">
      <div><h1>签到概览</h1><p>账号数量、今日执行结果与最近一次签到</p></div>
      <div class="row"><button class="btn" id="runAll">全部立即签到</button></div>
    </div>
    <div class="grid">
      <div class="stat c1"><div class="k">账号总数</div><div class="n" id="stTotal">0</div><div class="s" id="stEnabled">启用 0</div></div>
      <div class="stat c2"><div class="k">今日成功</div><div class="n" id="stOk">0</div><div class="s">今日 0 点起</div></div>
      <div class="stat c3"><div class="k">今日失败</div><div class="n" id="stBad">0</div><div class="s">需要关注</div></div>
      <div class="stat"><div class="k">最近执行</div><div class="n" style="font-size:15px" id="stLast">-</div><div class="s" id="stLastS">尚无记录</div></div>
    </div>
    <div class="card">
      <div class="row between"><h2 style="margin:0">快捷入口<em>按需跳转</em></h2></div>
      <div class="quick">
        <button class="btn ghost" data-go="page-connect">添加 / 管理账号</button>
        <button class="btn ghost" data-go="page-logs">查看签到日志</button>
        <button class="btn ghost" data-go="page-audit">查看操作审计</button>
      </div>
    </div>
  </section>

  <section class="page" id="page-connect">
    <div class="top"><div><h1>账号接入</h1><p>手机号验证码登录、WorkBuddy 授权或手工导入凭证</p></div></div>
    <div class="card">
      <h2>添加账号<em>手机号验证码 / 授权链接 / 手工导入</em></h2>
      <div class="tabs">
        <button class="tab active" data-tab="phone">手机号登录（推荐）</button>
        <button class="tab" data-tab="oauth">WorkBuddy 授权</button>
        <button class="tab" data-tab="cookie">Cookie / 令牌导入</button>
      </div>

    <div id="pane-phone">
      <div class="hint">在控制台内直接打开<b>官方登录页</b>：输入手机号 → 点「下一步 / 获取验证码」→ 填写收到的短信验证码 → 登录成功后自动保存会话，无需再手工复制 Cookie。</div>
      <div class="row mt">
        <input id="phLabel" placeholder="备注名，如 豆包-小号" style="width:240px">
        <button class="btn" id="phStart">打开登录页</button>
        <span class="mono" id="phMsg"></span>
      </div>
    </div>

    <div id="pane-oauth" style="display:none">
      <div class="hint">生成官方授权链接 → 在新窗口完成 WorkBuddy 登录 → 本页自动轮询并保存登录态。</div>
      <div class="row mt">
        <input id="oaLabel" placeholder="备注名，如 WorkBuddy-主号" style="width:240px">
        <button class="btn" id="oaStart">生成授权链接</button>
        <span class="mono" id="oaMsg"></span>
      </div>
      <div id="oaLink" class="hint" style="display:none"></div>
    </div>

    <div id="pane-cookie" style="display:none">
      <div class="row">
        <select id="ckPlatform"><option value="doubao">豆包</option><option value="workbuddy">WorkBuddy / CodeBuddy</option></select>
        <select id="ckMethod"><option value="cookie">Cookie 串</option><option value="token">令牌 JSON / Bearer</option><option value="upstream">复用服务器既有凭证</option></select>
        <input id="ckLabel" placeholder="备注名" style="width:200px">
      </div>
      <div style="margin-top:10px"><textarea id="ckCred" placeholder="豆包：粘贴浏览器完整 Cookie 串；WorkBuddy：粘贴令牌 JSON 或 accessToken"></textarea></div>
      <div class="hint">凭证仅加密保存在服务器，列表只展示脱敏前缀，不会回显明文。</div>
      <details><summary>豆包 Cookie 从哪里来</summary>
        <div class="hint">Chrome/Edge 打开 doubao.com 并登录 → F12 网络面板 → 任选一条发往 doubao.com 的请求 → 复制完整 Cookie。</div>
      </details>
      <div class="row mt"><button class="btn" id="ckSave">保存账号</button><span class="mono" id="ckMsg"></span></div>
    </div>
    </div>

    <div class="card">
      <div class="row between"><h2 style="margin:0">账号列表<em>凭证脱敏展示</em></h2></div>
      <table style="margin-top:12px"><thead><tr><th>ID</th><th>平台</th><th>备注</th><th>接入方式</th><th>最近状态</th><th>最近结果</th><th>最近时间</th><th style="text-align:right">操作</th></tr></thead>
      <tbody id="accBody"></tbody></table>
      <div class="empty" id="accEmpty" style="display:none">还没有账号，先在上面添加一个。</div>
    </div>
  </section>

  <section class="page" id="page-logs">
    <div class="top"><div><h1>签到日志</h1><p>最近 200 条执行记录，可按账号筛选</p></div></div>
    <div class="card">
      <div class="row between"><h2 style="margin:0">执行记录<em>最近 200 条</em></h2><select id="logFilter"><option value="">全部账号</option></select></div>
      <table style="margin-top:12px"><thead><tr><th>时间</th><th>状态</th><th>结果</th><th>额度</th><th>详情</th></tr></thead>
      <tbody id="runBody"></tbody></table>
    </div>
  </section>

  <section class="page" id="page-audit">
    <div class="top"><div><h1>操作审计</h1><p>登录、改密、账号与签到操作留痕</p></div></div>
    <div class="card">
      <table><thead><tr><th>时间</th><th>用户</th><th>来源 IP</th><th>动作</th><th>对象</th><th>结果</th></tr></thead>
      <tbody id="auditBody"></tbody></table>
    </div>
  </section>
</div>

<div class="modal" id="pwdModal"><div class="box">
  <h2 style="margin-top:0">修改密码</h2>
  <input id="pwdOld" type="password" placeholder="原密码" style="width:100%;margin-bottom:9px">
  <input id="pwdNew" type="password" placeholder="新密码（≥12 位，含大小写/数字/符号）" style="width:100%;margin-bottom:9px">
  <input id="pwdConfirm" type="password" placeholder="确认新密码" style="width:100%">
  <div class="msg" id="pwdMsg"></div>
  <div class="modal-foot"><button class="btn" id="pwdSave">保存</button><button class="btn ghost" id="pwdCancel">取消</button></div>
</div></div>

<div class="modal" id="editModal"><div class="box">
  <h2 style="margin-top:0">编辑账号</h2>
  <div style="font-size:12px;color:#61718a;margin-bottom:10px" id="edWho">-</div>
  <input id="edLabel" placeholder="备注名" style="width:100%;margin-bottom:9px">
  <input id="edNote" placeholder="备注（可选）" style="width:100%">
  <div class="msg" id="edMsg"></div>
  <div class="modal-foot"><button class="btn" id="edSave">保存</button><button class="btn ghost" id="edCancel">取消</button></div>
</div></div>

<div class="toast" id="toast"></div>

<div class="modal" id="bwModal"><div class="box wide">
  <div class="row between"><h2 style="margin:0">手机号登录 · 官方页面</h2><button class="btn ghost sm" id="bwCancel">关闭</button></div>
  <div class="steps">① 在下方页面输入手机号　② 勾选「已阅读并同意」后点「下一步 / 获取验证码」　③ 填写短信验证码　④ 登录成功自动保存。<b>也可扫码登录；滑块等安全验证同样在这里完成。</b></div>
  <div class="stage"><img id="bwImg" alt="官方登录页"><div class="loading" id="bwLoading">正在启动浏览器…</div></div>
  <div class="row">
    <input id="bwPhone" placeholder="手机号（11 位）" maxlength="11" style="width:180px">
    <button class="btn" id="bwPhoneSend">① 填入并获取验证码</button>
    <input id="bwCode" placeholder="短信验证码" maxlength="8" style="width:130px">
    <button class="btn" id="bwCodeSend">② 提交验证码登录</button>
  </div>
  <div class="row" style="margin-top:8px">
    <input id="bwText" placeholder="也可以逐字填入页面（回车即发送）" style="flex:1;min-width:220px">
    <button class="btn ghost sm" id="bwSend">填入</button>
    <button class="btn ghost sm" id="bwBack">退格</button>
    <button class="btn ghost sm" id="bwReload">刷新页面</button>
  </div>
  <div class="row" style="margin-top:10px">
    <input id="bwLabel" placeholder="账号备注名，如 豆包-小号" style="width:220px">
    <button class="btn primary" id="bwFinish">保存并完成</button>
    <span class="msg" id="bwMsg"></span>
  </div>
  <div class="bwstat" id="bwStatus"></div>
</div></div>

<script>
var CSRF="__CSRF__";
function esc(s){return String(s==null?'':s).replace(/[&<>"']/g,function(c){return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]})}
var accounts=[];
async function api(url,opts){
  opts=opts||{};
  opts.headers=Object.assign({'X-CSRF-Token':CSRF},opts.headers||{});
  var r=await fetch(url,opts);var j=await r.json();
  if(!j.ok)throw new Error(j.error||'请求失败');return j;
}
function platName(p){return p==='doubao'?'豆包':'WorkBuddy'}
function methodName(m){return {sms:'手机号',cookie:'Cookie',token:'令牌',upstream:'复用凭证',oauth:'授权'}[m]||m}
function actName(a){return {
  login_success:'登录成功',login_fail:'登录失败',logout:'退出登录',password_change:'修改密码',
  account_add:'新增账号',account_update:'编辑账号',account_toggle:'启停账号',account_delete:'删除账号',
  manual_run:'手动签到',run_all:'批量签到',csrf_fail:'CSRF 拦截',
  browser_start:'打开登录页',oauth_start:'发起授权',oauth_done:'授权完成'
}[a]||a}
var toastTimer=null;
function toast(msg,ok){
  var el=document.getElementById('toast');
  el.textContent=msg;el.className='toast show'+(ok?'':' bad');
  clearTimeout(toastTimer);
  toastTimer=setTimeout(function(){el.className='toast'+(ok?'':' bad')},3200);
}
function tagCls(st){return ['签到成功','今日已签到'].indexOf(st)>=0?'ok':(st?'bad':'muted')}
function fmtTs(ts){return ts?new Date(ts*1000).toLocaleString('zh-CN',{hour12:false}):'-'}

async function loadAccounts(){
  var j=await api('/api/accounts');accounts=j.accounts;
  var tb=document.getElementById('accBody');tb.innerHTML='';
  var sel=document.getElementById('logFilter');var cur=sel.value;
  sel.innerHTML='<option value="">全部账号</option>';
  accounts.forEach(function(a){
    var tr=document.createElement('tr');
    var st=a.last_status||'未签到';
    tr.innerHTML='<td class="mono">#'+a.id+'</td><td>'+platName(a.platform)+'</td><td>'+esc(a.label)+'</td>'
      +'<td class="mono">'+esc(methodName(a.method))+'</td>'
      +'<td><span class="tag '+tagCls(a.last_status)+'">'+esc(st)+'</span></td>'
      +'<td class="mono">'+esc(a.last_summary||'-')+'</td>'
      +'<td class="mono nw">'+fmtTs(a.last_run_at)+'</td>'
      +'<td style="text-align:right;white-space:nowrap">'
      +'<button class="btn ghost sm" data-act="run" data-id="'+a.id+'">签到</button> '
      +'<button class="btn ghost sm" data-act="update" data-id="'+a.id+'">编辑</button> '
      +'<button class="btn ghost sm" data-act="toggle" data-id="'+a.id+'">'+(a.enabled?'停用':'启用')+'</button> '
      +'<button class="btn danger sm" data-act="delete" data-id="'+a.id+'">删除</button></td>';
    tb.appendChild(tr);
    var o=document.createElement('option');o.value=a.id;o.textContent=platName(a.platform)+' · '+a.label;sel.appendChild(o);
  });
  if(cur)sel.value=cur;
  document.getElementById('accEmpty').style.display=accounts.length?'none':'block';
  document.getElementById('stTotal').textContent=accounts.length;
  document.getElementById('stEnabled').textContent='启用 '+accounts.filter(function(x){return x.enabled}).length;
  tb.querySelectorAll('button').forEach(function(b){b.onclick=function(){act(b.dataset.act,b.dataset.id)}});
  if(accounts.length){
    var last=accounts.filter(function(x){return x.last_run_at}).sort(function(a,b){return b.last_run_at-a.last_run_at})[0];
    document.getElementById('stLast').textContent=last?fmtTs(last.last_run_at).replace(/^\\d{4}\\//,''):'-';
    document.getElementById('stLastS').textContent=last?(platName(last.platform)+' · '+(last.last_status||'-')):'尚无记录';
  }else{
    document.getElementById('stLast').textContent='-';
    document.getElementById('stLastS').textContent='尚无记录';
  }
}

async function loadRuns(){
  var aid=document.getElementById('logFilter').value;
  var j=await api('/api/runs'+(aid?'?account_id='+aid:''));
  var tb=document.getElementById('runBody');tb.innerHTML='';
  var today=new Date();today.setHours(0,0,0,0);
  var okc=0,badc=0;
  j.runs.forEach(function(r){
    if(r.started_at*1000>=today.getTime()){if(r.ok)okc++;else badc++}
    var tr=document.createElement('tr');
    tr.innerHTML='<td class="mono nw">'+fmtTs(r.started_at)+'</td>'
      +'<td><span class="tag '+(r.ok?'ok':'bad')+'">'+esc(r.status)+'</span></td>'
      +'<td>'+esc(r.summary)+'</td><td class="mono nw">'+esc(r.credits||'-')+'</td>'
      +'<td>'+(r.detail?'<div class="detail">'+esc(r.detail)+'</div>':'-')+'</td>';
    tb.appendChild(tr);
  });
  document.getElementById('stOk').textContent=okc;
  document.getElementById('stBad').textContent=badc;
}

async function loadAudit(){
  var j=await api('/api/audit');
  var tb=document.getElementById('auditBody');tb.innerHTML='';
  j.audit.forEach(function(a){
    var tr=document.createElement('tr');
    tr.innerHTML='<td class="mono nw">'+fmtTs(a.ts)+'</td><td>'+esc(a.username||'-')+'</td>'
      +'<td class="mono nw">'+esc(a.ip||'-')+'</td><td>'+esc(actName(a.action))+'</td>'
      +'<td class="mono">'+esc(a.target||'-')+'</td>'
      +'<td><span class="tag '+(a.result==='ok'?'ok':'bad')+'">'+esc(a.result==='ok'?'成功':(a.result||'-'))+'</span></td>';
    tb.appendChild(tr);
  });
}

async function act(a,id){
  id=Number(id);
  if(a==='delete'&&!confirm('确认删除该账号及其日志？'))return;
  if(a==='update'){openEdit(id);return}
  try{
    if(a==='run'){
      var j=await api('/api/accounts/'+id+'/run',{method:'POST'});
      var r=j.result||{};
      toast((r.status||'已执行')+(r.summary?(' · '+r.summary):''), !!r.ok);
    }else if(a==='toggle'){
      await api('/api/accounts/'+id+'/toggle',{method:'POST'});
      toast('已切换账号状态',true);
    }else if(a==='delete'){
      await api('/api/accounts/'+id+'/delete',{method:'POST'});
      toast('账号已删除',true);
    }
  }catch(e){toast(e.message,false)}
  loadAccounts();loadRuns();loadAudit();
}

var ed={id:null};
function openEdit(id){
  id=Number(id);
  var cur=accounts.filter(function(x){return x.id===id})[0];
  if(!cur){toast('账号列表已变化，请刷新页面后重试',false);return}
  ed.id=id;
  document.getElementById('edWho').textContent='#'+cur.id+' · '+platName(cur.platform)+' · '+cur.label;
  document.getElementById('edLabel').value=cur.label||'';
  document.getElementById('edNote').value=cur.note||'';
  document.getElementById('edMsg').textContent='';
  document.getElementById('editModal').classList.add('show');
  document.getElementById('edLabel').focus();
}
document.getElementById('edCancel').onclick=function(){document.getElementById('editModal').classList.remove('show')};
['edLabel','edNote'].forEach(function(k){
  document.getElementById(k).addEventListener('keydown',function(e){
    if(e.key==='Enter'){e.preventDefault();document.getElementById('edSave').click()}
  });
});
document.getElementById('edSave').onclick=async function(){
  if(!ed.id)return;
  var label=document.getElementById('edLabel').value.trim();
  if(!label){document.getElementById('edMsg').style.color='#ffa8b4';document.getElementById('edMsg').textContent='备注名不能为空';return}
  try{
    await api('/api/accounts/'+ed.id+'/update',{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({label:label,note:document.getElementById('edNote').value})});
    document.getElementById('editModal').classList.remove('show');
    toast('已保存账号 #'+ed.id,true);loadAccounts();loadRuns();loadAudit();
  }catch(e){document.getElementById('edMsg').style.color='#ffa8b4';document.getElementById('edMsg').textContent=e.message}
};

document.getElementById('runAll').onclick=async function(){
  var btn=this;btn.disabled=true;btn.textContent='执行中…';
  try{var j=await api('/api/run/all',{method:'POST'});
    toast('执行完成：'+j.results.map(function(r){return platName(r.platform)+'/'+r.status}).join('；'),true);
    loadAccounts();loadRuns();loadAudit();
  }catch(e){toast(e.message,false)}finally{btn.disabled=false;btn.textContent='全部立即签到'}
};
document.getElementById('logFilter').onchange=loadRuns;

document.querySelectorAll('.tab').forEach(function(t){t.onclick=function(){
  document.querySelectorAll('.tab').forEach(function(x){x.classList.remove('active')});
  t.classList.add('active');
  ['phone','oauth','cookie'].forEach(function(k){
    document.getElementById('pane-'+k).style.display=t.dataset.tab===k?'':'none';
  });
}});

function showPage(id){
  document.querySelectorAll('.page').forEach(function(p){p.classList.toggle('on',p.id===id)});
  document.querySelectorAll('.nav a').forEach(function(a){a.classList.toggle('active',a.dataset.sec===id)});
  if(location.hash.slice(1)!==id)history.replaceState(null,'','#'+id);
}
document.querySelectorAll('.nav a').forEach(function(a){a.onclick=function(){showPage(a.dataset.sec)}});
document.querySelectorAll('[data-go]').forEach(function(b){b.onclick=function(){showPage(b.dataset.go)}});
if(location.hash&&document.getElementById(location.hash.slice(1)))showPage(location.hash.slice(1));

document.getElementById('btnOut').onclick=function(){location.href='/logout'};

// ---------------- 手机号登录（远程官方页面） ----------------
var bw={sid:null,img:null,timer:null,statusTimer:null,dragging:false,dragStart:null};
var bwEl={
  modal:document.getElementById('bwModal'),img:document.getElementById('bwImg'),
  loading:document.getElementById('bwLoading'),status:document.getElementById('bwStatus'),
  msg:document.getElementById('bwMsg'),label:document.getElementById('bwLabel'),
  text:document.getElementById('bwText'),phone:document.getElementById('bwPhone'),
  code:document.getElementById('bwCode')
};

function bwToast(m,ok){bwEl.msg.style.color=ok?'#8bf0c2':'#ffa8b4';bwEl.msg.textContent=m}

async function bwStart(){
  var label=document.getElementById('phLabel').value.trim();
  document.getElementById('phMsg').textContent='正在启动官方登录页…';
  bwEl.modal.classList.add('show');
  bwEl.loading.style.display='flex';bwEl.loading.textContent='正在启动浏览器…';
  bwEl.img.style.display='block';
  bwEl.status.textContent='启动浏览器…';
  try{
    var j=await api('/api/login/browser/start',{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({platform:'doubao',label:label})});
    bw.sid=j.sid;bwEl.label.value=label||'豆包-手机号登录';
    bwEl.loading.textContent='正在加载官方登录页（首次可能需要 30~60 秒）…';
    bwLoadFrame();bwPoll();
    bw.timer=setInterval(bwLoadFrame,1400);
    bw.statusTimer=setInterval(bwPoll,2200);
    document.getElementById('phMsg').textContent='';
  }catch(e){
    bwEl.status.textContent='';
    bwEl.loading.style.display='block';
    bwEl.loading.textContent=e.message;
    document.getElementById('phMsg').textContent=e.message;
  }
}

function bwLoadFrame(){
  if(!bw.sid)return;
  bwEl.img.src='/api/login/browser/frame?sid='+bw.sid+'&t='+Date.now();
}

async function bwPoll(){
  if(!bw.sid)return;
  try{
    var r=await fetch('/api/login/browser/status?sid='+bw.sid,{headers:{'X-CSRF-Token':CSRF}});
    var j=await r.json();
    if(!j.ok){bwEl.status.textContent=j.error||'';return}
    if(j.ready){bwEl.loading.style.display='none'}
    else{bwEl.loading.style.display='flex';bwEl.loading.textContent='正在加载官方登录页（首次可能需要 30~60 秒）…'}
    bwEl.status.textContent='页面: '+(j.title||'加载中')+'  |  '+(j.url||'').slice(0,90);
    if(j.logged_in){
      bwEl.status.textContent='已检测到登录成功，正在保存…';
      clearInterval(bw.statusTimer);bw.statusTimer=null;
      bwFinish(true);
    }
  }catch(e){}
}

async function bwInput(ev){
  if(!bw.sid)return;
  try{await api('/api/login/browser/input',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({sid:bw.sid,event:ev})})}catch(e){bwToast(e.message,false)}
}

function bwPoint(e){
  var r=bwEl.img.getBoundingClientRect();
  var sx=bwEl.img.naturalWidth/r.width, sy=bwEl.img.naturalHeight/r.height;
  return {x:Math.round((e.clientX-r.left)*sx),y:Math.round((e.clientY-r.top)*sy)};
}
bwEl.img.addEventListener('mousedown',function(e){
  e.preventDefault();var p=bwPoint(e);bw.dragging=true;bw.dragStart=p;
});
bwEl.img.addEventListener('mouseup',function(e){
  if(!bw.dragging)return;bw.dragging=false;
  var p=bwPoint(e),s=bw.dragStart;
  if(Math.abs(p.x-s.x)>6||Math.abs(p.y-s.y)>6){bwInput({type:'drag',x1:s.x,y1:s.y,x2:p.x,y2:p.y})}
  else{bwInput({type:'click',x:p.x,y:p.y})}
});
bwEl.img.addEventListener('wheel',function(e){
  e.preventDefault();var p=bwPoint(e);
  bwInput({type:'wheel',x:p.x,y:p.y,dy:e.deltaY});
},{passive:false});

document.getElementById('bwSend').onclick=function(){
  var v=bwEl.text.value;if(!v)return;
  bwInput({type:'text',value:v});bwEl.text.value='';
};
bwEl.text.addEventListener('keydown',function(e){
  if(e.key==='Enter'){e.preventDefault();document.getElementById('bwSend').click();}
});
document.getElementById('bwBack').onclick=function(){bwInput({type:'key',name:'Backspace'})};
document.getElementById('bwReload').onclick=function(){bwInput({type:'reload'});bwLoadFrame()};

document.getElementById('bwPhoneSend').onclick=async function(){
  var ph=(bwEl.phone.value||'').replace(/\D/g,'');
  if(ph.length!==11){bwToast('请输入 11 位手机号',false);bwEl.phone.focus();return}
  bwToast('正在填入手机号并请求验证码…',true);
  try{
    var j=await api('/api/login/browser/input',{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({sid:bw.sid,event:{type:'submit_phone',value:ph}})});
    bwToast(j.page&&j.page.indexOf('ok')===0?'已提交，等待官方下发短信验证码':'页面回应: '+(j.page||''),true);
    bwLoadFrame();
  }catch(e){bwToast(e.message+'（也可以直接在画面里手动操作）',false)}
};
document.getElementById('bwCodeSend').onclick=async function(){
  var cd=(bwEl.code.value||'').replace(/[^0-9a-zA-Z]/g,'');
  if(!cd){bwToast('请输入短信验证码',false);bwEl.code.focus();return}
  bwToast('正在提交验证码…',true);
  try{
    var j=await api('/api/login/browser/input',{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({sid:bw.sid,event:{type:'submit_code',value:cd}})});
    bwToast('已提交验证码，登录成功后会自动保存',true);
    bwLoadFrame();
  }catch(e){bwToast(e.message+'（也可以直接在画面里手动填写）',false)}
};
[bwEl.phone,bwEl.code].forEach(function(el){
  el.addEventListener('keydown',function(e){
    if(e.key==='Enter'){e.preventDefault();
      document.getElementById(el===bwEl.phone?'bwPhoneSend':'bwCodeSend').click();}
  });
});

async function bwFinish(auto){
  if(!bw.sid)return;
  try{
    var j=await api('/api/login/browser/finish',{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({sid:bw.sid,label:bwEl.label.value.trim()})});
    bwToast('已保存账号 #'+j.id+'（'+j.label+'）',true);
    bwStop();loadAccounts();loadRuns();loadAudit();
    setTimeout(function(){bwEl.modal.classList.remove('show')},900);
  }catch(e){
    bwToast(e.message,false);
    if(!auto&&bw.sid&&bw.statusTimer===null){bw.statusTimer=setInterval(bwPoll,2200)}
  }
}
document.getElementById('bwFinish').onclick=function(){bwFinish(false)};

function bwStop(){
  clearInterval(bw.timer);bw.timer=null;
  clearInterval(bw.statusTimer);bw.statusTimer=null;
  if(bw.sid){api('/api/login/browser/close',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({sid:bw.sid})}).catch(function(){});}
  bw.sid=null;
}
document.getElementById('bwCancel').onclick=function(){bwStop();bwEl.modal.classList.remove('show')};
document.getElementById('phStart').onclick=bwStart;

// WorkBuddy 授权链接
var pollTimer=null;
document.getElementById('oaStart').onclick=async function(){
  var label=document.getElementById('oaLabel').value.trim();
  document.getElementById('oaMsg').textContent='正在生成授权链接…';
  try{
    var j=await api('/api/auth/start',{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({platform:'workbuddy',label:label})});
    document.getElementById('oaMsg').textContent='请在官方页面完成登录';
    var link=document.getElementById('oaLink');link.style.display='block';
    link.innerHTML='授权链接：<a href="'+esc(j.auth_url)+'" target="_blank" rel="noopener noreferrer" style="color:#7fd8e6">'+esc(j.auth_url)+'</a>';
    if(pollTimer)clearInterval(pollTimer);
    pollTimer=setInterval(async function(){
      var p=await api('/api/auth/poll?state='+encodeURIComponent(j.state));
      if(p.status==='done'){clearInterval(pollTimer);document.getElementById('oaMsg').textContent='授权成功，已保存账号';loadAccounts();loadRuns();loadAudit();}
      else if(p.status==='expired'){clearInterval(pollTimer);document.getElementById('oaMsg').textContent='授权链接已过期，请重新生成';}
    },3000);
  }catch(e){document.getElementById('oaMsg').textContent=e.message}
};

document.getElementById('ckSave').onclick=async function(){
  var body={platform:document.getElementById('ckPlatform').value,label:document.getElementById('ckLabel').value,
    method:document.getElementById('ckMethod').value,credential:document.getElementById('ckCred').value};
  try{await api('/api/accounts',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
    document.getElementById('ckMsg').textContent='已保存';
    document.getElementById('ckCred').value='';loadAccounts();loadAudit();}
  catch(e){document.getElementById('ckMsg').textContent=e.message}
};

document.getElementById('btnPwd').onclick=function(){document.getElementById('pwdModal').classList.add('show');document.getElementById('pwdMsg').textContent='';};
document.getElementById('pwdCancel').onclick=function(){document.getElementById('pwdModal').classList.remove('show')};
document.getElementById('pwdSave').onclick=async function(){
  try{await api('/api/password',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({old_password:document.getElementById('pwdOld').value,
      new_password:document.getElementById('pwdNew').value,confirm_password:document.getElementById('pwdConfirm').value})});
    document.getElementById('pwdMsg').textContent='密码已修改';
    document.getElementById('pwdModal').classList.remove('show');}
  catch(e){document.getElementById('pwdMsg').textContent=e.message}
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
    httpd.browser = browser.Manager(config.CHROME_BIN, config.BROWSER_PORT, config.BROWSER_DATA,
                                    idle=config.BROWSER_IDLE, lifetime=config.BROWSER_LIFETIME)
    print("Checkin console listening on %s:%d" % (config.HOST, config.PORT))
    httpd.serve_forever()


if __name__ == "__main__":
    main()
