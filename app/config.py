# -*- coding: utf-8 -*-
"""控制台配置与口令策略。所有敏感项均可通过环境变量覆盖。"""
import hashlib
import hmac
import os
import re

HOST = os.environ.get("CHECKIN_HOST", "0.0.0.0")
PORT = int(os.environ.get("CHECKIN_PORT", "8910"))

ADMIN_USER = os.environ.get("CHECKIN_ADMIN_USER", "admin")
# 初始口令：生产环境务必通过 CHECKIN_ADMIN_PASSWORD 环境变量设置，首次登录后立即在页面修改。
ADMIN_PASSWORD = os.environ.get("CHECKIN_ADMIN_PASSWORD", "changeme-on-first-login")
_PASSWORD_SALT_RAW = os.environ.get("CHECKIN_PASSWORD_SALT", "checkin-console-static-salt")
PASSWORD_SALT = _PASSWORD_SALT_RAW.encode("utf-8")
PBKDF2_ROUNDS = 120000

APP_VERSION = "2.2.1"

# 官方登录页远程浏览器（手机号 + 验证码 / 扫码登录）
BROWSER_ENABLED = os.environ.get("CHECKIN_BROWSER_ENABLED", "1") == "1"
CHROME_BIN = os.environ.get("CHECKIN_CHROME_BIN", "/opt/checkin-browser/chrome-linux/chrome")
BROWSER_PORT = int(os.environ.get("CHECKIN_BROWSER_PORT", "9223"))
BROWSER_DATA = os.environ.get("CHECKIN_BROWSER_DATA", "/opt/checkin/data/browser")
BROWSER_IDLE = int(os.environ.get("CHECKIN_BROWSER_IDLE", "600"))
BROWSER_LIFETIME = int(os.environ.get("CHECKIN_BROWSER_LIFETIME", "1500"))

# 会话：空闲超时 30 分钟，绝对超时 12 小时
SESSION_IDLE = 30 * 60
SESSION_ABSOLUTE = 12 * 3600

# 登录失败锁定：同一账号+IP 连续 5 次，锁定 10 分钟
LOGIN_MAX_FAIL = 5
LOGIN_LOCK_SECONDS = 10 * 60

PASSWORD_MIN_LEN = 12
_PASSWORD_RE = re.compile(r"^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z0-9]).{%d,}$" % PASSWORD_MIN_LEN)


def hash_password(pwd):
    return hashlib.pbkdf2_hmac("sha256", pwd.encode("utf-8"), PASSWORD_SALT, PBKDF2_ROUNDS).hex()


def verify_password(pwd, pwd_hash):
    if not pwd_hash:
        return False
    return hmac.compare_digest(hash_password(pwd), pwd_hash)


def password_policy_ok(pwd):
    return bool(_PASSWORD_RE.match(pwd or ""))


SECURITY_HEADERS = {
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    # 控制台页面脚本以内联方式内嵌，script-src 需放行 unsafe-inline；
    # 页面渲染均经 esc() 转义，不拼接用户可控 HTML。
    "Content-Security-Policy": "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
                              "img-src 'self' data:; frame-ancestors 'none'",
    # HSTS 仅应在 HTTPS 下由反向代理下发；纯 HTTP 直连时不发送，避免浏览器强制升级到不可用的 HTTPS。
}
