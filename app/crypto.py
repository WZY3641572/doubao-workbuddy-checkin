# -*- coding: utf-8 -*-
"""凭证静态加密：AES-256-CBC + HMAC-SHA256（encrypt-then-MAC）。

密钥存于 data/secret.key（0600，首次启动随机生成）。服务器装有 pycrypto 2.6.1；
本地无该库时回退为仅 Base64 编码（仅开发自测，不作为安全存储）。
"""
import base64
import hashlib
import hmac
import json
import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, "data")
KEY_FILE = os.path.join(DATA_DIR, "secret.key")

try:
    from Crypto.Cipher import AES as _AES
    _HAS_AES = True
except Exception:
    _AES = None
    _HAS_AES = False


def _load_key():
    os.makedirs(DATA_DIR, exist_ok=True)
    if not os.path.exists(KEY_FILE):
        key = os.urandom(32)
        with open(KEY_FILE, "wb") as f:
            f.write(key)
        os.chmod(KEY_FILE, 0o600)
        return key
    with open(KEY_FILE, "rb") as f:
        return f.read()


def encrypt_dict(obj):
    raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
    if not _HAS_AES:
        return "v0:" + base64.b64encode(raw).decode("ascii")
    key = _load_key()
    iv = os.urandom(16)
    pad = 16 - (len(raw) % 16)
    body = raw + bytes([pad]) * pad
    ct = _AES.new(key, _AES.MODE_CBC, iv).encrypt(body)
    mac = hmac.new(key, iv + ct, hashlib.sha256).digest()
    return "v1:" + base64.b64encode(iv).decode("ascii") + ":" + \
        base64.b64encode(ct).decode("ascii") + ":" + base64.b64encode(mac).decode("ascii")


def decrypt_dict(blob):
    if not blob:
        return {}
    if blob.startswith("v0:"):
        return json.loads(base64.b64decode(blob[3:]).decode("utf-8"))
    parts = blob.split(":")
    if len(parts) != 4 or parts[0] != "v1":
        raise ValueError("凭证格式无法识别")
    iv = base64.b64decode(parts[1])
    ct = base64.b64decode(parts[2])
    mac = base64.b64decode(parts[3])
    key = _load_key()
    expect = hmac.new(key, iv + ct, hashlib.sha256).digest()
    if not hmac.compare_digest(mac, expect):
        raise ValueError("凭证完整性校验失败")
    pt = _AES.new(key, _AES.MODE_CBC, iv).decrypt(ct)
    pad = pt[-1]
    pt = pt[:-pad]
    return json.loads(pt.decode("utf-8"))
