# -*- coding: utf-8 -*-
"""SQLite 存储：账号、运行记录、审计日志、控制台用户、OAuth 待授权状态。"""
import json
import os
import sqlite3
import time

import crypto

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, "data")
DB_PATH = os.path.join(DATA_DIR, "checkin.db")

SCHEMA = """
CREATE TABLE IF NOT EXISTS accounts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    platform TEXT NOT NULL,
    label TEXT NOT NULL,
    method TEXT NOT NULL,
    credential TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    note TEXT,
    created_at INTEGER NOT NULL,
    last_run_at INTEGER,
    last_status TEXT,
    last_summary TEXT,
    last_credits TEXT
);
CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    account_id INTEGER NOT NULL,
    started_at INTEGER NOT NULL,
    finished_at INTEGER,
    ok INTEGER,
    status TEXT,
    summary TEXT,
    credits TEXT,
    detail TEXT
);
CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL,
    username TEXT,
    ip TEXT,
    action TEXT NOT NULL,
    target TEXT,
    result TEXT,
    detail TEXT
);
CREATE TABLE IF NOT EXISTS users (
    username TEXT PRIMARY KEY,
    pwd_hash TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS oauth_states (
    state TEXT PRIMARY KEY,
    platform TEXT NOT NULL,
    label TEXT,
    created_at INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    account_id INTEGER,
    detail TEXT
);
"""


def _connect():
    os.makedirs(DATA_DIR, exist_ok=True)
    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row
    return con


def init_db():
    con = _connect()
    con.executescript(SCHEMA)
    # 旧版本明文凭证迁移为加密存储
    rows = con.execute("SELECT id, credential FROM accounts").fetchall()
    for r in rows:
        blob = r["credential"] or ""
        if blob and not blob.startswith(("v0:", "v1:")):
            try:
                obj = json.loads(blob)
                con.execute("UPDATE accounts SET credential=? WHERE id=?",
                            (crypto.encrypt_dict(obj), r["id"]))
            except Exception:
                pass
    con.commit()
    con.close()


def _row_to_account(r):
    if r is None:
        return None
    d = dict(r)
    try:
        d["credential"] = crypto.decrypt_dict(d.get("credential") or "")
    except Exception:
        d["credential"] = {}
    return d


def list_accounts():
    con = _connect()
    rows = con.execute("SELECT * FROM accounts ORDER BY id").fetchall()
    con.close()
    return [_row_to_account(r) for r in rows]


def get_account(account_id):
    con = _connect()
    r = con.execute("SELECT * FROM accounts WHERE id=?", (account_id,)).fetchone()
    con.close()
    return _row_to_account(r)


def add_account(platform, label, method, credential, note=""):
    blob = crypto.encrypt_dict(credential)
    con = _connect()
    cur = con.execute(
        "INSERT INTO accounts (platform,label,method,credential,note,created_at) VALUES (?,?,?,?,?,?)",
        (platform, label, method, blob, note, int(time.time())),
    )
    con.commit()
    aid = cur.lastrowid
    con.close()
    return aid


def update_account(account_id, **fields):
    allowed = {"label", "method", "enabled", "note"}
    sets, vals = [], []
    for k, v in fields.items():
        if k not in allowed:
            continue
        sets.append("%s=?" % k)
        vals.append(v)
    if not sets:
        return
    vals.append(account_id)
    con = _connect()
    con.execute("UPDATE accounts SET %s WHERE id=?" % ", ".join(sets), vals)
    con.commit()
    con.close()


def mark_run(account_id, status, summary, credits, ok):
    con = _connect()
    con.execute(
        "UPDATE accounts SET last_run_at=?, last_status=?, last_summary=?, last_credits=? WHERE id=?",
        (int(time.time()), status, summary, credits, account_id),
    )
    con.commit()
    con.close()


def delete_account(account_id):
    con = _connect()
    con.execute("DELETE FROM runs WHERE account_id=?", (account_id,))
    con.execute("DELETE FROM accounts WHERE id=?", (account_id,))
    con.commit()
    con.close()


def add_run(account_id, started_at, finished_at, ok, status, summary, credits, detail):
    con = _connect()
    cur = con.execute(
        "INSERT INTO runs (account_id,started_at,finished_at,ok,status,summary,credits,detail) VALUES (?,?,?,?,?,?,?,?)",
        (account_id, started_at, finished_at, ok, status, summary, credits, detail),
    )
    con.commit()
    rid = cur.lastrowid
    con.close()
    return rid


def list_runs(account_id=None, limit=200):
    con = _connect()
    if account_id:
        rows = con.execute("SELECT * FROM runs WHERE account_id=? ORDER BY id DESC LIMIT ?", (account_id, limit)).fetchall()
    else:
        rows = con.execute("SELECT * FROM runs ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    con.close()
    return [dict(r) for r in rows]


# ---------------------------------------------------------------- audit

def audit(username, ip, action, target="", result="", detail=""):
    con = _connect()
    con.execute(
        "INSERT INTO audit (ts,username,ip,action,target,result,detail) VALUES (?,?,?,?,?,?,?)",
        (int(time.time()), username, ip, action, target, result, detail[:500]),
    )
    con.commit()
    con.close()


def list_audit(limit=200):
    con = _connect()
    rows = con.execute("SELECT * FROM audit ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    con.close()
    return [dict(r) for r in rows]


# ----------------------------------------------------------------- users

def get_user(username):
    con = _connect()
    r = con.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
    con.close()
    return dict(r) if r else None


def set_user_password(username, pwd_hash):
    con = _connect()
    exists = con.execute("SELECT username FROM users WHERE username=?", (username,)).fetchone()
    now = int(time.time())
    if exists:
        con.execute("UPDATE users SET pwd_hash=?, updated_at=? WHERE username=?",
                    (pwd_hash, now, username))
    else:
        con.execute("INSERT INTO users (username,pwd_hash,created_at,updated_at) VALUES (?,?,?,?)",
                    (username, pwd_hash, now, now))
    con.commit()
    con.close()


# ------------------------------------------------------------- oauth states

def oauth_save_state(state, platform, label):
    con = _connect()
    con.execute(
        "INSERT OR REPLACE INTO oauth_states (state,platform,label,created_at,status) VALUES (?,?,?,?,?)",
        (state, platform, label, int(time.time()), "pending"),
    )
    con.commit()
    con.close()


def oauth_get_state(state):
    con = _connect()
    r = con.execute("SELECT * FROM oauth_states WHERE state=?", (state,)).fetchone()
    con.close()
    return dict(r) if r else None


def oauth_set_done(state, account_id, detail=""):
    con = _connect()
    con.execute("UPDATE oauth_states SET status='done', account_id=?, detail=? WHERE state=?",
                (account_id, detail[:500], state))
    con.commit()
    con.close()


def oauth_purge_expired(max_age=600):
    con = _connect()
    con.execute("DELETE FROM oauth_states WHERE status='pending' AND created_at < ?",
                (int(time.time()) - max_age,))
    con.commit()
    con.close()
