# -*- coding: utf-8 -*-
"""平台签到适配器：豆包（Cookie）与 WorkBuddy（Bearer Token + 刷新）。仅标准库。"""
import json
import os
import subprocess
import time
import urllib.request
import urllib.error
import urllib.parse

DOUBAO_BASE = "https://www.doubao.com"
DOUBAO_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/147.0.0.0 Safari/537.36"
WB_BASE = "https://www.codebuddy.cn"
WB_AUTH = "https://copilot.tencent.com"
WB_UA = "CLI/2.63.2 CodeBuddy/2.63.2"
REFRESH_MARGIN = 24 * 3600

# 既有上游部署（WorkBuddy）：令牌加密/刷新由其内部 signin.py 处理，新控制台只做调度与读数。
UPSTREAM_DIR = os.environ.get("WB_UPSTREAM_DIR", "/opt/workbuddy-auto-signin")
UPSTREAM_RUN = os.path.join(UPSTREAM_DIR, "run.sh")
UPSTREAM_LOG = os.path.join(UPSTREAM_DIR, "signin.log")


def http_request(method, url, headers=None, body=None, timeout=20):
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(url, data=data, method=method)
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    req.add_header("Accept", "application/json, text/plain, */*")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", "replace")
            status = resp.status
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", "replace") if e.fp else ""
        status = e.code
    except Exception as e:
        return {"_status": -1, "_raw": "请求异常: %s" % e}
    try:
        payload = json.loads(raw)
    except Exception:
        payload = {"_raw": raw[:300]}
    payload["_status"] = status
    return payload


# ---------------------------------------------------------------------------
# 豆包
# ---------------------------------------------------------------------------

def _parse_cookie(raw):
    pairs = {}
    for part in str(raw or "").split(";"):
        s = part.strip()
        if not s or "=" not in s:
            continue
        i = s.index("=")
        name = s[:i].strip()
        value = s[i + 1:].strip().strip('"')
        if name and value:
            pairs[name] = value
    if not pairs.get("sessionid") and not pairs.get("sessionid_ss"):
        raise ValueError("Cookie 缺少 sessionid / sessionid_ss")
    return pairs


def _doubao_cookie_header(pairs):
    out = []
    for k, v in pairs.items():
        if k.startswith("LARK_") or k.lower().startswith("feishu"):
            continue
        if not all(32 <= ord(ch) <= 126 for ch in v):
            continue
        out.append("%s=%s" % (k, v))
    return "; ".join(out)


def _doubao_query(pairs):
    q = {
        "aid": "1044603", "real_aid": "1044603", "device_platform": "web",
        "version_code": "20800", "samantha_web": "1", "web_platform": "desktop",
        "doubao_device_platform": "desktop", "client_platform": "pc_client",
        "pkg_type": "release_version", "runtime": "web", "runtime_version": "3.42.2",
        "pc_version": "2.33.5", "doubao_pc_version": "2.33.5",
        "use-olympus-account": "1", "language": "zh", "region": "CN", "sys_region": "CN",
    }
    if pairs.get("device_id"):
        q["device_id"] = pairs["device_id"]
    if pairs.get("web_id"):
        q["web_id"] = pairs["web_id"]
    if pairs.get("device_id"):
        q["fp"] = "verify_" + pairs["device_id"]
    elif pairs.get("fp"):
        q["fp"] = pairs["fp"]
    return urllib.parse.urlencode(q)


def _doubao_post(pairs, path, body):
    url = "%s%s?%s" % (DOUBAO_BASE, path, _doubao_query(pairs))
    headers = {
        "Cookie": _doubao_cookie_header(pairs),
        "Origin": DOUBAO_BASE,
        "Referer": DOUBAO_BASE + "/chat/",
        "User-Agent": DOUBAO_UA,
        "Agw-Js-Conv": "str",
    }
    return http_request("POST", url, headers, body)


def _first_text(obj, keys):
    if not isinstance(obj, dict):
        return ""
    for k in keys:
        v = obj.get(k)
        if isinstance(v, str) and v.strip():
            return v.strip()
        if isinstance(v, (int, float)):
            return str(v)
    return ""


def _collect_daily_tasks(value, group, out=None, depth=0):
    if out is None:
        out = []
    if not isinstance(value, dict) or depth > 8:
        return out
    current = _first_text(value, ["campaign_group_code", "campaign_code"]) or group
    for key in ("tasks", "campaigns", "milestones"):
        rows = value.get(key)
        if not isinstance(rows, list):
            continue
        for row in rows:
            if not isinstance(row, dict):
                continue
            dc = row.get("daily_checkin")
            if not isinstance(dc, dict) or not isinstance(dc.get("checked_in_today"), bool):
                continue
            reward = dc.get("reward") or {}
            out.append({
                "key": _first_text(row, ["campaign_code", "task_code", "code"]),
                "title": _first_text(row, ["title", "name"]),
                "group": _first_text(row, ["campaign_group_code"]) or current,
                "checked": dc["checked_in_today"] is True,
                "points": reward.get("reward_amount"),
                "streak": dc.get("continuous_days"),
            })
    if isinstance(value.get("campaign_group"), dict):
        _collect_daily_tasks(value["campaign_group"], current, out, depth + 1)
    if isinstance(value.get("campaign_groups"), list):
        for child in value["campaign_groups"]:
            _collect_daily_tasks(child, current, out, depth + 1)
    return out


def run_doubao(cred, claim=True):
    detail = []
    pairs = _parse_cookie(cred.get("cookie", ""))

    launch = _doubao_post(pairs, "/alice/user/launch", {})
    if launch.get("_status") not in (200, 201, 204) or launch.get("code") not in (0, 200):
        return {"ok": False, "status": "launch 失败", "summary": "HTTP %s code=%s" % (launch.get("_status"), launch.get("code")),
                "credits": "", "detail": json.dumps(launch, ensure_ascii=False)[:500]}
    info = (launch.get("data") or {}).get("ug_campaign_info") or {}
    group = _first_text(info, ["campaign_group_code"])
    if not group:
        return {"ok": True, "status": "无活动", "summary": "当前没有豆包工作签到活动", "credits": "", "detail": ""}
    detail.append("活动组: %s" % group)

    detail_path = "/alice/ug/campaign/v3/detail/" if group == "pc_incentive_task_mvp_v3" else "/alice/ug/campaign/list/"
    detail_resp = _doubao_post(pairs, detail_path, {"campaign_group_code": group})
    if detail_resp.get("_status") not in (200, 201, 204) or detail_resp.get("code") not in (0, 200):
        return {"ok": False, "status": "详情失败", "summary": "HTTP %s code=%s" % (detail_resp.get("_status"), detail_resp.get("code")),
                "credits": "", "detail": json.dumps(detail_resp, ensure_ascii=False)[:500]}

    tasks = _collect_daily_tasks(detail_resp.get("data") or detail_resp, group)
    if len(tasks) != 1:
        return {"ok": False, "status": "任务异常", "summary": "每日签到任务数量: %d" % len(tasks),
                "credits": "", "detail": json.dumps(tasks, ensure_ascii=False)[:500]}
    task = tasks[0]
    bits = ["状态: %s" % ("今日已领取" if task["checked"] else "尚未领取")]
    if task["points"] is not None:
        bits.append("奖励额度: %s" % task["points"])
    if task["streak"] is not None:
        bits.append("连签: %s 天" % task["streak"])
    summary = " | ".join(bits)
    detail.append("任务: %s %s" % (task["key"], task["title"]))
    detail.append(summary)

    if task["checked"]:
        return {"ok": True, "status": "今日已签到", "summary": summary, "credits": "", "detail": "\n".join(detail)}

    if not claim:
        return {"ok": True, "status": "仅查询", "summary": summary, "credits": "", "detail": "\n".join(detail)}

    detail.append("正在领取...")
    claim_resp = _doubao_post(pairs, "/alice/ug/campaign/landing/checkin", {"scene": task["group"]})
    cdata = claim_resp.get("data") or {}
    biz = cdata.get("biz_error")
    detail.append("领取回执: HTTP %s code=%s msg=%s checked_in=%s" % (
        claim_resp.get("_status"), claim_resp.get("code"), claim_resp.get("msg") or claim_resp.get("message") or "",
        cdata.get("checked_in"), json.dumps(biz, ensure_ascii=False) if biz else "none"))
    if claim_resp.get("code") == 710010702:
        return {"ok": False, "status": "风控拦截", "summary": "710010702 需要官方 SDK 签名（Cookie 有效）",
                "credits": "", "detail": "\n".join(detail)}
    if claim_resp.get("code") in (0, 200) and cdata.get("checked_in") is True:
        return {"ok": True, "status": "签到成功", "summary": summary, "credits": "", "detail": "\n".join(detail)}
    return {"ok": False, "status": "领取未确认", "summary": "code=%s msg=%s" % (claim_resp.get("code"), claim_resp.get("msg")),
            "credits": "", "detail": "\n".join(detail)}


# ---------------------------------------------------------------------------
# WorkBuddy
# ---------------------------------------------------------------------------

def _wb_headers(token, extra=None):
    h = {"User-Agent": WB_UA, "Authorization": "Bearer " + token, "Content-Type": "application/json"}
    if extra:
        h.update(extra)
    return h


def _wb_refresh(cred):
    headers = {
        "User-Agent": WB_UA, "Content-Type": "application/json",
        "X-Refresh-Token": cred.get("refreshToken", ""),
        "X-Auth-Refresh-Source": "workbuddy",
    }
    data = http_request("POST", WB_AUTH + "/v2/plugin/auth/token/refresh", headers, {})
    payload = data.get("data") if isinstance(data.get("data"), dict) else data
    new_access = payload.get("accessToken") or payload.get("access_token")
    if not new_access:
        return None
    cred["accessToken"] = new_access
    cred["refreshToken"] = payload.get("refreshToken") or payload.get("refresh_token") or cred.get("refreshToken", "")
    expires_in = payload.get("expiresIn") or payload.get("expires_in") or 0
    cred["expiresAt"] = int(time.time()) + (expires_in or 7 * 24 * 3600)
    if payload.get("domain"):
        cred["domain"] = payload["domain"]
    return cred


def _upstream_last_log():
    try:
        with open(UPSTREAM_LOG, "r", encoding="utf-8", errors="replace") as f:
            lines = [ln for ln in f.read().splitlines() if ln.strip()]
        if not lines:
            return None
        last = lines[-1]
        i = last.find("{")
        return json.loads(last[i:])
    except Exception:
        return None


def run_workbuddy_upstream(acc, claim=True):
    if claim:
        try:
            subprocess.run(["bash", UPSTREAM_RUN], cwd=UPSTREAM_DIR, timeout=120,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        except Exception as e:
            return {"ok": False, "status": "上游调用异常", "summary": str(e),
                    "credits": "", "detail": ""}
    data = _upstream_last_log()
    if not data:
        return {"ok": False, "status": "无上游日志", "summary": "未找到上游 signin.log 记录",
                "credits": "", "detail": ""}
    result = data.get("result")
    report = data.get("report", "")
    ok = result in ("CLAIMED", "ALREADY")
    status = {"CLAIMED": "签到成功", "ALREADY": "今日已签到"}.get(result, "失败")
    total = data.get("total_credits")
    credits = "累计积分: %s" % total if total is not None else ""
    return {"ok": ok, "status": status, "summary": report, "credits": credits,
            "detail": json.dumps(data, ensure_ascii=False, indent=2)}


def run_workbuddy(cred, claim=True):
    if cred.get("source") == "upstream":
        return run_workbuddy_upstream(None, claim=claim)
    detail = []
    if not cred.get("accessToken"):
        return {"ok": False, "status": "未配置令牌", "summary": "缺少 accessToken", "credits": "", "detail": ""}

    expires_at = int(cred.get("expiresAt") or 0)
    if expires_at and expires_at - time.time() < REFRESH_MARGIN:
        detail.append("token 即将过期，尝试刷新...")
        refreshed = _wb_refresh(cred)
        if not refreshed:
            return {"ok": False, "status": "token 失效", "summary": "刷新失败，请重新登录", "credits": "", "detail": "\n".join(detail)}
        cred = refreshed
        detail.append("token 已刷新")

    headers = _wb_headers(cred["accessToken"])
    status = http_request("POST", WB_BASE + "/v2/billing/meter/checkin-activity-status", headers, {})
    detail.append("状态: HTTP %s code=%s" % (status.get("_status"), status.get("code")))
    raw = json.dumps(status, ensure_ascii=False)
    if status.get("code") == 1001 or status.get("_status") in (401, 403) or "Offline user session not found" in raw:
        return {"ok": False, "status": "会话失效", "summary": "认证失败，请重新登录", "credits": "", "detail": "\n".join(detail)}

    if claim:
        claim_resp = http_request("POST", WB_BASE + "/v2/billing/meter/daily-checkin", headers, {})
        detail.append("领取: HTTP %s code=%s msg=%s" % (claim_resp.get("_status"), claim_resp.get("code"),
                                                        claim_resp.get("msg") or claim_resp.get("message") or ""))
        cdata = claim_resp.get("data") or {}
        code = claim_resp.get("code")
        msg = claim_resp.get("message") or claim_resp.get("msg") or ""
        if code in (0, 200) or claim_resp.get("success"):
            credit = cdata.get("credit")
            streak = cdata.get("streak_days")
            summary = "签到成功 +%s积分" % credit if credit is not None else "签到成功"
            if streak:
                summary += "，连续%s天" % streak
            status_summary = "签到成功"
        elif "已签到" in str(msg) or "已领取" in str(msg) or code == 10001:
            summary = "今日已签到 (%s)" % msg if msg else "今日已签到"
            status_summary = "今日已签到"
        else:
            return {"ok": False, "status": "签到失败", "summary": "code=%s msg=%s" % (code, msg),
                    "credits": "", "detail": "\n".join(detail)}
    else:
        summary = "仅查询"
        status_summary = "仅查询"

    credits = ""
    try:
        cr = http_request("POST", WB_BASE + "/v2/billing/meter/get-user-resource", headers, {})
        resp = (cr.get("data") or {}).get("Response") or {}
        total = (resp.get("Data") or {}).get("TotalDosage")
        if total is not None:
            credits = "当前积分: %s" % total
    except Exception:
        pass

    return {"ok": True, "status": status_summary, "summary": summary, "credits": credits, "detail": "\n".join(detail)}


def run_account(account, claim=True):
    """统一入口。account 为 store 读出的字典。"""
    platform = account.get("platform")
    cred = account.get("credential") or {}
    started = int(time.time())
    try:
        if platform == "doubao":
            res = run_doubao(cred, claim=claim)
        elif platform == "workbuddy":
            res = run_workbuddy(cred, claim=claim)
        else:
            res = {"ok": False, "status": "未知平台", "summary": platform, "credits": "", "detail": ""}
    except Exception as e:
        res = {"ok": False, "status": "异常", "summary": str(e), "credits": "", "detail": ""}
    res["started_at"] = started
    res["finished_at"] = int(time.time())
    return res
