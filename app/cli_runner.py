# -*- coding: utf-8 -*-
"""定时任务入口：遍历启用账号执行签到并落库。由服务器 cron 调用。"""
import sys
import time

import store
import runners


def main():
    store.init_db()
    accounts = store.list_accounts()
    if not accounts:
        print("[%s] 暂无账号" % time.strftime("%Y-%m-%d %H:%M:%S"))
        return 0
    for acc in accounts:
        if not acc["enabled"]:
            continue
        print("[%s] 执行: %s (%s)" % (time.strftime("%H:%M:%S"), acc["label"], acc["platform"]))
        try:
            res = runners.run_account(acc, claim=True)
            store.add_run(acc["id"], res["started_at"], res["finished_at"],
                           1 if res["ok"] else 0, res["status"], res["summary"],
                           res.get("credits", ""), res.get("detail", ""))
            store.mark_run(acc["id"], res["status"], res["summary"], res.get("credits", ""),
                            1 if res["ok"] else 0)
            print("  -> %s | %s" % (res["status"], res["summary"]))
        except Exception as e:
            store.add_run(acc["id"], int(time.time()), int(time.time()), 0, "异常", str(e), "", "")
            store.mark_run(acc["id"], "异常", str(e), "", 0)
            print("  !! 异常: %s" % e)
    return 0


if __name__ == "__main__":
    sys.exit(main())
