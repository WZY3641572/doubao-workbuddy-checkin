#!/usr/bin/env bash
# 一键部署：在 Linux 服务器上安装并启动签到控制台。
# 用法：
#   sudo CHECKIN_ADMIN_PASSWORD='强密码' ./deploy.sh
# 可选环境变量：CHECKIN_APP_DIR（默认 /opt/checkin）、CHECKIN_PORT（默认 8910）、CHECKIN_ADMIN_USER（默认 admin）
set -euo pipefail

APP_DIR="${CHECKIN_APP_DIR:-/opt/checkin}"
PORT="${CHECKIN_PORT:-8910}"
ADMIN_USER="${CHECKIN_ADMIN_USER:-admin}"
PY="$(command -v python3)"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [ "$(id -u)" -ne 0 ]; then
  echo "请使用 root 或 sudo 运行本脚本。" >&2
  exit 1
fi
if [ -z "$PY" ]; then
  echo "未找到 python3，请先安装 Python 3.6+。" >&2
  exit 1
fi

echo "[1/6] 安装目录 $APP_DIR"
mkdir -p "$APP_DIR/data"
cp -r "$SCRIPT_DIR/app/." "$APP_DIR/"
chmod 700 "$APP_DIR/data"

echo "[2/6] 写入环境变量文件 /etc/checkin-console.env"
ENV_FILE="/etc/checkin-console.env"
: > "$ENV_FILE"
chmod 600 "$ENV_FILE"
echo "CHECKIN_ADMIN_USER=$ADMIN_USER" >> "$ENV_FILE"
echo "CHECKIN_PORT=$PORT" >> "$ENV_FILE"
echo "CHECKIN_CHROME_BIN=${CHECKIN_CHROME_BIN:-/opt/checkin-browser/chrome-linux/chrome}" >> "$ENV_FILE"
if [ -n "${CHECKIN_ADMIN_PASSWORD:-}" ]; then
  echo "CHECKIN_ADMIN_PASSWORD=$CHECKIN_ADMIN_PASSWORD" >> "$ENV_FILE"
fi

echo "[3/6] 校验 Python 语法"
"$PY" -m py_compile "$APP_DIR"/*.py

echo "[4/6] 注册 systemd 服务 checkin-console"
cat > /etc/systemd/system/checkin-console.service <<EOF
[Unit]
Description=Checkin Web Console
After=network.target

[Service]
Type=simple
WorkingDirectory=$APP_DIR
EnvironmentFile=$ENV_FILE
ExecStart=$PY $APP_DIR/server.py
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable checkin-console.service
systemctl restart checkin-console.service

echo "[5/6] 注册定时任务（每天 09:10 / 14:10 / 20:10 执行全部签到）"
CRON_LINE="10 9,14,20 * * * $PY $APP_DIR/cli_runner.py >> $APP_DIR/data/cron.log 2>&1 # checkin-console"
( crontab -l 2>/dev/null | grep -v checkin-console || true; echo "$CRON_LINE" ) | crontab -

echo "[6/6] 防火墙放行 $PORT/tcp"
ufw allow "$PORT/tcp" >/dev/null 2>&1 || true

sleep 2
systemctl is-active checkin-console.service
echo
echo "部署完成。控制台端口：$PORT"
echo "默认账号：$ADMIN_USER"
[ -z "${CHECKIN_ADMIN_PASSWORD:-}" ] && echo "注意：未设置 CHECKIN_ADMIN_PASSWORD，使用初始默认口令，登录后请立即在页面修改。"
echo "如需「手机号登录」，再执行：sudo $SCRIPT_DIR/tools/install-browser.sh"
echo "运维命令：systemctl status|restart checkin-console.service"
