#!/usr/bin/env bash
# 安装「手机号验证码登录」所需的 Chromium（无头模式）。
# 装在 /opt/checkin-browser，不进系统包管理，可随时整目录删除。
#
# 用法：
#   sudo ./tools/install-browser.sh [chromium_revision]
#
# 说明：控制台只把官方登录页渲染出来交给管理员操作，不保存口令、
# 不代替用户过验证码；浏览器进程常驻复用（空闲自动回收）。
set -euo pipefail

DEST="${CHECKIN_BROWSER_DIR:-/opt/checkin-browser}"
REV="${1:-1480313}"
DEBIAN_FRONTEND=noninteractive

if [ "$(id -u)" -ne 0 ]; then
  echo "请使用 root 或 sudo 运行。" >&2
  exit 1
fi

echo "[1/3] 安装运行库"
apt-get update -qq || true
apt-get install -y --no-install-recommends \
  libnss3 libatk1.0-0 libatk-bridge2.0-0 libcups2 libdrm2 libxkbcommon0 libxcomposite1 \
  libxdamage1 libxfixes3 libxrandr2 libgbm1 libasound2 libpangocairo-1.0-0 libpango-1.0-0 \
  libcairo2 libx11-xcb1 libxcb-dri3-0 libxshmfence1 libglib2.0-0 libdbus-1-3 libxext6 \
  libxtst6 libnspr4 libexpat1 unzip fontconfig fonts-dejavu-core fonts-wqy-microhei

echo "[2/3] 下载 Chromium（优先国内镜像，失败回退官方源）"
mkdir -p "$DEST"
cd "$DEST"
if [ -x "$DEST/chrome-linux/chrome" ]; then
  echo "已安装，跳过下载"
else
  if ! curl -fsSL --retry 3 -m 1800 -o /tmp/chromium.zip \
      "https://repo.huaweicloud.com/chromium-browser-snapshots/Linux_x64/${REV}/chrome-linux.zip"; then
    echo "国内镜像失败，改用 Chrome for Testing"
    curl -fsSL --retry 3 -m 1800 -o /tmp/chromium.zip \
      "https://storage.googleapis.com/chrome-for-testing-public/131.0.6778.204/linux64/chrome-headless-shell-linux64.zip"
  fi
  unzip -o -q /tmp/chromium.zip -d "$DEST"
  rm -f /tmp/chromium.zip
fi
chmod +x "$DEST/chrome-linux/chrome" 2>/dev/null || true

echo "[3/3] 自检"
"$DEST/chrome-linux/chrome" --version

echo
echo "安装完成：$DEST/chrome-linux/chrome"
echo "如需自定义路径，在 /etc/checkin-console.env 增加："
echo "  CHECKIN_CHROME_BIN=/your/path/to/chrome"
echo "然后 systemctl restart checkin-console.service"
