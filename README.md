# doubao-workbuddy-checkin

自托管的每日签到控制台，支持 **豆包（Doubao）** 与 **WorkBuddy / CodeBuddy** 两类账号的定时签到、额度查询与集中管理；自带 Web 后台、操作审计日志与基础安全基线。纯 Python 标准库实现（凭证加密可选 `pycrypto`），可一键部署到 Linux 服务器。

> 本项目仅用于管理你本人有权操作的账号；请遵守对应平台的服务条款，勿用于批量注册、养号或绕过风控。

当前版本：**v2.2.2**

## 功能特性

- **Web 控制台**：账号添加 / 编辑 / 停用 / 删除、手动签到、批量签到、签到日志与审计记录查看；深色仪表盘界面，含概览统计、分区导航与状态徽标。
- **三种账号接入方式**
  - **手机号登录（豆包，推荐）**：控制台内嵌官方登录页，输入手机号 → 点「下一步 / 获取验证码」→ 填写短信验证码 → 登录态自动保存，无需手工复制 Cookie。支持扫码登录与安全验证。
  - 授权登录（WorkBuddy）：设备授权流程，官方页面完成登录后，后台自动轮询并保存访问令牌。
  - Cookie / 令牌导入：豆包粘贴浏览器 Cookie 串；WorkBuddy 粘贴令牌 JSON、Bearer 令牌，或对接既有已登录部署。
- **定时签到**：crontab 每天 09:10 / 14:10 / 20:10 自动执行全部启用账号。
- **安全基线**：口令 PBKDF2 哈希、登录失败锁定、会话超时与注销、CSRF 防护、安全响应头、凭证静态加密存储、敏感信息脱敏回显、操作审计。
- **多账号**：SQLite 存储，可同时管理多个豆包 / WorkBuddy 账号。

## 环境要求

- Linux 服务器，Python 3.6+（无第三方运行时依赖）
- 可选：`pycrypto`（凭证 AES 加密；未安装时回退 Base64，仅建议本地自测）
- `systemd`、`crontab`、`ufw`（部署脚本使用，缺失项可手工补齐）
- **手机号登录**需额外安装 Chromium（见下方「安装登录用浏览器」，约 200MB 磁盘、运行时约 300–450MB 内存）

## 一键部署

```bash
# 克隆后进入目录
cd doubao-workbuddy-checkin

# root 运行，通过环境变量设置初始管理员密码
sudo CHECKIN_ADMIN_PASSWORD='你的强密码（≥12位，含大小写/数字/符号）' ./deploy.sh
```

部署完成后访问 `http://服务器IP:8910`，使用环境变量中设置的管理员账号密码登录；未设置时默认账号 `admin`、初始口令 `changeme-on-first-login`，**首次登录后请立即在页面右上角修改密码**。

可选部署变量：

| 环境变量 | 默认值 | 说明 |
| --- | --- | --- |
| `CHECKIN_APP_DIR` | `/opt/checkin` | 安装目录 |
| `CHECKIN_PORT` | `8910` | 控制台监听端口 |
| `CHECKIN_ADMIN_USER` | `admin` | 管理员账号 |
| `CHECKIN_ADMIN_PASSWORD` | `changeme-on-first-login` | 初始管理员口令 |
| `CHECKIN_PASSWORD_SALT` | 内置静态值 | 口令哈希盐值，生产环境建议自定义 |
| `CHECKIN_CHROME_BIN` | `/opt/checkin-browser/chrome-linux/chrome` | 登录用 Chromium 路径 |
| `CHECKIN_BROWSER_ENABLED` | `1` | 是否启用手机号登录 |
| `CHECKIN_BROWSER_IDLE` | `600` | 登录会话空闲自动关闭（秒） |
| `CHECKIN_BROWSER_LIFETIME` | `1500` | 登录会话最长存活（秒） |

## 安装登录用浏览器（手机号登录）

```bash
sudo ./tools/install-browser.sh
```

脚本把 Chromium 装到 `/opt/checkin-browser`（不进系统包管理，可整目录删除），默认优先国内镜像。

> 为什么需要浏览器：豆包 passport 的短信接口对非官方应用返回「该应用无权限」，服务端无法直接调用；只有真实浏览器访问官方登录页才能拿到会话。控制台把官方页面在本机无头 Chromium 中渲染，画面转发给管理员本人操作，**不采集口令、不代替用户通过验证码**，登录成功后仅保存会话 Cookie。

## 手动部署（不使用脚本）

```bash
sudo mkdir -p /opt/checkin/data
sudo cp -r app/. /opt/checkin/
sudo chmod 700 /opt/checkin/data

# 编写 /etc/checkin-console.env
# CHECKIN_ADMIN_USER=admin
# CHECKIN_ADMIN_PASSWORD=强密码
# CHECKIN_PORT=8910

# systemd 服务单元参考 deploy.sh 中的 [Service] 段，然后：
sudo systemctl daemon-reload
sudo systemctl enable --now checkin-console.service

# 定时任务（按需调整时间）
# 10 9,14,20 * * * /usr/bin/python3 /opt/checkin/cli_runner.py >> /opt/checkin/data/cron.log 2>&1
```

## 使用说明

### 添加账号

- **手机号登录（豆包）**：填写备注名 → 点「打开登录页」→ 控制台弹出官方登录页画面 → 在画面中点手机号输入框，输入手机号，点「下一步 / 获取验证码」；收到短信后把验证码填进画面并提交；检测到登录成功后自动保存会话。也可直接用手机扫码登录。
- **授权登录（WorkBuddy）**：选择备注 → 生成授权链接 → 在打开的官方页面完成登录 → 控制台自动轮询，成功后令牌加密入库。授权链接 10 分钟有效。
- **Cookie / 令牌导入**
  - 豆包：浏览器登录 `https://www.doubao.com/chat/`，F12 → 网络，任选一条发往 `doubao.com` 的请求，复制 Request Headers 中的完整 Cookie 串粘贴保存。
  - WorkBuddy：粘贴令牌 JSON（`accessToken` / `refreshToken` / `expiresAt` / `uid`）或单个 Bearer `accessToken`。
- 保存成功后粘贴框自动清空，页面只展示脱敏前缀，不明文回显凭证。

### 日志与审计

- **签到日志**：每次签到的时间、状态、结果摘要、额度与回执明细。
- **操作审计**：登录成败、账号增删改 / 启停、手动 / 批量签到、授权登录、修改密码、注销，记录时间、用户、来源 IP、动作与结果。

### 后台管理

- 右上角「修改密码」：需校验原口令；新口令长度 ≥12，须包含大小写字母、数字与符号，且不能与旧口令相同。
- 账号可随时停用（不删除凭证）或删除（连同历史记录一并清除）。

## 目录结构

```
doubao-workbuddy-checkin/
├── app/
│   ├── server.py        # Web 控制台：会话、CSRF、账号管理、手机号登录、授权登录、审计查询、改密
│   ├── browser.py       # 官方登录页远程浏览器（Chromium + CDP，自实现 WebSocket 客户端）
│   ├── store.py         # SQLite 封装：账号 / 记录 / 审计 / 用户 / 授权状态
│   ├── runners.py       # 平台适配器：豆包 Cookie 签到、WorkBuddy 令牌签到 / 上游调度
│   ├── crypto.py        # 凭证 AES-256-CBC + HMAC 加解密
│   ├── config.py        # 端口、口令策略、会话超时、锁定阈值、安全响应头、浏览器参数
│   └── cli_runner.py    # 定时任务入口：遍历启用账号执行签到并落库
├── tools/
│   └── install-browser.sh   # 安装手机号登录所需 Chromium
├── deploy.sh            # 一键部署脚本
├── requirements.txt     # 可选依赖说明
└── README.md
```

## 安全基线与边界

已落地：口令哈希与策略、失败锁定、会话超时 / 注销、CSRF、安全响应头、凭证加密存储、目录与文件权限收敛、操作审计、输入校验与脱敏。

尚未内置、需按部署环境补齐：

- **传输加密（HTTPS）**：当前为 HTTP 直连；生产环境应绑定域名或申请 IP 证书，由 Nginx 反代启用 TLS。
- **双因素认证**：管理员登录可再接 TOTP / 动态口令。
- **审计留存与备份**：审计与数据库需按 ≥6 个月策略归档，并配置定期备份。
- 等保 / 合规认证须由具备资质的第三方机构现场测评，本项目仅提供工程基线。

## 版本记录

### v2.2.2

- 修复账号列表「编辑」按钮点了没反应：按钮上的 id 是字符串，和账号 id（数字）严格比较不相等，弹层打不开；现在统一转成数字。
- 编辑弹层支持回车保存；账号没有签到记录时「最近状态」显示「未签到」而不是空标签。

### v2.2.1

- 控制台改为分区切换：左侧「概览 / 账号接入 / 签到日志 / 操作审计」各自独立成页，点哪个只显示哪个（支持 `#page-xxx` 深链），不再是一整页长滚动。
- 概览页只保留账号统计与快捷入口；账号列表并入「账号接入」。
- 编辑账号改为弹层表单（备注名 + 备注），替换原来的两次 `prompt` 弹窗；签到、启停、删除、批量签到都用右下角提示条反馈结果。
- 表格细节修正：接入方式与审计动作改为中文、时间与额度列不再换行、审计结果用状态徽标。
- 修复退出登录后 `GET /api/*` 仍返回页面（现在返回 401 JSON）；未登录访问 API 不再跳转登录页。
- 手机号登录：支持在弹窗里直接填手机号并「① 填入并获取验证码」，自动勾选协议、自动点掉「服务协议及隐私保护」确认框；验证码用「② 提交验证码登录」提交。
- 浏览器改为常驻进程 + 固定 profile 并锁定 780×560 视口，解决首次打开登录页偶发 30–60 秒白屏（现在约 3 秒）。

### v2.2.0

- 新增「手机号登录」：控制台内嵌官方登录页（服务器本机 Chromium 渲染、CDP 转发画面与输入），输入手机号、自行填写短信验证码后自动接管登录态，无需手工复制 Cookie；支持扫码登录与安全验证。
- 控制台界面重做：深色仪表盘、左侧分区导航、概览统计卡、状态徽标、统一表格与弹层组件；登录页同步改版。
- 新增 `tools/install-browser.sh`，一键安装登录用 Chromium（国内镜像优先、失败回退官方源）。

### v2.1.0

- 修复 CSP `script-src 'self'` 拦截页面内联脚本、导致登录表单事件无法绑定、浏览器内点「登录」无响应的问题；`script-src` 放行 `unsafe-inline`（页面渲染均经转义，不拼接用户可控 HTML）。
- 纯 HTTP 直连时不再下发 `Strict-Transport-Security`，避免浏览器被强制升级到未配置 TLS 的 HTTPS 而无法访问；HTTPS 与 HSTS 应由反向代理在 TLS 终止后下发。
- 版本号收敛到 `config.APP_VERSION`，并在服务端响应头中暴露。

### v2.0.0

- 初始公开版本：双平台账号接入、定时签到、Web 后台、审计日志与基础安全基线。

## 常见问题

- **豆包查询正常但领取被风控拦截**：部分环境下领取接口要求平台前端 SDK 签名，服务端纯 HTTP 重放可能被风控码拦截；以实际平台策略为准。
- **WorkBuddy 令牌过期**：有 `refreshToken` 时自动续期；刷新失败需重新走授权登录。
- **豆包不支持授权链接登录**：改用「手机号登录」（内嵌官方页面，输入手机号与短信验证码）或 Cookie 导入。服务端直接调用短信接口会被平台判定「非法应用」，因此必须由真实浏览器承载官方页面。
- **手机号登录提示「服务器未安装 Chromium」**：执行 `sudo ./tools/install-browser.sh` 后重启服务；自定义路径用 `CHECKIN_CHROME_BIN` 指定。
- **登录页画面卡住 / 空白**：多为服务器到 `accounts.doubao.com` 网络不通，先 `curl -I https://accounts.doubao.com` 排查；会话空闲 10 分钟或超过 25 分钟会自动关闭，重新点「打开登录页」即可。
