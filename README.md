<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./media/3x-ui-dark.png">
  <img alt="3x-ui-vpngate" src="./media/3x-ui-light.png">
</picture>

# 3X-UI + VPNGate 一体化代理面板与出口网关

**基于 3X-UI 与 VPNGate 深度融合的单进程、单二进制现代化全能代理平台**

[![GitHub Repo](https://img.shields.io/badge/GitHub-renee2088%2F3x--ui--vpngate-181717?style=flat-square&logo=github)](https://github.com/renee2088/3x-ui-vpngate)
[![Go](https://img.shields.io/badge/Go-1.26+-00ADD8?style=flat-square&logo=go&logoColor=white)](https://go.dev/)
[![Frontend](https://img.shields.io/badge/Frontend-React%2019%20%2B%20Ant%20Design%206-1677ff?style=flat-square&logo=react&logoColor=white)](./frontend)
[![License](https://img.shields.io/badge/License-GPL--3.0-16a34a?style=flat-square)](./LICENSE)

[核心特性](#核心特性) · [架构链路](#架构链路) · [快速部署](#快速部署) · [使用指南](#使用指南) · [开发与质检](#开发与质检) · [开源协议与安全声明](#开源协议与安全声明)

</div>

---

## 项目简介

**3X-UI-VPNGate** 是一个集 **Xray-core 多协议代理面板** 与 **VPNGate 公共节点池 / OpenVPN 策略路由出口网关** 于一体的开源项目：

- 完整保留 **3X-UI v3** 的所有核心能力（多协议入站、一键协议模板、中转向导、多服务器管理、客户端分组与订阅、SQLite/PostgreSQL 双数据库、2FA、API Token、Telegram Bot、Swagger OpenAPI 文档等）。
- 将 **AimiliVPN (`aimili-vpngate`)** 的全部功能以 **纯 Go 原生重构** 并深度集成到 3X-UI 同一进程和统一 Web 界面（`/panel/vpngate`），无需额外安装 Python 运行时或维护第二套面板端口。
- 打通 **一键 Xray 出站联动**：只需在界面点击一次，即可将本地 VPNGate 代理网关注入 Xray Outbounds，并绑定指定入站或全局分流，实现 **“自有 VPS 加密入站 → 全球动态 VPNGate / 住宅出口”** 的无缝落地。

> [!IMPORTANT]
> 本项目仅供网络技术学习、研究与经授权的合法测试使用，请务必遵守所在地及服务器所在地区的法律法规与服务商条款。

---

## 架构链路

```text
客户端 (VLESS / VMess / Trojan / Reality / Shadowsocks)
   │
   ▼
3X-UI 入站 (Xray-core)
   │  ← 一键同步 Outbound (vpngate-proxy) 与路由分流规则（自动保护 api 统计规则）
   ▼
本地全协议代理网关 (127.0.0.1:7928 — 单端口复用 HTTP / HTTPS CONNECT / SOCKS5)
   │  ← Linux SO_BINDTODEVICE(tun0) + 经由 tun0 的独立 DNS 解析（防 DNS 泄露）
   ▼
OpenVPN 隧道 (tun0) + Linux 独立策略路由表 (table 100, 完全不劫持 SSH 与入站流量)
   │
   ▼
全球 VPNGate 动态节点出口（支持自动择优 / 固定国家 / 固定节点 / 仅收藏 / 住宅 IP 过滤）
```

---

## 核心特性

### 1. 内置 VPNGate 节点网关（`/panel/vpngate`）
- **四级容错订阅源**：依次尝试官方 VPNGate API → GitHub Pages 备用镜像（附快照新鲜度提示）→ 本地缓存快照 → 编译内置离线快照，支持通过上游 HTTP / SOCKS5 代理拉取订阅与建立 TCP OpenVPN 连接。
- **OpenVPN 白名单安全校验**：严格过滤非白名单指令，拒绝外部脚本执行与 `none/null` 空加密，仅允许 `tun` 设备，自动核验 VPNGate 共享 CA 指纹并强制注入 `verify-x509-name opengw.net name`。
- **并发探测与黑名单冷却**：使用独立 `tun1..tunN` 探测槽位并发验证真实握手与实测延迟，不干扰当前活跃的 `tun0` 连接；支持单节点复测、批量并发复测（最多 50 个）及下载规范化 `.ovpn` 配置文件。
- **IP 归属与住宅/机房类型识别**：综合 `ipquery.io`、`ipapi.is` 及 `ipverse/as-ip-blocks` ASN 分类，自动识别 **疑似住宅 IP / 移动网络 / 机房 IP**，附带 7 天原子化本地持久化缓存与 429/403 频率冷却保护。
- **Linux 策略路由与全协议本地代理**：默认监听 `127.0.0.1:7928`，单端口自动识别 HTTP、HTTPS `CONNECT` 和 SOCKS5，支持可选用户名/密码认证与连接数限流，热更新端口或认证无需重启 3X-UI 主进程。
- **智能出站路由策略**：支持 `auto`（自动择优与连续故障自动切换）、`fixed_region`（固定国家/地区）、`fixed_ip`（锁定指定节点）、`favorites`（仅用收藏节点），并可叠加住宅/机房 IP 类型过滤。
- **全链路自检与结构化日志**：一键检测本地代理、OpenVPN 隧道、各守护协程心跳及 Linux `/dev/net/tun`、`ip_forward`、`rp_filter`、iptables 防火墙配置，提供按级别可筛选的实时运行日志。

### 2. 3X-UI 全能代理面板
- **一键协议模板**：内置 VLESS + Reality (Vision / gRPC)、Trojan + TLS、VMess + WS + TLS 等推荐模板，支持“一键添加全部推荐”与共享聚合订阅链接。
- **中转向导（落地分流）**：粘贴落地分享链接自动解析（支持 vless / vmess / trojan / ss / socks / http），自带连通性测速并自动创建入口、出站与路由规则。
- **多服务器与客户端管理**：支持多节点统一管理、批量操作、行内二维码扫码导入、客户端分组、流量限额与周期重置。
- **企业级安全与运维**：支持 SQLite / PostgreSQL 双数据库后端、2FA 双因素认证、LDAP、Fail2ban、API Bearer Token 与完整 OpenAPI Swagger 文档（`/panel/api-docs`，已包含全部 14 个 VPNGate API）。

---

## 快速部署

> **运行条件（启用完整 VPNGate 隧道时）**：Linux 服务器需支持 `/dev/net/tun` 虚拟网卡设备，并具备 `root`（或容器 `NET_ADMIN` + `NET_RAW`）权限。在 Windows / macOS 上可正常编译与运行管理界面、节点订阅、代理框架及测试，但 OpenVPN TUN 策略路由仅在 Linux 生效。

### 方式一：一条命令全自动安装（支持带域名 / 不带域名）

在你的 Linux VPS（Ubuntu / Debian / CentOS / Rocky / AlmaLinux / Fedora / Alpine / Arch 等）上，以 `root` 执行以下任一条命令即可零交互装完（自动安装 `openvpn`、`iproute2`、`iptables` 等 VPNGate 所需依赖）：

```bash
# 1. 带域名安装 —— 自动申请 SSL 证书并配置到面板，其余使用默认值
XUI_DOMAIN=panel.example.com bash <(curl -Ls https://raw.githubusercontent.com/renee2088/3x-ui-vpngate/main/install.sh)

# 2. 不带域名安装 —— 全部使用默认值与随机端口，不申请 SSL 证书
XUI_AUTO=1 bash <(curl -Ls https://raw.githubusercontent.com/renee2088/3x-ui-vpngate/main/install.sh)

# 3. 交互式安装 —— 逐步自定义端口、路径、SSL 与数据库（SQLite / PostgreSQL）
bash <(curl -Ls https://raw.githubusercontent.com/renee2088/3x-ui-vpngate/main/install.sh)
```

> [!TIP]
> - **首次发布提醒**：一键脚本会从本仓库的 [GitHub Releases](https://github.com/renee2088/3x-ui-vpngate/releases) 下载对应架构的预编译发行包。如果你刚推送源码尚未发布 Release，请先推送一个版本标签（例如 `git tag v3.1.0 && git push origin v3.1.0`）触发 GitHub Actions 自动构建并发布发行包，或直接使用下方的 **Docker Compose** / **源码编译** 部署。
> - **域名变量提醒**：域名请写在 `XUI_DOMAIN`（不要写在 `XUI_AUTO`）。若当前 shell 行内环境变量未生效，可先下载脚本再执行：
>   ```bash
>   curl -Ls https://raw.githubusercontent.com/renee2088/3x-ui-vpngate/main/install.sh -o /tmp/install.sh
>   XUI_DOMAIN=panel.example.com bash /tmp/install.sh
>   ```

#### 管理菜单、更新与彻底卸载

```bash
# 打开交互式管理菜单（重启、查看账号端口、改配置、更新、卸载等）
x-ui

# 彻底清除（即使安装中途失败/残缺也可完整清理服务、数据库与配置）
bash <(curl -Ls https://raw.githubusercontent.com/renee2088/3x-ui-vpngate/main/install.sh) purge
```

### 方式二：Docker Compose 部署

镜像已预装 `openvpn`、`iproute2`、`iptables`、`iputils` 与 `fail2ban`，`docker-compose.yml` 已默认挂载 `/dev/net/tun` 与 `NET_ADMIN` / `NET_RAW` 权限：

```bash
git clone https://github.com/renee2088/3x-ui-vpngate.git
cd 3x-ui-vpngate
docker compose up -d --build
```

查看运行日志与初始登录信息：

```bash
docker compose logs -f 3xui
```

如需启用内置 PostgreSQL 数据库（替代默认 SQLite），取消 [docker-compose.yml](./docker-compose.yml) 中 `XUI_DB_TYPE` 与 `XUI_DB_DSN` 的注释后执行：

```bash
docker compose --profile postgres up -d --build
```

### 方式三：Linux 源码编译部署

**环境要求**：Go `1.26+`、GCC（用于 CGO SQLite）、Node.js `22+`、以及系统工具包 `openvpn`、`iproute2`、`iptables`、`iputils-ping`。

```bash
# 1. 安装基础依赖（Debian / Ubuntu 示例）
sudo apt-get update && sudo apt-get install -y \
  build-essential git curl ca-certificates openssl openvpn iproute2 iptables iputils-ping

# 2. 克隆源码并构建前端
git clone https://github.com/renee2088/3x-ui-vpngate.git
cd 3x-ui-vpngate
cd frontend && npm ci && npm run build && cd ..

# 3. 编译单二进制文件
CGO_ENABLED=1 go build -ldflags "-w -s" -o x-ui main.go

# 4. 运行（需 root 权限以操作 tun0 与策略路由）
sudo ./x-ui
```

### 常用环境变量

| 环境变量 | 默认值 | 说明 |
| --- | --- | --- |
| `VPNGATE_DATA_DIR` | `/etc/x-ui/vpngate` | VPNGate 节点缓存、IP 归属缓存、配置与日志持久化目录 |
| `VPNGATE_IP_BATCH_URL` | 空 | 可选自定义 HTTPS 批量 IP 归属查询接口 |
| `XUI_DB_TYPE` | `sqlite` | 数据库后端，可选 `postgres` |
| `XUI_DB_DSN` | 空 | PostgreSQL 连接串（当 `XUI_DB_TYPE=postgres` 时必填） |
| `XUI_ENABLE_FAIL2BAN` | `true` | 容器内是否启用 Fail2ban 防暴力破解 |

---

## 使用指南

### 1. 连接 VPNGate 节点
1. 登录 3X-UI 面板（默认端口 `2053`），在左侧导航栏点击 **「VPNGate 网关」**。
2. 点击 **「更新订阅并测速」**，或在 **「代理与路由设置」** 中限定订阅国家范围（如 `JP`、`US`、`KR`）以加快探测速度。
3. 可按国家、探测状态、IP 类型（疑似住宅/移动、机房）或收藏筛选节点，点击 **「连接」** 建立 `tun0` 隧道，点击顶部 **「实测出口」** 验证真实公网出口 IP 与延迟。

### 2. 一键联动 Xray 出站（让代理客户端经由 VPNGate 落地）
1. 在 **「入站列表」** 中先创建一个或多个入站（推荐使用 **VLESS + Reality** 一键模板）。
2. 进入 **「VPNGate 网关 → Xray 出站联动」** 标签页：
   - 保持出站标签为 `vpngate-proxy`（可自定义），协议推荐 `SOCKS5`。
   - 选择分流模式：**仅写入出站** / **绑定指定入站标签** / **全局默认分流**。
3. 点击 **「一键同步至 Xray 并重载」**，系统会自动同步端口与认证凭据、保留 `api -> api` 统计规则并重载 Xray。

### 3. 在服务器本机直接使用本地代理
本地代理默认仅监听回环地址 `127.0.0.1:7928`（避免无认证直接暴露到公网）：

```bash
# HTTP / HTTPS 代理
curl -x http://127.0.0.1:7928 https://api.ipify.org

# SOCKS5 代理（远程 DNS 解析）
curl --proxy socks5h://127.0.0.1:7928 https://api.ipify.org
```

若需从个人电脑安全使用，建议通过 SSH 端口转发：

```bash
ssh -N -L 7928:127.0.0.1:7928 root@YOUR_VPS_IP
```

---

## 开发与质检

### 前端校验与测试
```bash
cd frontend
npm run typecheck   # TypeScript 严格类型检查
npm run lint        # ESLint 静态检查
npm run test        # Vitest 单元测试（包含 VPNGate 筛选与工具测试）
npm run build       # 生成 OpenAPI 文档并构建生产包至 web/dist/
```

### 后端校验与测试
```bash
# 全包静态检查
go vet ./...

# 运行 VPNGate 核心引擎与 Controller 端到端测试（含 OpenAPI 路由一致性检查）
go test -v ./web/service/vpngate/... ./web/controller/...

# 验证 Linux 策略路由与 SO_BINDTODEVICE 交叉编译
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build ./web/service/vpngate/...
```

---

## 开源协议与安全声明

- **项目仓库**：[renee2088/3x-ui-vpngate](https://github.com/renee2088/3x-ui-vpngate)
- **第三方节点提醒**：VPNGate 公共节点由世界各地志愿者运营，本项目不控制第三方节点，请勿通过公共志愿节点明文传输高度敏感的个人或商业数据。
- **开源协议**：本项目遵循 [GPL-3.0](./LICENSE) 协议开源。
