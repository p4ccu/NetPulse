# NetPulse

> 自托管家庭网络监控与自动诊断工具：持续拨测国内外网站、采集本机网络环境、深度对接 OpenClash (Mihomo)，在发现超时或延迟异常时自动执行 **DNS 比对 → 局域网基线 → OpenClash 快照 → tcpdump 抓包 → SSH 检查** 五阶段级联排障，并给出明确的根因结论与修复建议。

## ✨ 核心特性

- **本机网络环境感知**：采集网卡 / IPv4&IPv6 地址 / 默认网关 / `/etc/resolv.conf` DNS / 系统代理变量，自动检测 IPv6 ULA（`fd00::/8`）、IPv6 DNS 抢占 IPv4 旁路由 DNS 等隐患；定时 Ping 主路由与旁路由监测丢包与抖动。
- **国内外网站定时拨测**：内置 7 个国内 + 5 个海外默认目标（可增删改）。国内默认首选 **Bilibili**（置顶），其后为微信（`weixin.qq.com`）、抖音（`douyin.com`）及京东 / 网易 / QQ 邮箱 / 百度；海外包含 Google / GitHub / YouTube / X 与 Gemini（`gemini.google.com`）。拨测请求携带常规现代浏览器 UA，不跟随重定向并对首跳 `2xx/3xx` 均判定连通成功（避免未登录跳转被误报 `HTTP_ERROR`）；基于 `net/http/httptrace` 精确拆解 `dns_ms / tcp_ms / tls_ms / ttfb_ms / total_ms`，记录 `remote_ip`、Fake-IP（`198.18.0.0/15`）标识、HTTP 状态与规范化错误分类（`DNS_TIMEOUT` / `TCP_TIMEOUT` / `TLS_HANDSHAKE_TIMEOUT` / `TLS_EOF` / `HTTP_ERROR` 等）。已有 SQLite 数据库在启动时自动幂等补齐新增预设（按 URL 归一化去重，不覆盖用户自定义目标）。
- **OpenClash / Mihomo 深度对接**：读取 `/version`、`/configs`、`/proxies` 展示策略组当前节点与延迟，检测直连策略组被误选为代理；`/connections` 按源 IP 聚合 Top 10（区分 80/443 与高端口连接，快速识别 BT/P2P 并发风暴）；订阅 `/logs?level=warning` 保留最近 200 条日志；支持「域名分流查询」查看解析 IP、命中规则与出口链。
- **级联根因诊断引擎**：自动触发（带冷却时间）+ Web 一键手动触发；5 个阶段证据全部落库（SQLite）。DNS 比对中 `system/bypass` 走标准 UDP/53 验证本机解析与 Fake-IP，公共基准（阿里/腾讯）改走 **DoH（HTTPS/443）直连** 以绕过局域网 53 端口透明劫持；OpenClash 连接数严格按 `网页(80/443) / 高端口 / 其他` 三分类守恒，日志按「业务超时 / BT Tracker 噪音 / connection refused」分类去重，并通过 1 秒双采样给出实时速率。内置确定性规则引擎覆盖 BT/P2P 并发拥塞、自定义绕过规则丢失、IPv6 ULA / DNS 劫持 / Fake-IP 未生效、单臂旁路由非对称路由丢包、代理节点或分流规则故障、上游宽带或局域网物理层异常，以及纯 BT Tracker 噪音（`BT_TRACKER_NOISE`，info 级提示）等模型。
- **可选 AI 深度解读**：报告详情页一键调用 OpenAI 兼容 API，把结构化诊断 JSON（含 `matchedConnections` 出口节点链与规则、`tcpdump` 关键时序与 RST 方向/时间等上下文）交给 LLM 生成更细致的排查建议；前端以安全 Markdown 渲染（`markdown-it` + `DOMPurify`，支持多级标题、列表、引用、代码块与表格，深浅色自适应），并提供「复制原文」按钮。
- **现代化 Web 界面**：Vue 3 + TypeScript + Tailwind CSS + ECharts，深色/浅色自适应，包含总览仪表盘、OpenClash 透视、自动诊断中心（含报告流水线详情）、网络环境、系统设置 5 个核心视图；WebSocket 实时刷新。
- **单容器交付**：多阶段构建把前端产物 `embed.FS` 内嵌进 Go 单二进制，运行镜像基于 `alpine:3.21`（预装 `tcpdump` / `iproute2` / `bind-tools` / `iputils` / `openssh-client`），非 root 运行并支持 `PUID/PGID/UMASK`。

## 🖼️ 界面预览

![总览仪表盘](docs/images/preview.png)

![诊断报告详情](docs/images/diagnostics.png)

> 截图为演示环境数据（含 Fake-IP 与示例网关）。

## 🚀 快速开始（Docker Compose）

新建 `docker-compose.yml`：

```yaml
services:
  netpulse:
    image: llllalex/netpulse:1.0.0
    container_name: netpulse
    restart: unless-stopped
    init: true
    # 使用 host 网络：采集宿主机网卡/路由/DNS，并让 tcpdump 抓到宿主机网卡流量
    # 注意：host 模式下 APP_PORT 直接作为宿主监听端口（默认 10090），无需 ports 映射
    network_mode: host
    environment:
      TZ: Asia/Shanghai
      # 镜像默认 1000:1000；Unraid / NAS 建议改为 PUID=99、PGID=100
      PUID: 1000
      PGID: 1000
      UMASK: "002"
      APP_PORT: "10090"
      DATA_DIR: /app/data
    volumes:
      - ./data:/app/data
    # 有意不启用 no-new-privileges：tcpdump 依赖文件 capability、iputils ping 依赖 setuid，
    # 二者会被该选项拦截；改用 cap_drop: ALL + 最小 cap_add 限制能力边界
    cap_drop:
      - ALL
    cap_add:
      - CHOWN
      - DAC_OVERRIDE
      - FOWNER
      - SETUID
      - SETGID
      - NET_RAW
      - NET_ADMIN
    labels:
      # Unraid 图标与 WebUI 入口（仓库已内置 512×512 图标 docs/images/icon.png）
      "net.unraid.docker.icon": "https://raw.githubusercontent.com/llllalex/NetPulse/main/docs/images/icon.png"
      "net.unraid.docker.webui": "http://[IP]:[PORT:10090]/"
```

启动服务：

```bash
docker compose up -d
```

启动后访问 `http://<NAS_IP>:10090` 即可使用；首次打开请在「系统设置」中填写 OpenClash 控制面地址、旁路由地址等（也可通过 `.env` 的 `NETPULSE_*` 引导）。

## ⚙️ 配置说明

### 环境变量

| 变量名 | 默认值 | 必填 | 说明 |
| --- | --- | --- | --- |
| `TZ` | `Asia/Shanghai` | 否 | 容器时区 |
| `PUID` | `1000` | 否 | 运行进程 UID（Unraid 推荐 `99`，禁止设为 `0`） |
| `PGID` | `1000` | 否 | 运行进程 GID（Unraid 推荐 `100`） |
| `UMASK` | `002` | 否 | 新建文件权限掩码（`002` 对应目录 `775` / 文件 `664`） |
| `APP_PORT` | `10090` | 否 | 服务监听端口（`network_mode: host` 下即宿主机端口） |
| `DATA_DIR` | `/app/data` | 否 | 数据目录（SQLite 数据库所在位置） |
| `NETPULSE_OPENCLASH_URL` | 无 | 否 | 首次启动引导：OpenClash External Controller 地址，如 `http://<旁路由_IP>:9090` |
| `NETPULSE_OPENCLASH_SECRET` | 无 | 否 | 首次启动引导：OpenClash Secret（Bearer Token） |
| `NETPULSE_MAIN_ROUTER` | 无 | 否 | 首次启动引导：主路由 IP（留空自动识别默认网关） |
| `NETPULSE_BYPASS_ROUTER` | 无 | 否 | 首次启动引导：旁路由 IP（可选） |
| `NETPULSE_BYPASS_DNS` | 无 | 否 | 首次启动引导：旁路由 DNS（留空则用旁路由 IP:53） |

> `NETPULSE_*` 仅在数据库首次初始化时作为默认值写入；之后全部以 Web「系统设置」页为准（保存后立即生效，无需重启）。

### 持久化目录

| 容器路径 | 用途 | 备注 |
| --- | --- | --- |
| `/app/data` | SQLite 数据库（`netpulse.db`，含配置、拨测明细、诊断报告） | 必须挂载持久化；可放置 SSH 私钥（如 `/app/data/id_ed25519`） |

### 端口与健康检查

- **服务端口**：容器内监听 `10090`（`EXPOSE 10090`，由 `APP_PORT` 控制）；`network_mode: host` 下无需端口映射。
- **健康检查**：`GET /healthz` 返回 `200 ok`（`docker HEALTHCHECK` 通过内置 `/usr/local/bin/netpulse --healthcheck` 探测）；`GET /api/health` 返回 JSON（含版本与数据库状态），可用于反向代理探活。

## 🔧 进阶部署

### Unraid / NAS 权限对齐

在 Unraid 环境下，请在 Compose 的 `environment` 中显式设置 `PUID=99`、`PGID=100`、`UMASK=002`，确保与 qBittorrent、Emby 及 SMB 共享目录读写无权限冲突。数据目录建议挂载为 `/mnt/user/Docker/netpulse/data:/app/data`。

仓库已内置 512×512 品牌图标 `docs/images/icon.png`（源文件 `docs/images/icon.svg`），Compose 中的 `net.unraid.docker.icon` 即指向该文件；`net.unraid.docker.webui` 提供 Unraid Docker 页的 WebUI 快捷入口。

### OpenClash / Mihomo 对接

1. 在 OpenClash 中开启「外部控制（External Controller）」，记下地址（如 `http://<旁路由_IP>:9090`）与 Secret。
2. 在「系统设置 → OpenClash / Mihomo 控制面」填写地址与 Secret，勾选启用并点击「测试连通性」。
3. 「OpenClash 透视」页即可看到策略组、连接排行、Warning 日志流，并使用域名分流查询。

### 可选：软路由 SSH 只读探针（阶段 5）

- 默认关闭；在设置页填写地址 / 端口 / 用户 / 密码或私钥路径后开启。
- 仅执行固定只读命令：`cat /proc/sys/net/netfilter/nf_conntrack_count|max` 与 `nft list chain inet fw4 <链名>`，用于检查连接跟踪使用率与自定义绕过规则关键字（默认 `Bypass BT`）。
- 命令模板固定且链名经白名单正则校验，**不会把任何用户输入拼接进 Shell 命令**；SSH 采用纯 Go 实现（`golang.org/x/crypto/ssh`），不校验 host key（内网只读探针，见「安全说明」）。

### 可选：AI 深度解读

在设置页启用并填写 OpenAI 兼容接口的 `Base URL` / `API Key` / `模型名称`，随后在任意诊断报告详情页点击「✨ AI 深度分析」，服务端会把结构化诊断 JSON（剔除抓包原始行 / nft 链原文等大字段，保留 `matchedConnections` 出口链与规则、`tcpdump.timeline` 关键时序、`rstSeen/rstDirection/rstRelativeMs/rstAfterResponse`）发送给模型并回写报告；结果以安全 Markdown 渲染展示，可一键「复制原文」。

### 可选：Webhook 告警通知

支持通用 Webhook（POST JSON）、Bark、飞书机器人；默认仅在**自动触发**的诊断完成时推送。

### 关于 tcpdump 权限（重要）

诊断阶段 4 需要 `NET_RAW` / `NET_ADMIN` 能力：镜像内为 `/usr/bin/tcpdump` 设置了文件 capability（`cap_net_raw,cap_net_admin+ep`），`iputils` 的 `ping` 依赖 setuid。这两者都会被 `no-new-privileges:true` 拦截，因此本项目的 Compose **有意不启用 `no-new-privileges`**，改用 `cap_drop: ALL` + 最小 `cap_add`（`NET_RAW`、`NET_ADMIN` 及入口降权所需的 `CHOWN`/`DAC_OVERRIDE`/`FOWNER`/`SETUID`/`SETGID`）限制能力边界。若容器仍缺少 `NET_RAW`，诊断会优雅降级并在报告中提示，不影响其他阶段。

### 安全说明

- 本项目无内置登录鉴权（定位为局域网自托管工具），**请勿直接暴露到公网**；远程访问请置于反向代理 + 认证（如 Authelia / Cloudflare Access）之后。
- OpenClash Secret、SSH 凭据、LLM API Key 仅保存在本地 SQLite（`/app/data`），不会写入日志，也不会有任何硬编码密钥进入镜像。
- 反向代理到 `http://<NAS_IP>:10090` 即可，WebSocket 路径为 `/api/ws`（需允许 Upgrade）。
- SSH 探针使用 `InsecureIgnoreHostKey`（内网只读、不维护 known_hosts），如对中间人风险敏感请仅在内网可信网段启用。

## 🛠️ 本地开发与构建

```bash
# 1. 克隆代码
git clone https://github.com/llllalex/NetPulse.git
cd NetPulse

# 2. 前端（构建产物输出到 backend/web/dist，被 Go embed.FS 内嵌）
cd frontend && npm ci && npm run build && cd ..

# 3. 后端（单二进制，内嵌前端）
cd backend && go build -o ../netpulse ./cmd/server && cd ..
APP_PORT=10090 DATA_DIR=./data ./netpulse
# 本地联调：cd backend && go run ./cmd/server
# 前端热更新：cd frontend && npm run dev（Vite 代理 /api → 127.0.0.1:10090）

# 4. 测试
cd backend && go test ./... && cd ..
cd frontend && npm run test:unit && npm run test:smoke && cd ..
bash scripts/run-tests.sh            # 五层测试闭环（静态→单元→功能→回归→环境）

# 5. 镜像构建与推送
cp .env.example .env                 # 填写 DOCKER_USER / IMAGE_NAME / VERSION
./build-and-push.sh --dry-run        # 只打印将执行的命令
./build-and-push.sh                  # patch +1，构建并推送 :<版本> 与 :latest，成功后回写 .env
./build-and-push.sh --no-push        # 只构建本地镜像

# 6. 规范校验
bash /workspace/documents/tooling/dockerfile-check.sh .
bash /workspace/documents/tooling/run-hadolint.sh . /workspace/documents/tooling/.hadolint.yaml
docker compose config -q
```

### 目录结构

```text
NetPulse/
├── backend/                 # Go 1.23 后端（Gin + httptrace + miekg/dns + gorilla/websocket + modernc.org/sqlite）
│   ├── cmd/server/          # 程序入口（含 --healthcheck）
│   ├── internal/
│   │   ├── api/             # REST + WebSocket + 内嵌前端托管
│   │   ├── clash/           # OpenClash/Mihomo 客户端、快照、规则匹配、日志环形缓冲
│   │   ├── config/          # 设置默认值 / 校验 / 持久化
│   │   ├── diag/            # 五阶段诊断引擎 + 规则判定（conclusion*.go）
│   │   ├── hub/             # WebSocket 广播中心
│   │   ├── llm/             # OpenAI 兼容「AI 深度分析」
│   │   ├── model/           # 核心数据结构
│   │   ├── monitor/         # 网关定时 Ping + 过期数据清理
│   │   ├── netinfo/         # 宿主机网络环境采集与隐患检测
│   │   ├── netutil/         # Fake-IP / ULA / 域名工具
│   │   ├── notify/          # Webhook / Bark / 飞书
│   │   ├── pinger/          # ICMP Ping（参数数组调用系统 ping）
│   │   ├── prober/          # httptrace 五段耗时拨测
│   │   └── store/           # SQLite 持久化
│   └── web/dist/            # 前端构建产物（embed.FS 内嵌）
├── frontend/                # Vue 3 + TS + Vite + Tailwind + ECharts
├── scripts/                 # entrypoint.sh / test-backend.sh / test-frontend.sh / run-tests.sh
├── tests/                   # test-points.md / test-report.md
├── Dockerfile               # 三阶段：node 构建前端 → golang 编译内嵌 → alpine 运行时
├── docker-compose.yml
├── .env.example
├── build-and-push.sh / .bat
└── .vscode/                 # Task Buttons：build-push / build-only / build-dry-run
```

### HTTP API 一览

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/healthz` / `/api/health` | 健康检查（文本 / JSON） |
| GET | `/api/overview` | 总览：健康条、目标卡片、最近 20 次状态、OpenClash 快照 |
| GET | `/api/history?range=1h\|6h\|24h\|7d&target=` | 延迟趋势聚合序列 |
| GET/PUT | `/api/settings` | 读取 / 保存全部设置 |
| GET/PUT | `/api/targets` | 读取 / 保存拨测目标 |
| POST | `/api/settings/test-openclash` / `/api/settings/test-ssh` | 连通性测试 |
| GET | `/api/network` | 本机网络环境 + 网关 Ping 结果 |
| POST | `/api/network/ping` | 手动 Ping 指定 IP |
| GET | `/api/clash/status` / `/api/clash/logs` | OpenClash 快照 / 最近 warning 日志 |
| POST | `/api/clash/lookup` | 域名分流查询（解析 IP + 命中规则 + 出口链） |
| GET | `/api/diagnostics` / `/api/diagnostics/:id` | 报告列表 / 报告详情 |
| POST | `/api/diagnostics/run` | 立即诊断（`mode`: `target` / `full` / `domain`） |
| POST | `/api/diagnostics/:id/ai` | AI 深度解读 |
| GET | `/api/ws` | WebSocket 实时事件（probe / ping / clash / diagnostic / settings） |

## ❓ 常见问题

- **`docker compose up` 后访问不了 `http://<NAS_IP>:10090`**：确认 `network_mode: host` 下没有其他服务占用 10090，或修改 `.env` 中的 `APP_PORT`；同时确认 NAS 防火墙放行该端口。
- **挂载目录提示 `Permission denied`**：检查宿主机 `data/` 属主是否与 `PUID:PGID` 一致；Unraid 建议 `PUID=99`、`PGID=100`、`UMASK=002`。`PUID=0` 会被入口脚本拒绝。
- **诊断阶段 4 提示「缺少 NET_RAW 权限」**：确认 Compose 保留了 `cap_add: [NET_RAW, NET_ADMIN]`，且没有额外加 `no-new-privileges:true`（会拦截 tcpdump 的文件 capability）。
- **诊断阶段 2 全是 `ping failed: exec: "ping": executable file not found`**：运行镜像必须包含 `iputils`（官方镜像已内置）。
- **OpenClash 显示「不可达」**：确认旁路由 External Controller 监听地址可达、Secret 正确；`cap_add` 与 host 网络不影响该请求。
- **拨测延迟偏高但 `tcp <= 50ms`**：典型为 OpenClash 拨号排队或 BT/P2P 打满连接跟踪，可点击目标卡片「诊断」查看自动生成的根因建议。
- **数据会无限增长吗？**：不会。默认保留最近 7 天拨测明细与最近 100 份诊断报告，后台每小时自动清理（可在设置页调整）。
- **为什么公共 DNS 对照结果里显示的是 DoH 地址？**：旁路由会透明劫持局域网 UDP/53，直连 `223.5.5.5:53` / `119.29.29.29:53` 也会拿到 Fake-IP。为避免失去外部基准意义，公共 DNS 对照改用 `https://223.5.5.5/dns-query`（阿里）与 `https://doh.pub/dns-query`（腾讯）的 DoH（HTTPS/443，支持 RFC 8484 wireformat，失败回退 JSON API），从而展示真实解析 IP。
- **诊断日志里大量 `connection refused` / `i/o timeout` 一定是本地拥塞吗？**：不一定。失效的 BT Tracker（1337/6969/2710/2095/6881-6889 端口或域名含 tracker/torrent/announce）会持续刷出噪音日志，系统已将其分类为 `btTrackerTimeoutCount` / `connectionRefusedCount`，仅作 info 级提示；当 conntrack 使用率 < 60%、局域网 0% 丢包且重试探测成功时，规则引擎会交叉否决「打满连接跟踪/NAT 会话」结论并输出 `BT_TRACKER_NOISE`，建议清理失效 Tracker 即可。
- **抓包阶段为什么指定了单接口？怎么手动覆盖？**：先通过 `ip route get <目标IP>` 自动提取默认出站物理/网桥接口（如 `br0`/`eth0`），避免 `-i any` 在多个接口上重复打印同一报文；如自动识别不符合预期，可在「系统设置 → 自动诊断 → 抓包网卡接口」手动填写（经白名单校验，非法字符会回退自动识别）。

## 📄 License

MIT
