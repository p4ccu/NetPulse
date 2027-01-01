# 测试点清单（Test Points）

> 维护方式：新增需求 / 修 Bug 时先补本表，再写用例；用例与测试点编号一一对应。
> 后端用例位于 `backend/internal/**/*_test.go`（Go testing），前端用例位于 `frontend/src/**/*.test.ts`（Vitest）。

| 编号 | 来源（需求/Bug） | 类型 | 测试点描述 | 预期结果 | 用例位置 | 状态 |
|---|---|---|---|---|---|---|
| TP-001 | REQ-拨测 | 正向 | httptrace 探测 200 站点 | Success=true、HTTPStatus=200、TCP/Total>0、RemoteIP 正确 | `backend/internal/prober/probe_test.go::TestProbeURLSuccess` | 通过 |
| TP-002 | REQ-拨测 | 异常 | 目标返回 HTTP 500 | Success=false、ErrorType=HTTP_ERROR、记录 status=500 | `probe_test.go::TestProbeURLHTTPError` | 通过 |
| TP-003 | REQ-拨测 | 异常 | 目标端口拒绝连接 | Success=false、规范化 ErrorType 非空 | `probe_test.go::TestProbeURLConnectionRefused` | 通过 |
| TP-004 | REQ-拨测 | 边界 | 非法 URL 输入 | Success=false、ErrorType=UNKNOWN | `probe_test.go::TestProbeURLInvalid` | 通过 |
| TP-005 | REQ-拨测 | 正向/异常 | 错误分类覆盖 DNS/TCP/TLS/TTFB 超时、TLS_EOF、拒绝、DNS 错误、不可达、未知、nil | 每类返回对应常量 | `probe_test.go::TestClassifyError` | 通过 |
| TP-006 | REQ-拨测 | 正向 | ProbeTarget 填充 TargetID/Name/Region，204 视为成功 | 字段完整、HTTPStatus=204 | `probe_test.go::TestProbeTargetFillsIdentity` | 通过 |
| TP-007 | REQ-工具 | 正向/边界 | Fake-IP(198.18/15)、ULA(fc00::/7)、StripZone、NormalizeDomain | 各类正反例判定正确 | `backend/internal/netutil/netutil_test.go` | 通过 |
| TP-008 | REQ-局域网 | 正向/异常 | ping 输出解析（iputils/busybox、丢包、抖动）与非法 IP | 数值解析正确、非法 IP 直接报错 | `backend/internal/pinger/pinger_test.go` | 通过 |
| TP-009 | REQ-配置 | 正向/边界/异常 | 默认目标池、Normalize 钳制、Validate 七类错误、SlugID、Manager 持久化与拒绝非法配置 | 默认 9 目标、非法配置被拒绝且不污染现值 | `backend/internal/config/config_test.go` | 通过 |
| TP-010 | REQ-存储 | 正向/边界 | 拨测落库/最新/最近 N 条/聚合序列/可用率、Ping、报告 CRUD+Prune、KV 设置 | 聚合桶与清理结果符合预期 | `backend/internal/store/store_test.go` | 通过 |
| TP-011 | REQ-OpenClash | 正向/边界 | 规则匹配（DOMAIN/SUFFIX/KEYWORD/IP-CIDR/MATCH）、链解析（含嵌套）、连接聚合（网页/高端口）、策略组误判、环形缓冲 | 命中规则与统计正确、直连组误选被识别 | `backend/internal/clash/rules_test.go` | 通过 |
| TP-012 | REQ-OpenClash | 前后端联动 | Mock Mihomo API：Test/Refresh/Lookup（Fake-IP、命中规则、出口链、匹配连接、Bearer Token）、未启用/不可达降级 | 解析与降级符合契约 | `backend/internal/clash/client_test.go` | 通过 |
| TP-013 | REQ-抓包 | 正向 | tcpdump 文本解析：3 次 SYN 无 SYN-ACK，重传间隔约 1s/3s | SynCount=3、间隔≈[1000,3000]、结论含「未收到 SYN-ACK」 | `backend/internal/diag/capture_test.go::TestAnalyzeCaptureSynRetransmit` | 通过 |
| TP-014 | REQ-抓包 | 正向/异常 | 握手完成+ClientHello 后无回包；正常回包+RST；无有效报文行；抓包 IP 选择与 BPF 过滤 | 对应 Pattern/统计正确、过滤表达式安全 | `capture_test.go` 其余用例 | 通过 |
| TP-015 | REQ-SSH | 异常 | SSH 未配置地址/未配置凭据/连接被拒 | 均返回 OK=false + 明确错误信息，不 panic | `backend/internal/diag/ssh_test.go` | 通过 |
| TP-016 | REQ-诊断结论 | 正向 | 6 类故障模型判定：BT 拥塞、绕过规则丢失（优先于 BT）、DNS 劫持、非对称路由、代理/分流、LAN/上游；无证据兜底 | FaultModel 与置信度符合预期、证据与建议非空 | `backend/internal/diag/judge_test.go`、`judge_more_test.go` | 通过 |
| TP-017 | REQ-诊断结论 | 正向 | DNS 分类：系统超时/公共正常、Fake-IP 未生效、旁路由 DNS 未配置 SKIPPED、:53 派生 | 标记位与摘要文案正确 | `judge_test.go` / `judge_more_test.go` | 通过 |
| TP-018 | REQ-接口 | 功能 | `/healthz` 文本 200、`/api/health` JSON（status/version） | 状态码与字段符合契约 | `backend/internal/api/api_test.go::TestFunctionalHealth` | 通过 |
| TP-019 | REQ-接口 | 功能 | `/api/overview` 返回 12 目标（国内 7 / 海外 5，首目标为 bilibili）、快照与网络字段，recent 非 null | JSON 契约正确 | `api_test.go::TestFunctionalOverview` | 通过 |
| TP-020 | REQ-接口 | 功能/异常 | `/api/settings` GET/PUT 持久化；非法 URL 与非法 JSON 返回 400 + error 字段 | 保存生效、非法请求被拒 | `api_test.go::TestFunctionalSettingsLifecycle` | 通过 |
| TP-021 | REQ-接口 | 功能/异常 | `/api/targets` 读取、更新、空列表 400、非法 URL 400；`test-openclash` 缺地址 400 | 校验与状态码正确 | `api_test.go::TestFunctionalTargetsEndpoints` | 通过 |
| TP-022 | REQ-接口 | 功能/异常 | `/api/network` 返回主机名与 Ping 列表；`/api/network/ping` 非法/空 IP 400 | 契约与校验正确 | `api_more_test.go::TestFunctionalNetworkAndPingValidation` | 通过 |
| TP-023 | REQ-接口 | 功能/边界 | `/api/clash/status` 未启用、`/api/clash/logs` 空数组、`lookup` 空域名 400、域名规范化与本机解析提示 | 降级行为符合预期 | `api_more_test.go::TestFunctionalClashEndpoints` | 通过 |
| TP-024 | REQ-接口 | 功能/异常 | `/api/diagnostics` 列表、404、非法 ID 400、不存在的目标/空域名/非法请求体 400、AI 404/400 | 状态码与错误信息正确 | `api_more_test.go::TestFunctionalDiagnosticsEndpoints` | 通过 |
| TP-025 | REQ-接口 | 功能 | `/api/history` 四种 range 聚合桶（60/300/900/3600）与目标过滤 | 桶大小与序列数正确 | `api_more_test.go::TestFunctionalHistoryRanges` | 通过 |
| TP-026 | REQ-接口 | 功能 | 内嵌前端首页 HTML、SPA 路由回退、未知 API JSON 404 | 回退与 404 行为正确 | `api_more_test.go::TestFunctionalStaticAndSPA` | 通过 |
| TP-027 | REQ-接口 | 异常 | `/api/ws` 非 WebSocket 请求 | 不返回 200、不 panic | `api_more_test.go::TestFunctionalWebSocketUpgrade` | 通过 |
| TP-028 | REQ-AI | 异常/正向 | LLM 未启用、配置不完整、服务端 500 透传；Mock 成功解析并剔除 rawLines、携带 Bearer | 行为与请求体符合预期 | `backend/internal/llm/llm_test.go` | 通过 |
| TP-029 | REQ-通知 | 正向/边界 | 通知未启用跳过；Webhook+飞书双通道载荷；nil 报告不 panic | 载荷字段正确、未启用不发送 | `backend/internal/notify/notify_test.go` | 通过 |
| TP-030 | REQ-交付 | 环境 | Dockerfile 结构/hadolint、compose config、.dockerignore、build-push dry-run 不改写 .env、入口降权脚本 | 全部检查退出码 0 | `scripts/run-tests.sh`（L1/L5） | 通过 |
| TP-FE-001 | REQ-前端 | 正向 | 格式化工具：耗时/字节/速率/百分比/错误分类/状态映射/相对时间 | 输出与边界值正确 | `frontend/src/utils/format.test.ts` | 通过 |
| TP-FE-002 | REQ-前端 | 环境 | 前端构建产物完整（index.html 引用资源存在、JS 体积正常、favicon 存在） | smoke 脚本退出码 0 | `frontend/scripts/smoke.mjs` | 通过 |
| TP-FE-003 | REQ-前端 | 前后端联动 | 浏览器端到端：总览卡片/趋势图渲染、一键全面体检→报告详情、阶段证据展开、无控制台错误 | 页面渲染与交互正常 | 人工 Playwright 验证（见 test-report 备注） | 通过 |
| TP-031 | REQ-迭代1 DNS DoH | 正向/异常 | 公共 DoH 基准：目标均为 HTTPS/443（无 53 端口）、RFC 8484 wireformat 解析、失败回退 JSON API、全失败/SKIPPED 分支 | 解析结果与 Note（DoH 直连基准）正确 | `backend/internal/diag/dns_doh_test.go` | 通过 |
| TP-032 | REQ-迭代1 DNS DoH | 正向/边界 | DoH 基准参与分类：Fake-IP 系统解析 vs DoH 真实 IP 摘要、Fake-IP 不误报、SystemSlow 仅当系统慢于 DoH（含 TLS 开销） | 分类标志与摘要正确 | `dns_doh_test.go::TestClassifyDNS*` | 通过 |
| TP-033 | REQ-迭代2 口径 | 正向/边界 | 连接三分类守恒：web/highPort/other 之和 == total，代理控制端口（7890/7892/9090 等）归 other | 计数守恒且分类正确 | `backend/internal/clash/rules_test.go::TestConnectionClass/TestAggregateConnections` | 通过 |
| TP-034 | REQ-迭代2 速率 | 正向/边界 | Top IP 实时速率：两次采样差值计算 upRateBps/downRateBps、缺失 IP 为 0、计数回退钳制为 0 | 速率计算与钳制正确 | `rules_test.go::TestApplyPerIPRates` | 通过 |
| TP-035 | REQ-迭代2 日志 | 正向/异常 | warning 分类去重：业务超时 / BT Tracker 超时（1337/6969/2710/2095/6881-6889 或域名关键字）/ connection refused；业务样本前 10 去重、噪音摘要前 5 带重复次数 | 计数与样本聚合正确 | `backend/internal/diag/clash_logs_test.go` | 通过 |
| TP-036 | REQ-迭代3 tcpdump | 正向/回归 | 带接口前缀（`br0 Out IP ...`）真实样本解析、多接口重复报文去重、IPv6 与 Flags 变体、`ip route get` 提取 dev、手动接口覆盖与非法接口名拦截 | packetCount/synCount/synAck/ClientHello 统计正确（不再出现 raw 有包统计为 0） | `backend/internal/diag/capture_interface_test.go` | 通过 |
| TP-037 | REQ-迭代4 交叉否决 | 回归 | conntrack 12.8% + 161 条 tracker refused + 40 条 tracker timeout + retryProbe 200 OK → 断言不再判为 BT_CONGESTION，输出 BT_TRACKER_NOISE（info）并给出清理 Tracker 建议 | FaultModel=BT_TRACKER_NOISE、severity=info、证据含交叉否决说明 | `backend/internal/diag/judge_veto_test.go::TestJudgeVetoBTCongestionByConntrackLANRetry` | 通过 |
| TP-038 | REQ-迭代4 规则 | 正向/边界 | conntrack 90% 时不否决仍判 BT_CONGESTION；Fake-IP 海外 tls_ms<1500ms 且 200 OK 不判拥塞；无 conntrack 时仅 refused/tracker 噪音不判 BT_CONGESTION | 判定符合新口径 | `judge_veto_test.go` 其余用例 | 通过 |
| TP-042 | REQ-迭代4 规则 | 边界 | 已收到服务端数据后的 RST（正常连接关闭）不计入 ASYM_ROUTING，抓包阶段也不告警 | 不判 ASYM_ROUTING 且 stage4 状态非 warning | `judge_veto_test.go::TestJudgeRstWithServerDataNotAsym` | 通过 |
| TP-043 | REQ-迭代3/4 | 边界/回归 | SYN 重传仅按同一四元组识别；仅 ≥500ms（RTO 退避 1s/3s）的间隔可作为拥塞证据；54ms 快速重发、不同源端口连接不判 BT_CONGESTION；弱超阈值（+15）单独不成立结论 | 判定与解析均不误报 | `capture_interface_test.go::TestAnalyzeCaptureDifferentSrcPortNotRetransmit/TestAnalyzeCaptureSameTupleFastResend`、`judge_veto_test.go::TestJudgeFastSynResendNotRTO` | 通过 |
| TP-039 | REQ-迭代4 建议 | 正向 | 修复建议中彻底移除「Flow Offloading / 开启硬件 NAT」错误建议 | 建议列表不含该文案 | `backend/internal/diag/judge_test.go`、`judge_veto_test.go` | 通过 |
| TP-040 | REQ-迭代5 AI | 正向 | LLM 系统提示与结构化 JSON 注入 fake-ip-mix / Bypass BT TCP / 累计字节 vs 实时速率 / 分类样本说明；剔除 rawLines、warningsRelated 但保留 businessTimeoutSamples/noiseSamples | 请求体包含全部环境事实与分类字段 | `backend/internal/llm/llm_test.go` | 通过 |
| TP-041 | REQ-迭代3 配置 | 边界 | 抓包接口名归一化：合法名保留、非法/注入字符清空回退自动识别 | 归一化行为正确 | `backend/internal/config/config_test.go::TestNormalizeTcpdumpInterface` | 通过 |
| TP-FE-004 | REQ-迭代6 前端 | 正向 | 修复建议单序号（ul + list-none + 自定义徽章）；Stage3 三分类/实时速率/业务样本/噪音摘要展示；Stage4 接口徽章；DNS DoH 方法与备注展示；设置页抓包接口输入 | `npm run build`（含 vue-tsc）通过，页面结构正确 | `npm run build` + 人工检查 | 通过 |

| TP-044 | REQ-迭代7 诊断 | 正向/回归 | 5 阶段全绿 + 拨测 200 OK（未超阈值）且仅少量 BT Tracker 噪音 → 判定 HEALTHY（链路健康，ok，置信度 95%），不再落 UNKNOWN；附注提示清理 Tracker | FaultModel=HEALTHY、severity=ok、confidence=0.95、证据含拨测成功 + 附注 | `backend/internal/diag/judge_healthy_test.go::TestJudgeHealthyWithTrackerNoise/TestJudgeHealthyWithoutNoise` | 通过 |
| TP-045 | REQ-迭代7 建议 | 正向/边界 | SSH 探针已启用（enabled/ok）时修复建议不得出现「开启软路由 SSH 探针」，改为提示已启用；未启用时仍可提示开启；超阈值/拨测失败/存在实质故障不判 HEALTHY | 建议文案随 SSH 状态动态变化，判定边界正确 | `judge_healthy_test.go::TestGenericRecommendationsDynamicSSH/TestJudgeNotHealthyWhenSlowOrFailed` | 通过 |
| TP-046 | REQ-迭代7 AI | 正向 | AI 上下文 JSON 保留 `matchedConnections[].chains`（出口节点链）与 `rule/rulePayload`，保留 `tcpdump.timeline`（含握手/ClientHello/首末服务端回包/RST）及 `rstSeen/rstDirection/rstRelativeMs/rstAfterResponse`；SSH 阶段 nft 链原文仍省略 | 请求体扁平文本包含各字段，SSH chains 占位、原始 nft 不泄露 | `backend/internal/llm/llm_test.go::TestAnalyzeWithMockServer` | 通过 |
| TP-047 | REQ-迭代7 tcpdump | 边界/回归 | 仅三次握手第 1 个客户端纯 ACK 标为「客户端 ACK（握手完成）」，后续纯 ACK 标为「客户端 ACK（数据确认）」；探测成功且客户端 RST 在最后一条服务端回包之后 → 「连接正常关闭（客户端 RST）」（`rstAfterResponse=true`，不告警）；握手/响应未完成前 RST → 「出现异常 RST（连接被重置）」（告警） | 时序标签、Rst* 字段、Pattern 与 stage4 状态均正确 | `backend/internal/diag/capture_rst_test.go`（3 个用例） | 通过 |
| TP-048 | REQ-迭代7 默认目标 | 正向 | 默认目标池：国内 7 个（bilibili 置顶 → weixin → douyin → jd → 163 → qqmail → baidu）、海外 5 个（新增 gemini）；`/api/overview` 与 `/api/history` 序列数同步为 12 | 顺序、URL、数量与分组正确 | `backend/internal/config/config_preset_test.go`、`config_test.go`、`api_test.go`、`api_more_test.go` | 通过 |
| TP-049 | REQ-迭代7 拨测 | 正向/边界 | 拨测携带现代浏览器 UA（Mozilla/5.0 + Chrome + zh-CN）与 Accept；301/302/307/308 不跟随跳转、首跳即判 success=true、记录实际状态码与五段耗时、不误报 HTTP_ERROR；4xx/5xx 仍为 HTTP_ERROR | UA/头正确，重定向判定与计时正确，仅 1 次请求 | `backend/internal/prober/probe_test.go::TestProbeURLRedirectTreatedAsSuccess/TestProbeURLBrowserUserAgent` | 通过 |
| TP-050 | REQ-迭代7 迁移 | 正向/边界 | 旧 SQLite（9 目标 + 自定义目标）启动迁移：按 URL 归一化补齐 weixin/douyin/gemini、Bilibili 移至国内首位、自定义目标原样保留、重复调用幂等不重复插入；URL 大小写/斜杠变体不重复插入；ID 冲突自动生成唯一 ID | 迁移结果、幂等性与持久化正确 | `backend/internal/config/config_preset_test.go`（3 个用例） | 通过 |
| TP-FE-005 | REQ-迭代7 前端 | 正向 | 报告详情 AI 深度解读 Markdown 渲染（markdown-it + DOMPurify，标题/加粗/列表/引用/行内与围栏代码/表格横向滚动、深浅色适配）+「复制原文」；修复建议序号与正文同一 li 横向 Flex 单行条目；总览趋势默认 bilibili、诊断页默认预选 bilibili 与域名默认 www.bilibili.com | `npm run build`（vue-tsc）通过，Playwright 页面检查通过 | `npm run build` + Playwright 人工验证 | 通过 |

## 覆盖维度自检
- [x] 正向路径
- [x] 参数 / 边界（空值、极大值、非法类型）
- [x] 异常 / 鉴权（400/404/500 与外部依赖失败）
- [x] 前后端联动（接口契约、状态码、字段、浏览器 E2E）
- [x] 安全 / 环境兼容（非法 URL/链名校验、.env 排除、PUID/UMASK、compose 校验）
