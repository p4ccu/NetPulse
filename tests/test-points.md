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
| TP-019 | REQ-接口 | 功能 | `/api/overview` 返回 9 目标、国内外分组 5/4、快照与网络字段，recent 非 null | JSON 契约正确 | `api_test.go::TestFunctionalOverview` | 通过 |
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

## 覆盖维度自检
- [x] 正向路径
- [x] 参数 / 边界（空值、极大值、非法类型）
- [x] 异常 / 鉴权（400/404/500 与外部依赖失败）
- [x] 前后端联动（接口契约、状态码、字段、浏览器 E2E）
- [x] 安全 / 环境兼容（非法 URL/链名校验、.env 排除、PUID/UMASK、compose 校验）
