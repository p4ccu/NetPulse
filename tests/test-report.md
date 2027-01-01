# 测试执行报告

- 时间：2027-01-02 00:40:45
- 分支/提交：main @ 2d11c2d

| 层 | 命令 | 结果 | 耗时 | 备注 |
|---|---|---|---|---|
| L1 静态与类型 | `bash -n / JSON / compose config / dockerfile-check / hadolint / 前端 --static` | 通过 | 4s |  |
| L2 单元 | `test-backend.sh --unit / test-frontend.sh --unit` | 通过 | 4s |  |
| L3 功能 | `test-backend.sh --functional / test-frontend.sh --functional` | 通过 | 3s |  |
| L4 回归 | `test-backend.sh --regression / test-frontend.sh --regression` | 通过 | 7s |  |
| L5 环境与联动 | `compose config -q / git check-ignore .env / .dockerignore` | 通过 | 0s |  |

## 汇总
- 通过：5 ｜ 失败：0 ｜ 跳过：0
- 结论：全绿（退出码 0）

## 本轮迭代补充验证（诊断误报 / 抓包统计 / 日志噪音 / 前端渲染）

| 项 | 命令 / 方式 | 结果 | 备注 |
|---|---|---|---|
| 后端静态与测试 | `cd backend && gofmt -l . && go vet ./... && go test ./...` | 通过 | 新增 `dns_doh_test.go`、`clash_logs_test.go`、`capture_interface_test.go`、`judge_veto_test.go` 及 config/llm/clash 用例更新 |
| 回归用例（需求指定的误报场景） | `go test ./internal/diag -run TestJudgeVetoBTCongestionByConntrackLANRetry -v` | 通过 | conntrack 12.8% + 161 refused + 40 tracker timeout + retryProbe 200 OK → `BT_TRACKER_NOISE`（info），非 `BT_CONGESTION` |
| tcpdump 解析回归 | `go test ./internal/diag -run 'TestAnalyzeCapture|TestParseIPRouteGetDev|TestResolveCaptureInterface' -v` | 通过 | 带 `br0 Out IP ...` 前缀样本 packetCount=5 / synCount=1 / 握手完成，不再出现统计为 0 |
| 日志分类去重 | `go test ./internal/diag -run TestClassifyClashWarnings -v` | 通过 | business=15、btTracker=40、refused=161；业务样本去重 2 条，噪音摘要前 5 带重复次数 |
| 前端类型检查与构建 | `cd frontend && npm run build`（含 `vue-tsc --noEmit`） | 通过 | 产物重新输出到 `backend/web/dist` |
| 前端单元 / 冒烟 | `npm run test:unit` / `npm run test:smoke` | 通过 | Vitest 9 passed；构建产物完整 |
| 五层闭环 | `bash scripts/run-tests.sh` | 通过 | 5 层全绿（见上方明细表） |
| 镜像重建 | `docker build --build-arg APP_VERSION=1.0.0 -t llllalex/netpulse:1.0.0 -t netpulse:dev .` | 通过 | 三阶段构建成功（详情见提交说明） |
| 错误建议清理 | `grep -rn 'Flow Offloading' --include='*.go' ...` | 通过 | 仅剩单测断言语句（用于断言建议中不含该文案），业务代码/文档/前端已彻底移除 |

## 剩余风险
- 真实环境中的 DoH 直连（`223.5.5.5:443` / `doh.pub:443`）需网络出口放行 443；若被上游阻断，Stage1 会标记「公共 DoH 直连基准解析异常」，不影响 `system/bypass` 探针与其余阶段。
- Stage3 双采样实时速率为 1 秒窗口近似值，在连接剧烈变化时会有抖动；累计流量与实时速率的差异已在 UI 与 AI 提示中明确标注。
- AI 提示词与规则引擎已吸收「Fake-IP 混合模式 + Bypass BT TCP 规则带 `ip daddr != 198.18.0.0/15`」背景事实，但真实环境仍建议结合设置页 SSH 探针（conntrack/nft 链）证据综合判断。

