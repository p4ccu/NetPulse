# 测试执行报告

- 时间：2027-01-02 02:15:38
- 分支/提交：main @ 8529c49

| 层 | 命令 | 结果 | 耗时 | 备注 |
|---|---|---|---|---|
| L1 静态与类型 | `bash -n / JSON / compose config / dockerfile-check / hadolint / 前端 --static` | 通过 | 4s |  |
| L2 单元 | `test-backend.sh --unit / test-frontend.sh --unit` | 通过 | 5s |  |
| L3 功能 | `test-backend.sh --functional / test-frontend.sh --functional` | 通过 | 2s |  |
| L4 回归 | `test-backend.sh --regression / test-frontend.sh --regression` | 通过 | 7s |  |
| L5 环境与联动 | `compose config -q / git check-ignore .env / .dockerignore` | 通过 | 1s |  |

## 汇总
- 通过：5 ｜ 失败：0 ｜ 跳过：0
- 结论：全绿（退出码 0）

## 剩余风险
- 无（五层均实际执行）

## 本轮迭代补充验证（AI Markdown 渲染 / HEALTHY 终态 / AI 上下文 / tcpdump 标签 / 默认站点与旧库迁移）

| 项 | 命令 / 方式 | 结果 | 备注 |
|---|---|---|---|
| 后端静态与单测 | `cd backend && gofmt -l . && go vet ./... && go test ./...` | 通过 | 新增 `judge_healthy_test.go`、`capture_rst_test.go`、`config_preset_test.go`，更新 `config_test.go`、`prober_test.go`、`llm_test.go`、`api_test.go`、`api_more_test.go`、`judge_veto_test.go` |
| HEALTHY 终态与动态建议 | `go test ./internal/diag -run 'TestJudgeHealthy|TestJudgeNotHealthy|TestGenericRecommendationsDynamicSSH' -v` | 通过 | 5 阶段全绿 + 200 OK（107ms/123ms）→ `HEALTHY`（ok，95%），含 BT Tracker 噪音时附注提示清理；SSH 已启用时不再出现「开启软路由 SSH 探针」 |
| AI 上下文补全 | `go test ./internal/llm -run TestAnalyzeWithMockServer -v` | 通过 | 请求体含 `matchedConnections[].chains/rule/rulePayload`、`tcpdump.timeline`（含握手/ClientHello/服务端数据/正常关闭 RST）、`rstSeen/rstDirection/rstRelativeMs/rstAfterResponse`；SSH nft 链原文仍以 `[nft 链原文已省略]` 占位 |
| tcpdump 标签与 RST 判定 | `go test ./internal/diag -run 'TestAnalyzeCaptureAckLabelsAndNormalCloseRst|TestAnalyzeCaptureAbnormalRstBeforeResponse|TestAnalyzeCaptureLastServerDataEvent' -v` | 通过 | 仅握手首个纯 ACK 标「客户端 ACK（握手完成）」，后续为「数据确认」；探测成功后 RST 标「连接正常关闭（客户端 RST）」且 stage4 不告警；握手/响应未完成前 RST 标「出现异常 RST（连接被重置）」并告警 |
| 默认目标池与拨测适配 | `go test ./internal/config ./internal/prober -v` | 通过 | 默认 12 目标（国内 7：bilibili/weixin/douyin/jd/163/qqmail/baidu；海外 5：+gemini）；301/302/307/308 不跟随跳转、首跳成功且五段耗时完整、仅 1 次请求；UA 为 Mozilla/5.0 Chrome/124 且带 Accept-Language |
| 旧 SQLite 幂等迁移（真实旧库） | `docker cp netpulse:/app/data/. /tmp/npdata` 后用新二进制启动 | 通过 | 真实旧库 9 目标 → 12 目标：日志 `preset targets migrated added=weixin/douyin/gemini bilibiliFirst=true`；顺序为 bilibili→weixin→douyin→jd→163→qqmail→baidu / google→github→youtube→x→gemini；历史 5 份报告原样保留；二次启动不再写入（幂等） |
| 主机实测诊断（哔哩哔哩） | `POST /api/diagnostics/run {mode:target,targetId:bilibili}` | 通过 | 结论 `HEALTHY / ok / 0.95`，证据含「拨测成功（HTTP 200），总耗时 123ms 未超过阈值 1000ms」与「SSH 探针：conntrack 使用率 15.2%」；建议仅「当前链路健康…」「SSH 探针已启用…」，无开启 SSH 提示 |
| 新镜像容器级诊断（llllalex/netpulse:1.0.3） | `docker run --network host --cap-drop ALL --cap-add … llllalex/netpulse:1.0.3` + 旧库卷，`POST /api/diagnostics/run` | 通过 | 容器 healthy；Stage1~5 全部 `ok`；结论 `HEALTHY / ok / 0.95`；tcpdump `iface=br0 packetCount=32 synCount=1 handshakeComplete=true serverDataPackets=16`；时序 0.011s「客户端 ACK（握手完成）」唯一，后续 4 次「客户端 ACK（数据确认）」，0.130s「连接正常关闭（客户端 RST）」，`rstDirection=client / rstRelativeMs=129 / rstAfterResponse=true`，并含「服务端数据（最后一条回包）」事件 |
| 前端构建与类型检查 | `cd frontend && npm run build`（vue-tsc + vite） | 通过 | 已引入 `markdown-it@15.3.0`、`dompurify@3.5.3`；产物重新输出至 `backend/web/dist` |
| 前端单元 / 冒烟 | `npm run test:unit` / `npm run test:smoke` | 通过 | Vitest 9 passed（新增 HEALTHY / BT_TRACKER_NOISE 标签断言）；构建产物完整 |
| 前端 UI 实测（Playwright） | 真实旧库副本 + 新二进制（:18080），报告 #4（真实 DeepSeek 生成的历史 Markdown）与 #6（HEALTHY + mock LLM Markdown） | 通过 | 总览趋势默认选中 `bilibili`、诊断页目标默认 `bilibili` 且域名预填 `www.bilibili.com`；Markdown 渲染 h1~h4/加粗/斜体/有序无序列表/引用/行内代码/围栏代码/表格全部生效（表格包裹 `.md-table-wrap` 且 `overflow-x:auto`，390px 视口无页面横向溢出）；`<script>`、`onerror`、`javascript:` 链接均被 DOMPurify 清除，正常外链带 `target=_blank rel=noopener noreferrer`；「复制原文」点击后变为「✓ 已复制」并复制到完整原始 Markdown（5374 字符，以 `# ` 开头）；修复建议每条 li 高度 18px、徽章与正文同一行且 `list-style:none`，文本为「1. 建议正文」单行；深浅色主题下文字对比度与间距正常；报告 #6 结论区显示「正常 / 链路健康 / HEALTHY / 置信度 95%」 |
| 镜像重建 | `docker build --build-arg APP_VERSION=1.0.3 -t llllalex/netpulse:1.0.3 -t netpulse:dev .` | 通过 | 三阶段构建成功；临时验证容器已清理，未改动既有 `netpulse` 生产容器 |

### 说明与剩余风险
- 3xx 重定向采用「首跳即判定成功、不跟随跳转」策略：满足 2xx/3xx 均判连通成功且保留首跳五段耗时，跨无关域重定向不再被计入耗时或误报 `HTTP_ERROR`。
- 真实主机/容器验证基于当前环境（iStoreOS 旁路由 + OpenClash）；沙箱内缺少 `ping`/`tcpdump` 时 Stage2/4 会按环境降级（不影响判定逻辑，容器镜像内已预装）。
- 前端 E2E 仍为人工 Playwright 验证，未纳入自动化 CI。
