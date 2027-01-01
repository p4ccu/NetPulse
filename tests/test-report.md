# 测试执行报告

- 时间：2027-01-01 22:47:57
- 分支/提交：main @ 66aaf7f

| 层 | 命令 | 结果 | 耗时 | 备注 |
|---|---|---|---|---|
| L1 静态与类型 | `bash -n / JSON / compose config / dockerfile-check / hadolint / 前端 --static` | 通过 | 4s |  |
| L2 单元 | `test-backend.sh --unit / test-frontend.sh --unit` | 通过 | 5s |  |
| L3 功能 | `test-backend.sh --functional / test-frontend.sh --functional` | 通过 | 2s |  |
| L4 回归 | `test-backend.sh --regression / test-frontend.sh --regression` | 通过 | 7s |  |
| L5 环境与联动 | `compose config -q / git check-ignore .env / .dockerignore` | 通过 | 0s |  |

## 汇总
- 通过：5 ｜ 失败：0 ｜ 跳过：0
- 结论：全绿（退出码 0）

## 补充验证（人工 / 端到端）

| 项 | 命令 / 方式 | 结果 | 备注 |
|---|---|---|---|
| 后端编译与静态检查 | `cd backend && go vet ./... && go build ./...` | 通过 | 0 条 vet 告警 |
| 后端全套测试 | `cd backend && go test ./...` | 通过 | api / clash / config / diag / llm / netutil / notify / pinger / prober / store 共 10 个包（含本次新增 `TestJudgeULAWithoutDNSSymptomIsNotHijack`） |
| 前端构建 | `cd frontend && npm run build`（含 `vue-tsc --noEmit`） | 通过 | 产物输出 `backend/web/dist` 并被 Go embed 内嵌 |
| 前端单元 | `cd frontend && npm run test:unit` | 通过 | Vitest 9 passed |
| 浏览器 E2E（Playwright，人工） | 启动内嵌前端二进制约 18092 端口，访问 `/`、`/network`、`/settings`、`/diagnostics`，点击「一键全面体检」进入 `/diagnostics/1` 并展开 DNS 证据 | 通过 | 无控制台错误；截图见 `docs/images/preview.png`、`docs/images/diagnostics.png` |
| Dockerfile 实构建 | `docker build -t netpulse:dev .` | 通过 | 三阶段全部成功（node 前端 → golang embed → alpine 运行时） |
| 容器内实测 | `docker run --network host --cap-drop ALL --cap-add ... netpulse:dev` | 通过 | PID 1 以 uid 1000 运行；入口脚本幂等 `chown`；`/api/health` 与内嵌前端可访问；`ping`（setuid）与 `tcpdump`（文件 capability）在 uid 1000 下均可用；`netpulse --healthcheck` 返回 0；容器内触发诊断成功执行阶段 2 Ping 与阶段 4 tcpdump |
| 构建推送 dry-run | `./build-and-push.sh --dry-run` + `.env` sha256 比对 | 通过 | 仅打印命令，`.env` 未被修改 |
| Dockerfile 规范 | `bash /workspace/documents/tooling/dockerfile-check.sh .` | 通过 | FAIL 0（4 项 MANUAL 见下） |
| hadolint | `bash /workspace/documents/tooling/run-hadolint.sh . ...` | 通过 | 1 文件通过、0 失败 |
| Compose 校验 | `docker compose config -q` / `--images` | 通过 | 镜像 `llllalex/netpulse:1.0.0`，无 `:latest`、无 `version` 字段 |

## 剩余风险

- **端到端 E2E 未纳入自动化 CI**：浏览器交互验证为本次人工 Playwright 执行；沙箱缺少根治性的家庭网络环境（无旁路由 / 无 OpenClash），自动诊断在沙箱中走的是部分降级路径，真实环境需在含 `iputils` / `tcpdump` + `NET_RAW` 的容器内复测阶段 4 的抓包命中率。
- **外部依赖无法在测试中真实覆盖**：OpenClash API 与 LLM 使用 Mock 服务验证（`clash/client_test.go`、`llm/llm_test.go`），真实旁路由与模型的行为差异需上线后观察。
- **Dockerfile MANUAL 项**：G-02 未追加 `@sha256` digest（由发布流程按需固定）、G-05 运行时真实 uid 与 G-09 健康检查可达性依赖 `docker run` 实测（本次已在沙箱容器内验证通过）、G-19 端口需与 `APP_PORT` 一致（默认 10090）。
- **SSH 探针未做真实设备联调**：仅验证了未配置 / 缺少凭据 / 连接被拒等异常分支与命令模板安全性，真实 OpenWrt 设备的 `nft` 输出格式需上线后观察。

