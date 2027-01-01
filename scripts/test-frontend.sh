#!/usr/bin/env bash
# =====================================================================
# test-frontend-template.sh —— 前端测试统一入口（模板）
# 复制到项目：cp <documents>/tooling/test-frontend-template.sh scripts/test-frontend.sh
#             chmod +x scripts/test-frontend.sh
# 用法: bash scripts/test-frontend.sh [--static|--unit|--functional|--regression|--all]
# 顺序: 类型检查/静态校验 → 单元/组件测试 → 功能/E2E 冒烟
# 自动识别: Vue / Vite / React / Next / 纯 Node 工程（frontend|web|ui|client|admin|根目录）
# 退出码: 0 全通过 / 1 有失败 / 2 参数错误
# =====================================================================
set -uo pipefail

MODE="all"
GEN_POINTS=0
for arg in "$@"; do
  case "$arg" in
    --unit)       MODE="unit" ;;
    --static)     MODE="static" ;;
    --functional) MODE="functional" ;;
    --regression) MODE="regression" ;;
    --all)        MODE="all" ;;
    --gen-points) GEN_POINTS=1 ;;
    -h|--help)    sed -n '2,10p' "$0"; exit 0 ;;
    *)            echo "[error] 未知参数: $arg" >&2; exit 2 ;;
  esac
done

info() { printf '\033[1;36m[fe-test]\033[0m %s\n' "$*"; }
ok()   { printf '\033[1;32m[ ok ]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[warn]\033[0m %s\n' "$*"; }
fail() { printf '\033[1;31m[fail]\033[0m %s\n' "$*"; }

PASS=0; FAILED=0; SKIPPED=0
record() { if [ "$1" -eq 0 ]; then PASS=$((PASS + 1)); ok "$2"; else FAILED=$((FAILED + 1)); fail "$2"; fi; }
skip()   { SKIPPED=$((SKIPPED + 1)); warn "跳过：$1"; }
run_stage() { # run_stage <name> <cmd...>
  local name="$1"; shift
  info "===== $name ====="
  ( "$@" )
  record $? "$name"
}

# ---------- 定位前端根目录 ----------
is_frontend_dir() { # <dir>
  local d="$1"
  [ -f "$d/package.json" ] || return 1
  # 排除后端工程（monorepo 下避免把 backend/ 当成前端）
  for bm in go.mod artisan composer.json requirements.txt pyproject.toml setup.py; do
    [ -f "$d/$bm" ] && return 1
  done
  for f in vite.config.js vite.config.ts vue.config.js next.config.js next.config.mjs index.html; do
    [ -f "$d/$f" ] && return 0
  done
  node -e "const p=require('./$d/package.json');const d={...p.dependencies,...p.devDependencies};process.exit(['vue','react','next','vite','@vitejs/plugin-vue','nuxt'].some(k=>d[k])?0:1)" >/dev/null 2>&1
}

ROOT=""
for d in frontend web ui client admin .; do
  [ -d "$d" ] || continue
  if is_frontend_dir "$d"; then ROOT="$d"; break; fi
done
[ -n "$ROOT" ] || { fail "未找到前端工程（package.json + vite/vue/react/next 特征）"; exit 1; }
info "前端根目录: $ROOT"

# ---------- 包管理器 ----------
PM="npm"
if [ -f "$ROOT/pnpm-lock.yaml" ]; then PM="pnpm"
elif [ -f "$ROOT/yarn.lock" ]; then PM="yarn"
elif [ -f "$ROOT/package-lock.json" ]; then PM="npm"
fi
command -v "$PM" >/dev/null 2>&1 || { fail "检测到 $PM 锁文件但命令不存在，请先安装 $PM"; exit 1; }
info "包管理器: $PM"

has_script() { node -e "const s=require('./$ROOT/package.json').scripts||{};process.exit(s[process.argv[1]]?0:1)" "$1" >/dev/null 2>&1; }
has_dep()    { node -e "const p=require('./$ROOT/package.json');const d={...p.dependencies,...p.devDependencies};process.exit(d[process.argv[1]]?0:1)" "$1" >/dev/null 2>&1; }
pm_run()     { ( cd "$ROOT" && "$PM" run --silent "$1" ); }
pm_exec()    { ( cd "$ROOT" && "$PM" exec -- "$@" ); }

# ---------- 阶段 1：类型检查 / 静态校验 ----------
stage_static() {
  local ran=0
  if [ -f "$ROOT/tsconfig.json" ] && ! has_script typecheck; then
    run_stage "类型检查 (tsc --noEmit)" bash -c "cd '$ROOT' && npx --no-install tsc --noEmit"; ran=1
  fi
  if has_script typecheck; then run_stage "类型检查 ($PM run typecheck)" pm_run typecheck; ran=1; fi
  if has_script lint;      then run_stage "静态校验 ($PM run lint)"    pm_run lint;      ran=1; fi
  [ "$ran" -eq 1 ] || skip "无 tsconfig.json / typecheck / lint 脚本"
}

# ---------- 阶段 2：单元 / 组件测试 ----------
stage_unit() {
  if has_script test:unit; then run_stage "单元测试 ($PM run test:unit)" pm_run test:unit; return 0; fi
  if has_dep vitest;        then run_stage "单元测试 (vitest run)" pm_exec vitest run; return 0; fi
  if has_dep jest;          then run_stage "单元测试 (jest)" pm_exec jest; return 0; fi
  if [ -d "$ROOT/tests/unit" ]; then run_stage "单元测试 (node --test)" bash -c "cd '$ROOT/tests/unit' && node --test"; return 0; fi
  skip "无 test:unit 脚本、无 vitest/jest 依赖、无 tests/unit 目录"
}

# ---------- 阶段 3：功能 / E2E / 接口冒烟 ----------
stage_functional() {
  for s in test:e2e test:functional test:smoke e2e; do
    if has_script "$s"; then run_stage "功能测试 ($PM run $s)" pm_run "$s"; return 0; fi
  done
  if has_dep playwright || has_dep @playwright/test; then run_stage "功能测试 (playwright test)" pm_exec playwright test; return 0; fi
  if has_dep cypress; then run_stage "功能测试 (cypress run)" pm_exec cypress run; return 0; fi
  skip "无 test:e2e / test:functional / test:smoke 脚本，也无 playwright / cypress 依赖"
}

# ---------- 测试点清单 ----------
gen_points() {
  local f="$ROOT/tests/test-points.md"
  mkdir -p "$ROOT/tests"
  if [ -f "$f" ]; then info "测试点清单已存在：$f（未覆盖）"; return 0; fi
  cat > "$f" <<'TPL'
# 前端测试点清单（Test Points）

| 编号 | 来源（需求/Bug） | 类型 | 测试点描述 | 预期结果 | 用例位置 | 状态 |
|---|---|---|---|---|---|---|
| TP-FE-001 | REQ-001 | 正向 | 关键交互链路（点击 → 请求 → 渲染） |  | tests/unit/xxx.spec.ts | 待实现 |
| TP-FE-002 | BUG-012 | 回归 | 复现步骤 → 修复后应通过 |  | tests/e2e/xxx.spec.ts | 待实现 |

## 覆盖维度自检
- [ ] 路由 / 权限（未登录跳转、403 提示）
- [ ] 表单校验（必填、格式、超长）
- [ ] 接口异常（500 / 超时 / 空列表占位）
- [ ] 响应式与关键组件状态
TPL
  info "已生成前端测试点模板：$f"
}

# ---------- 主流程 ----------
if [ "$GEN_POINTS" -eq 1 ]; then gen_points; fi

case "$MODE" in
  static)     stage_static ;;
  unit)       stage_unit ;;
  functional) stage_functional ;;
  all)        stage_static; stage_unit; stage_functional ;;
  regression)
    stage_static
    if has_script test; then run_stage "回归测试 ($PM run test)" pm_run test; else stage_unit; fi
    stage_functional ;;
esac

printf '\n----------------------------------------\n'
info "汇总: 通过 ${PASS} / 失败 ${FAILED} / 跳过 ${SKIPPED}（模式: ${MODE}）"

if [ "$FAILED" -gt 0 ]; then fail "存在失败用例（见上方输出）"; exit 1; fi
if [ "$PASS" -eq 0 ]; then
  warn "该模式下没有可执行的测试（视为跳过，退出码 3）"
  printf '  最小可运行用例：mkdir -p tests/unit && printf "import test from \\"node:test\\";import assert from \\"node:assert\\";test(\\"smoke\\",()=>assert.ok(true));\\n" > tests/unit/smoke.test.mjs\n  并在 package.json 增加 "test:unit": "node --test tests/unit/*.test.mjs"（node 的 --test 不接受裸目录）\n'
  exit 3
fi
ok "全部通过"
