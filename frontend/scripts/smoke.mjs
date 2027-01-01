#!/usr/bin/env node
// 前端构建产物冒烟检查：确认内嵌到 Go 二进制的 dist 完整可用
// 用法：npm run test:smoke（需先 npm run build）
import { existsSync, readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const here = dirname(fileURLToPath(import.meta.url))
const dist = resolve(here, '../../backend/web/dist')
const indexFile = join(dist, 'index.html')

const failures = []
const check = (cond, msg) => {
  if (!cond) failures.push(msg)
}

check(existsSync(dist), `缺少构建产物目录: ${dist}`)
check(existsSync(indexFile), `缺少 index.html: ${indexFile}`)

if (existsSync(indexFile)) {
  const html = readFileSync(indexFile, 'utf8')
  check(html.includes('<div id="app">'), 'index.html 缺少 #app 挂载点')
  check(html.includes('NetPulse'), 'index.html 缺少标题')

  const refs = [...html.matchAll(/(?:src|href)="(\/assets\/[^"]+)"/g)].map((m) => m[1])
  check(refs.length > 0, 'index.html 未引用任何 /assets/ 资源')
  for (const ref of refs) {
    const file = join(dist, ref.replace(/^\//, ''))
    check(existsSync(file), `index.html 引用的资源不存在: ${ref}`)
  }
  const jsRefs = refs.filter((r) => r.endsWith('.js'))
  check(jsRefs.length > 0, '未找到 JS 入口资源')
  for (const ref of jsRefs) {
    const file = join(dist, ref.replace(/^\//, ''))
    if (!existsSync(file)) continue
    const size = readFileSync(file).length
    check(size > 1024, `JS 资源体积异常（疑似占位文件）: ${ref} ${size}B`)
  }
  check(existsSync(join(dist, 'favicon.svg')), '缺少 favicon.svg')
}

if (failures.length) {
  console.error('[smoke] 失败：')
  for (const f of failures) console.error('  - ' + f)
  process.exit(1)
}
console.log('[smoke] 前端构建产物完整可用：' + dist)
