// Package web 将前端构建产物（frontend → backend/web/dist）内嵌进单二进制。
package web

import "embed"

// Dist 内嵌的前端静态资源（本地未构建前端时为占位 index.html）
//
//go:embed all:dist
var Dist embed.FS
