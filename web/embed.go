package web

import _ "embed"

// IndexHTML 内嵌像素风单页 Web 控制台 HTML（纯原生零外部依赖）。
//
//go:embed index.html
var IndexHTML []byte
