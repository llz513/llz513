# CodeMirror 6 离线包构建说明

产物：`E:\AI-应急响应\launcher\static\cm6.js`（约 493 KB，含 python/xml/json/javascript 语法 + one-dark 主题）

## 重建步骤
```
cd E:\AI-应急响应\launcher\cm6-src
npm ci            # 依赖已移出到 E:\AI-应急响应\tmp\cm6_node_modules，或重新 npm install
npx esbuild entry.js --bundle --minify --format=iife --target=chrome110 --outfile=..\static\cm6.js
```

## 接口（window.DSCodeMirror）
- `create(host, {value, ext, maxHeight})` → 返回编辑器 id
- `append(id, text)` → 追加内容（配合 /api/artifact 分页续读）
- `setValue(id, text)` / `openSearch(id)` / `text(id)`

## 前端接入
- `index.html` 在 `</head>` 前加载 `/static/cm6.js`
- `renderText()` 对代码类扩展（py/xml/rulexml/json/js/ts/css/sh/yaml/sql…）返回 `.cm-host` 占位 + 文本暂存到 `window.__cmPending`
- `showArtifactPreview()` 插入后调 `mountAllCM(body)` 挂载
- md 仍走原 Markdown 渲染；CM 加载失败自动回退 `<pre>` 代码块
