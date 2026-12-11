# vuln-kb — 漏洞环境知识库（统一入口）

> vulscan-script（扫描脚本）与 vul-verify（漏洞复现）共用的单一知识库。
> 环境部署/验证/踩坑知识只写这里；两个工作区只保留各自产物与索引。

## 目录结构与用途

| 路径 | 内容 | 写入时机 |
|---|---|---|
| `pitfalls/env-linux.md` | Linux 环境部署坑（编号自增） | 每次部署/验证后归类 |
| `pitfalls/env-windows.md` | Windows 环境部署坑（含 VM/WSL/远程通道） | 同上 |
| `pitfalls/script.md` | 扫描脚本坑（编号/锚点/渠道/判定） | 脚本验证后归类 |
| `pitfalls/repro.md` | 漏洞复现坑（保留 A 环境/B 网络/C 依赖/D 认证/E 工具/F 资源/G 宿主占用 分类） | 复现后归类 |
| `profiles/software-profiles.md` | 软件五问档案（分发形态/版本锚点/进程标记/区间/渠道） | 新软件首验后 |
| `playbooks/verification-playbook.md` | 验证与复测 playbook（执行器/远程通道/T 矩阵/模板） | 流程变化时 |
| `playbooks/adaptation-runbook.md` | 复现适配 runbook（签名→对策） | 复现适配沉淀 |
| `envs/README.md` | 各部署环境知识库清单（链接到日期目录，不复制防漂移） | 每次 P6 后登记 |

## 命名规范

- 文件名：小写 kebab-case 英文；目录同上。
- 坑条目：「现象 / 根因 / 对策 / 首次出现日期」，编号各自域内自增；先查库再动手。
- 软件档案：每软件一节，五问 + 实测锚点格式。
- 环境知识库文档（留在各日期目录 `03-知识库/`）：统一命名 `环境知识库-<平台>.md`（单平台可省后缀）。
- **vulscan-script 日期目录结构约定**（2026-11-18 对齐 CVE-2026-83542/AVE-2026-110091 先例，强制执行）：
  ```
  {日期}-{编号}-{产品}\
  ├── 01-复现材料\   linux\vuls.py + windows\vuls.py（终版快照）、exploit.py（PoC）、
  │                  deploy-linux\（靶机部署物料：compose/Dockerfile 等）、
  │                  deploy-windows\（部署/清理 bat）、dpi\（DPI 规则设计+规则文本，如有）
  ├── 02-复现文档\   复现复核文档-linux.md、复现复核文档-windows.md、验证记录.md（时间线全记录）
  └── 03-知识库\     环境知识库-linux.md、环境知识库-windows.md（单平台可省后缀）
  ```
  漏洞扫描任务收尾时必须按此结构落齐，缺目录即未完工。

## 工作区边界

- `E:\AI-应急响应\vulscan-script\`：脚本产物与脚本库索引（legacy-script-index 属该工作区产物，留原地）。
- `E:\AI-应急响应\vul-verify\`：复现产物（intel/POC/证据/报告）。
- 两工作区 `references\kb` 均是指向本目录的 junction（资源管理器可直接翻）。
- 日期目录 `03-知识库/` 保留单漏洞环境知识库原文；本库 `envs/README.md` 只挂链接。
