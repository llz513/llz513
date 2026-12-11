# 能力回归评测 · 2026-12-08-07-16

基准：`eval/golden.json`（40 条，生成于 2026-12-08T05:33:10）

## 总览

| 指标 | 值 |
|---|---|
| 任务数 / 缺失 | 40 / 0 |
| 研判结论一致 | 40 / 40（差异 0 处） |
| 产物契约通过 | 101 / 126（**80.2%**） |
| 复现达成 | 12 |
| 平均步骤 / Token | 4.2 / 4106070 |
| 中位耗时 | 0.1 h |

## 与基线对比

| 指标 | 基线 | 当前 |
|---|---|---|
| 研判一致率 | 100.0% | 100.0% |
| 契约通过率 | 84.8% | 80.2% |
| 平均步骤数 | 4.2 | 4.2 |
| 平均 Token | 4106070 | 4106070 |
| 复现达成数 | 10 | 12 |

## ⚠️ 回归

- 契约通过率下降 84.8% → 80.2%

## 契约未全通过

- **CVE-2026-75650**：4/5 —— article：含内部术语「L1」：对外文章不得出现复盘/引擎口径/开发过程内容；含内部术语「判据」：对外文章不得出现复盘/引擎口径/开发过程内容
- **CVE-2026-104935**：5/7 —— dpi_deploy：截图内容不合格：term-poc-vuln.png（终端 PoC 取证截图）未识别到「终端提示符（root@host:~# / C:\...>）」｜OCR 前 120 字：target http://127.0.0.1:19160 (Ivanti Connect Secure CVE-2026-104935 X-DSCGI-PATH bypass) [1] GET / -> 
- **CVE-2026-133968**：8/11 —— dpi_rulegen：缺文档：需匹配 /根因分析/（现有文档 CVE-2026-133968_规则分析.md） ｜ dpi_ruleverify：图片不足：需 ≥4 张，实际 0 张（无）；缺指定截图：需匹配 /rule_open|规则.*开启|DSM.*规则/（现有 无） ｜ scan_deploy：图片不足：需 ≥2 张，实际 0 张（无）
- **CVE-2026-129242**：3/4 —— article：缺发群文字文件；标题不符合模板（依据 articles/漏洞通告通用模板.md）：应为「# DS-漏洞扫描，虚拟补丁已支持 【组件名称】 【漏洞名称】（【编号】）发现与检测」（扫描不支持时用「DS-虚拟补丁已支持 …」），实际「无 h1」
- **CVE-2026-44182**：5/7 —— dpi_deploy：缺文档：需匹配 /复现文档/（现有文档 02-环境部署及复现.md）；缺指定截图：需匹配 /term-poc|terminal|终端/i（现有 shot1_ssti_proof.png/shot2_fixed_log.png） ｜ scan_build：缺指定截图：需匹配 /^linux_scan\.png$/i（现有 linux-selftest-44182.png/win
- **CVE-2026-53988**：6/7 —— dpi_deploy：缺流量包：需匹配 /^attack\.pcap$/；缺流量包：需匹配 /^attack_root\.pcap$/
- **CVE-2026-124827**：5/9 —— dpi_deploy：缺流量包：需匹配 /^attack_root\.pcap$/；不许出现：匹配 /^fixed\.pcap$/i 的文件（实际有 fixed.pcap） ｜ scan_build：缺指定截图：需匹配 /^linux_scan\.png$/i（现有 linux_scan_selftest.png/windows_scan_selftest.png）；缺可选截图：/^windows
- **CVE-2026-134135**：4/5 —— article：标题不符合模板（依据 articles/漏洞通告通用模板.md）：应为「# DS-漏洞扫描，虚拟补丁已支持 【组件名称】 【漏洞名称】（【编号】）发现与检测」（扫描不支持时用「DS-虚拟补丁已支持 …」），实际「# DS-漏洞扫描已支持 Apache TinkerPop gremlin-server GraphSON/GraphBinary 不安全反序列化漏洞（CVE-」；含内部术
- **CVE-2026-87902**：2/3 —— scan_build：截图内容不合格：windows_scan.png（windows_scan.png）未识别到「Windows 提示符（C:\Windows\system32>）」｜OCR 前 120 字：管理员：C:\Windows)system32)cmd.exe 管理员: CVE-2026-87902 Windows vuls selftest C:1Windows/system32>p
- **CVE-2026-133968**：8/11 —— dpi_rulegen：缺文档：需匹配 /根因分析/（现有文档 规则说明-CVE-2026-133968.md） ｜ dpi_ruleverify：图片不足：需 ≥4 张，实际 0 张（无）；缺指定截图：需匹配 /rule_open|规则.*开启|DSM.*规则/（现有 无） ｜ scan_deploy：图片不足：需 ≥2 张，实际 0 张（无）
- **CVE-2026-76099**：5/8 —— dpi_deploy：截图内容不合格：term-poc-0.42.3.png（终端 PoC 取证截图）未识别到「终端提示符（root@host:~# / C:\...>）」｜OCR 前 120 字：://10.22.16.81:18100 [*] target http://10.22.16.81:18100/mcp [*] removed stale /root/mcpgw_rce_proof.
- **CVE-2026-141353**：1/2 —— dpi_deploy：缺流量包：需匹配 /^attack\.pcap$/；缺流量包：需匹配 /^attack_root\.pcap$/
- **CVE-2026-140097**：5/7 —— dpi_deploy：缺流量包：需匹配 /^attack_root\.pcap$/；不许出现：匹配 /^fixed\.pcap$/i 的文件（实际有 fixed.pcap） ｜ scan_build：缺指定截图：需匹配 /^linux_scan\.png$/i（现有 cve-2026-140097-scan-linux-selftest.png/cve-2026-140097-scan-windo
