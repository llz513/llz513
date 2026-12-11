# cloudeyes-detection · 实测坑与口径（KNOWLEDGE）

> 每轮跑完追加，不覆盖。路径：`E:\AI-应急响应\skills\cloudeyes-detection\KNOWLEDGE.md`

## 2026-11-26｜漏洞扫描规则库发版（2026.11.26 期）SMT 升级 + 云眼测试

### 1. 工具包真实路径不是 SKILL.md 里写的那个
- SKILL.md 写 `E:\AI-应急响应\发版\漏洞扫描\tools`，实际为 **`E:\AI-应急响应\发版\漏洞扫描-发版\tools`**（输入物在 `..\输入物\`，同一父目录）。直接 cd 会报「目录不存在」。

### 2. `smt_upgrade_upload.py` 点不开上传弹窗（必现，需修）
- **现象**：`dlg.locator("input[type=file]").set_input_files(...)` → `Timeout 30000ms exceeded`；诊断确认 `.ui.modal.dialogDiv` 从未 visible。
- **根因**：`row.get_by_text("手动本地更新").first` 命中的是**描述单元格 td**（描述文本 `new_pack-<日期>-i18n.zip 手动本地更新` 也含该串，且 DOM 更靠前），点击不触发 `onclick=showRuleUpload('7',false)`。
- **修法**：用属性选择器精确定位链接——
  - 上传：`tr:has-text('应急漏洞库') a[onclick*='showRuleUpload']`
  - 记录：`tr:has-text('应急漏洞库') a[onclick*='showUpgradeRuleHistory']`
  - 弹窗内：`#_file`（隐藏 file input，set_input_files 正常可用）、`#_soft_desc`、`.ui.modal.dialogDiv.visible .ui.green.submit.button`（= 确定，onclick=submitRuleForm）
- **等弹窗**：`page.wait_for_selector(".ui.modal.dialogDiv.visible")`，别用固定 sleep。
- 本步驱动实现：`任务/.../02-vs_test/smt_upgrade_step2.py`（可直接替代官方脚本）。

### 3. 上传成功的判据
- 弹窗文本含「上传成功」/「操作成功」；同时读 `#_error_message`，若为「非授权文件 / 上传版本号小于最新版本号 / 文件类型错误 / 上传文件未加密或密钥错误」即为失败。
- 成功后再核两个结构性证据：① 通用升级列表行版本号变化（如 2026.11.19 → 2026.11.26，MD5 与输入包一致）；② 「更新记录」首行版本号/时间/MD5。二者即可作为截图留证的强证据。

### 4. 云眼会话过期 → `--refresh-emergency` 直接崩
- **现象**：`请求失败: Expecting value: line 14 column 1 (char 26)`，整个 run.ps1 立刻退出（阶段 02-library）。
- **根因**：`config/session_tokens.json` 是 9 天前的（上期留存），接口返回登录页 HTML。
- **对策**：先 `scripts\login.py` 重登（会覆盖 session_tokens.json），再跑 `run.ps1`。别原地重试。

### 5. 直接打 API 要带 `code` 头
- 只带 Cookie 请求 `/cloudeyes/risk/detectionTask/findRiskDetectionTaskInfo` 返回登录页 HTML；必须带 `code: ldyjld` + `X-Requested-With` + Referer（见 `wait_detection_complete._api_headers`）。本步改用 Playwright 读页面正文（`capture_page_text.py`）更省事。

### 6. 留证要「截图 + 页面正文」双份
- 截图证明「人眼可见」，正文证明数值可核对：任务详情页正文可直接取到 `漏洞总数 / 影响主机数 / 检测项数 / 执行成功 / 执行失败`，应急漏洞 Tab 正文可取到检出编号+名称+相关主机数。落 `task74_page_text.json` 后报表与 docx 都不用手抄。

### 7. 检出条数 ≠ 下发条数
- 本期下发 24 条，测试机（10.22.16.81 / ubuntu24.04）实际检出 4 条（CVE-2026-129448 / 131914 / 132165 / 133968）；其余 20 条本机无对应组件或版本不满足。
- 判定口径：**检测项 24 全成功 + 命中规则可检出 = 测试通过**；不要拿「24 条必须全检出」当 G1 门槛（历史各期同口径）。
