# KEV 满分漏洞日更 · KNOWLEDGE（踩坑与口径沉淀）

## 2026-11-30（批次 20261130-172810-swlf）

### 1. 发卡身份：user token 缺 `im:message.send_as_user`
- 现象：`lark-cli im +messages-send --as user` 返回 `{"type":"authorization","subtype":"missing_scope","missing_scopes":["im:message.send_as_user"]}`，退出码 1。
- 根因：user_access_token 授权 scope 里有 `im:message` / `im:message:readonly`，但没有 `im:message.send_as_user`。**不是代码/参数问题，是授权范围缺失。**
- 处置：改 `--as bot`（应用身份，显示名「王蓉的飞书 CLI」）发到王蓉本人 p2p，满足「私聊本人、不群发」口径；要切回 user 身份需人工扫码 `lark-cli auth login --scope "im:message.send_as_user"`。
- 结论：**日更发卡/P0 通知默认走 `--as bot` → `--user-id <王蓉 open_id>`**，不要先试 user 再失败。

### 2. 王蓉 open_id（本人）
- `ou_8a43285a73773ef12f8d936febe6f569`（`lark-cli auth status` 的 `identities.user.openId`，userName=王蓉）。
- 本人 p2p chat_id：`oc_7c513fbeb68da4a96c0e5c95fde1aff6`（bot 侧发送后回执里带）。

### 3. `@file` 只接受 cwd 相对路径
- `--content @f.json` / `--text @f.txt` 传绝对路径报 `unsafe file path`；必须先 `cd` 到文件所在目录再发送。
- `--content` 支持 `-` 读 stdin，`--msg-type interactive` 必须显式给（否则按 text 解析报错）。

### 4. 「新增 10 分」计数口径易错
- 10 分新增 = 缺口 61，其中 1 条（CVE-2026-133323）同时是 KEV 新增 → 交集。
- 日报写「新增 10 分 61（含交集 1）」、附录 B 只列非交集 60 条，主清单 653→714 才对得上；只写 60 会与写表行数矛盾。

### 5. 友商取值必须读「写后」对比表或友商源表
- 04 步的 `dump_cmp_rid.json` / `dump_all.zip` 是**写前快照**（1766/653 行），拿它算本批新 CVE 的友商覆盖率会得出「全空」的伪结论（新 CVE 根本不在快照里）。
- 正确做法：写后全量回读四张对比表（本步 `read_post_compare.py`），或从友商源表 `tbl7d2` 按 CVE 取首个非空。
- 本批实测结论：102 条新增友商规则覆盖 **0 条**（MY/TY/BAS 全未命中），仅 13 条在友商侧 `KEV` 列有标注（CISA+Vulncheck 8 / CISA 5）。

### 6. 卡片先草稿再发送
- 卡片 JSON 落 `过程/card_p0_draft.json`，先 `--dry-run` 看请求 body，再实发；回执 message_id 写进日报「送达回执」表 + `步骤/4.result.json` 的 note。
