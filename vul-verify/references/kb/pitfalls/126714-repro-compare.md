# 复现分级与真实中断手法（CVE-2026-126714 双复现对比沉淀）

> 2026-11-23 沉底结论（用户裁定）：**漏洞证明级复现（L1）优先**——真实攻击路径、条件真实触发。
> 来源：我们 11-20 的复现 vs 同事 PHP-3CVE-Report 包的复现，同一 CVE 两条路线对比。

## 一、复现分级（写入 vul-verify §S2·五）

| 级别 | 定义 | 适用 | 硬约束 |
|---|---|---|---|
| **L1 漏洞证明级** | 攻击链路每一环都真实发生（真实中断/真实竞态/真实协议），无人工构造中间产物 | 定级、对外报告、友商对比、应急交付 | **默认级别**；报告须写"L1" |
| **L2 工程回归级（primitive）** | 人工构造中间产物（如已损坏的会话文件），只验证主链路（反序列化→RCE） | 规则回归、扫描脚本验证、DPI 特征提取、快速取证 | **必须标注"中断/竞态为模拟"**，不得当漏洞证明用 |

判定：对外交付、评审判定 → 必须 L1；只有内部回归才允许 L2，且报告里显式降级声明。

## 二、CVE-2026-126714 两条路线实测对比

| 维度 | 我们（11-20 phpAfterShell） | 同事（PHP-3CVE-Report） |
|---|---|---|
| 级别 | **L2 primitive**（构造混合会话文件） | **L1 真实中断**（SIGKILL 掐 pwrite） |
| PHP | 8.2.35 / 8.2.36（docker apache） | 8.5.11（源码构建） |
| 应用 | ThinkPHP 5.0.24 自建 lab（18471/18472） | CodeIgniter 4.6.0（默认 `ci_session` 文件会话） |
| Gadget | phpggc `ThinkPHP/RCE2` | phpggc `CodeIgniter4/RCE3`（Faker 真实依赖） |
| 中断/落点 | 构造时 land=4112（boundary=yes） | 写入 81.9MB（20000×4080 字符）> 旧文件 64,000,288B，轮询 `/proc/<pid>/io`，SIGKILL 后 cut=2,072,576（页对齐） |
| 触发 | 真实 HTTP 消费端点 → 200 + `uid=33` | `/logout` → session_start 解析拼接文件（472 键）→ destroy → 500 + marker `uid=33` |
| 结果 | 确定性 100%、可重放、10 秒一轮 | 概率性，需重试至落点在旧 EOF 之前 |
| 证据 | 验证记录+复核文档+attack.pcap（已喂 DPI 规则） | html/md 双报告+实拍截图（Xvfb+OCR）+pcap+SHA256SUMS |

**共同印证**：应用与 gadget 链完全不同却都打穿 → 利用面与 gadget 解耦，
判定条件只需四条齐备（files 会话 / 可影响会话内容 / 写入被中断 / 应用内有 POP 链）。

## 三、真实中断（L1）实现要点 —— 通用可复用

1. **写入量必须大于旧文件**：新数据短于旧文件时旧实现只 pwrite 后 ftruncate；
   构造"新数据 < 旧数据"场景才能留下旧尾部。若新数据更大，需先垫大旧文件（本例 C=64MB）。
2. **掐点用 `/proc/<pid>/io` 的 `write_bytes`**：轮询该值，越过阈值立即 `SIGKILL`（等价 OOM/worker 崩溃）。
3. **中断后必须校验三件事**：`size < 旧 EOF`、落点为**页对齐**（本例 2,072,576 = 506×4096）、
   旧尾部仍含构造记录。
4. **失败即重试**：单次成功率不高（本例 attempt=1 命中，但写明需重试至成功），
   重试要重建旧文件、避免脏状态累积。
5. **落盘命名必须与应用会话前缀一致**（CI4 = `ci_session<id>`；PHP 默认 `sess_<id>`），
   否则 `session_start()` 读不到。
6. **基线对照必做**：无污染请求（200/无 marker）vs 污染请求（500/有 marker），差量即证据。
7. **SIGKILL 不是唯一等价物**：OOM、worker 崩溃、容器 kill 都等价，但**必须在报告里声明实际中断方式**。

## 四、L2 primitive 的正当用法（不是"作弊"，但要标级）

- 用途：DPI 规则回归、扫描脚本验证、复现主链路是否正确（反序列化→命令执行）；
- 实现：直接生成"混合内容"会话文件（新前缀+旧尾部），落盘到 save_path，再走**真实 HTTP 消费点**；
- 权限坑：`docker exec` 默认 root 写会话文件 → www-data 读不了，必须 `docker exec -u www-data`；
- 报告措辞：「中断为模拟构造（L2），主链路真实」——不能写成"真实中断复现"。

## 五、两条路线各自值得复用

| 从 L1（同事包） | 从 L2（我们） |
|---|---|
| 真实中断 + 页对齐落点证明 | primitive 确定性回归（规则/脚本验证 10 秒一轮） |
| 实拍截图流水线（Xvfb+xterm+import+tesseract OCR） | 双实例并排（vuln+fixed）一次验证两侧 |
| SHA256SUMS 全文件校验、html/md 双格式 | `-u www-data` 权限坑与对策 |
| 边界三行式标注（向量约束/中断方式/补丁核对范围） | attack.pcap 直供 DPI 特征提取 |

## 六、关联

- 我们 L2 复现产物：`E:\AI-应急响应\vulscan-script\2026-11-20-CVE-2026-126714-phpAfterShell\`
- DPI 规则与 pcap：`E:\AI-应急响应\rule_create\规则文件\CVE-2026-126714.xml`、`pcap文件\CVE-2026-126714.attack.pcap`
- 同事 L1 报告：`C:\Users\xiaowang\Downloads\PHP-3CVE-Report\`（含 115560/126714/129289 三个）
- 本 CVE 扫描脚本：`E:\AI-应急响应\vulscan-script\emergency-vuls-rules\python\CVE-2026-126714\`
