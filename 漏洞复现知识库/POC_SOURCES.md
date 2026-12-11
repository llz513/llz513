# POC 来源与优先级

> 复现的核心是 POC。**POC 的来源决定复现的速度与准确度**。按可靠性和可用性排序，优先用高层级来源，逐层降级。

## 来源优先级（1 → 7，高 → 低）

| 优先级 | 来源 | 可靠性 | 复现速度 | 适用 | 怎么拿 |
|---|---|---|---|---|---|
| **1** | **官方安全公告 / GHSA**（GitHub Security Advisory） | ★★★★★ | 最快 | 所有漏洞 | GHSA 页面含完整 PoC 请求包/触发步骤，直接可跑 |
| **2** | **Rapid7 公开利用**（含完整 RCE 链） | ★★★★★ | 快（内存破坏类） | 内存破坏/复杂利用 | rapid7.com/blog + github.com/rapid7（sfewer-r7 等），含 docker 环境 + exploit.py |
| **3** | **Nuclei 模板**（projectdiscovery） | ★★★★ | 快（标准化） | Web/注入/未授权/扫描类 | github.com/projectdiscovery/nuclei-templates，标准 HTTP payload |
| **4** | **GitHub 公开 exploit**（漏洞特定仓库） | ★★★★ | 中 | 特定 CVE | 搜 `{CVE} exploit` / `{CVE} poc`，选 star 高、有 README/视频的 |
| **5** | **exploit-db** | ★★★ | 中 | 历史 CVE | exploit-db.com，可能过时需适配 |
| **6** | **官方补丁 diff**（修复提交） | ★★★★ | 慢（需推导） | 无公开 PoC 时 | github.com/{vendor}/{repo}/commit/{sha}，从 diff 推导根因和触发点，自写 PoC |
| **7** | **自研**（协议/逻辑类，无公开 exploit） | ★★★ | 最慢 | 协议/逻辑漏洞 | 理解协议/逻辑后自构造 payload（如 IRC 注入） |

## 各来源的使用要点

### 1. GHSA（首选）
- 含**完整 PoC 请求包**（headers + body），可直接 curl/脚本跑。
- 有**受影响版本**和**根因描述**（代码级）。
- 例：CVE-2026-46442（Flowise）GHSA 给了完整 NodeVM 逃逸 payload（javascriptFunction 键 + constructor.constructor 链）。

### 2. Rapid7（内存破坏类首选）
- 给**完整 RCE 链**（触发 → 堆布局 → ASLR → 代码执行），含 docker 环境 + exploit.py + 视频。
- **注意资源要求**：Rapid7 的完整 RCE 链通常需要大量流量（GiB 级堆喷）+ 特定环境（如 glibc memcpy 的 AVX512 路径）。
- 实验室可拆成两段：**用它的触发部分做 L0**（记账差分），**引用它的 RCE 结论做 L2 引用**。
- 例：CVE-2026-123007（NGINX）sfewer-r7 的 exploit.py（119 GiB / 166s）。

### 3. Nuclei 模板（Web 类首选）
- 标准化 HTTP payload（方法/路径/headers/body/matchers），可直接转 curl 或 pcap。
- 适合批量漏洞的快速验证（几十秒内确认漏洞存在）。
- 注意：nuclei 的 payload 有时是"探测"而非"完整利用"，需要补充 RCE 效果。

### 4. GitHub exploit
- 选 **star 高、有 README、有演示视频/截图** 的仓库。
- 优先选**带 docker 环境**的（省去搭环境）。
- 警惕"只给了扫描器没有真实利用"的假 PoC。

### 5. exploit-db
- 历史 CVE 的 exploit 库，质量参差。
- 注意版本匹配（老 exploit 可能不适用于新版本）。

### 6. 补丁 diff（无公开 PoC 时）
- 读官方修复提交，找**新增校验/转义/边界检查**，反推漏洞触发点。
- 从 diff 构造触发请求（绕过旧校验的 payload）。
- 例：CVE-2026-123007 的修复提交 b89c4100（引入 send_queued 核减），反推"归还无上限"的根因。

### 7. 自研（协议/逻辑类）
- 协议类漏洞（IRC/自定义二进制协议）往往没有现成 exploit，需要理解协议后自构造。
- 方法：读 RFC/协议文档 + 复现环境抓包 + 构造异常 payload。
- 例：CVE-2026-114713（UnrealIRCd labeled-response）——自研 IRC label 注入（`@label=p\nKILL...`）。

## POC 适配决策树

```
拿到漏洞编号
  ↓
有 GHSA/官方 PoC？ → 直接用（最快）
  ↓ 无
有 Rapid7/Nuclei exploit？ → 用（内存破坏用 Rapid7，Web 用 Nuclei）
  ↓ 无
有 GitHub exploit？ → 选 star 高 + 带环境的
  ↓ 无
读补丁 diff 推导根因 → 自写 PoC（协议/逻辑类自研）
```

**原则**：能用现成高质量 PoC 就不自研（快且准）；没有时读 diff 推导，避免盲目构造。
