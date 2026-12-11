# 工作流图集（Mermaid · 可直接嵌入飞书文档）

> 用法：飞书文档插入「代码块」→ 语言选 **Mermaid** → 粘贴下方任意一张图的代码（不含 ```mermaid 包裹行）即可渲染。
> 本地预览：VS Code + Markdown Preview Mermaid 插件，或 mermaid.live 在线粘贴。

---

## 图 1 · 应急漏洞响应流水线

```mermaid
flowchart LR
    E0["E0 情报采集<br/>aistip / MCP / EPSS"] --> E1["E1 准入研判<br/>vuln-judge"]
    E1 --> G0{"G0 路线确认<br/>⛔ 勾选路线"}
    G0 --> E2a["E2a DPI规则<br/>ds-dpi-rule-create"]
    G0 --> E2b["E2b 扫描脚本<br/>vulscan-script"]
    G0 --> E2c["E2c 复现验证<br/>vul-verify"]
    E2a --> E3["E3 检测验证<br/>云眼 / DSM 截图留证"]
    E2b --> E3
    E2c --> E3
    E3 --> G1{"G1 验证确认<br/>⛔ 核对证据"}
    G1 --> E4a["E4a 应急文章<br/>飞书文档"]
    G1 --> E4b["E4b 订阅号<br/>pipeline.mjs"]
    E4a --> G2{"G2 对外确认<br/>⛔ 回「发」"}
    E4b --> G2
    G2 --> E5["E5 落表归档<br/>同步表格 / vuln-kb"]
    E5 --> E6["E6 收尾清理<br/>+ 刷新指挥台"]

    classDef exec fill:#1c2b3a,stroke:#58a6ff,color:#79c0ff
    classDef gate fill:#3a2a1c,stroke:#f0883e,color:#f0883e
    classDef branch fill:#12333a,stroke:#39c5cf,color:#39c5cf
    classDef done fill:#14261a,stroke:#3fb950,color:#3fb950
    class E0,E1,E3 exec
    class G0,G1,G2 gate
    class E2a,E2b,E2c,E4a,E4b branch
    class E5,E6 done
```

## 图 2 · 工作体系全景

```mermaid
flowchart TB
    subgraph REL["📦 例行发版（6 产品线）"]
        R1["ds-vulnscan-pipeline 总编排"]
        R2["ds-vpatch-release-notes"]
        R3["ds-vulnscan-release"]
        R4["ds-webshell-release"]
        R5["ds-ioa-release"]
        R6["ds-sysvul-release"]
        R7["ds-container-vuln-release"]
        R8["ds-release-shared 基线"]
    end
    subgraph EMG["🚨 应急响应"]
        M1["emergency-vuln-response 总编排"]
        M2["cloud-security-vuln-judge"]
        M3["漏洞研判同步表格"]
    end
    subgraph PROD["🛠 规则生产"]
        P1["ds-dpi-rule-create"]
        P2["vulscan-script"]
    end
    subgraph VER["🔍 验证与情报"]
        V1["cloudeyes-detection"]
        V2["dpi-dsm-cve-deploy"]
        V3["vul-verify"]
        V4["aistip"]
        V5["vuln-kb"]
    end
    subgraph OUT["📣 对外输出"]
        O1["emergency-vulnerability-article"]
        O2["订阅号发版"]
        O3["ds-weekly-report"]
        O4["ds-weekly-work-report"]
    end
    subgraph INFRA["🧱 基础设施"]
        I1["lark-* 全家桶"]
        I2["office-* 全家桶"]
        I3["sync-gitlab.ps1"]
    end

    M1 --> M2
    M1 --> P1
    M1 --> P2
    M1 --> V3
    M1 --> V1
    M1 --> V2
    M1 --> O1
    M1 --> O2
    M1 --> M3
    P1 --> V1
    P2 --> V1
    R1 --> INFRA

    classDef orch fill:#2d1f3d,stroke:#d2a8ff,color:#d2a8ff
    classDef normal fill:#161b22,stroke:#30363d,color:#c9d1d9
    class M1,R1 orch
    class R2,R3,R4,R5,R6,R7,R8,M2,M3,P1,P2,V1,V2,V3,V4,V5,O1,O2,O3,O4,I1,I2,I3 normal
```

## 图 3 · 状态机（任务生命周期，给同事讲流程用）

```mermaid
stateDiagram-v2
    [*] --> 情报采集
    情报采集 --> 准入研判
    准入研判 --> 等G0: 出研判报告
    等G0 --> 规则生产: 勾选路线
    等G0 --> 落表归档: 已有规则覆盖
    规则生产 --> 检测验证
    检测验证 --> 等G1
    等G1 --> 对外输出: 验证通过
    对外输出 --> 等G2
    等G2 --> 落表归档: 确认发布
    落表归档 --> 收尾清理
    收尾清理 --> [*]
```
