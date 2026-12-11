# 复现验证报告 — {CVE_ID}

## 结论

{VULNERABLE / NOT-CONFIRMED}（三向交叉校验：响应标记 ✓ / 命令输出 ✓ / 服务端日志 ✓）

## 环境

| 项 | 值 |
|---|---|
| 目标 | {host}:{port}（{明文 HTTP / 明文卸载 / TLS+keylog 降级}） |
| 产品/版本 | {product} {version}（受影响区间 {affected_range}） |
| 启动方式 | {docker compose / 源码构建命令} |
| 构建修正 | {端口改绑/镜像源/TLS 改明文等记录} |

## 攻击链

1. {阶段1：暂存/前置}
2. {阶段2：触发载体}
3. {阶段3：执行与回显}

关键参数：`{关键路由}`、`{关键参数名}`、payload 类型 `{类型}`。

## 适配记录

| # | 现象 | 根因 | 改动 |
|---|---|---|---|
| 1 | | | |

## 证据清单

| 文件 | 说明 | sha256 |
|---|---|---|
| 04-evidence/attack.pcap | **明文**攻击流量（已 tcpdump -A 抽查可读） | |
| 04-evidence/rce_response.html | 含标记的响应原文 | |
| 04-evidence/console.log | 执行端日志 | |
| 04-evidence/server_log_slice.txt | 服务端日志切片 | |
| 04-evidence/success.png | 证据截图 | |

## 复测

```bash
{复测脚本调用方式，含环境起法与预期输出}
```

## DPI 候选特征（供虚拟补丁引用）

- 请求方向：{方法+路径锚点+body 特征}
- 响应方向：{成功指示特征}
- 编码变体：{实体/转义变体清单}
