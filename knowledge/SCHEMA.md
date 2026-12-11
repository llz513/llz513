# 知识中枢写入协议（SCHEMA）

> 统一知识入口的索引格式与写入规则。正文不搬家：索引指向原文件；新经验写 inbox/ 按月归档。

## INDEX.jsonl 每行一条

```json
{
  "id": "kb-xxxxxxxx",          // sha1(source|title) 前 8 位，稳定可去重
  "type": "rule",               // rule 铁律 | pattern 套路 | case 案例 | pitfall 坑 | skill-ref 技能指针
  "title": "一句话标题",          // ≤80 字；同 title（忽略大小写）自动合并更新
  "lesson": "可复用结论",         // ≤300 字
  "path": "原文件路径",           // scan 条目指原文件；写入条目指 inbox/YYYY-MM.md#title
  "tags": ["DPI", "pcap"],
  "scope": "global",            // global | skill:<名>
  "confidence": "proven",       // proven 已验证 | observed 观察到 | hypothesis 推测
  "source": "scan",             // scan 扫描 | manual 人工 | worker 执行中 | distill:<任务id> 复盘
  "hits": 0,                    // 被检索命中次数（派单注入时累计）
  "created": "2026-12-01",
  "updated": "2026-12-01"
}
```

## 写入规则

1. **只有「下次还会用上」的洞察才写**；一次性上下文不写。
2. type 只能是五种；rule 只用于用户定死的铁律。
3. confidence 诚实标：实测验证过才 proven；推测一律 hypothesis，防止噪声固化成规则。
4. 同 title 合并更新（lesson 覆盖、tags 并集），不制造重复条目。
5. scan 条目可全量重建（kb-scan.mjs / /api/kb/rebuild）；manual/worker/distill 条目永久保留。
6. 正文写 inbox/YYYY-MM.md；专题 KNOWLEDGE.md 的维护仍归各 skill owner，可从这里晋升。

## 检索与注入

- worker 工具：`kb_search(query, type?, top_k?)` / `kb_write(entry)`
- 派单时自动注入 top-5（按 模块+步骤+参数 检索），命中计 hits
- HTTP：`GET /api/kb/search?q=&type=&k=`、`GET /api/kb/index`、`GET /api/kb/rebuild`
