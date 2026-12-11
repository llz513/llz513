# CVE-2026-83542 DPI 防御规则设计（基于实捕解密流量）

来源流量：本机靶场实捕并解密的完整攻击会话（pcap + keylog 成对）。

## 攻击链与检测点

| 阶段 | 数据包 | 检测价值 |
|---|---|---|
| 暂存 | POST /{app}/control/main，multipart，文件部分 >1MB 含 `<screen name="main-decorator">` + `${groovy:`，边界不闭合、连接挂起 | 辅助 |
| 载体（核心） | POST /{app}/control/editPortalPageColumnWidth，Content-Type: application/json，body `{"mainDecoratorLocation":"file:/proc/thread-self/fd/N"}` | 主检测 |
| 响应（成功） | 200 响应 HTML 注释 `<!-- Begin section widgetfile:/proc/thread-self/fd/N#main-decorator` | 命中确认 |

## 规则 ① 核心载体（高置信，建议阻断）

检测逻辑：POST + Content-Type: application/json + request_body 含 `"mainDecoratorLocation"` + 值以 `file:` 开头。

- 不锁 URI 前缀：该路由被 sfa/webtools/catalog/myportal/example/pricat 等多 webapp 挂载；login 路由变体同理。锚 JSON 键天然 URI 无关。
- 零误报依据：mainDecoratorLocation 正常来自 web.xml context-param，合法业务不以 JSON 传此键；门户 GET 参数形态被 application/json 限定排除。
- 值收窄到 `file:`：合法值恒为 component://；漏洞利用必须指向可控文件（/proc fd 或其他可写路径）。

## 规则 ② 暂存内容（中置信）

检测逻辑：multipart/form-data 上传，文件内容匹配 `(&#36;|\x24)\{groovy\x3a`（覆盖 `${groovy:` 与 XML 实体 `&#36;{groovy:` 两种写法）。

- 特征串在文件部分前 ~700 字节内，无需完整重组大流。
- 上传文件中出现 groovy 脚本扩展式属 webshell 类指标，无正常业务形态。

## 规则 ③ 响应成功指示（零误报，攻击命中确认）

检测逻辑：HTTP 200 响应体含 `Begin section widgetfile:/proc/`。

- OFBiz 默认 widgetComments 把 decorator 来源打印进 HTML 注释；合法来源恒为 component://，file:/proc/ 来源 = 注入成功。

## 规则样例（Suricata）

见对话正文三条 sid 8354201/8354202/8354203。

## 误报/漏报清单

| 风险 | 对策 |
|---|---|
| 只写 /sfa/ 前缀漏掉其他 webapp | 锚 JSON 键，URI 仅做 /control/ 粗匹配 |
| `&#36;` 实体编码绕过 `${groovy:` | pcre 同时覆盖两种编码 |
| /proc/self/fd 与 /proc/thread-self/fd 分叉 | 值只锚 `file:` 开头 |
| 合法门户 GET 参数误报 | 限定 application/json + request_body |
| TLS 密文链路上规则失效 | 部署在 TLS 终端后/SSL 卸载点；规则说明注明 |

## 行为关联（可选增强）

fd 盲扫产生同源对 /control/editPortalPageColumnWidth 的几十~上千次连续 POST；flowbit+threshold 关联可进一步压误报并提升 ① 的置信度。
