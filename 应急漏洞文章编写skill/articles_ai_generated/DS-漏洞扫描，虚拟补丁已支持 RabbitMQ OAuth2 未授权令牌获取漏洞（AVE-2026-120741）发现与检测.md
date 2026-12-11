# DS-漏洞扫描，虚拟补丁已支持 RabbitMQ OAuth2 未授权令牌获取漏洞（AVE-2026-120741）发现与检测

> 公开时间：2026-11-27
>
> 漏洞评级：严重
>
> 官方通告：https://github.com/rabbitmq/rabbitmq-server/security/advisories/GHSA-cfvg-5q96-8mhm
>

## 一、漏洞概要

RabbitMQ 是基于 AMQP 的开源消息中间件，广泛用于业务解耦、异步任务、流量削峰与微服务间通信，云主机与容器环境中的部署量极大。其 management 插件对外提供 15672 端口的 HTTP 管理控制台与 REST API，并支持对接企业 IdP（Keycloak、Azure AD 等）做 OAuth2/OIDC 单点登录，管理插件因此成为消息集群的运维与权限入口。

近日，监测到 RabbitMQ 管理插件 OAuth2 未授权令牌获取漏洞（AVE-2026-120741，GHSA-cfvg-5q96-8mhm，CWE-306 缺少认证）。漏洞根因：令牌代理端点未认证调用者、也不校验 grant_type，径自代填 broker 的客户端密钥。

该漏洞的危害是管理面接管：攻击者无需任何账号，向管理端口上未加防护的 OAuth2 令牌代理端点发一条 POST，broker 便会用自身配置的 confidential client 凭据代为向 IdP 申请令牌，攻击者由此获得带 `rabbitmq.tag:administrator` 作用域的管理员级访问令牌，可调用管理 API 读取/篡改/删除队列与消息、导出全量 definitions、创建管理员账户，并可借此进入 AMQP 消息面。利用需三个前置条件同时成立：management 插件启用且 15672 端口网络可达、`management.oauth_enabled=true` 且配置了带 secret 的 confidential client、IdP 允许 `client_credentials` 或 `password` 授权类型。官方公告内已附单条 curl 形式的 PoC，且有独立安全团队复现分析；官方与本漏洞情报均未记录在野利用，该漏洞无 CVE 编号，未被 CISA KEV 收录。由于攻击流量是语法完全合法的 HTTP 明文 POST、无畸形报文与异常头，常规协议合规检测难以识别。

## 二、受影响版本

| 产品 | 受影响版本 | 修复版本 |
|---|---|---|
| RabbitMQ（management 插件 OAuth2 令牌代理） | 4.4.0 ≤ v < 4.4.1；4.3.3 ≤ v < 4.3.8；4.2.9 ≤ v < 4.2.13（实测 4.4.0 命中） | 升级至 4.4.1 / 4.3.8 或更高版本；4.2.x 分支需升级至 4.2.13（经商业支持渠道获取） |

## 三、修复方案

#### 1. 立即处置（优先级高）

- 按分支升级至安全版本：4.4.x 升级至 4.4.1、4.3.x 升级至 4.3.8、4.2.x 升级至 4.2.13。修复版本对该端点的 `client_credentials` / `password` 请求返回 `400 unsupported_grant_type`，且不再向 IdP 转发。
- 若业务未使用 OAuth2 单点登录，直接关闭 `management.oauth_enabled`，令牌代理端点随之下线（访问返回 404），可从根上消除该攻击面。

#### 2. 临时缓解（若无法升级）

- 网络层面：15672 管理端口仅对运维网段、堡垒机与白名单 IP 开放，禁止互联网直接可达；管理插件端口与 AMQP 业务端口分离部署。
- IdP 侧收敛授权类型：将该 confidential client 的允许授权类型限制为 `authorization_code` / `refresh_token`，禁用 `client_credentials` 与 `password`；同时收紧该 client 的 scope，避免签发带管理员 tag 的令牌。
- 安全设备规则：部署 DS 虚拟补丁（Identifier 4000877），对 `POST /js/oidc-oauth/token-endpoint/<resource-server-id>` 且请求体含 `grant_type=client_credentials` / `password` 的明文 HTTP 请求做检测与阻断；自建检测同样以「请求行 URI + 表单 grant_type」组合为判据，不可仅按路径或端口判定（正常浏览器登录走 `authorization_code`、刷新走 `refresh_token`，均在放行之列）。
- 其他环境层面：以最小权限运行 RabbitMQ 进程与容器，管理插件仅在内网暴露；对管理面账号启用最小权限与操作审计。

#### 3. 检测与监控

- 日志审计：排查 management 插件访问日志中 `POST /js/oidc-oauth/token-endpoint/` 的请求来源与 UA（PoC 多为 curl/脚本 UA，浏览器 SSO 流程不会以 POST 直投该端点）；对照 IdP 侧令牌发放日志，检索该 client 以 `client_credentials` 授权换取 token 的记录。
- 账号与配置监控：核查 `GET /api/users`、`/api/permissions` 是否新增未知管理员账户或权限变更，核对 `/api/definitions` 导出记录与集群配置是否被改写。
- 网络流量监控：关注管理端口向 IdP 发起的异常令牌请求、同一来源短时间内的批量管理 API 调用，以及随后出现的异常 AMQP 连接与消息收发。

## 四、漏洞复现

攻击者向管理端口 POST 令牌代理端点，body 写 `grant_type=client_credentials` 与未认证可读的 `client_id`；broker 补上自身密钥转发 IdP，换回带管理员 tag 的 JWT。实测 4.4.0 返回 200 与令牌，4.4.1 返回 400。

目前，规则团队已成功复现该漏洞利用，复现截图如下：

![image.png](图片和附件/【漏洞复现截图待补充】.png)

## 五、信舱（DS）支持情况

规则研发团队已完成漏洞对应的虚拟补丁和漏洞扫描规则的开发与适配。将在以下版本中支持对该漏洞的检测阻断能力。

```Plain Text
虚拟补丁：2026.12.03   预计发布
漏洞扫描：2026.12.03   预计发布
```

### 5.1 虚拟补丁

新增 DPI 规则 `4000877 - RabbitMQ 管理插件 OAuth2 令牌端点未授权令牌获取`，将在 `2026.12.03` 版本中提供检测与阻断能力。

规则判据为「`POST` 请求行 + URI `/js/oidc-oauth/token-endpoint/` 结构不变量 + 请求体表单参数 `grant_type` 后出现 `client` 或 `password`」，不依赖版本串、User-Agent 与 Host，兼容参数顺序调换与 chunked 传输。已通过静态校验（0 错误 / 0 警告）、DSM 平台导入（Identifier 4000877）与 pcap 回放校验（攻击包命中、良性包不命中；510 会话正常 SSO 背景语料 0 命中）。

![image.png](图片和附件/【虚拟补丁规则截图待补充】.png)

### 5.2 漏洞扫描

新增漏洞扫描规则，将在 `2026.12.03` 版本中提供检测能力。

规则以安装根目录与插件目录名中的 `X.Y.Z`（Linux `/opt/rabbitmq/plugins/rabbitmq_management-<ver>`、容器 `RABBITMQ_VERSION` 与镜像 tag；Windows `rabbitmq_server-<ver>` 目录名）为主锚点，以插件 `.app` 内 `vsn` 为权威兜底，按 `>=4.2.9,<4.2.13;>=4.3.3,<4.3.8;>=4.4.0,<4.4.1` 判定，并在检测时二次确认 `management.oauth_enabled=true` 以降低误报。Linux 与 Windows 双平台脚本均已实测（4.4.0 检出、4.4.1 不检出）。

![image.png](图片和附件/【漏洞扫描规则截图待补充】.png)

## 六、规则问题反馈

https://asiainfo-sec.feishu.cn/share/base/form/shrcnl1WEE8GHTUtDafU9fq77Af

研究院规则团队对接人：@刘闯

云安全产品对接人：@MaoqinNing
