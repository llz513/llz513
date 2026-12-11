# 案例：AVE-2026-110091（DataEase 社区版插件加载未授权 RCE）

> 类型：逻辑未授权（JWT 认证绕过）+ 文件上传（恶意插件）| 复现级别：L1 完整 RCE（root 权限执行任意代码）
> 方式：docker-compose 环境 + 伪造 JWT + 上传恶意插件 jar | 来源：文章作者原版环境 + javap 反编译坐实根因

## 漏洞与复现思路

DataEase 社区版 v3.0.0-3.2.0 两条链叠加：① `CommunityTokenFilter` 对伪造 JWT 异常放行（`getUser(uid)` 抛异常直接 `chain.doFilter`），未认证到达插件控制器；② `/de2api/plugin/install` 缺权限与完整性校验，上传恶意 jar 插件被加载执行。

**类型判断**：逻辑未授权（认证绕过）+ 文件上传 → 逻辑链 RCE（不需内存破坏）。

## 复现过程（环境搭建的参考价值）

1. **环境**：Windows 无 docker/WSL → **VirtualBox 5.2 Debian 13 guest**（docker.io 26.1.5）跑 `docker-compose-licensed.yml`（mysql:8.0 + de-app-licensed），VBox NAT hostfwd 8400→8100 明文 HTTP。
2. **根因坐实（javap 反编译）**：`TokenUtils.validate()` 仅查 token 非空+长度≥30，`JWT.decode()` **不验签**；`CommunityTokenFilter` 在 `getUser(uid)` 抛异常时 catch 直接放行——伪造 `{uid: 不存在用户}` 的 JWT（任意签名凑长）即绕过认证。
3. **触发**：伪造 JWT → `POST /de2api/plugin/install` 上传恶意 jar（含 PwnPlugin.class）→ 插件被加载，以容器 root 权限执行任意代码。
4. **验证**：以服务进程权限（root）执行代码（VULNERABLE）。

## 关键坑

- **逻辑链 RCE 不需内存破坏**：认证绕过 + 上传恶意文件 = 完整 RCE，比内存破坏类轻量得多。
- **javap 反编译是逻辑类根因的硬证据**：读字节码（`ifne 403`/try-catch 放行）比猜更可靠——**逻辑类漏洞根因尽量反编译坐实**。
- **VirtualBox 是 Windows 无 docker 的兜底**：VBox NAT hostfwd 端口映射即可在 Windows 上跑完整 docker 环境。

## 方法论沉淀

- **认证绕过的常见模式**：JWT 不验签 / 异常放行（try-catch 吞掉异常直接放行）/ 过滤器链缺陷——逻辑类漏洞优先查这些模式。
- **插件/扩展机制是 RCE 重灾区**：`plugin/install` 这类接口若缺权限+完整性校验，上传恶意代码即 RCE。
