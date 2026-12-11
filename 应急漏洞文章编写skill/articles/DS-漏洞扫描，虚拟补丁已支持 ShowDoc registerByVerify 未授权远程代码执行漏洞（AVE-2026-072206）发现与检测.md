# DS\-漏洞扫描，虚拟补丁已支持 ShowDoc registerByVerify 未授权远程代码执行漏洞（AVE\-2026\-072206）发现与检测

> 披露时间：2026\-09\-07
> 
> 漏洞评级：暂无
> 
> 官方通告：暂无
> 
> 

## 一、漏洞概要

ShowDoc 是一款开源的在线 API 文档与知识库协作平台，常用于团队接口说明、项目文档与协作管理，默认采用 SQLite 作为本地存储。经分析确认，该未授权远程代码执行漏洞由三个设计缺陷叠加触发，缺一不可：其一，注册接口 `POST /server/index.php?s=/Api/User/registerByVerify` 对 `username` 仅做 `trim()`，早期版本无白名单与特殊字符过滤，攻击者可提交含 PHP 代码的用户名（如 `<?php system('whoami');__halt_compiler();`），恶意内容以明文写入数据库；自 3\.9\.3 起，用户名只允许字母、数字、下划线、横线、中文，2–30 个字符。其二，ShowDoc 默认将 SQLite 库文件置于 Web 根目录 `/Sqlite/showdoc.db.php`，扩展名为 `.php` 且位于可直接访问的路径，`username` 作为普通字符串存在于该文件中。其三，攻击者直接请求 `http://目标/Sqlite/showdoc.db.php` 时，Nginx 将请求交给 PHP\-FPM，PHP 会扫描整个文件寻找 `<?php` 并执行；文件开头为 SQLite 二进制会先被当作 HTML 输出（表现为乱码），扫到 username 中的 `<?php ... ?>` 时执行其中代码。实测中，若 payload 未加 `__halt_compiler()`，文件中其它文档与内置表结构残留的 `<?php` 碎片会导致 PHP 继续解析并触发语法错误；加入 `__halt_compiler()` 后可正常返回 200 并执行命令。

漏洞触发分为两个阶段：第一阶段，未认证攻击者通过注册接口提交含 PHP 代码的恶意 `username`（仅需通过图形验证码，可 OCR 自动化）；第二阶段，直接访问 Web 根目录下的 `/Sqlite/showdoc.db.php`，由 PHP\-FPM 解析并执行库文件中嵌入的代码。该问题在默认 SQLite 部署且 `/Sqlite/` 可被 Web 访问时即可利用，无需已有账号，也无需操作系统权限或用户交互。

该漏洞无需认证即可利用。在实例暴露于非受信网络、默认 SQLite 部署未做路径隔离，或运维未意识到 Web 可访问目录下 `.php` 数据库文件的解析风险时，攻击面显著扩大。成功利用后，攻击者可在 Web 进程权限（如 `www-data`）下执行任意系统命令，典型后果包括读取敏感文件、反弹 Shell、写入 Webshell、内网探测及以 Web 用户权限进一步提权；受影响范围主要为默认 SQLite 部署且 `/Sqlite/showdoc.db.php` 可被直接访问的环境，属于高危、可未授权利用的 RCE，适合作为「写入 \+ 解析执行」链路的典型案例。亚信漏洞库编号为 AVE\-2026\-072206，目前暂无独立 CVE/CNVD 编号。建议升级至 ShowDoc 3\.9\.3 以启用 username 白名单校验；将 SQLite 数据库移出 Web 根目录或禁止对 `/Sqlite/` 的 Web 直接访问；在注册等写入接口对 `username` 实施严格字符白名单校验，不依赖「库内混淆结构」作为唯一防护。

## 二、受影响版本

|产品|受影响版本|修复版本|
|---|---|---|
|ShowDoc|ShowDoc \<= 3\.9\.2|3\.9\.3|

## 三、修复方案

- **立即更新**：升级至安全版本

- **临时防御方案**：

    - 关闭注册：将 options 表 register\_open 置为0

    - 禁止数据库文档被当作PHP执行；Nginx 增加 deny 规则，禁止访问 /Sqlite/ 目录；

    - 拦截 POST /server/index\.php?s=/Api/User/registerByVerify 中 username 参数包含以下特征的请求

    ```Plain Text
    <?
    __halt_compiler
    system(、exec(、passthru(、shell_exec(
    ```

## 四、漏洞复现

目前，规则团队已成功复现该漏洞利用，复现截图如下：

![Image](https://internal-api-drive-stream.feishu.cn/space/api/box/stream/download/authcode/?code=N2Y5NjAxZTE2MzM4NzZkYWY4NzFhNWRkYzJhZjliNWNfOTczMzliMmI5MzkwMzE1OWU1ZjRkNDM5NzJmNDRjNTZfSUQ6NzY4MjcwNjczODUwMDQyMjg1NV8xNzkzMTUxODY4OjE3OTMyMzgyNjhfVjM)

## 五、信舱（DS）支持情况

规则研发团队已完成漏洞对应的虚拟补丁和漏洞扫描规则的开发与适配。将在以下版本中支持对该漏洞的检测阻断能力。

```Plain Text
虚拟补丁：2026.09.10   预计发布
漏洞扫描：2026.09.10   预计发布    
```

### 5\.1 虚拟补丁

新增 DPI 规则 `ShowDoc registerByVerify 未授权远程代码执行漏洞（AVE-2026-072206）`，在即将发布的` 2026.09.10 `版本中支持对该漏洞的检测阻断能力。

![Image](https://internal-api-drive-stream.feishu.cn/space/api/box/stream/download/authcode/?code=YmE5NjIyNmMzZTdjMWQzODNjNDkyZWQ4MzliYTAzNWRfOTExMGZkYTFiNWZiYzgxNzdmZWEyNDVhMTU3ZTc1MTNfSUQ6NzY4MzA0NjEyMTk4NzY3MzI3Nl8xNzkzMTUxODY4OjE3OTMyMzgyNjhfVjM)

### 5\.2 漏洞扫描

新增漏洞扫描规则，将在` 2026.09.10 `版本中提供检测能力。

![Image](https://internal-api-drive-stream.feishu.cn/space/api/box/stream/download/authcode/?code=YmVjYjA1MGYwODM3NGY2ODhmMjg1ZWExZTQ1MTA3Y2NfZWEwMWQ2MWE1YTRiZWZhODg4Y2VkNGRlZjdjNjJjYWNfSUQ6NzY4MzgzMTg3MDc3NzI4MTc2Ml8xNzkzMTUxODY4OjE3OTMyMzgyNjhfVjM)

## 六、规则问题反馈

https://asiainfo\-sec\.feishu\.cn/share/base/form/shrcnl1WEE8GHTUtDafU9fq77Af

研究院规则团队对接人：@刘闯

云安全产品对接人：@MaoqinNing

