# 从 0 写一个配方

> 本文件面向 **ZeroClaw 本机部署**：命令直接在执行机上运行，不需要 `--target`；
> 若在其他机器上通过 SSH 驱动，请改用 `python -m cvdeploy ... --target <名字>`。


当 `resolve` 说"没有配方能构建这个 CVE"时读本文。目标：产出一个 **可重复、可验证、可拆** 的配方，而不是"能跑起来的一次性脚本"。

## 0. 先判断做不做

| 情况 | 结论 |
|---|---|
| 有 CPE + 版本区间 | 可做 |
| CPE 只有 `*` / `unspecified` | 可做，但配方里用 `cves: [CVE-...]` 显式钉版本 |
| 需要内核模块、Windows-only、云服务、专用硬件 | 放弃，直接告诉用户超出范围 |
| 产品必须装到 `/usr`（无 `--prefix`） | 放弃或降级为"接受污染宿主机"，并明确告知 |

## 1. 选安装形态

按优先级选，越靠前越省事：

| 形态 | 判据 | 配方写法 |
|---|---|---|
| 官方预编译 tarball | 解包即用，含自己的 lib | `extract_to: prefix`，无 `configure/build` |
| 官方源码 tarball | `./configure --prefix=X && make install` 后 X 内可独立运行 | `extract_to: src` + `configure/build/install` |
| 单文件/静态二进制 | 一个 ELF 就能跑 | 同上，`install` 用 `cp` |
| 发行版包 | 只能装 `/usr` | **不推荐**，会污染宿主机 |

判断"能否独立运行"的实测：

```bash
./configure --prefix=/tmp/x && make -j4 && make install
ldd /tmp/x/bin/app | grep "not found"     # 必须为空
rm -rf /tmp/x                             # 能干净删掉才算合格
```

## 2. 确认运行时依赖

- 动态库：`ldd <binary> | grep "not found"`
- 语言运行时：Java 产品写 `JAVA_HOME`，`deps` 里加 `openjdk-8-jre-headless` 之类
- 配置/数据路径：全部重定向到 `@@CONF@@` / `@@DATA@@` / `@@LOG@@`

## 3. 构造"脆弱配置"

**官方默认配置通常不脆。** 去 CVE 公告、厂商 advisory、公开 PoC 里找触发前提，例如：

- 某目录必须 `Require all granted`
- `readonly=false`、认证关闭、某 handler 打开（CGI/AJP/PUT）
- 某调试端点未鉴权

要求：

1. 把脆弱面**单独放进一个文件**（如 `conf/httpd-vuln.conf`），文件头注释写清"为什么这几行让它变脆"。
2. 其余配置保持"正常默认"，这样审阅者能一眼看出差异。
3. 需要做加固对照实验时，删掉这个文件即可。

## 4. 写漏洞证明（probe）

**没有 probe 的配方不算完成。** probe 是部署门槛，也是"环境可用"的唯一客观证据。

规则：

1. 至少一条请求能区分"服务正常"和"服务脆弱"。
2. 断言**内容**，不是裸状态码：读 `/etc/passwd` 要断言 `root:x:`。
3. 反例：`expect_status: 200` 对目录遍历毫无意义——首页也是 200。
4. 多一条独立信号更好（如同时有文件读取 + 命令执行）。

```yaml
probe:
  - name: traversal-etc-passwd
    url: "http://127.0.0.1:@@PORT@@/lab/.%2e/.%2e/.../etc/passwd"
    expect_status: 200
    contains: "root:x:"
  - name: traversal-cgi-rce
    url: "http://127.0.0.1:@@PORT@@/cgi-bin/.%2e/.../bin/sh"
    method: POST
    body: "echo Content-Type: text/plain; echo; echo cvdeploy-rce"
    expect_status: 200
    contains: "cvdeploy-rce"
```

手工验证再写进 YAML：

```bash
curl -sS --path-as-is -o /tmp/o -w '%{http_code}\n' 'http://127.0.0.1:18080/<poc>'
grep -c 'root:x:' /tmp/o
```

`--path-as-is` 是必须的：curl 默认会把 `..` 归一化，攻击包根本发不出去。

## 5. 配方骨架

```yaml
schema: 1
id: <product>                 # 唯一
display: <人类可读名>
vendor: <vendor>              # 对应 CPE 第 3 段
product: <product>            # 对应 CPE 第 4 段
family: <family>
cpes: [cpe:2.3:a:<vendor>:<product>]
# cves: [CVE-XXXX-YYYY]       # 仅在 CPE 不精确时使用
default_port: 18080
requires: [build-essential]   # 所有版本共用依赖
notes: |
  <这个环境怎么搭的、脆弱面是什么>
versions:
  "<version>":
    install:
      url: [<mirror1>, <mirror2>]   # 按顺序回退
      sha256: <pin>                 # 强烈建议
      strip: 1                      # 去掉顶层目录
      extract_to: src|prefix
      deps: [<apt 包>]
      configure: ./configure --prefix=@@PREFIX@@
      build: make -j@@NPROC@@
      install: make install
      post: |                       # 安装后、以 root、cwd=$ENVDIR
        <初始化数据目录>
    config:
      files: [{src: conf/x.tmpl, dst: conf/x, mode: "0644"}]
      post: |
        <渲染后执行，cwd=$ENVDIR>
    run:
      exec: "@@PREFIX@@/bin/x --port @@PORT@@ -c @@CONF@@/x.conf"
      env: {JAVA_HOME: /usr/lib/jvm/java-8-openjdk-amd64}
      stop_signal: SIGTERM
      stop_timeout: 20
      health:
        - {type: http, url: "http://127.0.0.1:@@PORT@@/", status: [200, 403]}
      # read_write_paths: <服务需要写、但在环境目录之外的路径>
      # hardening: {disable: [SystemCallFilter]}   # 极少数需要放宽时
    probe: [...]
```

模板变量（拼错会直接报错，这是故意的）：

`@@ENV@@ @@PREFIX@@ @@SRC@@ @@CONF@@ @@DATA@@ @@LOG@@ @@RUN@@ @@TMP@@ @@PORT@@ @@BIND@@ @@VERSION@@ @@CVE@@ @@USER@@ @@NPROC@@ @@RECIPE@@`

## 6. 高频坑（都是实测踩过的）

| 坑 | 现象 | 修复 |
|---|---|---|
| PCRE 版本 | `configure: error: pcre-config for libpcre not found` | 老版本用 `libpcre3-dev`；2.4.50+ 才用 `libpcre2-dev` |
| MPM 静态 | `Cannot load .../mod_mpm_event.so: No such file` | MPM 被静态编入，删掉 `LoadModule`，或套 `<IfModule !mpm_event_module>` |
| 缺 unixd | `AH00136: Server MUST relinquish startup privileges` | 加载 `mod_unixd.so`（即使以非 root 运行也需要） |
| 非 root 下写 `User/Group` | 启动即失败 | 删掉指令，用户切换交给 systemd 的 `User=` |
| 服务端路径深度 | 遍历返回 404 而不是 200 | 穿越层数必须大于安装深度；超出部分在根目录钳制，取大一点更安全 |
| Alias 类型 | 探针 500 | `ScriptAlias` 会把目标当 CGI 执行；要读文件用普通 `Alias` |
| 前台运行 | 服务立刻 `inactive` | `exec` 必须前台（`FOREGROUND` / `run` / `-D`），不能自己 daemonize |
| 只读文件系统 | `Read-only file system` | 服务要写的目录必须在环境目录内，或用 `run.read_write_paths` |

## 7. 验证循环

```bash
cvdeploy deploy CVE-XXXX-YYYY --dry-run   # 看脚本
cvdeploy deploy CVE-XXXX-YYYY --keep-on-failure
cvdeploy probe  <env>
cvdeploy destroy <env> --yes              # 必须 4/4 ok
cvdeploy deploy CVE-XXXX-YYYY             # 再装一次，确认可重复
```

## 8. 提交前自查

- [ ] `sha256` 已钉
- [ ] `probe` 断言内容，不是裸状态码
- [ ] 配置里没有写死宿主机绝对路径（全走 `@@...@@`）
- [ ] `deps` 是最小集
- [ ] `exec` 前台运行
- [ ] 干净机器上 `deploy → probe → destroy → deploy` 跑通
