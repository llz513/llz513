# 故障排查

> 本文件面向 **ZeroClaw 本机部署**：命令直接在执行机上运行，不需要 `--target`；
> 若在其他机器上通过 SSH 驱动，请改用 `python -m cvdeploy ... --target <名字>`。


## 先看这三处，别猜

```bash
cvdeploy logs <env> -n 120          # systemd + stdout/stderr
# 目标机上：
tail -120 /srv/vulnenv/envs/<env>/logs/install.log         # 构建全过程
tail -120 /srv/vulnenv/envs/<env>/logs/service.log         # 进程输出
ls -la /srv/vulnenv/envs/<env>/logs/                       # 产品自己的 error log
```

失败时加 `--keep-on-failure`，否则回滚会把现场删掉。保留的环境会写入 `status: failed` 的 manifest，`list` 可见、`destroy` 可清。

## 错误签名表

| 签名 | 根因 | 修复 |
|---|---|---|
| `service never became healthy` + `unit state is 'failed'` | 进程启动即退 | 看 `service.log` 与产品 error log，先定位第一行错误 |
| `AH00136 Server MUST relinquish startup privileges` | 缺 `mod_unixd` | 配置里 `LoadModule unixd_module .../mod_unixd.so` |
| `Cannot load .../mod_xxx.so: No such file` | 该模块被静态编入，或没编 | 删掉该 `LoadModule`；MPM 用 `<IfModule !mpm_event_module>` 守卫 |
| `AH00526 Syntax error on line N` | 模板渲染/指令拼写错 | 打印该行；确认模块已加载、路径存在 |
| `configure: error: pcre-config for libpcre not found` | 用了 PCRE2 依赖，但产品要 PCRE1 | 换 `libpcre3-dev` |
| `probe ... 403` | 文件被找到但被拒 | `<Directory />` 未 `Require all granted`；权限/属主不对 |
| `probe ... 404` | 路径不存在或穿越深度不够 | 数一下安装深度；加大 `..` 层数（超出会在根处钳制） |
| `probe ... 500` | 目标被当脚本执行 | `ScriptAlias` 下读普通文件会 500；改用普通 `Alias` |
| `probe ... 000` | 连不上 | 服务没监听、端口错、被防火墙拦 |
| `port N is already in use` | 端口被占（含别的环境） | 不指定端口，让 cvdeploy 自动分配 |
| `systemd ... status=203/EXEC` | `ExecStart` 路径不可执行 | 检查 `start.sh` 权限 0755、shebang、路径 |
| `Read-only file system` | `ProtectSystem=strict` 拦了写 | 写目录放进环境目录，或 `run.read_write_paths` |
| `all download mirrors failed` | 镜像不可达/慢 | 换镜像；确认共享缓存 `_cache/downloads` 有货 |
| `Could not get lock /var/lib/dpkg/lock` | 别的 apt 在跑 | 等，不要 `kill -9` |
| `system user vn... already exists` | 上次没拆干净 | 见"残留清理" |
| 本地探针 PASS，外部请求超时 / `000` | 链路中间有安全设备在丢包 | 见"本地通、外部不通" |

## 本地通、外部不通（重点）

这是最容易被误判成"环境有问题"的情况。用三步定位，**不要直接改配方**：

1. **看服务端 access log**：外部请求有没有记录？
   - 有记录 → 是应用/响应问题，查应用日志。
   - 没记录 → 请求根本没到达应用，问题在链路中间（防火墙、NAT、EDR、WAF）。
2. **从服务器访问自己的外网 IP**：`curl -X PUT http://<public-ip>:<port>/...`
   - 通 → 服务端与网络栈正常，过滤在"攻击机 ↔ 服务器"这段路径上。
3. **换机器/换网段复测**：同一网段的另一台机器再试一次。

实测案例：外部 PUT 请求体 ≥8 字节被静默丢弃，≤4 字节可通过；而服务器自己访问外网 IP 时 1/4/8/20 字节全部 201，且被丢的请求在 access log 里完全不存在。结论是**中间设备按 HTTP 方法与体积做了拦截**，环境本身是脆的（本地 PUT 201 + JSP 执行已验证）。

处理方式：把攻击机放到与靶机同网段，或在安全设备上对实验网段放行；**不要**因此判定环境搭建失败，也不要在报告里写"利用失败"。


## 探针失败但服务是活的

先区分三件事：

1. **服务正常？** `curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:<port>/`
2. **路径对？** 在目标机上用同一条 curl（带 `--path-as-is`）手工跑。
3. **真的脆？** 换一条已知可用的公开 PoC 路径交叉验证。

常见误判：

- 忘了 `--path-as-is` → 请求根本没发出去，服务器只看到 `/etc/passwd`。
- 用 `127.0.0.1` 通了就宣布完成 → 外部可能被 `--bind` 或防火墙挡住。
- 断言 `200` 而没断言内容 → 首页也返回 200。

## 构建类失败

- `make` 报缺头文件：把对应 `-dev` 包加进 `deps`。
- 链接缺库：`ldd`/`config.log` 里看 `not found`，补 `-dev` 包。
- 编译超时：默认 2700s，必要时 `--install-timeout`。

## 残留清理

`destroy` 报 `verified` 有 `FAILED` 时，按项处理：

```bash
systemctl disable --now vulnenv-<env>.service
rm -f /etc/systemd/system/vulnenv-<env>.service
systemctl daemon-reload
userdel <user>            # 名字见 env.json 的 "user"
rm -rf /srv/vulnenv/envs/<env>
```

如果连 `env.json` 都没有（中断的部署），`list` 会把它标成 `orphan`，直接 `destroy` 即可——目录名即环境 id。

## 判断是不是 EDR 在干扰

宿主装安全 agent（安全狗、深信服、HIDS）时：

- 症状：进程莫名被杀、webshell 落盘被删、扫描流量被 reset。
- 验证：`ps -ef | grep -iE 'sdsvr|safedog|edr|hids'`；对比"本地 curl 通、外部 curl 被拒"。
- 处理：先确认是 EDR 而非 cvdeploy 的问题，再让用户在 EDR 侧加白；**不要**自行关闭安全软件。

## 不要做的事

- 不要为了"让它起来"去 `--no-probe`。
- 不要在目标机 `apt upgrade`/`dist-upgrade`。
- 不要重复同样的失败命令——先改一个变量（版本、依赖、路径、镜像）。
- 不要删 `/srv/vulnenv/_cache` 以外的东西来"清理"。
