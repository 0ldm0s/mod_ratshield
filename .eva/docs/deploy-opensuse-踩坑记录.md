# mod_ratshield 部署踩坑记录（openSUSE Leap 16.1 实测）

> 用途：向其他 openSUSE 16.1 服务器部署本模块时，按本清单逐条核对，避免重复踩坑。
> 首次生产部署：2026-12-28 git.0ldm0s.org.cn（38.76.172.58）。权威部署流程见仓库 README「构建与部署」。

## 坑 1：plugin-version 强校验拒绝——meson 与 openSUSE rpm 的版本宏编码不同（最大拦路虎）

- 现象：`lighttpd -tt` 报 `plugin-version doesn't match lighttpd-version`，最新编译的 so 也被拒。
- 根因：openSUSE rpm 的 lighttpd 是 **cmake 构建**，`LIGHTTPD_VERSION_ID` 按算术编码 `(1<<16)|(4<<8)|patchlevel`（1.4.84 → **0x10454**）；本机 meson 构建按 hex 字面拼接（1.4.84 → **0x10484**）。两者版本字符串同为 1.4.84，ID 数值不同。
- 取证法：把 rpm 自带的标准模块（如 /usr/lib64/lighttpd/mod_status.so）scp 回本机，`objdump -s --start-address=...` dump 其静态 plugin 结构体——反汇编 plugin_init 找 memcpy 源地址，name 指针槽（+0xA8）后 8 字节（+0xB0）即主程序期待的版本 ID。
- 解法（已固化进源码）：模块读 `RATSHIELD_VERSION_ID`（缺省回退 LIGHTTPD_VERSION_ID），openSUSE 分发构建目录 `build-suse` 以 `-Dc_args=-DRATSHIELD_VERSION_ID=0x10454` 覆盖。注意 `-DLIGHTTPD_VERSION_ID=` 覆盖无效——config.h 的 `#define` 会重定义并覆盖命令行值（仅告警不阻断）。

## 坑 2：haproxy header 名必须横线，下划线 fetch 取值为空

- 现象：爬虫豁免 ACL（`hdr_sub(user_agent) -i Googlebot ...`）语法校验通过但全部不命中，UA 豁免形同虚设。
- 根因：haproxy fetch 的 header 名匹配**下划线 ≠ 横线**——`req.fhdr(user_agent)` 对 `User-Agent` 头取值为**空**（不报错）；UA 转发本身完好（echo 后端对比实锤），纯 fetch 侧静默失配。
- 正确写法：`hdr_sub(user-agent) -i Googlebot`（横线）；多家豁免用**多条单值 acl + 条件使用处 or 组合**（`use_backend x if a or b or c`）——acl 定义处不能引用其他 acl 名；多值 hdr_sub（`hdr_sub(x) -i A B C`）实测不生效。
- 诊断法：echo 后端（返回收到的 User-Agent）对比「直连」与「经 haproxy」——转发完好而 fetch 空 = 头名写法问题。

## 坑 3：openSUSE 的 Redis 是模板单元，conf 权限位要修

- 服务名不是 `redis.service`——是模板单元 `redis@.service`（`systemctl enable --now redis@default` 实例化）。
- 实例配置需先从模板生成：`cp /etc/redis/redis.default.conf.template /etc/redis/default.conf`。
- **cp 后属组是 root:root**（模板自带 640）——redis 进程（User=redis）读不了，报 `Permission denied` 循环重启。必须 `chgrp redis /etc/redis/default.conf`。
- 仓库无 blake3 包（`zypper se blake3` 无）——本模块已 vendored 静态链，无需处理；hiredis 运行库包名 `libhiredis1_1_0`（repo-oss 有）。

## 坑 4：本机内网 DNS 环境下做公网链路验证

- 本机内网 DNS 对 0ldm0s 系域名解析到内网设备（172.16.0.80）——公网链路测试必须强制走公网 IP，否则测的是内网直连（结果不可用作公网证据，且会漏掉防护层）。
- curl：`--resolve <域名>:443:<公网IP>`；有头浏览器：chrome 启动参数 `--host-resolver-rules="MAP <域名> <公网IP>"`（进程级 DNS 覆盖，浏览器关闭即消失，不动 /etc/hosts）。

## 部署核对清单（新服务器按序）

1. `lighttpd -v` 版本与本机源码 tag 一致（不一致则换 tag 重编 so）
2. `haproxy -vv` 核对版本 ≥3.4（jwt_verify）与 USE_LUA=1（未来 c2/d1 方案前置条件）
3. 依赖运行库：libhiredis1_1_0、libssl3 在位；blake3 无需（静态链）。**必须逐项实测**（`zypper se -s <包>` 或直接 `lighttpd -tt` 加载验证）——38 预装了 hiredis，mad 没有（redis 装了 ≠ hiredis 在位），mad 实战漏核导致首启 dlopen 失败 `libhiredis.so.1.1.0: cannot open shared object file`；systemd 快速失败 5 次会触发速率限制，修复后需 `systemctl reset-failed <unit>` 再启动
4. so 版本宏用 build-suse 产物（0x10454）；先放 /root 测试目录 `lighttpd -tt -f 测试conf -m 目录` 验证加载，通过再入 /usr/lib64/lighttpd/
5. Redis：模板 conf 生成 + chgrp redis + redis@default enable
6. 密钥：/etc/ratshield/ 下 key 640 root:lighttpd，pub 给 haproxy；**多台部署各自独立生成密钥对**（mad 2026-12-28 起与 38 隔离），verify_loop.py 公钥路径已参数化（第二参数）
7. haproxy conf 改造：备份 → 本地改 → 上传 → `haproxy -c` 预检 → **systemctl restart**（禁 reload）
8. 端到端：公网挑战页 403 → 解题 303 → cookie 放行 → git http 协议豁免 → frp 域名无损 → 浏览器真实路径（host-resolver-rules）
9. 清理：测试目录（含测试密钥副本）全删，不留残留

## mad.0ldm0s.org.cn 部署差异（2026-12-28 实战补充）

- mad 的 lighttpd 是**内容服务**（博客/admin 管理面，127.0.0.1:8080）——接入用**独立挑战实例**（lighttpd-ratshield.service，127.0.0.1:18081，独立 conf/独立 systemd 单元/PID 文件），主实例不加模块零影响；38 则是纯挑战单实例。两种形态按目标机 lighttpd 是否承载业务选择。
- mad:443 承载本机代理出网链路（gRPC 路径 → warp_prism）——haproxy restart 后**必须验证代理出口**（本机 `curl -x socks5h://127.0.0.1:9050 https://www.google.com`），实测 302 正常。
- 密钥独立：mad 现场生成，与 38 不共享；verify_loop.py 第二参数传各机公钥。
- haproxy restart 后首波请求可能 504（backend check 未就绪的瞬态）——重测即消，勿误判。
