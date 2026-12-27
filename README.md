# mod_ratshield

**老鼠盾** —— lighttpd 1.4 PoW 挑战网关模块。

对浏览器流量下发 BLAKE3 工作量证明（PoW）挑战，验证通过者获得 ES256 JWT 自证令牌；非浏览器工具流量（git / npm / cargo / apt / zypper / WebSocket / gRPC 等）按白名单直通。算法与挑战流程移植自 [sjtug/cerberus](https://github.com/sjtug/cerberus)（Anubis 的 Caddy 移植版），按 **haproxy + lighttpd + Redis** 三层拆分架构落地。

## 架构

```
客户端
  └─ haproxy (:443, 纯配置)
       ├─ jwt_verify("ES256", 公钥) 验 cerberus-auth cookie
       ├─ jwt_payload_query('$.ippfx') 与源 IP 前缀比对
       ├─ 白名单 ACL（git/npm/pip/cargo/apt/zypper/WS/gRPC/保底）直通
       ├─ 有效 → 正常后端（如 gitea）
       └─ 无效 → lighttpd mod_ratshield
            ├─ GET  挑战页（BLAKE3 PoW，浏览器 wasm/JS solver）
            ├─ POST /answer 校验（nonce 防重放 + 前导零 + 签名验签）
            │     └─ 通过 → 签发 ES256 JWT → Set-Cookie
            └─ Redis(hiredis)：nonce 一次性 / approval 配额 / 前缀黑名单 / pending 计数
```

模块内白名单与 haproxy ACL 同表双保险——haproxy 放行的不进模块，模块内再判一次防配置漂移。

## 安装

lighttpd 1.4 的模块需打进源码树编译（ABI 强校验：so 必须与目标主程序同版本源码编译）。

```bash
# 1. 克隆 lighttpd 1.4.84 源码
git clone --depth 1 --branch lighttpd-1.4.84 \
  https://github.com/lighttpd/lighttpd1.4.git

# 2. 拷贝本仓库 src/ 下五个源文件到 lighttpd1.4/src/

# 3. 在 lighttpd1.4/src/meson.build 注册（两处）：
#    a. 依赖声明区（如 libzstd 声明之后）：
#       librs_crypto  = dependency('libcrypto')
#       librs_hiredis = compiler.find_library('hiredis')
#       librs_blake3  = dependency('libblake3')
#    b. modules 列表：
#       [ 'mod_ratshield', [ 'mod_ratshield.c', 'ratshield_jwt.c',
#         'ratshield_redis.c', 'ratshield_whitelist.c' ],
#         [ librs_crypto, librs_hiredis, librs_blake3 ] ],

# 4. 编译
meson setup build -Dbuild_static=false -Dwith_openssl=false
meson compile -C build mod_ratshield
# 产物：build/src/mod_ratshield.so
```

依赖：`libssl-dev`（ES256）、`libhiredis-dev`（Redis）、`libblake3-dev`（BLAKE3 C 实现）、meson + ninja。

目标 lighttpd 配置：

```apache
server.modules += ( "mod_ratshield" )
ratshield.enabled  = "true"
ratshield.key-file = "/etc/ratshield/es256-key.pem"   # EC P-256 私钥 PEM
ratshield.difficulty = 4
ratshield.redis-host = "127.0.0.1"
ratshield.redis-port = 6379
```

生成签名密钥：

```bash
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 \
  -pkeyopt ec_param_enc:named_curve -out es256-key.pem
# 公钥（供 haproxy jwt_verify 验签）
openssl pkey -in es256-key.pem -pubout -out es256-pub.pem
```

## 配置指令

| 指令 | 默认 | 说明 |
|---|---|---|
| ratshield.enabled | "true" | 模块总开关 |
| ratshield.difficulty | 4 | PoW 难度（前导零 nibble 单位，1-16） |
| ratshield.max-difficulty | 12 | 最大难度上限（step-up 用） |
| ratshield.token-ttl | 900 | JWT 短时效（秒）——时效替代请求次数配额（方案 a），到期重解 PoW |
| ratshield.max-pending | 128 | IP 前缀 pending 阈值，超限整前缀拉黑 |
| ratshield.cookie-name | cerberus-auth | JWT cookie 名 |
| ratshield.key-file | （必填） | ES256 私钥 PEM 路径 |
| ratshield.redis-host / redis-port | 127.0.0.1 / 6379 | Redis 状态后端 |
| ratshield.redis-db | **15** | Redis 库编号。**默认 15（高位库），勿改 0**——db0 是绝大多数生产业务的默认库，混用会互相污染；仅在确认隔离时才显式调整 |
| ratshield.pending-ttl / block-ttl / nonce-ttl | 3600/86400/120 | 各状态 TTL（秒） |
| ratshield.ts-window | 120 | /answer 时间戳允许窗口（秒） |
| ratshield.v4-prefix / v6-prefix | 24 / 64 | IP 归组前缀长度 |

## 开发状态

**开发中**——骨架与白名单已验证，密码学/挑战闭环/Redis 层在实现中。

- [x] 模块骨架 + 配置框架（1.4.84 实证契约，编译/加载/五点验证通过）
- [x] 非浏览器流量白名单兜底判定（A~F 类实测命中正确）
- [ ] ES256 JWT 签发与密钥管理
- [ ] 挑战页下发 + /answer 校验闭环（BLAKE3 前导零 + nonce 防重放）
- [ ] Redis 状态（nonce/配额/黑名单/pending）+ trigger 清扫
- [ ] 全链路验证（挑战 → 解题 → 放行 → 重放拒绝）

浏览器侧 wasm/JS solver 沿用 cerberus 的 `web/js` 资产，答案校验规则与其 `checkAnswer` 前导零语义三端一致（Go/Rust/JS），本模块服务端校验按同一语义实现。

**二期规划**：被 DDoS 攻击时的 captcha 分层增强（PoW 常开 + Turnstile/hCaptcha 可叠加），方案已定稿见 [docs/captcha-分层增强-落地方案.md](docs/captcha-分层增强-落地方案.md)，当前不实现。

**配额方案**：JWT 短时效（方案 a，已实现，`token-ttl` 默认 900 秒）+ haproxy stick-table per-IP 限速（方案 b，后续优化辅助 a），见 [docs/approval-配额方案.md](docs/approval-配额方案.md)。

## License

[GPL-2.0](LICENSE)。

算法与挑战流程移植自 [sjtug/cerberus](https://github.com/sjtug/cerberus)（MIT License, Copyright (c) 2025 Yanning Chen），cerberus 衍生自 [TecharoHQ/anubis](https://github.com/TecharoHQ/anubis)（MIT License）。相应 MIT 声明保留于本仓库分发物中。

E.V.A.
