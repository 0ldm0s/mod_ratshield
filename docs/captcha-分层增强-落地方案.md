# mod_ratshield captcha 分层增强——落地方案（2026-12-28 定稿，二期实现）

**决策**：本方案当期不实现。一期只交付 PoW 常开 + 白名单；本方案为二期增强的完整设计，实现时按本文档执行，不再重新讨论。

---

## 一、设计原则

1. **PoW 不可关闭、始终启用**——自研 BLAKE3 工作量证明是底线防线，无开关。它把绝大多数廉价爬虫的算力消耗在自家 CPU，无第三方依赖、无隐私外泄。
2. **captcha 是被攻击时的可选增强层**，与 PoW **串联**而非替换：挑战页面上两个挑战先后完成。
3. **分层流量衰减逻辑**：PoW 过滤 99% 廉价爬虫后，能跑完 PoW 还坚持打的高级攻击者流量已大幅衰减——captcha 的 siteverify 外呼量与第三方免费配额压力才可控。单层 captcha 在 DDoS 场景下第三方服务先于己方服务器崩溃，故必须以 PoW 为前置。

## 二、配置形态

| 指令 | 默认 | 说明 |
|------|------|------|
| `ratshield.captcha` | `"none"` | `"none"` / `"turnstile"` / `"hcaptcha"` |
| `ratshield.captcha-sitekey` | （空） | captcha 启用时必填 |
| `ratshield.captcha-secret` | （空） | captcha 启用时必填，服务端校验密钥 |
| `ratshield.captcha-timeout` | `3` | siteverify 外呼超时（秒） |

校验规则：`captcha != none` 时 sitekey/secret 必填，缺一启动失败。PoW 相关指令不受本方案影响。

## 三、状态机

```
无有效 cerberus-auth 令牌的请求
  → handle_uri_clean 下发挑战页
     （PoW solver + 预留的 captcha 容器,初始隐藏）
  → 浏览器解 PoW,POST /answer（nonce/ts/signature/solution/response）
  → 服务端校验 PoW（现有逻辑:nonce 防重放 + 签名 + BLAKE3 前导零）
     ├─ captcha == "none"
     │    → IssueApproval + 签发完整 JWT → Set-Cookie cerberus-auth → 303 redir（一期现状）
     └─ captcha 启用
          → 不签发完整 JWT
          → 签发"半程令牌"（见第四节）→ Set-Cookie ratshield-pending
          → 200 返回 captcha 页（第三方 widget 渲染）
  → 用户完成 captcha,前端提交 token → POST /captcha（captcha-response + redir）
  → 服务端:
     1. 验半程令牌（模块自验 ES256,读 stage claim）
     2. siteverify 外呼校验 captcha token（第五节）
     3. 双过 → IssueApproval + 签发完整 JWT → Set-Cookie cerberus-auth → 303 redir
```

浏览器前提一致性：PoW 需要 JS（solver），Turnstile/hCaptcha 同样需要 JS——两层对客户端的要求一致；非 JS 客户端（白名单外的 curl 等）在 PoW 层就拦住，行为与一期一致。

## 四、半程令牌（pending token）

- **Cookie 名**：`ratshield-pending`（独立于 `cerberus-auth`——haproxy 只认后者，半程令牌天然无法过 haproxy 分流，无需额外校验）
- **Claims**（与一期 JWT 同密钥 ES256 签发）：

```json
{
  "stage": "captcha",
  "challenge": "<一期同款 challenge 串>",
  "nonce": <uint32>,
  "approval_id": "<uuid>",
  "ippfx": "<v4:/24 或 v6:/64>",
  "iat": <now>, "nbf": <now-1>, "exp": <now+600>
}
```

- **时效 10 分钟**（用户完成 captcha 的窗口；被攻击场景下超窗即重走 PoW，可接受）
- `/captcha` 处理顺序：验签 → 查 `stage == "captcha"` → 查 `exp` → siteverify → 通过后签发完整 JWT（完整 JWT 的 claims 与一期 PoW-only 流程**完全同构**，haproxy 无感）

## 五、siteverify 外呼规范

两家协议同构（hCaptcha 仿 Turnstile/ReCaptcha）：

| 项 | Cloudflare Turnstile | hCaptcha |
|----|---------------------|----------|
| 端点 | `POST https://challenges.cloudflare.com/turnstile/v0/siteverify` | `POST https://api.hcaptcha.com/siteverify` |
| 请求参数 | `secret` + `response` + `remoteip`（可选） | 同左 |
| 成功响应 | `{"success":true,"challenge_ts":"...","hostname":"..."}` | 同左（多 `credit` 字段,忽略） |
| 失败 | `{"success":false,"error-codes":[...]}` | 同左 |
| 前端 JS | `https://challenges.cloudflare.com/turnstile/v0/api.js` | `https://js.hcaptcha.com/1/api.js` |
| widget | `<div class="cf-turnstile" data-sitekey="...">` | `<div class="h-captcha" data-sitekey="...">` |
| 提交字段名 | `cf-turnstile-response` | `h-captcha-response` |

### HTTP client 选型

**建议 openssl 手写**（约 150-200 行，无新依赖）：
- 模块已链接 libcrypto；TLS 需补链 libssl（同属 openssl，meson 加 `librs_ssl = dependency('libssl')` 一行）
- siteverify 交互简单固定：一次性 HTTPS POST（application/x-www-form-urlencoded）、无重定向、无 keep-alive——不需要 libcurl 的全功能
- 证书校验必须做：CA bundle 路径复用系统默认（`/etc/ssl/certs`），`SSL_CTX_set_default_verify_paths()`
- 备选 libcurl（依赖重，仅当手写 client 出现难以排查的问题时降级采用）

### 失败策略

**fail-closed 固定**（不做 fail-open 选项）：siteverify 超时/失败/`success:false` 一律拒绝并发挑战失败页。理由：本层是被攻击时的增强防线，语义就是宁可错杀；fail-open 等于攻击者打挂外呼即可绕过。
错误透传：`error-codes` 原样写入 error.log 供排查（如 `invalid-input-response` = 用户提交了假 token）。

## 六、挑战页双态模板

- **首屏**：PoW 进度条 + mascot（一期 UI）+ 隐藏的 captcha 容器 div
- **/answer 的 captcha 分支响应**：返回 captcha 页 HTML——加载对应第三方 JS、渲染 widget、表单 action=/captcha、附 redir 隐藏字段；半程令牌由浏览器 cookie 自动携带
- **i18n**：一期沿用 cerberus translations 的 en/zh/ko；captcha 页新增少量文案键

## 七、安全考量清单

1. 半程令牌不可换取完整令牌：`/captcha` 必须完成 siteverify，无旁路
2. 半程令牌与完整 JWT 用同密钥签名——私钥轮换两层同时失效（与 Fingerprint 语义一致）
3. siteverify 的 `remoteip` 传 `X-Real-IP` 解析的客户端 IP（与 challengeFor 特征同源），防 token 跨机搬运
4. nonce 防重放沿用一期语义：PoW nonce 在 /answer 消耗；captcha token 本身一次性（siteverify 服务端保证）+ 半程令牌 exp 短时效
5. pending 计数沿用一期：`IncPending` 在挑战下发时扣，`DecPending` 在最终签发时扣——captcha 层不加新计数维度
6. 外呼超时 3s 上限，禁止配置放大（防 worker 被 siteverify 慢响应占死）

## 八、工作量与分期

| 块 | 估算 |
|----|------|
| 配置扩展（4 指令 + 校验） | ~100 行 |
| 半程令牌签发 + ES256 验签函数（rs_es256_verify，一期只有签） | ~120 行 |
| /captcha 端点 + uri_clean 状态机分支 | ~200 行 |
| openssl HTTPS client（含证书校验/超时） | ~200 行 |
| 双态模板 + captcha 页 | ~100 行 |
| **合计** | **~700 行，uri_clean 骨架与一期不兼容变更零** |

**启用节奏**：一期上线观察 → 被 DDoS 攻击时按本文档实装二期 → 部署前必须在 38.76.172.58 实测 warp 隧道出站可达 Cloudflare/hCaptcha API（不可达则该层无意义，转评估自研简单图形验证码——另立方案）。

---

**定稿**：2026-12-28。当期不实现，实现时按本文档执行。

E.V.A.
