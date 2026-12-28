# approval 配额方案——JWT 短时效(a,当期) + stick-table 限速(b,后续优化) + 撤销粒度演进(c,备用)

**定稿**:2026-12-28 主人裁定。方案 a 当期实现;方案 b 为后续优化方向,**辅助 a**——堵住 a 的时效窗口内单 IP 高频滥用的极限情况(令牌还没走完时效就被突破利用),**不是替代 a**。方案 c 为撤销粒度演进备用路线(先调时,再上 lua),大前提已实测满足(见第四节)。

---

## 一、背景

cerberus 原版由中间件每请求扣减"每令牌 8 请求"配额。本项目拆分架构(haproxy jwt_verify 验签通过直接放行后端)下,流量不经过 lighttpd 模块,该配额无组件可执行扣减。2026-12-28 呈报三方案,主人裁定:a 当期实现、b 后续优化辅助 a。

## 二、方案 a(定稿,当期实现):JWT 短时效

- **放弃请求次数计数**,令牌有效性 = ES256 签名 + 时效:
  - `ratshield.token-ttl`(默认 **900 秒/15 分钟**):JWT `exp` 与 Set-Cookie `Max-Age` 共用
  - 时效内自证通行(haproxy jwt_verify 零外部依赖);到期重解 PoW
  - 原"8 请求"语义由时效窗口内的自然消耗速率约束——攻击者拿到令牌后最多滥用 15 分钟
- **配置变更**:删除 `ratshield.access-per-approval` 与 `ratshield.approval-ttl`(配额语义消亡),新增 `ratshield.token-ttl`
- **approval Redis 记录保留**:SET approval:<id> <签发时间戳> EX <token-ttl>——仅审计用途(活跃令牌可观测),不参与校验;为方案 b 未来若需精确维度预留扩展点
- **Redis 依赖**:方案 a 本体零 Redis 依赖(自证令牌),Redis 仅承载 nonce/pending/blocklist

## 三、方案 b(后续优化):haproxy stick-table per-IP 限速

**定位:辅助 a,不替代 a**。场景:a 的 15 分钟窗口内,单 IP 持有效令牌高频滥用(极限情况)——令牌未到期即被"突破利用"。

设计要点(实现时执行):

```
backend gitea 前置:
  stick-table type ip size 100k expire 10m
  http-request track-sc0 src
  # 速率限制:单 IP 每分钟请求数上限(阈值部署时按业务基线调)
  http-request deny deny_status 429 if { sc_http_req_rate(0) gt 120 }
```

- 维度:**源 IP**(与 PoW/令牌的 ippfx 归组同源不同粒度——stick-table 是单 IP 精确维度,ippfx 是前缀归组,互补)
- 超限动作:429(或改送挑战 backend,部署时定)
- 语义:与 a 正交叠加——a 管"令牌能活多久",b 管"活着的令牌被用的多快"
- 局限(如实呈报):单 IP 维度可被分布式多 IP 绕过;精确反分布式滥用超出 haproxy 单点能力,靠后续日志分析/黑洞(一期白名单文档第四节既有结论)

## 四、方案 c(备用):撤销粒度演进——先调时,再上 lua

**主人定版(2026-12-28)**:先按 a 的机制(jwt_verify 自证凭证)运行;发现需要实时撤销时,先调 token-ttl(方案 c1),调时效果仍不好再上 lua(方案 c2,粒度更细)。重点是实现架构而非强调语言。

**问题本质**:jwt_verify 自证凭证的固有边界——JWT 签出后到 exp 前无法主动作废。lua 查 Redis 方案天然支持即时撤销(删键即失效)。补偿现状:token-ttl 900 秒压窗口 + 签发前查黑名单(新挑战即拒)。

### c1:调整 token-ttl(第一优先)

- 手段:压小时效窗口——900 → 300 → 120(生产按滥用态势递进调整)
- 代价(如实):正常用户解题频率随之上升——120 秒意味着浏览器用户每 2 分钟解一次 PoW,体验损耗显著;调整下限以不伤害正常用户为界
- 适用:滥用面宽(攻击者批量利用已发令牌)、但对实时性要求不极端的场景

### c2:haproxy Lua 实时撤销(第二优先,粒度精确)

- 机制:haproxy 内嵌 Lua(每请求 action)查 Redis 撤销表/黑名单——`src IP 或 approval_id 命中撤销键 → 拒绝`,即时生效、可精确到单 IP/单令牌
- 代价:每请求一次 Redis round trip + lua 脚本维护面;Redis 故障时的 fail 策略(fail-open 放行 / fail-close 拒绝)部署时须明确
- **与 jwt_verify 的关系:叠加不替代**——jwt_verify 仍承担验签/时效/ippfx,lua 只增加撤销判定(12-23 方案评估既留此口:"若要严格等价黑名单语义,再加 haproxy Lua 查 Redis 黑名单")
- **大前提(2026-12-28 于 git.0ldm0s.org.cn 实测)**:openSUSE 官方库 haproxy 3.4.7 构建带 **USE_LUA=1,Built with Lua 5.4.7**(haproxy -vv 实证)——lua 方案启用无需换包无需重编,前提成立

### 触发信号(升级判定)

| 信号 | 动作 |
|---|---|
| 时效窗口内滥用可见但量级低 | b(stick-table 限速)先上 |
| 滥用对时效不敏感(令牌整窗口被榨) | c1 压 token-ttl |
| 需要封禁"已发令牌"即时生效 / c1 伤害正常用户体验 | c2 上 lua |

## 五、实现清单(a 部分,已完成)

1. 配置:`ratshield.token-ttl` 默认 900;删除 access-per-approval/approval-ttl
2. JWT claims exp / Set-Cookie Max-Age = now + token-ttl
3. approval Redis SET 保留,值 = 签发时间戳(审计)
4. haproxy jwt_verify 侧:cookie 有效期由 jwt exp 自带,无需额外配置

E.V.A.
