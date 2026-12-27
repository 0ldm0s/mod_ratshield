# approval 配额方案——JWT 短时效(a,当期) + stick-table 限速(b,后续优化)

**定稿**:2026-12-28 主人裁定。方案 a 当期实现;方案 b 为后续优化方向,**辅助 a**——堵住 a 的时效窗口内单 IP 高频滥用的极限情况(令牌还没走完时效就被突破利用),**不是替代 a**。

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

## 四、实现清单(a 部分,已完成)

1. 配置:`ratshield.token-ttl` 默认 900;删除 access-per-approval/approval-ttl
2. JWT claims exp / Set-Cookie Max-Age = now + token-ttl
3. approval Redis SET 保留,值 = 签发时间戳(审计)
4. haproxy jwt_verify 侧:cookie 有效期由 jwt exp 自带,无需额外配置

E.V.A.
