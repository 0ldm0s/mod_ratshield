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

## 六、方案 d(探索项):动态档位切换 + 爬虫选择性豁免

**主人需求(2026-12-28)**:按实际态势快速切换防护档位——攻击频繁切严格(lua 撤销/白名单收窄),恢复日常反爬则放行(宽松);同时挑战豁免需要可配置的爬虫白名单(选择放行哪些爬虫)。

### d1:动态档位(normal/strict 秒级切换)

关键设计:**lua 常驻挂载但按模式干活**——haproxy 配置一次性挂好 lua action,lua 每请求先读 Redis 模式键 `ratshield-mode`(normal/strict,lua 侧本地缓存 5-10 秒):

| 档位 | lua 行为 | 白名单 | token-ttl |
|---|---|---|---|
| normal(日常反爬) | 透传,不查撤销表 | 宽(含好爬虫豁免) | 900 |
| strict(攻击态) | 每请求查撤销表/黑名单 | 收窄 | 300/120 |

- 切换动作 = **改 Redis 一个键**,lua 读到的模式翻转即生效——haproxy/lighttpd 零配置改动、零 reload、秒级
- 管理面:mode 切换小脚本(set 键 + 旁路通知),比"改配置 + haproxy reload"干净
- 与 c2 的关系:d1 是 c2 的常驻化形态——lua 平时就挂着,normal 档透传,strict 档干活;部署 d1 后 c2 的"启用"退化为"翻模式键"
- 依赖前置:c2 的 lua action 框架先落地(哪怕 strict 逻辑为空),d1 才有挂载点

### d2:爬虫选择性豁免(信任分级)

爬虫豁免 = 白名单新增"搜索引擎 bot"类,但 **UA 是客户端可伪造的**(`curl -A Googlebot` 即伪装)——豁免必须带信任分级:

| 信任级 | 判定方式 | 强度 | 代价 |
|---|---|---|---|
| 低 | 纯 UA 匹配 | 形同虚设(改 UA 即绕过) | 零 |
| 中(建议默认档) | UA + 官方爬虫 IP 段比对(各家公开爬虫 IP 列表) | 稳 | 需定期更新 IP 列表 |
| 高 | UA + 反向 DNS 验证(源 IP 反查 PTR 必须为官方域,再正解回验 IP 一致——Googlebot 标准验证法) | 最强 | 每次验证一次 DNS 查询(结果可缓存) |

**默认豁免集(主人定版 2026-12-28):Google / Yandex / Bing / DuckDuckGo 四家**——各家按其官方验证机制落地(Google: googlebot.json + 反查;Yandex/Bing: 官方 IP 段发布;DuckDuckBot: 官方 UA 规范 + duckduckgo.com 域反查)。

**首发实施形态(2026-12-28 生产已上线)**:UA 级豁免(haproxy ACL)+ gitea 后端 per-IP 限速兜底(120 req/min,方案 b 组件,防伪造 UA 暴力抓取);中高档(IP 段/反查)待 IP 列表基础设施后增强。

**实施坑(实测实锤)**:haproxy header 名必须**横线** `user-agent`——写成下划线 `user_agent` 时 fetch 取值为空(不报错),所有基于 UA 的 ACL 静默失配。正确形态:四条单值 acl(`hdr_sub(user-agent) -i Googlebot` 等)+ 条件使用处 `or` 组合(acl 定义处不能引用其他 acl 名);多值 hdr_sub(`hdr_sub(x) -i A B C`)实测不生效。诊断法:echo 后端对比直连/经代理的 UA 转发与 fetch 取值。

**其他爬虫一律默认不豁免**(百度、AI 厂商爬虫 GPTBot/ClaudeBot 等)——本项目开源,是否豁免由部署用户自行决定自行配置,上游不替用户做决定。

- 实现位置双侧支持:haproxy 用 map 文件(可运行时动态更新)+ ACL;lighttpd 模块白名单表加"爬虫类"配置化条目(模块内已有 UA 判定框架)
- 未豁免的爬虫照常吃 PoW 挑战(能跑 JS 的爬虫可自然通过,不能跑的等于被拦——这本身就是"选择性不放行"的实现)

## 七、实现清单(a 部分,已完成)

1. 配置:`ratshield.token-ttl` 默认 900;删除 access-per-approval/approval-ttl
2. JWT claims exp / Set-Cookie Max-Age = now + token-ttl
3. approval Redis SET 保留,值 = 签发时间戳(审计)
4. haproxy jwt_verify 侧:cookie 有效期由 jwt exp 自带,无需额外配置

E.V.A.
