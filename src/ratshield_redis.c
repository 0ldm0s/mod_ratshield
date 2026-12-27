/*
 * Copyright (c) 2026 0ldm0s
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; version 2 of the License.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License along
 * with this program; if not, see <https://www.gnu.org/licenses/>.
 */

/*
 * ratshield_redis.c - Redis(hiredis) 状态层
 *
 * 状态项(2026-12-23 架构定稿;库号默认 15,勿用 db0——生产业务默认库):
 *   nonce     SET nonce:<n> 1 NX EX <nonce_ttl>  -> 1 新(放行) 0 已存在(重放)
 *   pending   INCR pending:<ipfx> (+首检 EXPIRE pending_ttl)
 *             超 max_pending -> SET block:<ipfx> 1 EX <block_ttl>
 *   blocklist GET block:<ipfx> 非空即拒
 *   approval  SET approval:<id> <access_per_approval> EX <approval_ttl>
 *             (签发侧;扣减语义待架构裁定——haproxy 直通流量不经过模块)
 * 单 worker 单线程事件循环,连接非线程安全无需加锁。
 * 断线策略:命令失败重连一次重试;仍失败按"Redis 不可用"降级处理。
 */

#include "first.h"

#include <stdarg.h>
#include <stdio.h>
#include <time.h>

#include <hiredis/hiredis.h>

#include "buffer.h"
#include "log.h"

#include "ratshield_internal.h"

/* ---- 连接(含 SELECT 库) ---- */
static int rs_redis_connect_ctx (ratshield_runtime *rt, const plugin_config *cfg,
                                 log_error_st *errh) {
    redisContext *c = redisConnect(cfg->redis_host->ptr, (int)cfg->redis_port);
    if (NULL == c || c->err) {
        log_error(errh, __FILE__, __LINE__,
                  "ratshield redis connect %s:%u failed: %s",
                  cfg->redis_host->ptr, cfg->redis_port,
                  c ? c->errstr : "oom");
        if (c) redisFree(c);
        return -1;
    }
    if (cfg->redis_db != 0) {
        redisReply *rp = (redisReply *)redisCommand(c, "SELECT %d", cfg->redis_db);
        if (NULL == rp || rp->type == REDIS_REPLY_ERROR) {
            log_error(errh, __FILE__, __LINE__,
                      "ratshield redis SELECT %d failed", cfg->redis_db);
            if (rp) freeReplyObject(rp);
            redisFree(c);
            return -1;
        }
        freeReplyObject(rp);
    }
    rt->rc = c;
    return 0;
}

int
ratshield_redis_connect (ratshield_runtime *rt, const plugin_config *cfg,
                         log_error_st *errh)
{
    if (rt->rc) return 0;
    return rs_redis_connect_ctx(rt, cfg, errh);
}

void
ratshield_redis_close (ratshield_runtime *rt)
{
    if (rt->rc) {
        redisFree((redisContext *)rt->rc);
        rt->rc = NULL;
    }
}

/* ---- 命令执行(断线重连一次重试) ----
 * 返回 reply(调用方 freeReplyObject)或 NULL(Redis 不可用) */
static redisReply *
rs_redis_cmd (ratshield_runtime *rt, const plugin_config *cfg,
              log_error_st *errh, const char *fmt, ...)
{
    for (int attempt = 0; attempt < 2; ++attempt) {
        if (NULL == rt->rc
            && 0 != rs_redis_connect_ctx(rt, cfg, errh))
            return NULL;
        va_list ap;
        va_start(ap, fmt);
        redisReply *rp = (redisReply *)redisvCommand((redisContext *)rt->rc,
                                                     fmt, ap);
        va_end(ap);
        if (NULL != rp && rp->type != REDIS_REPLY_ERROR)
            return rp;
        if (rp) {
            if (attempt == 0)
                log_error(errh, __FILE__, __LINE__,
                          "ratshield redis cmd error: %s", rp->str);
            freeReplyObject(rp);
            rp = NULL;
        }
        /* 断线重连后重试一次 */
        redisFree((redisContext *)rt->rc);
        rt->rc = NULL;
    }
    log_error(errh, __FILE__, __LINE__, "ratshield redis unavailable");
    return NULL;
}

/* ---- nonce 防重放:SET NX EX(原子,替代内存表) ----
 * 返回 0 = 新 nonce(放行);1 = 重放; -1 = Redis 不可用 */
int ratshield_nonce_check_insert (ratshield_runtime *rt, const plugin_config *cfg,
                                  log_error_st *errh, uint32_t nonce) {
    redisReply *rp = rs_redis_cmd(rt, cfg, errh,
                                  "SET nonce:%u 1 NX EX %d", nonce, cfg->nonce_ttl);
    if (NULL == rp) return -1;
    int rc = (rp->type == REDIS_REPLY_NIL) ? 1 : 0;  /* NX 失败(已存在)=重放 */
    freeReplyObject(rp);
    return rc;
}

/* ---- pending 计数:返回 -1 错误 / 0 未超限 / 1 已超限 ---- */
int ratshield_pending_inc (ratshield_runtime *rt, const plugin_config *cfg,
                           log_error_st *errh, const char *ipfx) {
    redisReply *rp = rs_redis_cmd(rt, cfg, errh,
                                  "INCR pending:%s", ipfx);
    if (NULL == rp) return -1;
    long long n = (rp->type == REDIS_REPLY_INTEGER) ? rp->integer : 0;
    freeReplyObject(rp);
    if (n == 1) {   /* 首次:设置过期 */
        rp = rs_redis_cmd(rt, cfg, errh,
                          "EXPIRE pending:%s %d", ipfx, cfg->pending_ttl);
        if (rp) freeReplyObject(rp);
    }
    return (n > cfg->max_pending) ? 1 : 0;
}

void ratshield_pending_dec (ratshield_runtime *rt, const plugin_config *cfg,
                            const char *ipfx) {
    if (NULL == rt->rc) return;
    redisReply *rp = rs_redis_cmd(rt, cfg, NULL, "DEC pending:%s", ipfx);
    if (rp) freeReplyObject(rp);
}

/* ---- 黑名单:返回 1 = 命中(拒绝);0 = 未命中;-1 = Redis 不可用(fail-open,
 *      被 DDoS 时 Redis 挂掉不应拒绝全部正常流量;nonce 侧不可用为 fail-closed) ---- */
int ratshield_blocklist_check (ratshield_runtime *rt, const plugin_config *cfg,
                               const char *ipfx) {
    redisReply *rp = rs_redis_cmd(rt, cfg, NULL, "GET block:%s", ipfx);
    if (NULL == rp) return -1;
    int hit = (rp->type == REDIS_REPLY_STRING);
    freeReplyObject(rp);
    return hit;
}

void ratshield_blocklist_insert (ratshield_runtime *rt, const plugin_config *cfg,
                                 const char *ipfx) {
    redisReply *rp = rs_redis_cmd(rt, cfg, NULL,
                                  "SET block:%s 1 EX %d", ipfx, cfg->block_ttl);
    if (rp) freeReplyObject(rp);
}

/* ---- approval 签发(方案 a:仅审计用途,记录签发时刻;不参与校验;
 *      扣减语义废弃——haproxy 直通流量不经过模块,2026-12-28 定稿) ---- */
void ratshield_approval_issue (ratshield_runtime *rt, const plugin_config *cfg,
                               const char *approval_id) {
    redisReply *rp = rs_redis_cmd(rt, cfg, NULL,
                                  "SET approval:%s %lld EX %d",
                                  approval_id, (long long)time(NULL),
                                  cfg->token_ttl);
    if (rp) freeReplyObject(rp);
}
