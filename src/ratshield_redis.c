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
 * ratshield_redis.c - Redis(hiredis) 状态层封装
 *
 * 状态项(2026-12-23 架构定稿):
 *   nonce  一次性防重放  SETNX <nonce> EX <nonce_ttl>
 *   approval 每令牌配额  INCR/DECR <approval_id> EX <approval_ttl>
 *   pending  IP前缀计数  INCR pending:<prefix> 超 max_pending 拉黑
 *   blocklist 前缀黑名单 SADD blocklist:<prefix> EX <block_ttl>
 * 阶段 1:桩实现(连接建立/命令封装在阶段 5 填实)
 */

#include "first.h"

#include "buffer.h"
#include "log.h"

#include "ratshield_internal.h"

int
ratshield_redis_connect (ratshield_runtime *rt, const plugin_config *cfg, log_error_st *errh)
{
    /* 阶段 5 填实:redisConnect + 探活 */
    UNUSED(rt);
    UNUSED(cfg);
    UNUSED(errh);
    return 0;
}

void
ratshield_redis_close (ratshield_runtime *rt)
{
    /* 阶段 5 填实:redisFree */
    rt->rc = NULL;
}
