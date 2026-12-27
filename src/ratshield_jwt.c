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
 * ratshield_jwt.c - ES256(JWT) 签发与密钥管理
 *
 * 对齐约束:
 *   - haproxy jwt_verify("ES256", 公钥) 只支持 ES 系列 -> Ed25519 换 P-256
 *   - 密钥 PEM 持久化文件,worker_init 加载,指纹 sha256 hex 参与 challengeFor
 *     (cerberus Fingerprint 绑定语义:换密钥即全部挑战失效)
 * 阶段 1:桩实现(worker_init 密钥加载在阶段 3 填实)
 */

#include "first.h"

#include "buffer.h"
#include "log.h"

#include "ratshield_internal.h"

int
ratshield_key_load (ratshield_runtime *rt, const buffer *key_file, log_error_st *errh)
{
    /* 阶段 3 填实:EVP_PKEY PEM 加载 + sha256 指纹计算 */
    UNUSED(rt);
    UNUSED(key_file);
    UNUSED(errh);
    return 0;
}

void
ratshield_key_free (ratshield_runtime *rt)
{
    /* 阶段 3 填实:EVP_PKEY_free */
    rt->pkey = NULL;
    rt->fp_hex[0] = '\0';
}
