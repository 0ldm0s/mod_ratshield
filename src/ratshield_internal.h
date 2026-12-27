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
 * ratshield_internal.h - mod_ratshield 内部共享结构
 *
 * mod_ratshield（老鼠盾）—— lighttpd PoW 挑战网关
 * 移植自 sjtug/cerberus（Anubis Caddy 版）,按 2026-12-23 架构定稿:
 *   - BLAKE3 PoW 挑战（浏览器 wasm/JS solver,三端难度掩码一致）
 *   - ES256 JWT 自证令牌（haproxy jwt_verify 验签,Ed25519 -> ES256 适配）
 *   - Redis 状态（nonce 防重放 / 配额 / 黑名单 / pending 计数）
 * 对齐基准文档:
 *   - manager/lighttpd-插件开发手册.md（1.4.84 实证）
 *   - manager/cerberus-非浏览器流量白名单.md（白名单判定表）
 *   - workspaces/cerberus/.eva/docs/ 三份原版机制档案
 */

#ifndef _RATSHIELD_INTERNAL_H_
#define _RATSHIELD_INTERNAL_H_

#include "first.h"

#include "buffer.h"
#include "plugin.h"

/* ---- 默认常量（对齐 cerberus core/config.go 与 core/const.go）---- */
#define RS_DEFAULT_DIFFICULTY        4
#define RS_DEFAULT_MAX_DIFFICULTY   12
#define RS_MAX_SUPPORTED_DIFFICULTY 16
#define RS_DEFAULT_ACCESS_PER_APPROVAL 8
#define RS_DEFAULT_MAX_PENDING      128
#define RS_DEFAULT_APPROVAL_TTL     3600   /* 秒 */
#define RS_DEFAULT_PENDING_TTL      3600
#define RS_DEFAULT_BLOCK_TTL        86400
#define RS_DEFAULT_NONCE_TTL        120    /* cerberus NonceTTL 固定 2min */
#define RS_DEFAULT_TS_WINDOW        120    /* /answer ts 允许窗口(秒) */
#define RS_DEFAULT_V4_PREFIX        24     /* 2026-12-23 讨论定稿 /24 归组 */
#define RS_DEFAULT_V6_PREFIX        64
#define RS_DEFAULT_REDIS_DB         15     /* 默认高位库号:标准 16 库的 db15,
                                            * 避免误写生产业务所在的 db0(2026-12-28 主人定) */
#define RS_COOKIE_NAME_DEFAULT      "cerberus-auth"

/* ---- 配置快照（ratshield.* 指令集,lighttpd 连字符风格）---- */
typedef struct {
    int enabled;                /* ratshield.enabled */
    int difficulty;             /* ratshield.difficulty */
    int max_difficulty;         /* ratshield.max-difficulty */
    int access_per_approval;    /* ratshield.access-per-approval */
    int max_pending;            /* ratshield.max-pending */
    const buffer *cookie_name;  /* ratshield.cookie-name */
    const buffer *title;        /* ratshield.title */
    const buffer *key_file;     /* ratshield.key-file (ES256 PEM 私钥) */
    const buffer *redis_host;   /* ratshield.redis-host */
    unsigned int redis_port;    /* ratshield.redis-port */
    int redis_db;               /* ratshield.redis-db(默认 15,勿用 db0) */
    int approval_ttl;           /* ratshield.approval-ttl */
    int pending_ttl;            /* ratshield.pending-ttl */
    int block_ttl;              /* ratshield.block-ttl */
    int nonce_ttl;              /* ratshield.nonce-ttl */
    int ts_window;              /* ratshield.ts-window */
    int v4_prefix;              /* ratshield.v4-prefix */
    int v6_prefix;              /* ratshield.v6-prefix */
} plugin_config;

/* ---- 运行时状态（worker_init 建立请求期只读）---- */
typedef struct ratshield_runtime {
    void *pkey;                 /* EVP_PKEY* ES256 私钥(ratshield_jwt.c) */
    char fp_hex[65];            /* 密钥指纹 sha256 hex(cerberus Fingerprint 对齐) */
    void *rc;                   /* redisContext*(ratshield_redis.c,每 worker 一份) */
    void *whl;                  /* 白名单编译结构(ratshield_whitelist.c) */
} ratshield_runtime;

typedef struct {
    PLUGIN_DATA;
    plugin_config defaults;     /* 全局配置快照 */
    ratshield_runtime rt;       /* worker 运行时 */
} plugin_data;

/* ---- 跨文件接口（按阶段实现,阶段 1 均为空实现/未挂载）---- */

/* ratshield_jwt.c */
int ratshield_key_load (ratshield_runtime *rt, const buffer *key_file, log_error_st *errh);
void ratshield_key_free (ratshield_runtime *rt);
/* claims 为 JSON 串;输出完整 JWT(header.payload.signature,base64url);
 * 返回长度,失败 -1 */
int ratshield_jwt_issue (ratshield_runtime *rt, const char *claims, uint32_t claimslen,
                         char *out, uint32_t outcap);
/* ES256 原始签名(JOSE r||s 64 字节;挑战参数签名复用) */
int ratshield_sign_raw (ratshield_runtime *rt, const unsigned char *msg, size_t msglen,
                        unsigned char sig[64]);
/* ES256 验签(ECDSA 随机签名,校验侧用验签而非重算) */
int ratshield_sig_verify (ratshield_runtime *rt, const unsigned char *msg, size_t msglen,
                          const unsigned char sig[64]);

/* ratshield_page.c */
int ratshield_page_challenge (request_st *r, const plugin_config *cfg,
                              const char *challenge, uint32_t nonce,
                              long long ts, const char *signature);
int ratshield_page_error (request_st *r, const plugin_config *cfg, int status,
                          const char *reason);

/* ratshield_challenge.c */
handler_t ratshield_answer_handle (request_st *r, void *p_d);
handler_t ratshield_challenge_handle (request_st *r, void *p_d);

/* ratshield_redis.c */
int ratshield_redis_connect (ratshield_runtime *rt, const plugin_config *cfg, log_error_st *errh);
void ratshield_redis_close (ratshield_runtime *rt);
/* nonce:0 新(放行) 1 重放 -1 Redis 不可用 */
int ratshield_nonce_check_insert (ratshield_runtime *rt, const plugin_config *cfg,
                                  log_error_st *errh, uint32_t nonce);
/* pending:-1 错误 0 未超限 1 超限 */
int ratshield_pending_inc (ratshield_runtime *rt, const plugin_config *cfg,
                           log_error_st *errh, const char *ipfx);
void ratshield_pending_dec (ratshield_runtime *rt, const plugin_config *cfg,
                            const char *ipfx);
/* blocklist:1 命中 0 未命中 -1 Redis 不可用 */
int ratshield_blocklist_check (ratshield_runtime *rt, const plugin_config *cfg,
                               const char *ipfx);
void ratshield_blocklist_insert (ratshield_runtime *rt, const plugin_config *cfg,
                                 const char *ipfx);
void ratshield_approval_issue (ratshield_runtime *rt, const plugin_config *cfg,
                               const char *approval_id);

/* ratshield_whitelist.c */
int ratshield_whitelist_init (ratshield_runtime *rt, log_error_st *errh);
void ratshield_whitelist_free (ratshield_runtime *rt);
/* 命中返回类名(basic/proto/pkgmgr/registry/git/gitea),未命中 NULL */
const char *ratshield_whitelist_match (request_st *r, ratshield_runtime *rt);
/* 返回 1 = 白名单命中放行 */
int ratshield_whitelist_check (request_st *r, ratshield_runtime *rt);

#endif /* _RATSHIELD_INTERNAL_H_ */
