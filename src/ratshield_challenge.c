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
 * ratshield_challenge.c - 挑战下发与 /answer 校验闭环
 *
 * 算法对齐基准(全部经 cerberus 源码实证,勿改动字节序):
 *   challengeFor = blake3sum("Accept-Language=%s,X-Real-IP=%s,User-Agent=%s,
 *                            Fingerprint=%s,Difficulty=%d,IV=" IV1)
 *   signature    = ES256("Challenge=%s,Nonce=%u,TS=%lld,IV=" IV2) -> 128hex
 *                  (Ed25519 签名同为 64 字节,wire 长度一致;stepped 带 s<d>. 前缀)
 *   salt         = blake3sum("{challenge}|{nonce}|{ts}|{signature}|")
 *   answer       = blake3Prf(salt_hex64, solution)
 *                  (solution 高低 32 位交换后小端写入 8 字节)
 *   通过条件     = answer 前 difficulty/2 个 '0' nibble
 *                  (奇数难度时下一 nibble ∈ '0'..'3') 且 answer == response
 * nonce 表为内存版(阶段 5 换 Redis:SETNX EX nonce_ttl)
 */

#include "first.h"

#include <blake3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <time.h>

#include "base.h"
#include "buffer.h"
#include "chunk.h"
#include "ck.h"
#include "http_chunk.h"
#include "http_header.h"
#include "http_kv.h"
#include "http_status.h"
#include "log.h"
#include "request.h"

#include "ratshield_internal.h"

#define RS_IV1 "/L4y6KgWa8vHEujU3O6JyI8osQxwh1nE0Eoay4nD3vw/y36eSFT0s/GTGfrngN6+"
#define RS_IV2 "KHo5hHR3ZfisR7xeG1gJwO3LSc1cYyDUQ5+StoAjV8jLhp01NBNi4joHYTWXDqF0"
#define RS_HEXLEN 64   /* blake3 hex */
#define RS_SIGHEXLEN 128
#define RS_BODY_MAX 4096

/* ---- blake3 -> hex ---- */
static void rs_blake3_hex (char out[RS_HEXLEN+1],
                           const void *d1, size_t l1,
                           const void *d2, size_t l2) {
    blake3_hasher h;
    blake3_hasher_init(&h);
    if (d1 && l1) blake3_hasher_update(&h, d1, l1);
    if (d2 && l2) blake3_hasher_update(&h, d2, l2);
    unsigned char md[32];
    blake3_hasher_finalize(&h, md, sizeof(md));
    static const char hx[] = "0123456789abcdef";
    for (int i = 0; i < 32; ++i) {
        out[i*2]   = hx[md[i] >> 4];
        out[i*2+1] = hx[md[i] & 0xf];
    }
    out[RS_HEXLEN] = '\0';
}

/* ---- challengeFor(特征拼接串 -> blake3 hex) ---- */
static void rs_challenge_for (char out[RS_HEXLEN+1], request_st *r,
                              const plugin_config *cfg, const char *fp) {
    const buffer *al = http_header_request_get(r, HTTP_HEADER_ACCEPT_LANGUAGE,
                                               CONST_STR_LEN("Accept-Language"));
    const buffer *ua = http_header_request_get(r, HTTP_HEADER_USER_AGENT,
                                               CONST_STR_LEN("User-Agent"));
    const buffer *rip = http_header_request_get(r, HTTP_HEADER_OTHER,
                                                CONST_STR_LEN("X-Real-IP"));
    const char *ip = (rip && !buffer_is_blank(rip))
                   ? rip->ptr : r->dst_addr_buf ? r->dst_addr_buf->ptr : "";

    buffer *b = buffer_init();
    buffer_append_string_len(b, CONST_STR_LEN("Accept-Language="));
    if (al && !buffer_is_blank(al))
        buffer_append_string_len(b, BUF_PTR_LEN(al));
    buffer_append_string_len(b, CONST_STR_LEN(",X-Real-IP="));
    buffer_append_string(b, ip);
    buffer_append_string_len(b, CONST_STR_LEN(",User-Agent="));
    if (ua && !buffer_is_blank(ua))
        buffer_append_string_len(b, BUF_PTR_LEN(ua));
    buffer_append_string_len(b, CONST_STR_LEN(",Fingerprint="));
    buffer_append_string(b, fp);
    buffer_append_string_len(b, CONST_STR_LEN(",Difficulty="));
    buffer_append_int(b, cfg->difficulty);
    buffer_append_string_len(b, CONST_STR_LEN(",IV=" RS_IV1));

    rs_blake3_hex(out, b->ptr, buffer_clen(b), NULL, 0);
    buffer_free(b);
}

/* ---- 签名 hex 化 ---- */
static void rs_hex128 (char out[RS_SIGHEXLEN+1], const unsigned char *sig64) {
    static const char hx[] = "0123456789abcdef";
    for (int i = 0; i < 64; ++i) {
        out[i*2]   = hx[sig64[i] >> 4];
        out[i*2+1] = hx[sig64[i] & 0xf];
    }
    out[RS_SIGHEXLEN] = '\0';
}

/* ---- ES256 签名 -> 128 hex(与 Ed25519 wire 同长;签名复用 jwt.c raw) ---- */
static int rs_calc_signature (char out[RS_SIGHEXLEN+1], ratshield_runtime *rt,
                              const plugin_config *cfg, const char *challenge,
                              uint32_t nonce, long long ts, int difficulty) {
    char msg[512];
    int ml;
    if (difficulty == cfg->difficulty) /* legacy 形态(基线难度) */
        ml = snprintf(msg, sizeof(msg),
                      "Challenge=%s,Nonce=%u,TS=%lld,IV=" RS_IV2,
                      challenge, nonce, ts);
    else /* stepped 形态:s<d>. 前缀 + 带 Difficulty 字段 */
        ml = snprintf(msg, sizeof(msg),
                      "Challenge=%s,Difficulty=%d,Nonce=%u,TS=%lld,IV=" RS_IV2,
                      challenge, difficulty, nonce, ts);
    if (ml < 0 || ml >= (int)sizeof(msg)) return -1;

    unsigned char sig[64];
    if (0 != ratshield_sign_raw(rt, (const unsigned char *)msg,
                                (size_t)ml, sig))
        return -1;
    rs_hex128(out, sig);
    return 0;
}

/* ---- parseSignatureWireFormat:legacy=128hex;stepped=s<d>.<128hex> ---- */
static int rs_parse_sig (const char *sig, uint32_t siglen,
                         int default_difficulty, int max_difficulty,
                         int *difficulty, int *is_stepped) {
    if (siglen == RS_SIGHEXLEN) {
        for (uint32_t i = 0; i < siglen; ++i) {
            char c = sig[i];
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return -1;
        }
        *difficulty = default_difficulty;
        *is_stepped = 0;
        return 0;
    }
    if (sig[0] == 's') {
        const char *dot = memchr(sig, '.', siglen);
        if (!dot || dot == sig + 1 || dot == sig + siglen - 1) return -1;
        int d = 0;
        const char *p = sig + 1;
        if (*p < '1' || *p > '9') return -1; /* 禁前导零 */
        for (; p < dot; ++p) {
            if (*p < '0' || *p > '9') return -1;
            d = d * 10 + (*p - '0');
        }
        int maxallowed = (max_difficulty > 0 && max_difficulty < RS_MAX_SUPPORTED_DIFFICULTY)
                       ? max_difficulty : RS_MAX_SUPPORTED_DIFFICULTY;
        if (d < 1 || d > maxallowed) return -1;
        uint32_t hexlen = siglen - (uint32_t)(dot - sig) - 1;
        if (hexlen != RS_SIGHEXLEN) return -1;
        for (const char *q = dot + 1; q < sig + siglen; ++q) {
            char c = *q;
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return -1;
        }
        *difficulty = d;
        *is_stepped = 1;
        return 0;
    }
    if (memchr(sig, '.', siglen)) return -1;
    return -1;
}

/* ---- nonce 内存防重放表(阶段 5 换 Redis SETNX EX) ---- */
#define RS_NONCE_SLOTS 8192
static struct { uint32_t nonce; time_t expire; } rs_nonce_tbl[RS_NONCE_SLOTS];
static uint32_t rs_nonce_cursor;

static int rs_nonce_used (uint32_t nonce, time_t now, int nonce_ttl) {
    UNUSED(nonce_ttl);
    uint32_t i = (nonce * 2654435761u) & (RS_NONCE_SLOTS - 1);
    for (uint32_t probe = 0; probe < 16; ++probe, i = (i + 1) & (RS_NONCE_SLOTS - 1)) {
        if (rs_nonce_tbl[i].expire == 0) return 0;             /* 空槽 = 未使用 */
        if (rs_nonce_tbl[i].nonce == nonce
            && rs_nonce_tbl[i].expire > now) return 1;         /* 命中已用 */
    }
    return 0;
}

static void rs_nonce_insert (uint32_t nonce, time_t now, int nonce_ttl) {
    uint32_t i = (nonce * 2654435761u) & (RS_NONCE_SLOTS - 1);
    for (uint32_t probe = 0; probe < 16; ++probe, i = (i + 1) & (RS_NONCE_SLOTS - 1)) {
        if (rs_nonce_tbl[i].expire <= now) {                   /* 空槽或已过期复用 */
            rs_nonce_tbl[i].nonce = nonce;
            rs_nonce_tbl[i].expire = now + nonce_ttl;
            return;
        }
    }
    /* 槽满:游标覆盖(极端并发下可接受的丢失窗口) */
    i = rs_nonce_cursor++ & (RS_NONCE_SLOTS - 1);
    rs_nonce_tbl[i].nonce = nonce;
    rs_nonce_tbl[i].expire = now + nonce_ttl;
}

void ratshield_nonce_cleanup (time_t now) {                    /* handle_trigger 调用 */
    for (uint32_t i = 0; i < RS_NONCE_SLOTS; ++i)
        if (rs_nonce_tbl[i].expire && rs_nonce_tbl[i].expire <= now)
            rs_nonce_tbl[i].expire = 0;
}

/* ---- ippfx:IP 字符串 -> 归组前缀(v4 前三段;v6 前 4 组) ---- */
static void rs_ippfx (char *out, size_t outcap, const char *ip) {
    if (strchr(ip, ':')) {                                     /* IPv6 */
        int groups = 0;
        size_t o = 0;
        for (const char *p = ip; *p && groups < 4 && o + 5 < outcap; ++p) {
            out[o++] = *p;
            if (*p == ':' && p != ip && *(p+1) != ':') ++groups;
            if (*p == ':' && p == ip) ++groups;                /* :: 开头 */
        }
        out[o] = '\0';
    } else {                                                   /* IPv4 */
        int dots = 0;
        size_t o = 0;
        for (const char *p = ip; *p && o + 1 < outcap; ++p) {
            out[o++] = *p;
            if (*p == '.' && ++dots == 3) break;
        }
        out[o] = '\0';
        if (o && out[o-1] == '.') out[--o] = '\0';             /* 去尾点 → "a.b.c" */
    }
}

/* ---- 严格解析 uint32/int64/uint64(纯十进制数字串) ---- */
static int rs_parse_u32 (const char *s, size_t len, uint32_t *out) {
    if (len == 0 || len > 10) return -1;
    unsigned long v = 0;
    for (size_t i = 0; i < len; ++i) {
        if (s[i] < '0' || s[i] > '9') return -1;
        v = v * 10 + (unsigned long)(s[i] - '0');
    }
    if (v > 0xFFFFFFFFul) return -1;
    *out = (uint32_t)v;
    return 0;
}

static int rs_parse_u64 (const char *s, size_t len, uint64_t *out) {
    if (len == 0 || len > 20) return -1;
    uint64_t v = 0;
    for (size_t i = 0; i < len; ++i) {
        if (s[i] < '0' || s[i] > '9') return -1;
        v = v * 10 + (uint64_t)(s[i] - '0');
    }
    *out = v;
    return 0;
}

/* ---- form-urlencoded 解析:提取指定键的值(%XX 与 + 解码) ---- */
static int rs_form_get (const char *body, size_t blen, const char *key,
                        char *val, size_t valcap) {
    size_t klen = strlen(key);
    size_t i = 0;
    while (i < blen) {
        const char *amp = memchr(body + i, '&', blen - i);
        size_t end = amp ? (size_t)(amp - body) : blen;
        const char *eq = memchr(body + i, '=', end - i);
        if (eq && (size_t)(eq - (body + i)) == klen
            && 0 == memcmp(body + i, key, klen)) {
            size_t vlen = end - (size_t)(eq - body) - 1;
            if (vlen >= valcap) return -1;
            size_t o = 0;
            for (size_t j = 0; j < vlen; ++j) {
                char c = eq[1 + j];
                if (c == '%' && j + 2 < vlen) {
                    char h = eq[2 + j], l = eq[3 + j];
                    int hi = (h >= '0' && h <= '9') ? h - '0'
                           : (h >= 'a' && h <= 'f') ? h - 'a' + 10
                           : (h >= 'A' && h <= 'F') ? h - 'A' + 10 : -1;
                    int lo = (l >= '0' && l <= '9') ? l - '0'
                           : (l >= 'a' && l <= 'f') ? l - 'a' + 10
                           : (l >= 'A' && l <= 'F') ? l - 'A' + 10 : -1;
                    if (hi < 0 || lo < 0) return -1;
                    val[o++] = (char)((hi << 4) | lo);
                    j += 2;
                } else if (c == '+') {
                    val[o++] = ' ';
                } else {
                    val[o++] = c;
                }
            }
            val[o] = '\0';
            return (int)o;
        }
        i = end + 1;
    }
    return -1;
}

/* ---- 303 重定向 + Set-Cookie 完整令牌 ---- */
static int rs_answer_success (request_st *r, const plugin_config *cfg,
                              ratshield_runtime *rt, const char *challenge,
                              const char *response, long long now,
                              const char *redir) {
    /* approval_id:16 随机字节 hex(32 字符) */
    unsigned char aid[16];
    if (0 != getentropy(aid, sizeof(aid))) return -1;
    char approval_id[33];
    static const char hx[] = "0123456789abcdef";
    for (int i = 0; i < 16; ++i) {
        approval_id[i*2]   = hx[aid[i] >> 4];
        approval_id[i*2+1] = hx[aid[i] & 0xf];
    }
    approval_id[32] = '\0';

    char ipfx[48];
    const buffer *rip = http_header_request_get(r, HTTP_HEADER_OTHER,
                                                CONST_STR_LEN("X-Real-IP"));
    const char *ip = (rip && !buffer_is_blank(rip))
                   ? rip->ptr : r->dst_addr_buf ? r->dst_addr_buf->ptr : "";
    rs_ippfx(ipfx, sizeof(ipfx), ip);

    char claims[1024];
    int cl = snprintf(claims, sizeof(claims),
      "{\"challenge\":\"%s\",\"difficulty\":%d,\"response\":\"%s\","
      "\"approval_id\":\"%s\",\"ippfx\":\"%s\","
      "\"iat\":%lld,\"nbf\":%lld,\"exp\":%lld}",
      challenge, cfg->difficulty, response, approval_id, ipfx,
      now, now - 1, now + cfg->approval_ttl);
    if (cl < 0 || cl >= (int)sizeof(claims)) return -1;

    char jwt[1024];
    int jl = ratshield_jwt_issue(rt, claims, (uint32_t)cl, jwt, sizeof(jwt));
    if (jl < 0) return -1;

    buffer *cv = http_header_response_set_ptr(r, HTTP_HEADER_OTHER,
                                              CONST_STR_LEN("Set-Cookie"));
    buffer_append_string(cv, cfg->cookie_name ? cfg->cookie_name->ptr
                                              : RS_COOKIE_NAME_DEFAULT);
    buffer_append_string_len(cv, CONST_STR_LEN("="));
    buffer_append_string_len(cv, jwt, (uint32_t)jl);
    buffer_append_string_len(cv,
      CONST_STR_LEN("; Path=/; HttpOnly; SameSite=Lax; Max-Age=3600"));

    buffer *loc = http_header_response_set_ptr(r, HTTP_HEADER_LOCATION,
                                               CONST_STR_LEN("Location"));
    buffer_append_string(loc, redir);
    r->http_status = 303;
    r->resp_body_finished = 1;
    return 0;
}

/* ---- /answer 校验闭环 ---- */
handler_t
ratshield_answer_handle (request_st *r, void *p_d) {
    plugin_data *p = p_d;
    const plugin_config *cfg = &p->defaults;
    ratshield_runtime *rt = &p->rt;
    time_t now = time(NULL);
    /* 自绘 >=400 错误页不被框架静态错误页替换的前提(2026-12-28 实测踩坑:
     * handler_module 为 NULL 时框架 http_response_static_errdoc 清 body) */
    if (NULL == r->handler_module)
        r->handler_module = (plugin_data_base *)p_d;

    /* body 就绪(POST /answer 时机:uri_clean 阶段 body 可能未读尽) */
    if (r->state == CON_STATE_READ_POST) {
        handler_t rc = r->con->reqbody_read(r);
        if (rc != HANDLER_GO_ON) return rc;   /* WAIT_FOR_EVENT 等 body */
    }

    char body[RS_BODY_MAX];
    if (r->reqbody_queue.bytes_in == 0
        || r->reqbody_queue.bytes_in > RS_BODY_MAX) {
        http_status_set_err_fin(r, 400);
        return HANDLER_FINISHED;
    }
    uint32_t blen = (uint32_t)r->reqbody_queue.bytes_in;
    if (0 != chunkqueue_read_data(&r->reqbody_queue, body, blen,
                                  r->conf.errh)) {
        http_status_set_err_fin(r, 400);
        return HANDLER_FINISHED;
    }

    char nonce_s[16], ts_s[24], sig_s[RS_SIGHEXLEN+8], sol_s[24], resp_s[RS_HEXLEN+8];
    char redir_s[512];
    if (rs_form_get(body, blen, "nonce", nonce_s, sizeof(nonce_s)) < 0
        || rs_form_get(body, blen, "ts", ts_s, sizeof(ts_s)) < 0
        || rs_form_get(body, blen, "signature", sig_s, sizeof(sig_s)-1) < 0
        || rs_form_get(body, blen, "solution", sol_s, sizeof(sol_s)) < 0
        || rs_form_get(body, blen, "response", resp_s, sizeof(resp_s)-1) < 0) {
        http_status_set_err_fin(r, 400);
        return HANDLER_FINISHED;
    }
    int redir_len = rs_form_get(body, blen, "redir", redir_s, sizeof(redir_s));
    if (redir_len < 0) redir_len = 0, redir_s[0] = '\0';

    uint32_t nonce;
    uint64_t solution;
    long long ts;
    if (0 != rs_parse_u32(nonce_s, strlen(nonce_s), &nonce)
        || 0 != rs_parse_u64(sol_s, strlen(sol_s), &solution)) {
        http_status_set_err_fin(r, 400);
        return HANDLER_FINISHED;
    }
    {
        size_t tl = strlen(ts_s);
        if (tl == 0 || tl > 18) { http_status_set_err_fin(r, 400); return HANDLER_FINISHED; }
        ts = 0;
        for (size_t i = 0; i < tl; ++i) {
            if (ts_s[i] < '0' || ts_s[i] > '9') {
                http_status_set_err_fin(r, 400);
                return HANDLER_FINISHED;
            }
            ts = ts * 10 + (ts_s[i] - '0');
        }
    }

    /* nonce 防重放 */
    if (rs_nonce_used(nonce, now, cfg->nonce_ttl)) {
        ratshield_page_error(r, cfg, 400, "nonce_already_used");
        return HANDLER_FINISHED;
    }
    /* ts 窗口 */
    if (ts < (long long)now - cfg->ts_window || ts > (long long)now) {
        ratshield_page_error(r, cfg, 400, "ts_out_of_range");
        return HANDLER_FINISHED;
    }
    /* signature wire 格式 */
    int difficulty = 0, is_stepped = 0;
    size_t siglen = strlen(sig_s);
    if (0 != rs_parse_sig(sig_s, siglen, cfg->difficulty, cfg->max_difficulty,
                          &difficulty, &is_stepped)) {
        ratshield_page_error(r, cfg, 403, "signature_mismatch");
        return HANDLER_FINISHED;
    }
    /* 重算 challenge 并验签提交的 signature
     * (ECDSA 随机签名——校验必须走验签,不能重算比较) */
    char challenge[RS_HEXLEN+1];
    rs_challenge_for(challenge, r, cfg, rt->fp_hex);
    {
        char msg[512];
        int ml;
        if (is_stepped)
            ml = snprintf(msg, sizeof(msg),
                          "Challenge=%s,Difficulty=%d,Nonce=%u,TS=%lld,IV=" RS_IV2,
                          challenge, difficulty, nonce, ts);
        else
            ml = snprintf(msg, sizeof(msg),
                          "Challenge=%s,Nonce=%u,TS=%lld,IV=" RS_IV2,
                          challenge, nonce, ts);
        if (ml < 0 || ml >= (int)sizeof(msg)) {
            ratshield_page_error(r, cfg, 500, "internal");
            return HANDLER_FINISHED;
        }
        unsigned char sigbin[64];
        for (int i = 0; i < 32; ++i) {
            /* r = hex[0..63] -> sigbin[0..31];s = hex[64..127] -> sigbin[32..63] */
            char hi = sig_s[i*2], lo = sig_s[i*2+1];
            sigbin[i] = (unsigned char)
              (((hi >= '0' && hi <= '9') ? hi - '0' : hi - 'a' + 10) << 4
             | ((lo >= '0' && lo <= '9') ? lo - '0' : lo - 'a' + 10));
            hi = sig_s[64 + i*2];
            lo = sig_s[64 + i*2 + 1];
            sigbin[32 + i] = (unsigned char)
              (((hi >= '0' && hi <= '9') ? hi - '0' : hi - 'a' + 10) << 4
             | ((lo >= '0' && lo <= '9') ? lo - '0' : lo - 'a' + 10));
        }
        {
            int vr = ratshield_sig_verify(rt, (const unsigned char *)msg,
                                          (size_t)ml, sigbin);
            if (vr != 0) {
                ratshield_page_error(r, cfg, vr == 1 ? 403 : 500,
                                     vr == 1 ? "signature_mismatch" : "internal");
                return HANDLER_FINISHED;
            }
        }
    }
    rs_nonce_insert(nonce, now, cfg->nonce_ttl);

    /* salt = blake3("{challenge}|{nonce}|{ts}|{signature}|") -> hex64
     * answer = blake3Prf(saltHex, solution) -> hex64
     * (缓冲:64+1+10+1+13+1+128+1 = 219,取 256) */
    char salt_in[256];
    int sl = snprintf(salt_in, sizeof(salt_in),
                      "%s|%u|%lld|%s|", challenge, nonce, ts, sig_s);
    if (sl < 0 || sl >= (int)sizeof(salt_in)) {
        ratshield_page_error(r, cfg, 500, "internal");
        return HANDLER_FINISHED;
    }
    char salt[RS_HEXLEN+1];
    rs_blake3_hex(salt, salt_in, (size_t)sl, NULL, 0);

    uint64_t swapped = (solution << 32) | (solution >> 32);
    unsigned char nb[8];
    for (int i = 0; i < 8; ++i) nb[i] = (unsigned char)(swapped >> (8 * i));
    char answer[RS_HEXLEN+1];
    rs_blake3_hex(answer, salt, RS_HEXLEN, nb, 8);

    /* 前导零:difficulty/2 个 '0' nibble;奇数难度时下一 nibble ∈ '0'..'3' */
    int zeros = cfg->difficulty / 2;
    int good = 1;
    for (int i = 0; i < zeros && good; ++i)
        if (answer[i] != '0') good = 0;
    if (good && (cfg->difficulty & 1)) {
        char nib = answer[zeros];
        if (!((nib >= '0' && nib <= '3'))) good = 0;
    }
    if (!good) {
        ratshield_page_error(r, cfg, 403, "wrong_response");
        return HANDLER_FINISHED;
    }
    if (strlen(resp_s) != RS_HEXLEN
        || 1 != ck_memeq_const_time(answer, RS_HEXLEN, resp_s, RS_HEXLEN)) {
        ratshield_page_error(r, cfg, 403, "response_mismatch");
        return HANDLER_FINISHED;
    }

    /* redir 归一:仅本地路径(必须 / 开头,拒绝 //、反斜杠、绝对 URL) */
    char redir[512];
    if (redir_len == 0 || redir_s[0] != '/' || redir_s[1] == '/'
        || strchr(redir_s, '\\')) {
        ratshield_page_error(r, cfg, 400, "invalid_redirect");
        return HANDLER_FINISHED;
    }
    memcpy(redir, redir_s, (size_t)redir_len);
    redir[redir_len] = '\0';

    if (0 != rs_answer_success(r, cfg, rt, challenge, answer, now, redir)) {
        ratshield_page_error(r, cfg, 500, "internal");
        return HANDLER_FINISHED;
    }
    return HANDLER_FINISHED;
}

/* ---- 挑战页下发 ---- */
handler_t
ratshield_challenge_handle (request_st *r, void *p_d) {
    plugin_data *p = p_d;
    const plugin_config *cfg = &p->defaults;
    ratshield_runtime *rt = &p->rt;
    uint32_t nonce = 0;
    /* 403 挑战页自绘 body:必须设 handler_module,否则框架替换为静态错误页 */
    r->handler_module = (plugin_data_base *)p_d;
    r->resp_body_started = 1;
    if (0 != getentropy(&nonce, sizeof(nonce))) nonce = (uint32_t)time(NULL);
    long long ts = (long long)time(NULL);

    char challenge[RS_HEXLEN+1];
    rs_challenge_for(challenge, r, cfg, rt->fp_hex);

    char sig[RS_SIGHEXLEN+1];
    if (0 != rs_calc_signature(sig, rt, cfg, challenge, nonce, ts,
                               cfg->difficulty)) {
        ratshield_page_error(r, cfg, 500, "internal");
        return HANDLER_FINISHED;
    }

    if (0 != ratshield_page_challenge(r, cfg, challenge, nonce, ts, sig)) {
        http_status_set_err_fin(r, 500);
    }
    return HANDLER_FINISHED;
}
