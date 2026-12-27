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
 * 对齐约束(2026-12-23 架构定稿):
 *   - haproxy jwt_verify("ES256", 公钥) 只支持 ES 系列 -> Ed25519 换 P-256
 *   - 密钥 PEM 持久化文件,worker_init 加载
 *   - 指纹 sha256 hex 参与 challengeFor(cerberus Fingerprint 语义:
 *     换密钥即全部挑战失效)
 * JOSE 细节:ES256 签名为 r||s 定长 64 字节(EVP_DigestSign 输出 DER,
 * 必须转 raw);base64url 无 padding。
 */

#include "first.h"

#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/sha.h>
#include <stdio.h>
#include <stdlib.h>

#include "buffer.h"
#include "log.h"

#include "ratshield_internal.h"

/* ---- base64url 编码(无 padding) ---- */
static void rs_b64url (char *out, const unsigned char *in, uint32_t inlen) {
    static const char tbl[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    uint32_t o = 0;
    for (uint32_t i = 0; i < inlen; i += 3) {
        uint32_t n = inlen - i;
        uint32_t b0 = in[i], b1 = (n > 1) ? in[i+1] : 0, b2 = (n > 2) ? in[i+2] : 0;
        out[o++] = tbl[b0 >> 2];
        out[o++] = tbl[((b0 & 0x03) << 4) | (b1 >> 4)];
        if (n > 1) out[o++] = tbl[((b1 & 0x0f) << 2) | (b2 >> 6)];
        if (n > 2) out[o++] = tbl[b2 & 0x3f];
    }
    out[o] = '\0';
}

/* ---- ES256 签名:输入消息,输出 JOSE r||s 定长 64 字节 ----
 * (导出供 ratshield_challenge.c 的挑战参数签名复用) */
int
ratshield_sign_raw (ratshield_runtime *rt,
                    const unsigned char *msg, size_t msglen,
                    unsigned char sig[64]) {
    EVP_MD_CTX *mdctx = EVP_MD_CTX_new();
    size_t derlen = 0;
    int rc = -1;
    unsigned char *der = NULL;

    if (NULL == mdctx
        || 1 != EVP_DigestSignInit(mdctx, NULL, EVP_sha256(), NULL,
                                   (EVP_PKEY *)rt->pkey))
        goto out;
    if (1 != EVP_DigestSign(mdctx, NULL, &derlen, msg, msglen))
        goto out;
    der = ck_malloc(derlen);
    if (NULL == der) goto out;
    if (1 != EVP_DigestSign(mdctx, der, &derlen, msg, msglen))
        goto out;

    /* DER 序列化 ECDSA_SIG -> raw r||s(各 32 字节定长) */
    {
        const unsigned char *p = der;
        ECDSA_SIG *s = d2i_ECDSA_SIG(NULL, &p, (long)derlen);
        if (NULL == s) goto out;
        const BIGNUM *r, *ps;
        ECDSA_SIG_get0(s, &r, &ps);
        int rlen = BN_num_bytes(r), slen = BN_num_bytes(ps);
        if (rlen > 32 || slen > 32) { ECDSA_SIG_free(s); goto out; }
        memset(sig, 0, 64);
        BN_bn2bin(r, sig + (32 - rlen));
        BN_bn2bin(ps, sig + 64 - slen);
        ECDSA_SIG_free(s);
    }
    rc = 0;

out:
    if (der) free(der);
    EVP_MD_CTX_free(mdctx);
    return rc;
}

/* ---- ES256 JWT 组装(header.payload.signature;claims 由调用方给 JSON 串) ---- */
int
ratshield_jwt_issue (ratshield_runtime *rt, const char *claims, uint32_t claimslen,
                     char *out, uint32_t outcap)
{
    /* JOSE header 固定 ES256 */
    static const char hdr[] = "{\"alg\":\"ES256\",\"typ\":\"JWT\"}";
    char hb[32], pb[2048], msg[2200];
    char sig[64];
    uint32_t hblen, pblen, msglen;

    hblen = 0;
    rs_b64url(hb, (const unsigned char *)hdr, (uint32_t)sizeof(hdr)-1);
    hblen = (uint32_t)strlen(hb);
    rs_b64url(pb, (const unsigned char *)claims, claimslen);
    pblen = (uint32_t)strlen(pb);

    if (hblen + 1 + pblen >= sizeof(msg)) return -1;
    memcpy(msg, hb, hblen);
    msg[hblen] = '.';
    memcpy(msg + hblen + 1, pb, pblen);
    msglen = hblen + 1 + pblen;

    if (0 != ratshield_sign_raw(rt, (const unsigned char *)msg, msglen,
                                (unsigned char *)sig))
        return -1;

    char sb[96];
    rs_b64url(sb, (const unsigned char *)sig, 64);
    uint32_t sblen = (uint32_t)strlen(sb);
    if (msglen + 1 + sblen + 1 > outcap) return -1;

    memcpy(out, msg, msglen);
    out[msglen] = '.';
    memcpy(out + msglen + 1, sb, sblen);
    out[msglen + 1 + sblen] = '\0';
    return (int)(msglen + 1 + sblen);
}

/* ---- ES256 验签:提交 r||s 定长 64 字节,独立验证消息
 * (ECDSA 签名随机化,同消息两次签名不同——校验侧必须验签而非重算,
 *  与 cerberus Ed25519 确定性签名的"重算比较"形态本质不同) ---- */
int
ratshield_sig_verify (ratshield_runtime *rt,
                      const unsigned char *msg, size_t msglen,
                      const unsigned char sig[64])
{
    unsigned char der[72];
    unsigned char *p = der;
    ECDSA_SIG *s = ECDSA_SIG_new();
    if (NULL == s) return -1;
    BIGNUM *r = BN_bin2bn(sig, 32, NULL);
    BIGNUM *ps = BN_bin2bn(sig + 32, 32, NULL);
    if (NULL == r || NULL == ps
        || 1 != ECDSA_SIG_set0(s, r, ps)) {
        BN_free(r); BN_free(ps);
        ECDSA_SIG_free(s);
        return -1;
    }
    int derlen = i2d_ECDSA_SIG(s, &p);
    ECDSA_SIG_free(s);
    if (derlen <= 0) return -1;

    EVP_MD_CTX *mdctx = EVP_MD_CTX_new();
    if (NULL == mdctx) return -1;
    if (1 != EVP_DigestVerifyInit(mdctx, NULL, EVP_sha256(), NULL,
                                  (EVP_PKEY *)rt->pkey)) {
        EVP_MD_CTX_free(mdctx);
        return -1;
    }
    int vr = EVP_DigestVerify(mdctx, der, (size_t)derlen, msg, msglen);
    EVP_MD_CTX_free(mdctx);
    if (vr == 1) return 0;    /* 签名有效 */
    if (vr == 0) return 1;    /* 签名无效(校验失败) */
    return -1;                /* 内部错误 */
}

/* ---- 密钥加载:PEM 私钥 -> 校验 P-256 -> 公钥 DER sha256 指纹 ---- */
int
ratshield_key_load (ratshield_runtime *rt, const buffer *key_file, log_error_st *errh)
{
    FILE *fp = fopen(key_file->ptr, "r");
    if (NULL == fp) {
        log_error(errh, __FILE__, __LINE__,
                  "ratshield.key-file open failed: %s", key_file->ptr);
        return -1;
    }
    EVP_PKEY *pkey = PEM_read_PrivateKey(fp, NULL, NULL, NULL);
    fclose(fp);
    if (NULL == pkey) {
        log_error(errh, __FILE__, __LINE__,
                  "ratshield.key-file PEM parse failed: %s", key_file->ptr);
        return -1;
    }
    if (EVP_PKEY_base_id(pkey) != EVP_PKEY_EC
        || EVP_PKEY_bits(pkey) != 256) {
        log_error(errh, __FILE__, __LINE__,
                  "ratshield.key-file must be an EC P-256 key: %s", key_file->ptr);
        EVP_PKEY_free(pkey);
        return -1;
    }

    /* 公钥 DER(SubjectPublicKeyInfo) -> sha256 -> hex 指纹 */
    int derlen = i2d_PUBKEY(pkey, NULL);
    if (derlen <= 0) {
        log_error(errh, __FILE__, __LINE__, "ratshield pubkey DER size failed");
        EVP_PKEY_free(pkey);
        return -1;
    }
    unsigned char *der = ck_malloc((size_t)derlen);
    unsigned char *p = der;
    i2d_PUBKEY(pkey, &p);
    unsigned char md[SHA256_DIGEST_LENGTH];
    SHA256(der, (size_t)derlen, md);
    free(der);

    for (int i = 0; i < SHA256_DIGEST_LENGTH; ++i)
        snprintf(rt->fp_hex + i*2, 3, "%02x", md[i]);
    rt->fp_hex[64] = '\0';

    /* 注:worker_init 每进程仅执行一次,此处无既有 pkey 需要释放;
     * 换钥场景由 ratshield_key_free 显式处理(勿在此调用——它会清空
     * 刚填入的 fp_hex,2026-12-28 实测踩坑) */
    rt->pkey = pkey;
    return 0;
}

void
ratshield_key_free (ratshield_runtime *rt)
{
    if (rt->pkey) {
        EVP_PKEY_free((EVP_PKEY *)rt->pkey);
        rt->pkey = NULL;
    }
    rt->fp_hex[0] = '\0';
}
