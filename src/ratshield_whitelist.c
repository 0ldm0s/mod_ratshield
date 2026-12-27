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
 * ratshield_whitelist.c - 非浏览器流量白名单兜底判定
 *
 * 判定表(定版文档 manager/cerberus-非浏览器流量白名单.md,2026-12-27 定版):
 *   A 版本控制(git 四头指纹/git 路径/go-get)  B registry(npm/pip/cargo/go proxy)
 *   C 系统包管理(apt/zypper)                  D 传输协议(WebSocket/gRPC)
 *   E 基础保底(.well-known/favicon/robots/sitemap)  F gitea 专项(api 写/feed)
 * 低强度备用项(gems/maven/dnf/pacman/apk)不实现——文档标注"启用前须核实"。
 * 原则:haproxy 已放行的不进模块;模块内同表再判 = 防 haproxy 配置漂移。
 */

#include "first.h"

#include <string.h>

#include "buffer.h"
#include "http_header.h"
#include "http_kv.h"
#include "log.h"
#include "request.h"

#include "ratshield_internal.h"

/* ---- 常量串 ---- */
#define RS_STR_LEN(s)  ((uint32_t)(sizeof(s)-1))

/* ---- 头获取(枚举快速路径 + 按名兜底) ---- */
static const buffer *rs_hdr (request_st *r, enum http_header_e id, const char *k) {
    return http_header_request_get(r, id, k, (uint32_t)strlen(k));
}

/* 大小写敏感前缀 */
static int rs_pfx (const buffer *b, const char *p, uint32_t plen) {
    return b && buffer_clen(b) >= plen && 0 == memcmp(b->ptr, p, plen);
}

/* 大小写不敏感前缀 */
static int rs_pfxi (const buffer *b, const char *p, uint32_t plen) {
    return b && buffer_clen(b) >= plen && 0 == strncasecmp(b->ptr, p, plen);
}

/* 大小写不敏感子串 */
static int rs_subi (const buffer *b, const char *s, uint32_t slen) {
    if (!b || buffer_clen(b) < slen) return 0;
    const uint32_t blen = buffer_clen(b);
    for (uint32_t i = 0; i + slen <= blen; ++i) {
        if (0 == strncasecmp(b->ptr+i, s, slen)) return 1;
    }
    return 0;
}

static int rs_eqi (const buffer *b, const char *s, uint32_t slen) {
    return b && buffer_clen(b) == slen && 0 == strncasecmp(b->ptr, s, slen);
}

/* 路径前缀/子串(path 为 buffer,值本就小写规范化) */
static int rs_path_pfx (request_st *r, const char *p, uint32_t plen) {
    return buffer_clen(&r->uri.path) >= plen
        && 0 == memcmp(r->uri.path.ptr, p, plen);
}

static int rs_path_sub (request_st *r, const char *s, uint32_t slen) {
    if (buffer_clen(&r->uri.path) < slen) return 0;
    return NULL != strstr(r->uri.path.ptr, s);
}

/* ---- E 基础保底(Anubis keep-internet-working) ---- */
static int rs_wl_basic (request_st *r) {
    static const char wellknown[] = "/.well-known/";
    if (rs_path_pfx(r, wellknown, RS_STR_LEN(wellknown))) return 1;
    static const char robots[] = "/robots.txt";
    if (rs_eqi(&r->uri.path, robots, RS_STR_LEN(robots))) return 1;
    static const char sitemap[] = "/sitemap.xml";
    if (rs_eqi(&r->uri.path, sitemap, RS_STR_LEN(sitemap))) return 1;
    /* ^/favicon\.(ico|png|gif|jpg|jpeg|svg)$ */
    static const char favpfx[] = "/favicon.";
    if (rs_path_pfx(r, favpfx, RS_STR_LEN(favpfx))) {
        static const char *exts[] = { "ico", "png", "gif", "jpg", "jpeg", "svg" };
        const char *ext = r->uri.path.ptr + RS_STR_LEN(favpfx);
        const uint32_t elen = buffer_clen(&r->uri.path) - RS_STR_LEN(favpfx);
        for (uint32_t i = 0; i < sizeof(exts)/sizeof(*exts); ++i) {
            if (elen == strlen(exts[i]) && 0 == strncasecmp(ext, exts[i], elen))
                return 1;
        }
    }
    return 0;
}

/* ---- D 传输协议 ---- */
static int rs_wl_proto (request_st *r) {
    /* WebSocket:RFC 6455 §4.1 四头 + GET + HTTP/1.1+ */
    const buffer *upg = rs_hdr(r, HTTP_HEADER_UPGRADE, "Upgrade");
    if (rs_subi(upg, "websocket", RS_STR_LEN("websocket"))) {
        const buffer *conn = rs_hdr(r, HTTP_HEADER_CONNECTION, "Connection");
        const buffer *key  = rs_hdr(r, HTTP_HEADER_OTHER, "Sec-WebSocket-Key");
        const buffer *ver  = rs_hdr(r, HTTP_HEADER_OTHER, "Sec-WebSocket-Version");
        if (conn && rs_subi(conn, "upgrade", RS_STR_LEN("upgrade"))
            && key && !buffer_is_blank(key)
            && rs_eqi(ver, "13", RS_STR_LEN("13"))
            && r->http_method == HTTP_METHOD_GET
            && r->http_version >= HTTP_VERSION_1_1)
            return 1;
    }
    /* gRPC:Content-Type 前缀 application/grpc(可 +proto/+json 后缀) */
    const buffer *ct = rs_hdr(r, HTTP_HEADER_CONTENT_TYPE, "Content-Type");
    if (rs_pfxi(ct, "application/grpc", RS_STR_LEN("application/grpc"))) return 1;
    return 0;
}

/* ---- A 版本控制 ---- */
static int rs_wl_git (request_st *r) {
    /* git 路径(双保险,不依赖头指纹) */
    if (rs_path_sub(r, ".git/", RS_STR_LEN(".git/"))) return 1;
    static const char info_refs[]      = "/info/refs";
    static const char upload_pack[]    = "/git-upload-pack";
    static const char receive_pack[]   = "/git-receive-pack";
    if (rs_path_pfx(r, info_refs, RS_STR_LEN(info_refs))
        || rs_path_pfx(r, upload_pack, RS_STR_LEN(upload_pack))
        || rs_path_pfx(r, receive_pack, RS_STR_LEN(receive_pack)))
        return 1;

    /* git 四头指纹(Anubis data/clients/git.yaml):
     * UA git/|libgit|go-git|JGit 且 Accept 为任意通配 + Cache-Control no-cache
     * + Pragma no-cache + Accept-Encoding 含 gzip */
    const buffer *ua = rs_hdr(r, HTTP_HEADER_USER_AGENT, "User-Agent");
    if (ua) {
        int uamatch =
            rs_pfx(ua, "git/", RS_STR_LEN("git/"))
         || rs_subi(ua, "libgit", RS_STR_LEN("libgit"))
         || rs_subi(ua, "go-git", RS_STR_LEN("go-git"))
         || rs_subi(ua, "JGit/", RS_STR_LEN("JGit/"))
         || rs_subi(ua, "JGit-", RS_STR_LEN("JGit-"));
        if (uamatch) {
            const buffer *acc  = rs_hdr(r, HTTP_HEADER_ACCEPT, "Accept");
            const buffer *cc   = rs_hdr(r, HTTP_HEADER_CACHE_CONTROL, "Cache-Control");
            const buffer *prg  = rs_hdr(r, HTTP_HEADER_PRAGMA, "Pragma");
            const buffer *aenc = rs_hdr(r, HTTP_HEADER_ACCEPT_ENCODING, "Accept-Encoding");
            if (acc && rs_eqi(acc, "*/*", RS_STR_LEN("*/*"))
                && cc && rs_subi(cc, "no-cache", RS_STR_LEN("no-cache"))
                && prg && rs_subi(prg, "no-cache", RS_STR_LEN("no-cache"))
                && aenc && rs_subi(aenc, "gzip", RS_STR_LEN("gzip")))
                return 1;
        }
        /* go get:gitea go-import 元数据(UA Go-http-client/ + go-get=1) */
        if (rs_pfxi(ua, "Go-http-client/", RS_STR_LEN("Go-http-client/"))
            && rs_subi(&r->uri.query, "go-get=1", RS_STR_LEN("go-get=1")))
            return 1;
        /* go module proxy(GOPROXY 协议路径) */
        if (rs_pfxi(ua, "Go-http-client/", RS_STR_LEN("Go-http-client/"))
            && (rs_path_pfx(r, "/@v/", RS_STR_LEN("/@v/"))
                || rs_path_pfx(r, "/@latest", RS_STR_LEN("/@latest"))))
            return 1;
    }
    return 0;
}

/* ---- B registry ---- */
static int rs_wl_registry (request_st *r) {
    const buffer *ua  = rs_hdr(r, HTTP_HEADER_USER_AGENT, "User-Agent");
    const buffer *acc = rs_hdr(r, HTTP_HEADER_ACCEPT, "Accept");
    /* npm:UA 前缀 npm/ 或 Accept 含 packument 元数据格式 */
    if (rs_pfx(ua, "npm/", RS_STR_LEN("npm/"))
        || rs_subi(acc, "vnd.npm.install-v1", RS_STR_LEN("vnd.npm.install-v1")))
        return 1;
    /* pip/PyPI:路径 /simple/ /packages/ 或 PEP 691 Accept 协商 */
    if (rs_path_pfx(r, "/simple/", RS_STR_LEN("/simple/"))
        || rs_path_pfx(r, "/packages/", RS_STR_LEN("/packages/"))
        || rs_subi(acc, "vnd.pypi.simple", RS_STR_LEN("vnd.pypi.simple")))
        return 1;
    /* cargo:cargo-protocol 头硬指纹(sparse 协议自带识别头) */
    const buffer *cp = rs_hdr(r, HTTP_HEADER_OTHER, "cargo-protocol");
    if (rs_subi(cp, "version=1", RS_STR_LEN("version=1"))) return 1;
    return 0;
}

/* ---- C 系统包管理 ---- */
static int rs_wl_pkgmgr (request_st *r) {
    const buffer *ua = rs_hdr(r, HTTP_HEADER_USER_AGENT, "User-Agent");
    /* apt:Debian APT-HTTP/x.y(本机二进制实测原文) */
    if (rs_pfx(ua, "Debian APT-HTTP/", RS_STR_LEN("Debian APT-HTTP/"))) return 1;
    /* zypper:ZYpp 前缀(38.76.172.58 实测 ZYpp 17.38.19 (curl x));版本段勿固化 */
    if (rs_pfx(ua, "ZYpp ", RS_STR_LEN("ZYpp "))) return 1;
    return 0;
}

/* ---- F gitea 专项 ---- */
static int rs_wl_gitea (request_st *r) {
    /* API 写操作:非 GET/HEAD + /api/ 前缀 */
    static const char api[] = "/api/";
    if (rs_path_pfx(r, api, RS_STR_LEN(api))
        && r->http_method != HTTP_METHOD_GET
        && r->http_method != HTTP_METHOD_HEAD)
        return 1;
    /* RSS/atom feeds(Anubis gitea-rss-feeds) */
    if (rs_path_sub(r, "feed", RS_STR_LEN("feed"))) return 1;
    return 0;
}

/* ---- 白名单编译/释放(当前规则集为静态编译,无动态结构) ---- */
int
ratshield_whitelist_init (ratshield_runtime *rt, log_error_st *errh)
{
    UNUSED(rt);
    UNUSED(errh);
    return 0;
}

void
ratshield_whitelist_free (ratshield_runtime *rt)
{
    rt->whl = NULL;
}

/* 命中返回类名(供日志),未命中返回 NULL。
 * 判定序:保底路径(最廉价) -> 协议头 -> 包管理 -> registry -> git -> gitea */
const char *
ratshield_whitelist_match (request_st *r, ratshield_runtime *rt)
{
    UNUSED(rt);
    if (rs_wl_basic(r))    return "basic";
    if (rs_wl_proto(r))    return "proto";
    if (rs_wl_pkgmgr(r))   return "pkgmgr";
    if (rs_wl_registry(r)) return "registry";
    if (rs_wl_git(r))      return "git";
    if (rs_wl_gitea(r))    return "gitea";
    return NULL;
}

int
ratshield_whitelist_check (request_st *r, ratshield_runtime *rt)
{
    return NULL != ratshield_whitelist_match(r, rt);
}
