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
 * ratshield_page.c - 挑战页下发(自包含 HTML + 内联 Blob worker solver)
 *
 * solver JS 移植自 cerberus web/js/blake3.js + pow.js.worker.js(纯 JS 回退
 * worker),三端难度掩码语义与 Go/Rust 端一致(compute_mask_cerberus):
 * 每 2 位难度一个前导零 nibble,奇数难度时最高有效 nibble ∈ '0'..'3'。
 * 无 WebAssembly 依赖——默认难度 4 期望 16^2=256 次压缩,毫秒级。
 */

#include "first.h"

#include <stdio.h>
#include <string.h>

#include "buffer.h"
#include "http_chunk.h"
#include "http_header.h"
#include "request.h"

#include "ratshield_internal.h"

/* ---- HTML 转义(title 等配置值注入) ---- */
static void rs_html_escape (buffer *out, const char *s, uint32_t slen) {
    for (uint32_t i = 0; i < slen; ++i) {
        switch (s[i]) {
          case '&':  buffer_append_string_len(out, CONST_STR_LEN("&amp;"));  break;
          case '<':  buffer_append_string_len(out, CONST_STR_LEN("&lt;"));   break;
          case '>':  buffer_append_string_len(out, CONST_STR_LEN("&gt;"));   break;
          case '"':  buffer_append_string_len(out, CONST_STR_LEN("&quot;")); break;
          case '\'': buffer_append_string_len(out, CONST_STR_LEN("&#39;"));  break;
          default:   buffer_append_string_len(out, s + i, 1);                break;
        }
    }
}

/* ---- 完整页面脚本(主线程解析 x-challenge;worker 以模板串构造 Blob;
 *      solver 移植自 cerberus,搜索循环 msg=[0,nonce] 与服务端 blake3Prf 的
 *      swapped-nonce 编码逐字节呼应) ---- */
/* 页面拆前后两段:x-challenge JSON 由调用点动态拼接(避开 snprintf 的
 * % 格式符与 JS 源码冲突;字段均为受控 hex/整数,无注入面) */
static const char rs_page_pre[] =
"<script id=\"challenge-script\" type=\"application/json\" data-x='";
static const char rs_page_mid[] =
"'></script>\n"
"<script>\n"
"const xc = JSON.parse(document.getElementById('challenge-script').getAttribute('data-x'));\n"
"const merged = xc.challenge + '|' + xc.nonce + '|' + xc.ts + '|' + xc.signature + '|';\n"
"const IV = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];\n"
"const FCS = 0x01, FCE = 0x02, FR = 0x08;\n"
"const PERM = [2,6,3,10,7,0,4,13,1,11,12,5,9,14,15,8];\n"
"const MS = (() => { const o = []; let ix = [0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15];\n"
"  o.push(ix.slice());\n"
"  for (let i = 1; i < 7; i++) { const nx = new Array(16);\n"
"    for (let j = 0; j < 16; j++) nx[j] = ix[PERM[j]]; ix = nx; o.push(nx.slice()); }\n"
"  return o; })();\n"
"function ror32(v, n) { return (v >>> n) | (v << (32 - n)); }\n"
"function g(s, a, b, c, d, mx, my) {\n"
"  s[a] = (s[a] + s[b] + mx) | 0; s[d] = ror32(s[d] ^ s[a], 16);\n"
"  s[c] = (s[c] + s[d]) | 0;      s[b] = ror32(s[b] ^ s[c], 12);\n"
"  s[a] = (s[a] + s[b] + my) | 0; s[d] = ror32(s[d] ^ s[a], 8);\n"
"  s[c] = (s[c] + s[d]) | 0;      s[b] = ror32(s[b] ^ s[c], 7);\n"
"}\n"
"function roundFixed(s, m, r) {\n"
"  const k = MS[r];\n"
"  g(s,0,4,8,12,m[k[0]],m[k[1]]); g(s,1,5,9,13,m[k[2]],m[k[3]]);\n"
"  g(s,2,6,10,14,m[k[4]],m[k[5]]); g(s,3,7,11,15,m[k[6]],m[k[7]]);\n"
"  g(s,0,5,10,15,m[k[8]],m[k[9]]); g(s,1,6,11,12,m[k[10]],m[k[11]]);\n"
"  g(s,2,7,8,13,m[k[12]],m[k[13]]); g(s,3,4,9,14,m[k[14]],m[k[15]]);\n"
"}\n"
"function compress8(cv, bw, ctr, bl, fl) {\n"
"  const s = [cv[0],cv[1],cv[2],cv[3],cv[4],cv[5],cv[6],cv[7],\n"
"             IV[0],IV[1],IV[2],IV[3],ctr|0,0,bl,fl];\n"
"  for (let i = 0; i < 7; i++) roundFixed(s, bw, i);\n"
"  for (let i = 0; i < 8; i++) s[i] ^= s[i+8];\n"
"  return s.slice(0, 8);\n"
"}\n"
"function encodeHexLE(h) {\n"
"  const hx = '0123456789abcdef'; let o = '';\n"
"  for (let w = 0; w < 8; w++) for (let i = 0; i < 4; i++) {\n"
"    const b = (h[w] >>> (i*8)) & 0xff;\n"
"    o += hx[b >> 4] + hx[b & 0xf];\n"
"  }\n"
"  return o;\n"
"}\n"
"function computeMask(d) {\n"
"  if (d === 16) return ~0;\n"
"  const shifted = (~0 >>> (d*2)) | 0;\n"
"  const sw = ((shifted & 0xff) << 24) | (((shifted >>> 8) & 0xff) << 16)\n"
"           | (((shifted >>> 16) & 0xff) << 8) | ((shifted >>> 24) & 0xff);\n"
"  return (~sw) | 0;\n"
"}\n"
"const workerBody = `\n"
"  onmessage = (e) => {\n"
"    const merged = e.data.merged, d = e.data.difficulty;\n"
"    const IV = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];\n"
"    const FCS = 0x01, FCE = 0x02, FR = 0x08;\n"
"    const PERM = [2,6,3,10,7,0,4,13,1,11,12,5,9,14,15,8];\n"
"    const MS = (() => { const o = []; let ix = [0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15];\n"
"      o.push(ix.slice());\n"
"      for (let i = 1; i < 7; i++) { const nx = new Array(16);\n"
"        for (let j = 0; j < 16; j++) nx[j] = ix[PERM[j]]; ix = nx; o.push(nx.slice()); }\n"
"      return o; })();\n"
"    function ror32(v, n) { return (v >>> n) | (v << (32 - n)); }\n"
"    function g(s, a, b, c, d, mx, my) {\n"
"      s[a] = (s[a] + s[b] + mx) | 0; s[d] = ror32(s[d] ^ s[a], 16);\n"
"      s[c] = (s[c] + s[d]) | 0;      s[b] = ror32(s[b] ^ s[c], 12);\n"
"      s[a] = (s[a] + s[b] + my) | 0; s[d] = ror32(s[d] ^ s[a], 8);\n"
"      s[c] = (s[c] + s[d]) | 0;      s[b] = ror32(s[b] ^ s[c], 7);\n"
"    }\n"
"    function roundFixed(s, m, r) {\n"
"      const k = MS[r];\n"
"      g(s,0,4,8,12,m[k[0]],m[k[1]]); g(s,1,5,9,13,m[k[2]],m[k[3]]);\n"
"      g(s,2,6,10,14,m[k[4]],m[k[5]]); g(s,3,7,11,15,m[k[6]],m[k[7]]);\n"
"      g(s,0,5,10,15,m[k[8]],m[k[9]]); g(s,1,6,11,12,m[k[10]],m[k[11]]);\n"
"      g(s,2,7,8,13,m[k[12]],m[k[13]]); g(s,3,4,9,14,m[k[14]],m[k[15]]);\n"
"    }\n"
"    function compress8(cv, bw, ctr, bl, fl) {\n"
"      const s = [cv[0],cv[1],cv[2],cv[3],cv[4],cv[5],cv[6],cv[7],\n"
"                 IV[0],IV[1],IV[2],IV[3],ctr|0,0,bl,fl];\n"
"      for (let i = 0; i < 7; i++) roundFixed(s, bw, i);\n"
"      for (let i = 0; i < 8; i++) s[i] ^= s[i+8];\n"
"      return s.slice(0, 8);\n"
"    }\n"
"    function encodeHexLE(h) {\n"
"      const hx = '0123456789abcdef'; let o = '';\n"
"      for (let w = 0; w < 8; w++) for (let i = 0; i < 4; i++) {\n"
"        const b = (h[w] >>> (i*8)) & 0xff;\n"
"        o += hx[b >> 4] + hx[b & 0xf];\n"
"      }\n"
"      return o;\n"
"    }\n"
"    function computeMask(d) {\n"
"      if (d === 16) return ~0;\n"
"      const shifted = (~0 >>> (d*2)) | 0;\n"
"      const sw = ((shifted & 0xff) << 24) | (((shifted >>> 8) & 0xff) << 16)\n"
"               | (((shifted >>> 16) & 0xff) << 8) | ((shifted >>> 24) & 0xff);\n"
"      return (~sw) | 0;\n"
"    }\n"
"    const enc = new TextEncoder();\n"
"    const saltBytes = (function(data) {\n"
"      let cv = IV.slice();\n"
"      const nb = Math.max(1, Math.ceil(data.length / 64));\n"
"      for (let bi = 0; bi < nb; bi++) {\n"
"        const off = bi * 64, rem = Math.max(0, data.length - off);\n"
"        const bl = Math.min(64, rem);\n"
"        const blk = new Array(16).fill(0);\n"
"        for (let i = 0; i < bl; i++) blk[i >> 2] |= data[off+i] << ((i & 3) * 8);\n"
"        let fl = 0;\n"
"        if (bi === 0) fl |= FCS;\n"
"        if (bi === nb - 1) fl |= FCE | FR;\n"
"        cv = compress8(cv, blk, 0, bl, fl);\n"
"      }\n"
"      const out = new Uint8Array(32);\n"
"      for (let i = 0; i < 8; i++) {\n"
"        out[i*4] = cv[i] & 0xff; out[i*4+1] = (cv[i] >>> 8) & 0xff;\n"
"        out[i*4+2] = (cv[i] >>> 16) & 0xff; out[i*4+3] = (cv[i] >>> 24) & 0xff;\n"
"      }\n"
"      return out;\n"
"    })(enc.encode(merged));\n"
"    const hx = '0123456789abcdef';\n"
"    const saltHex = new Uint8Array(64);\n"
"    for (let i = 0; i < 32; i++) {\n"
"      saltHex[i*2] = hx.charCodeAt(saltBytes[i] >> 4);\n"
"      saltHex[i*2+1] = hx.charCodeAt(saltBytes[i] & 0xf);\n"
"    }\n"
"    const init = new Array(16);\n"
"    for (let i = 0; i < 16; i++)\n"
"      init[i] = saltHex[i*4] | (saltHex[i*4+1] << 8) | (saltHex[i*4+2] << 16) | (saltHex[i*4+3] << 24);\n"
"    const mid = compress8(IV, init, 0, 64, FCS);\n"
"    const mask = computeMask(d);\n"
"    const msg = new Array(16).fill(0);\n"
"    for (let nonce = 0; nonce < 0xFFFFFFFF; nonce++) {\n"
"      msg[0] = 0; msg[1] = nonce;\n"
"      const h = compress8(mid, msg, 0, 8, FCE | FR);\n"
"      if ((h[0] & mask) === 0) {\n"
"        postMessage({hash: encodeHexLE(h), solution: nonce});\n"
"        return;\n"
"      }\n"
"    }\n"
"    postMessage({error: 'nonce space exhausted'});\n"
"  };\n"
"`;\n"
"const blob = new Blob([workerBody], {type: 'application/javascript'});\n"
"const w = new Worker(URL.createObjectURL(blob));\n"
"const bar = document.getElementById('bar');\n"
"let prog = 0;\n"
"const tick = setInterval(() => { prog = Math.min(90, prog + 7); bar.style.width = prog + '%'; }, 120);\n"
"w.onmessage = (e) => {\n"
"  clearInterval(tick);\n"
"  bar.style.width = '100%';\n"
"  if (e.data.error) { document.getElementById('err').textContent = e.data.error; return; }\n"
"  const f = document.createElement('form');\n"
"  f.method = 'POST'; f.action = '/answer';\n"
"  const fields = {response: e.data.hash, solution: e.data.solution,\n"
"                  nonce: xc.nonce, ts: xc.ts, signature: xc.signature,\n"
"                  redir: location.pathname + location.search + location.hash};\n"
"  for (const k in fields) {\n"
"    const i = document.createElement('input');\n"
"    i.type = 'hidden'; i.name = k; i.value = fields[k];\n"
"    f.appendChild(i);\n"
"  }\n"
"  document.body.appendChild(f);\n"
"  setTimeout(() => f.submit(), 150);\n"
"};\n"
"w.onerror = (e) => { clearInterval(tick); document.getElementById('err').textContent = 'worker error'; };\n"
"w.postMessage({merged: merged, difficulty: xc.difficulty});\n"
"</script>\n";

int
ratshield_page_challenge (request_st *r, const plugin_config *cfg,
                          const char *challenge, uint32_t nonce,
                          long long ts, const char *signature)
{
    buffer *html = buffer_init();

    buffer_append_string_len(html, CONST_STR_LEN(
      "<!DOCTYPE html>\n<html lang=\"zh\">\n<head>\n<meta charset=\"utf-8\">\n"
      "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n"
      "<title>"));
    rs_html_escape(html, BUF_PTR_LEN(cfg->title));
    buffer_append_string_len(html, CONST_STR_LEN(
      "</title>\n<style>\n"
      ":root { color-scheme: dark; }\n"
      "body { font-family: system-ui,sans-serif; background:#0d0d14; color:#e0e0e0;\n"
      "       display:flex; align-items:center; justify-content:center; height:100vh;\n"
      "       margin:0; }\n"
      "#box { text-align:center; max-width:420px; }\n"
      "h1 { font-size:1.3em; color:#3a7bd5; }\n"
      "#progress { width:100%; height:10px; background:#12121e; border-radius:5px;\n"
      "            overflow:hidden; margin:1.2em 0; }\n"
      "#bar { width:0; height:100%; background:#3a7bd5; transition:width .12s; }\n"
      "#err { color:#e05555; }\n"
      "</style>\n</head>\n<body>\n<div id=\"box\">\n<h1>"));
    rs_html_escape(html, BUF_PTR_LEN(cfg->title));
    buffer_append_string_len(html, CONST_STR_LEN(
      "</h1>\n<p id=\"status\">Verifying you are human, this may take a few seconds&hellip;</p>\n"
      "<div id=\"progress\"><div id=\"bar\"></div></div>\n"
      "<p id=\"err\" hidden></p>\n</div>\n"));

    /* x-challenge JSON 动态拼接(challenge/signature 受控 hex;数字字段) */
    char num[32];
    buffer_append_string_len(html, rs_page_pre, sizeof(rs_page_pre)-1);
    buffer_append_string_len(html, CONST_STR_LEN("{\"challenge\":\""));
    buffer_append_string(html, challenge);
    buffer_append_string_len(html, CONST_STR_LEN("\",\"difficulty\":"));
    snprintf(num, sizeof(num), "%d", cfg->difficulty);
    buffer_append_string(html, num);
    buffer_append_string_len(html, CONST_STR_LEN(",\"nonce\":"));
    snprintf(num, sizeof(num), "%u", nonce);
    buffer_append_string(html, num);
    buffer_append_string_len(html, CONST_STR_LEN(",\"ts\":"));
    snprintf(num, sizeof(num), "%lld", ts);
    buffer_append_string(html, num);
    buffer_append_string_len(html, CONST_STR_LEN(",\"signature\":\""));
    buffer_append_string(html, signature);
    buffer_append_string_len(html, CONST_STR_LEN("\"}"));
    buffer_append_string_len(html, rs_page_mid, sizeof(rs_page_mid)-1);
    buffer_append_string_len(html, CONST_STR_LEN("</body>\n</html>\n"));

    buffer *vb =
      http_header_response_set_ptr(r, HTTP_HEADER_CONTENT_TYPE,
                                   CONST_STR_LEN("Content-Type"));
    buffer_copy_string_len(vb, CONST_STR_LEN("text/html; charset=utf-8"));
    int rc = http_chunk_append_mem(r, BUF_PTR_LEN(html));
    buffer_free(html);
    if (0 != rc) return -1;
    r->http_status = 403;
    r->resp_body_finished = 1;
    return 0;
}

int
ratshield_page_error (request_st *r, const plugin_config *cfg, int status,
                      const char *reason)
{
    UNUSED(cfg);
    buffer *html = buffer_init();
    buffer_append_string_len(html, CONST_STR_LEN(
      "<!DOCTYPE html>\n<html lang=\"zh\"><head><meta charset=\"utf-8\">\n"
      "<title>Blocked</title></head><body style=\"font-family:system-ui;"
      "background:#0d0d14;color:#e0e0e0;text-align:center;padding-top:15vh\">\n"
      "<h1 style=\"color:#e05555\">Request blocked</h1>\n<p>reason: "));
    rs_html_escape(html, reason, (uint32_t)strlen(reason));
    buffer_append_string_len(html, CONST_STR_LEN("</p>\n</body></html>\n"));

    buffer *vb =
      http_header_response_set_ptr(r, HTTP_HEADER_CONTENT_TYPE,
                                   CONST_STR_LEN("Content-Type"));
    buffer_copy_string_len(vb, CONST_STR_LEN("text/html; charset=utf-8"));
    int rc = http_chunk_append_mem(r, BUF_PTR_LEN(html));
    buffer_free(html);
    if (0 != rc) return -1;
    r->http_status = status;
    r->resp_body_finished = 1;
    return 0;
}
