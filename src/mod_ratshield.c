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
 * mod_ratshield.c - mod_ratshield(老鼠盾)入口:配置加载 / hook 挂载
 *
 * hook 落点(1.4.84 实证,见插件手册第三节):
 *   handle_uri_clean     -> 挑战判定 / 白名单兜底 / 挑战页下发 / /answer 校验
 *   handle_trigger       -> 每秒过期清扫(阶段 5)
 *   handle_request_reset -> 请求级状态清理
 */

#include "first.h"

#include <time.h>

#include "base.h"
#include "buffer.h"
#include "http_chunk.h"
#include "http_header.h"
#include "http_kv.h"
#include "log.h"

#include "plugin.h"

#include "ratshield_internal.h"

INIT_FUNC(mod_ratshield_init);
FREE_FUNC(mod_ratshield_free);
SETDEFAULTS_FUNC(mod_ratshield_set_defaults);
SERVER_FUNC(mod_ratshield_worker_init);
REQUEST_FUNC(mod_ratshield_uri_clean);
SUBREQUEST_FUNC(mod_ratshield_subrequest);
REQUEST_FUNC(mod_ratshield_request_reset);
TRIGGER_FUNC(mod_ratshield_trigger);

static const plugin mod_ratshield_plugin = {
  .name                 = "ratshield",
  .version              = LIGHTTPD_VERSION_ID,
  .init                 = mod_ratshield_init,
  .cleanup              = mod_ratshield_free,
  .priv_defaults        = NULL,
  .set_defaults         = mod_ratshield_set_defaults,
  .worker_init          = mod_ratshield_worker_init,
  .handle_uri_clean     = mod_ratshield_uri_clean,
  .handle_subrequest    = mod_ratshield_subrequest,
  .handle_request_reset = mod_ratshield_request_reset,
  .handle_trigger       = mod_ratshield_trigger
};

INIT_FUNC(mod_ratshield_init) {
    plugin_data * const pd = ck_calloc(1, sizeof(plugin_data));
    pd->self = &mod_ratshield_plugin;
    return pd;
}

FREE_FUNC(mod_ratshield_free) {
    plugin_data * const p = p_d;
    ratshield_key_free(&p->rt);
    ratshield_whitelist_free(&p->rt);
    ratshield_redis_close(&p->rt);
}

/* ---- 配置 merge（全局上下文 -> defaults;条件上下文 patch 复用同函数）---- */
static void mod_ratshield_merge_config_cpv (plugin_config * const pconf,
                                            const config_plugin_value_t * const cpv) {
    switch (cpv->k_id) { /* index into cpk[] */
      case 0: /* ratshield.enabled */
        pconf->enabled = (int)cpv->v.u;
        break;
      case 1: /* ratshield.difficulty */
        pconf->difficulty = (int)cpv->v.u;
        break;
      case 2: /* ratshield.max-difficulty */
        pconf->max_difficulty = (int)cpv->v.u;
        break;
      case 3: /* ratshield.access-per-approval */
        pconf->access_per_approval = (int)cpv->v.u;
        break;
      case 4: /* ratshield.max-pending */
        pconf->max_pending = (int)cpv->v.u;
        break;
      case 5: /* ratshield.cookie-name */
        pconf->cookie_name = cpv->v.b;
        break;
      case 6: /* ratshield.title */
        pconf->title = cpv->v.b;
        break;
      case 7: /* ratshield.key-file */
        pconf->key_file = cpv->v.b;
        break;
      case 8: /* ratshield.redis-host */
        pconf->redis_host = cpv->v.b;
        break;
      case 9: /* ratshield.redis-port */
        pconf->redis_port = cpv->v.u;
        break;
      case 10: /* ratshield.approval-ttl */
        pconf->approval_ttl = (int)cpv->v.u;
        break;
      case 11: /* ratshield.pending-ttl */
        pconf->pending_ttl = (int)cpv->v.u;
        break;
      case 12: /* ratshield.block-ttl */
        pconf->block_ttl = (int)cpv->v.u;
        break;
      case 13: /* ratshield.nonce-ttl */
        pconf->nonce_ttl = (int)cpv->v.u;
        break;
      case 14: /* ratshield.ts-window */
        pconf->ts_window = (int)cpv->v.u;
        break;
      case 15: /* ratshield.v4-prefix */
        pconf->v4_prefix = (int)cpv->v.u;
        break;
      case 16: /* ratshield.v6-prefix */
        pconf->v6_prefix = (int)cpv->v.u;
        break;
      case 17: /* ratshield.redis-db */
        pconf->redis_db = (int)cpv->v.u;
        break;
      default: /* should not happen */
        break;
    }
}

SETDEFAULTS_FUNC(mod_ratshield_set_defaults) {
    static const config_plugin_keys_t cpk[] = {
      { CONST_STR_LEN("ratshield.enabled"),
        T_CONFIG_BOOL,
        T_CONFIG_SCOPE_CONNECTION }
     ,{ CONST_STR_LEN("ratshield.difficulty"),
        T_CONFIG_INT,
        T_CONFIG_SCOPE_CONNECTION }
     ,{ CONST_STR_LEN("ratshield.max-difficulty"),
        T_CONFIG_INT,
        T_CONFIG_SCOPE_CONNECTION }
     ,{ CONST_STR_LEN("ratshield.access-per-approval"),
        T_CONFIG_INT,
        T_CONFIG_SCOPE_CONNECTION }
     ,{ CONST_STR_LEN("ratshield.max-pending"),
        T_CONFIG_INT,
        T_CONFIG_SCOPE_CONNECTION }
     ,{ CONST_STR_LEN("ratshield.cookie-name"),
        T_CONFIG_STRING,
        T_CONFIG_SCOPE_CONNECTION }
     ,{ CONST_STR_LEN("ratshield.title"),
        T_CONFIG_STRING,
        T_CONFIG_SCOPE_CONNECTION }
     ,{ CONST_STR_LEN("ratshield.key-file"),
        T_CONFIG_STRING,
        T_CONFIG_SCOPE_CONNECTION }
     ,{ CONST_STR_LEN("ratshield.redis-host"),
        T_CONFIG_STRING,
        T_CONFIG_SCOPE_CONNECTION }
     ,{ CONST_STR_LEN("ratshield.redis-port"),
        T_CONFIG_INT,
        T_CONFIG_SCOPE_CONNECTION }
     ,{ CONST_STR_LEN("ratshield.redis-db"),
        T_CONFIG_INT,
        T_CONFIG_SCOPE_CONNECTION }
     ,{ CONST_STR_LEN("ratshield.approval-ttl"),
        T_CONFIG_INT,
        T_CONFIG_SCOPE_CONNECTION }
     ,{ CONST_STR_LEN("ratshield.pending-ttl"),
        T_CONFIG_INT,
        T_CONFIG_SCOPE_CONNECTION }
     ,{ CONST_STR_LEN("ratshield.block-ttl"),
        T_CONFIG_INT,
        T_CONFIG_SCOPE_CONNECTION }
     ,{ CONST_STR_LEN("ratshield.nonce-ttl"),
        T_CONFIG_INT,
        T_CONFIG_SCOPE_CONNECTION }
     ,{ CONST_STR_LEN("ratshield.ts-window"),
        T_CONFIG_INT,
        T_CONFIG_SCOPE_CONNECTION }
     ,{ CONST_STR_LEN("ratshield.v4-prefix"),
        T_CONFIG_INT,
        T_CONFIG_SCOPE_CONNECTION }
     ,{ CONST_STR_LEN("ratshield.v6-prefix"),
        T_CONFIG_INT,
        T_CONFIG_SCOPE_CONNECTION }
     ,{ NULL, 0,
        T_CONFIG_UNSET,
        T_CONFIG_SCOPE_UNSET }
    };

    plugin_data * const p = p_d;
    if (!config_plugin_values_init(srv, p, cpk, "mod_ratshield"))
        return HANDLER_ERROR;

    /* 默认值(对齐 cerberus core/config.go Provision) */
    plugin_config defaults;
    memset(&defaults, 0, sizeof(defaults));
    defaults.enabled              = 1;
    defaults.difficulty           = RS_DEFAULT_DIFFICULTY;
    defaults.max_difficulty       = RS_DEFAULT_MAX_DIFFICULTY;
    defaults.access_per_approval  = RS_DEFAULT_ACCESS_PER_APPROVAL;
    defaults.max_pending          = RS_DEFAULT_MAX_PENDING;
    {
        buffer *cookie_name = buffer_init();
        buffer_copy_string_len(cookie_name, CONST_STR_LEN(RS_COOKIE_NAME_DEFAULT));
        defaults.cookie_name = cookie_name;
        defaults.title       = buffer_init();
        defaults.key_file    = buffer_init();
        buffer *redis_host = buffer_init();
        buffer_copy_string_len(redis_host, CONST_STR_LEN("127.0.0.1"));
        defaults.redis_host = redis_host;
    }
    defaults.redis_port           = 6379;
    defaults.redis_db             = RS_DEFAULT_REDIS_DB;
    defaults.approval_ttl         = RS_DEFAULT_APPROVAL_TTL;
    defaults.pending_ttl          = RS_DEFAULT_PENDING_TTL;
    defaults.block_ttl            = RS_DEFAULT_BLOCK_TTL;
    defaults.nonce_ttl            = RS_DEFAULT_NONCE_TTL;
    defaults.ts_window            = RS_DEFAULT_TS_WINDOW;
    defaults.v4_prefix            = RS_DEFAULT_V4_PREFIX;
    defaults.v6_prefix            = RS_DEFAULT_V6_PREFIX;

    /* 遍历校验(含空全局上下文跳过) */
    for (int i = !p->cvlist[0].v.u2[1]; i < p->nconfig; ++i) {
        const config_plugin_value_t *cpv = p->cvlist + p->cvlist[i].v.u2[0];
        for (; -1 != cpv->k_id; ++cpv) {
            switch (cpv->k_id) {
              case 1: /* difficulty ∈ [1,16] */
                if (cpv->v.u < 1 || cpv->v.u > RS_MAX_SUPPORTED_DIFFICULTY) {
                    log_error(srv->errh, __FILE__, __LINE__,
                              "ratshield.difficulty must be in [1,%d]",
                              RS_MAX_SUPPORTED_DIFFICULTY);
                    return HANDLER_ERROR;
                }
                break;
              case 2: /* max-difficulty 为 0 或 >= difficulty,且 <= 16 */
                if (cpv->v.u != 0
                    && (cpv->v.u < 1 || cpv->v.u > RS_MAX_SUPPORTED_DIFFICULTY)) {
                    log_error(srv->errh, __FILE__, __LINE__,
                              "ratshield.max-difficulty must be 0 or in [1,%d]",
                              RS_MAX_SUPPORTED_DIFFICULTY);
                    return HANDLER_ERROR;
                }
                break;
              case 3: /* access-per-approval >= 1 */
                if (cpv->v.u < 1) {
                    log_error(srv->errh, __FILE__, __LINE__,
                              "ratshield.access-per-approval must be >= 1");
                    return HANDLER_ERROR;
                }
                break;
              case 4: /* max-pending >= 1 */
                if (cpv->v.u < 1) {
                    log_error(srv->errh, __FILE__, __LINE__,
                              "ratshield.max-pending must be >= 1");
                    return HANDLER_ERROR;
                }
                break;
              case 9: /* redis-port 1..65535 */
                if (cpv->v.u < 1 || cpv->v.u > 65535) {
                    log_error(srv->errh, __FILE__, __LINE__,
                              "ratshield.redis-port must be in [1,65535]");
                    return HANDLER_ERROR;
                }
                break;
              case 15: /* v4-prefix 1..32 */
                if (cpv->v.u < 1 || cpv->v.u > 32) {
                    log_error(srv->errh, __FILE__, __LINE__,
                              "ratshield.v4-prefix must be in [1,32]");
                    return HANDLER_ERROR;
                }
                break;
              case 16: /* v6-prefix 1..64 */
                if (cpv->v.u < 1 || cpv->v.u > 64) {
                    log_error(srv->errh, __FILE__, __LINE__,
                              "ratshield.v6-prefix must be in [1,64]");
                    return HANDLER_ERROR;
                }
                break;
              case 17: /* redis-db >= 0(默认 15;db0 为生产业务常见默认库,勿混用) */
                if (cpv->v.u > 9999) {
                    log_error(srv->errh, __FILE__, __LINE__,
                              "ratshield.redis-db must be in [0,9999]");
                    return HANDLER_ERROR;
                }
                break;
              default:
                break;
            }
        }
    }

    /* 全局上下文 merge 进 defaults(循环遍历全部叶子指令;
     * helloworld 单指令"调用一次"形态不适用于多指令模块) */
    if (p->nconfig > 0 && p->cvlist->v.u2[1]) {
        const config_plugin_value_t *cpv = p->cvlist + p->cvlist->v.u2[0];
        for (; -1 != cpv->k_id; ++cpv)
            mod_ratshield_merge_config_cpv(&defaults, cpv);
    }

    /* 交叉校验:difficulty <= max_difficulty(0 视为 =difficulty,
     * 对齐 cerberus Provision:difficulty>max 且 <=16 时抬高 max) */
    if (defaults.max_difficulty == 0)
        defaults.max_difficulty = defaults.difficulty;
    else if (defaults.difficulty > defaults.max_difficulty) {
        if (defaults.difficulty <= RS_MAX_SUPPORTED_DIFFICULTY)
            defaults.max_difficulty = defaults.difficulty;
        else {
            log_error(srv->errh, __FILE__, __LINE__,
                      "ratshield.difficulty exceeds max-difficulty");
            return HANDLER_ERROR;
        }
    }

    /* key-file 必填(ES256 私钥 PEM;不配 = 启动即失败,防止静默裸奔) */
    if (defaults.enabled && buffer_is_blank(defaults.key_file)) {
        log_error(srv->errh, __FILE__, __LINE__,
                  "ratshield.key-file is required when ratshield.enabled");
        return HANDLER_ERROR;
    }

    /* 空白 title 填默认 */
    if (buffer_is_blank(defaults.title))
        buffer_copy_string_len((buffer *)defaults.title, CONST_STR_LEN("ratshield"));

    p->defaults = defaults;
    return HANDLER_GO_ON;
}

SERVER_FUNC(mod_ratshield_worker_init) {
    /* 每 worker 运行时:密钥加载 / Redis 连接 / 白名单编译
     * (阶段 3-5 填实;阶段 1 密钥加载已可挂载验证) */
    plugin_data * const p = p_d;
    const plugin_config * const cfg = &p->defaults;

    if (!cfg->enabled)
        return HANDLER_GO_ON;

    if (0 != ratshield_key_load(&p->rt, cfg->key_file, srv->errh))
        return HANDLER_ERROR;

    /* Redis 连接失败不阻塞启动——运行时按请求降级重连 */
    if (0 != ratshield_redis_connect(&p->rt, cfg, srv->errh))
        log_error(srv->errh, __FILE__, __LINE__,
                  "ratshield redis unavailable at startup; retrying per request");

    return HANDLER_GO_ON;
}

REQUEST_FUNC(mod_ratshield_uri_clean) {
    /* 挑战判定主入口:/answer 端点 -> 白名单兜底 -> 诊断探针 -> 挑战下发 */
    plugin_data * const p = p_d;
    if (!p->defaults.enabled)
        return HANDLER_GO_ON;

    /* /answer 端点(PoW 解提交;端点判定优先于白名单):
     * 设 handler_module(跳过物理路径检查避免 404)后交 subrequest hook
     * 处理——body 等待(WAIT_FOR_EVENT)需在 subrequest 阶段(mod_echo 范式) */
    if (r->http_method == HTTP_METHOD_POST
        && buffer_eq_slen(&r->uri.path, CONST_STR_LEN("/answer"))) {
        if (NULL == r->handler_module)
            r->handler_module = (plugin_data_base *)p_d;
        return HANDLER_GO_ON;
    }

    /* 白名单兜底判定:命中放行(与 haproxy ACL 同表,防配置漂移) */
    const char *wl = ratshield_whitelist_match(r, &p->rt);
    if (wl) {
        log_debug(r->conf.errh, __FILE__, __LINE__,
                  "mod_ratshield: whitelist hit class=%s uri=%.*s",
                  wl, (int)buffer_clen(&r->uri.path), r->uri.path.ptr);
        return HANDLER_GO_ON;
    }

    /* 诊断探针(放行) */
    if (buffer_eq_slen(&r->uri.path, CONST_STR_LEN("/ratshield-status"))) {
        buffer * const vb =
          http_header_response_set_ptr(r, HTTP_HEADER_CONTENT_TYPE,
                                       CONST_STR_LEN("Content-Type"));
        buffer_copy_string_len(vb, CONST_STR_LEN("text/plain"));

        buffer *msg = buffer_init();
        buffer_append_string_len(msg, CONST_STR_LEN("mod_ratshield active\ndifficulty="));
        buffer_append_int(msg, p->defaults.difficulty);
        buffer_append_string_len(msg, CONST_STR_LEN("\nkey_fp="));
        buffer_append_string(msg, p->rt.fp_hex[0] ? p->rt.fp_hex : "(not loaded)");
        buffer_append_string_len(msg, CONST_STR_LEN("\n"));
        int rc = http_chunk_append_mem(r, BUF_PTR_LEN(msg));
        buffer_free(msg);
        if (0 != rc) {
            r->http_status = 500;
            r->resp_body_finished = 1;
            return HANDLER_FINISHED;
        }
        r->http_status = 200;
        r->resp_body_finished = 1;
        return HANDLER_FINISHED;
    }

    /* 其余未白名单流量:挑战页下发(cookie 验签属 haproxy 分流层,模块
     * 收到的流量按架构语义一律视为待挑战;带有效 cookie 的访问在部署态
     * 由 haproxy jwt_verify 放行,不会进入本路径) */
    return ratshield_challenge_handle(r, p_d);
}

SUBREQUEST_FUNC(mod_ratshield_subrequest) {
    /* handler_module 已设的请求经此继续:/answer 全流程(body 等待安全) */
    if (r->http_method == HTTP_METHOD_POST
        && buffer_eq_slen(&r->uri.path, CONST_STR_LEN("/answer")))
        return ratshield_answer_handle(r, p_d);
    return HANDLER_GO_ON;
}

REQUEST_FUNC(mod_ratshield_request_reset) {
    /* 请求级状态清理(阶段 5 填实) */
    UNUSED(r);
    UNUSED(p_d);
    return HANDLER_GO_ON;
}

TRIGGER_FUNC(mod_ratshield_trigger) {
    /* Redis 状态过期由 TTL 自管理;此处保留每秒触发点供后续清扫任务 */
    UNUSED(srv);
    UNUSED(p_d);
    return HANDLER_GO_ON;
}

__attribute_cold__
__declspec_dllexport__
int mod_ratshield_plugin_init(plugin *p);
int mod_ratshield_plugin_init(plugin *p) {
    memcpy(p, &mod_ratshield_plugin, sizeof(plugin));
    return 0;
}
