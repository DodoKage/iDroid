// SPDX-License-Identifier: GPL-3.0-or-later
#ifndef IDROID_APPLEAUTH_AUTH_PROTOCOL_H
#define IDROID_APPLEAUTH_AUTH_PROTOCOL_H

/*
 * The protocol implementation deliberately has no Darwin dependencies.  It is
 * used by the guest dylib and by host-side tests and daemons alike.
 */

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define IDROID_AUTH_DEFAULT_PORT 6969
#define IDROID_NAC_DEFAULT_PORT 19836
#define IDROID_FAIRPLAY_DEFAULT_PORT 6968
#define IDROID_AUTH_BACKOFF_MILLISECONDS 5000
#define IDROID_AUTH_LOG_LIMIT (512u * 1024u)
#define IDROID_AUTH_MAX_HEADER 16384u
#define IDROID_AUTH_MAX_BODY (8u * 1024u * 1024u)

/* A response owns body.  Always release it with idroid_http_response_free. */
typedef struct idroid_http_response {
    int status;
    char *body;
    size_t body_len;
    char content_type[128];
} idroid_http_response_t;

/* Ten headers returned by the Anisette loopback service. */
typedef struct idroid_anisette {
    char x_apple_i_md[2048];
    char x_apple_i_md_m[2048];
    char x_apple_i_md_rinfo[256];
    char x_apple_i_md_lu[256];
    char x_mme_device_id[256];
    char x_mme_client_info[2048];
    char x_apple_i_srl_no[256];
    char x_apple_i_timezone[256];
    char x_apple_locale[256];
    char x_apple_i_client_time[128];
} idroid_anisette_t;

typedef struct idroid_nac_response {
    char signature[8192];
    char session_info[8192];
} idroid_nac_response_t;

/* A monotonic, process-local fast-fail gate for unavailable host services. */
typedef struct idroid_auth_backoff {
    int64_t blocked_until_milliseconds;
    unsigned failures;
} idroid_auth_backoff_t;

/* Port helpers.  Invalid, missing, or out-of-range values return fallback. */
int idroid_auth_parse_port(const char *value, int fallback);
int idroid_auth_port_from_env(const char *variable, int fallback);
int idroid_auth_get_port(const char *variable, int fallback);
int idroid_auth_port(void);
int idroid_nac_port(void);
int idroid_fairplay_port(void);

/* Synchronous loopback HTTP/1.1 client.  host must be exactly 127.0.0.1. */
int idroid_http_request(const char *host, uint16_t port, const char *method,
                        const char *path, const void *request_body,
                        size_t request_body_len, const char *content_type,
                        int timeout_milliseconds, idroid_http_response_t *response);
int idroid_auth_http_request(uint16_t port, const char *method, const char *path,
                             const void *request_body, size_t request_body_len,
                             const char *content_type, int timeout_milliseconds,
                             idroid_http_response_t *response);
void idroid_http_response_free(idroid_http_response_t *response);

/* JSON and base64 helpers used by both compatibility and host code. */
int idroid_base64_encode(const uint8_t *input, size_t input_len, char **output,
                        size_t *output_len);
int idroid_base64_decode(const char *input, size_t input_len, uint8_t **output,
                        size_t *output_len);
int idroid_auth_parse_success(const char *json, size_t json_len);
int idroid_auth_parse_anisette_json(const char *json, size_t json_len,
                                    idroid_anisette_t *anisette);
int idroid_auth_parse_nac_json(const char *json, size_t json_len,
                               idroid_nac_response_t *nac);
int idroid_auth_build_json_request(const char *field, const uint8_t *payload,
                                   size_t payload_len, char **output,
                                   size_t *output_len);
int idroid_auth_build_reprovision_json(const uint8_t *payload, size_t payload_len,
                                       char **output, size_t *output_len);
int idroid_auth_build_absinthe_json(const uint8_t *payload, size_t payload_len,
                                    const char *session_info, char **output,
                                    size_t *output_len);

/* Short aliases kept for small guest callers. */
int idroid_parse_anisette_json(const char *json, size_t json_len,
                               idroid_anisette_t *anisette);
int idroid_parse_nac_response(const char *json, size_t json_len,
                              idroid_nac_response_t *nac);

void idroid_auth_backoff_init(idroid_auth_backoff_t *state);
int idroid_auth_backoff_ready(const idroid_auth_backoff_t *state,
                              int64_t now_milliseconds);
void idroid_auth_backoff_failure(idroid_auth_backoff_t *state,
                                 int64_t now_milliseconds);
void idroid_auth_backoff_success(idroid_auth_backoff_t *state);
int64_t idroid_auth_monotonic_milliseconds(void);

/* Process classification used by both the C interposer and ObjC layer. */
int idroid_auth_is_denied_proc(const char *process_name);
int idroid_auth_is_auth_proc(const char *process_name);
int idroid_auth_is_store_proc(const char *process_name);
int idroid_auth_is_install_proc(const char *process_name);
int idroid_auth_process_allowed(const char *process_name);
int idroid_auth_current_process_allowed(void);
/* True only for Apple/iCloud authentication and store hostnames. */
int idroid_auth_is_apple_auth_host(const char *host);

/* A redacting, rotating logger.  The path override is intended for tests. */
void idroid_auth_set_log_path(const char *path);
void idroid_auth_log(const char *level, const char *format, ...);

#ifdef __cplusplus
}
#endif
#endif
