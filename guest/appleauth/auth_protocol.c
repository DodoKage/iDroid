// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef _POSIX_C_SOURCE
#if defined(__APPLE__)
#ifndef _DARWIN_C_SOURCE
#define _DARWIN_C_SOURCE 1
#endif
#else
#define _POSIX_C_SOURCE 200809L
#endif
#endif

#include "auth_protocol.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

#define IDROID_HTTP_DEFAULT_TIMEOUT 1500
#define IDROID_HTTP_MAX_RAW (IDROID_AUTH_MAX_BODY + IDROID_AUTH_MAX_HEADER + 64u * 1024u)

static int64_t monotonic_milliseconds(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

int64_t idroid_auth_monotonic_milliseconds(void) {
    return monotonic_milliseconds();
}

static int is_ascii_digit_string(const char *value) {
    size_t i;
    if (value == NULL || *value == '\0') return 0;
    for (i = 0; value[i] != '\0'; ++i) {
        if (value[i] < '0' || value[i] > '9') return 0;
    }
    return 1;
}

int idroid_auth_parse_port(const char *value, int fallback) {
    unsigned long port;
    char *end;
    if (fallback < 1 || fallback > 65535) fallback = IDROID_AUTH_DEFAULT_PORT;
    if (!is_ascii_digit_string(value)) return fallback;
    errno = 0;
    port = strtoul(value, &end, 10);
    if (errno != 0 || end == NULL || *end != '\0' || port < 1 || port > 65535) {
        return fallback;
    }
    return (int)port;
}

int idroid_auth_port_from_env(const char *variable, int fallback) {
    const char *value;
    if (variable == NULL || *variable == '\0') return fallback;
    value = getenv(variable);
    return idroid_auth_parse_port(value, fallback);
}

int idroid_auth_get_port(const char *variable, int fallback) {
    return idroid_auth_port_from_env(variable, fallback);
}

int idroid_auth_port(void) {
    return idroid_auth_port_from_env("IDROID_APPLE_AUTH_PORT", IDROID_AUTH_DEFAULT_PORT);
}

int idroid_nac_port(void) {
    return idroid_auth_port_from_env("IDROID_APPLE_NAC_PORT", IDROID_NAC_DEFAULT_PORT);
}

int idroid_fairplay_port(void) {
    return idroid_auth_port_from_env("IDROID_APPLE_FAIRPLAY_PORT", IDROID_FAIRPLAY_DEFAULT_PORT);
}

static int deadline_remaining(int64_t deadline) {
    int64_t remaining = deadline - monotonic_milliseconds();
    if (remaining <= 0) return 0;
    if (remaining > 2147483647) return 2147483647;
    return (int)remaining;
}

static int wait_fd(int fd, short events, int64_t deadline) {
    struct pollfd pfd;
    int timeout;
    int result;
    pfd.fd = fd;
    pfd.events = events;
    pfd.revents = 0;
    timeout = deadline_remaining(deadline);
    if (timeout == 0) return -ETIMEDOUT;
    do {
        result = poll(&pfd, 1, timeout);
    } while (result < 0 && errno == EINTR);
    if (result == 0) return -ETIMEDOUT;
    if (result < 0) return -errno;
    if ((pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0 &&
        (pfd.revents & events) == 0) {
        /* A failed non-blocking connect reports POLLERR.  Let the caller read
         * SO_ERROR so callers receive ECONNREFUSED instead of a generic reset. */
        if ((events & POLLOUT) == 0) return -ECONNRESET;
    }
    return 0;
}

static int connect_loopback(uint16_t port, int timeout_milliseconds) {
    struct sockaddr_in address;
    int fd;
    int flags;
    int result;
    int error;
    socklen_t error_length;
    int64_t deadline;

    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -errno;
#ifdef SO_NOSIGPIPE
    {
        int no_sigpipe = 1;
        (void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &no_sigpipe, sizeof(no_sigpipe));
    }
#endif
    flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
        error = errno;
        close(fd);
        return -error;
    }
    memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_port = htons(port);
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    deadline = monotonic_milliseconds() + timeout_milliseconds;
    result = connect(fd, (const struct sockaddr *)&address, sizeof(address));
    if (result < 0 && errno != EINPROGRESS) {
        error = errno;
        close(fd);
        return -error;
    }
    if (result < 0) {
        result = wait_fd(fd, POLLOUT, deadline);
        if (result < 0) {
            close(fd);
            return result;
        }
        error_length = sizeof(error);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &error_length) != 0) {
            error = errno;
            close(fd);
            return -error;
        }
        if (error != 0) {
            close(fd);
            return -error;
        }
    }
    if (fcntl(fd, F_SETFL, flags) < 0) {
        error = errno;
        close(fd);
        return -error;
    }
    return fd;
}

static int send_all(int fd, const char *data, size_t length, int64_t deadline) {
    size_t sent = 0;
    while (sent < length) {
        ssize_t count;
        int ready = wait_fd(fd, POLLOUT, deadline);
        if (ready < 0) return ready;
        do {
            count = send(fd, data + sent, length - sent, MSG_NOSIGNAL);
        } while (count < 0 && errno == EINTR);
        if (count < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) continue;
            return -errno;
        }
        if (count == 0) return -EPIPE;
        sent += (size_t)count;
    }
    return 0;
}

static int append_bytes(char **buffer, size_t *length, size_t *capacity,
                        const char *data, size_t data_length) {
    size_t needed;
    size_t next;
    char *grown;
    if (data_length == 0) return 0;
    if (*length > IDROID_HTTP_MAX_RAW || data_length > IDROID_HTTP_MAX_RAW - *length) {
        return -EOVERFLOW;
    }
    needed = *length + data_length;
    if (needed <= *capacity) {
        memcpy(*buffer + *length, data, data_length);
        *length = needed;
        return 0;
    }
    next = *capacity == 0 ? 4096 : *capacity;
    while (next < needed) {
        if (next > IDROID_HTTP_MAX_RAW / 2) {
            next = IDROID_HTTP_MAX_RAW;
            break;
        }
        next *= 2;
    }
    grown = (char *)realloc(*buffer, next);
    if (grown == NULL) return -ENOMEM;
    *buffer = grown;
    *capacity = next;
    memcpy(*buffer + *length, data, data_length);
    *length = needed;
    return 0;
}

static const char *find_header_end(const char *data, size_t length) {
    size_t i;
    if (length < 4) return NULL;
    for (i = 3; i < length; ++i) {
        if (data[i - 3] == '\r' && data[i - 2] == '\n' &&
            data[i - 1] == '\r' && data[i] == '\n') {
            return data + i + 1;
        }
    }
    return NULL;
}

static int parse_decimal_size(const char *value, size_t length, size_t *result) {
    size_t i = 0;
    size_t number = 0;
    while (i < length && (value[i] == ' ' || value[i] == '\t')) ++i;
    if (i == length) return -EINVAL;
    for (; i < length && value[i] != ' ' && value[i] != '\t' && value[i] != '\r'; ++i) {
        unsigned digit;
        if (value[i] < '0' || value[i] > '9') return -EINVAL;
        digit = (unsigned)(value[i] - '0');
        if (number > (SIZE_MAX - digit) / 10) return -EOVERFLOW;
        number = number * 10 + digit;
    }
    while (i < length && (value[i] == ' ' || value[i] == '\t')) ++i;
    if (i != length) return -EINVAL;
    if (number > IDROID_AUTH_MAX_BODY) return -EOVERFLOW;
    *result = number;
    return 0;
}

static int parse_status_and_headers(const char *headers, size_t length, int *status,
                                    int *chunked, int *has_content_length,
                                    size_t *content_length, char *content_type,
                                    size_t content_type_size) {
    size_t line_start = 0;
    size_t line_end;
    int first_line = 1;
    *chunked = 0;
    *has_content_length = 0;
    *content_length = 0;
    content_type[0] = '\0';
    while (line_start < length) {
        const char *colon;
        size_t name_length;
        line_end = line_start;
        while (line_end + 1 < length &&
               !(headers[line_end] == '\r' && headers[line_end + 1] == '\n')) {
            ++line_end;
        }
        if (line_end + 1 >= length) return -EPROTO;
        if (first_line) {
            int parsed_status;
            size_t status_offset;
            if (line_end - line_start < 12 ||
                strncmp(headers + line_start, "HTTP/", 5) != 0) return -EPROTO;
            status_offset = line_start + 5;
            while (status_offset < line_end && headers[status_offset] != ' ') ++status_offset;
            while (status_offset < line_end && headers[status_offset] == ' ') ++status_offset;
            if (status_offset + 3 > line_end ||
                headers[status_offset] < '1' || headers[status_offset] > '9' ||
                headers[status_offset + 1] < '0' || headers[status_offset + 1] > '9' ||
                headers[status_offset + 2] < '0' || headers[status_offset + 2] > '9') return -EPROTO;
            parsed_status = (headers[status_offset] - '0') * 100 +
                            (headers[status_offset + 1] - '0') * 10 +
                            (headers[status_offset + 2] - '0');
            *status = parsed_status;
            first_line = 0;
        } else if (line_end == line_start) {
            return 0;
        } else {
            colon = (const char *)memchr(headers + line_start, ':', line_end - line_start);
            if (colon == NULL) return -EPROTO;
            name_length = (size_t)(colon - (headers + line_start));
            if (name_length == 14 && strncasecmp(headers + line_start, "Content-Length", 14) == 0) {
                int result = parse_decimal_size(colon + 1,
                                                line_end - (size_t)(colon + 1 - headers),
                                                content_length);
                if (result < 0) return result;
                *has_content_length = 1;
            } else if (name_length == 17 &&
                       strncasecmp(headers + line_start, "Transfer-Encoding", 17) == 0) {
                const char *value = colon + 1;
                size_t value_length = line_end - (size_t)(value - headers);
                size_t i;
                for (i = 0; i + 7 <= value_length; ++i) {
                    if (strncasecmp(value + i, "chunked", 7) == 0) {
                        *chunked = 1;
                        break;
                    }
                }
            } else if (name_length == 12 &&
                       strncasecmp(headers + line_start, "Content-Type", 12) == 0) {
                const char *value = colon + 1;
                size_t value_length = line_end - (size_t)(value - headers);
                while (value_length > 0 && (*value == ' ' || *value == '\t')) {
                    ++value;
                    --value_length;
                }
                if (value_length >= content_type_size) value_length = content_type_size - 1;
                memcpy(content_type, value, value_length);
                content_type[value_length] = '\0';
            }
        }
        line_start = line_end + 2;
    }
    return -EPROTO;
}

/* Returns 1 when a complete chunked body is present, 0 while incomplete. */
static int decode_chunked_body(const char *body, size_t length, char **decoded,
                               size_t *decoded_length) {
    size_t cursor = 0;
    size_t output_length = 0;
    size_t output_capacity = 0;
    char *output = NULL;
    while (1) {
        size_t line_end = cursor;
        size_t chunk_size = 0;
        int have_digit = 0;
        while (line_end + 1 < length &&
               !(body[line_end] == '\r' && body[line_end + 1] == '\n')) ++line_end;
        if (line_end + 1 >= length) {
            free(output);
            return 0;
        }
        while (cursor < line_end && (body[cursor] == ' ' || body[cursor] == '\t')) ++cursor;
        for (; cursor < line_end && body[cursor] != ';'; ++cursor) {
            unsigned digit;
            if (body[cursor] >= '0' && body[cursor] <= '9') digit = (unsigned)(body[cursor] - '0');
            else if (body[cursor] >= 'a' && body[cursor] <= 'f') digit = (unsigned)(body[cursor] - 'a' + 10);
            else if (body[cursor] >= 'A' && body[cursor] <= 'F') digit = (unsigned)(body[cursor] - 'A' + 10);
            else {
                free(output);
                return -EPROTO;
            }
            have_digit = 1;
            if (chunk_size > (IDROID_AUTH_MAX_BODY - digit) / 16) {
                free(output);
                return -EOVERFLOW;
            }
            chunk_size = chunk_size * 16 + digit;
        }
        if (!have_digit) {
            free(output);
            return -EPROTO;
        }
        cursor = line_end + 2;
        if (chunk_size > IDROID_AUTH_MAX_BODY - output_length) {
            free(output);
            return -EOVERFLOW;
        }
        if (chunk_size == 0) {
            /* The zero-size chunk has no data CRLF of its own.  Its following
             * CRLF is the empty trailer section, or the first trailer line. */
            while (1) {
                size_t trailer_end = cursor;
                while (trailer_end + 1 < length &&
                       !(body[trailer_end] == '\r' && body[trailer_end + 1] == '\n')) ++trailer_end;
                if (trailer_end + 1 >= length) {
                    free(output);
                    return 0;
                }
                if (trailer_end == cursor) {
                    *decoded = output;
                    *decoded_length = output_length;
                    return 1;
                }
                cursor = trailer_end + 2;
            }
        }
        if (length - cursor < chunk_size + 2) {
            free(output);
            return 0;
        }
        if (body[cursor + chunk_size] != '\r' || body[cursor + chunk_size + 1] != '\n') {
            free(output);
            return -EPROTO;
        }
        {
            int result = append_bytes(&output, &output_length, &output_capacity,
                                      body + cursor, chunk_size);
            if (result < 0) {
                free(output);
                return result;
            }
        }
        cursor += chunk_size + 2;
    }
}

void idroid_http_response_free(idroid_http_response_t *response) {
    if (response == NULL) return;
    free(response->body);
    memset(response, 0, sizeof(*response));
}

int idroid_http_request(const char *host, uint16_t port, const char *method,
                        const char *path, const void *request_body,
                        size_t request_body_len, const char *content_type,
                        int timeout_milliseconds, idroid_http_response_t *response) {
    int fd = -1;
    int result;
    int64_t deadline;
    char *request = NULL;
    size_t request_length;
    size_t request_capacity;
    char *raw = NULL;
    size_t raw_length = 0;
    size_t raw_capacity = 0;
    const char *header_end;
    size_t header_length;
    const char *body_start;
    size_t body_length;
    int status = 0;
    int chunked = 0;
    int has_content_length = 0;
    size_t content_length = 0;
    char response_content_type[sizeof(response->content_type)];
    char *decoded = NULL;
    size_t decoded_length = 0;

    if (response == NULL || host == NULL || method == NULL || path == NULL ||
        (request_body_len != 0 && request_body == NULL)) return -EINVAL;
    memset(response, 0, sizeof(*response));
    if (strcmp(host, "127.0.0.1") != 0 || port == 0 || method[0] == '\0' ||
        path[0] != '/' || strchr(method, '\r') != NULL || strchr(method, '\n') != NULL ||
        strchr(path, '\r') != NULL || strchr(path, '\n') != NULL) return -EINVAL;
    if (timeout_milliseconds <= 0) timeout_milliseconds = IDROID_HTTP_DEFAULT_TIMEOUT;
    if (timeout_milliseconds > 30000) timeout_milliseconds = 30000;
    if (content_type == NULL) content_type = "application/json";
    if (strchr(content_type, '\r') != NULL || strchr(content_type, '\n') != NULL) return -EINVAL;

    request_capacity = strlen(method) + strlen(path) + strlen(content_type) + request_body_len + 256;
    if (request_capacity < request_body_len || request_capacity > IDROID_HTTP_MAX_RAW) return -EOVERFLOW;
    request = (char *)malloc(request_capacity);
    if (request == NULL) return -ENOMEM;
    request_length = (size_t)snprintf(request, request_capacity,
                                      "%s %s HTTP/1.1\r\nHost: 127.0.0.1:%u\r\n"
                                      "Connection: close\r\nContent-Type: %s\r\n"
                                      "Content-Length: %zu\r\n\r\n",
                                      method, path, (unsigned)port, content_type, request_body_len);
    if (request_length >= request_capacity || request_body_len > request_capacity - request_length) {
        free(request);
        return -EOVERFLOW;
    }
    if (request_body_len != 0) {
        memcpy(request + request_length, request_body, request_body_len);
        request_length += request_body_len;
    }
    deadline = monotonic_milliseconds() + timeout_milliseconds;
    fd = connect_loopback(port, timeout_milliseconds);
    if (fd < 0) {
        free(request);
        return fd;
    }
    result = send_all(fd, request, request_length, deadline);
    free(request);
    if (result < 0) {
        close(fd);
        return result;
    }
    while (1) {
        char chunk[8192];
        ssize_t count;
        result = wait_fd(fd, POLLIN, deadline);
        if (result < 0) {
            free(raw);
            close(fd);
            return result;
        }
        do {
            count = recv(fd, chunk, sizeof(chunk), 0);
        } while (count < 0 && errno == EINTR);
        if (count < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) continue;
            result = -errno;
            free(raw);
            close(fd);
            return result;
        }
        if (count == 0) break;
        result = append_bytes(&raw, &raw_length, &raw_capacity, chunk, (size_t)count);
        if (result < 0) {
            free(raw);
            close(fd);
            return result;
        }
        header_end = find_header_end(raw, raw_length);
        if (header_end == NULL) continue;
        header_length = (size_t)(header_end - raw);
        result = parse_status_and_headers(raw, header_length, &status, &chunked,
                                          &has_content_length, &content_length,
                                          response_content_type,
                                          sizeof(response_content_type));
        if (result < 0) {
            free(raw);
            close(fd);
            return result;
        }
        body_start = header_end;
        body_length = raw_length - (size_t)(body_start - raw);
        if (has_content_length && body_length >= content_length) break;
        if (chunked) {
            char *chunked_decoded = NULL;
            size_t chunked_length = 0;
            int complete = decode_chunked_body(body_start, body_length,
                                              &chunked_decoded, &chunked_length);
            free(chunked_decoded);
            if (complete < 0) {
                free(raw);
                close(fd);
                return complete;
            }
            if (complete == 1) break;
        }
    }
    close(fd);
    header_end = find_header_end(raw, raw_length);
    if (header_end == NULL) {
        free(raw);
        return -EPROTO;
    }
    header_length = (size_t)(header_end - raw);
    result = parse_status_and_headers(raw, header_length, &status, &chunked,
                                      &has_content_length, &content_length,
                                      response_content_type,
                                      sizeof(response_content_type));
    if (result < 0) {
        free(raw);
        return result;
    }
    body_start = header_end;
    body_length = raw_length - (size_t)(body_start - raw);
    if (chunked) {
        result = decode_chunked_body(body_start, body_length, &decoded, &decoded_length);
        if (result != 1) {
            free(raw);
            return result == 0 ? -EPROTO : result;
        }
    } else {
        if (has_content_length) {
            if (body_length < content_length) {
                free(raw);
                return -EPROTO;
            }
            body_length = content_length;
        }
        if (body_length > IDROID_AUTH_MAX_BODY) {
            free(raw);
            return -EOVERFLOW;
        }
        decoded = (char *)malloc(body_length + 1);
        if (decoded == NULL) {
            free(raw);
            return -ENOMEM;
        }
        if (body_length != 0) memcpy(decoded, body_start, body_length);
        decoded[body_length] = '\0';
        decoded_length = body_length;
    }
    free(raw);
    response->status = status;
    response->body = decoded;
    response->body_len = decoded_length;
    memcpy(response->content_type, response_content_type, sizeof(response->content_type));
    response->content_type[sizeof(response->content_type) - 1] = '\0';
    return 0;
}

int idroid_auth_http_request(uint16_t port, const char *method, const char *path,
                             const void *request_body, size_t request_body_len,
                             const char *content_type, int timeout_milliseconds,
                             idroid_http_response_t *response) {
    return idroid_http_request("127.0.0.1", port, method, path, request_body,
                               request_body_len, content_type, timeout_milliseconds,
                               response);
}

static const char base64_alphabet[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

int idroid_base64_encode(const uint8_t *input, size_t input_len, char **output,
                        size_t *output_len) {
    size_t encoded_length;
    size_t i;
    size_t cursor = 0;
    char *result;
    if (output == NULL || output_len == NULL || (input_len != 0 && input == NULL)) return -EINVAL;
    if (input_len > SIZE_MAX - 2 || (input_len + 2) / 3 > SIZE_MAX / 4) return -EOVERFLOW;
    encoded_length = ((input_len + 2) / 3) * 4;
    result = (char *)malloc(encoded_length + 1);
    if (result == NULL) return -ENOMEM;
    for (i = 0; i + 3 <= input_len; i += 3) {
        uint32_t value = ((uint32_t)input[i] << 16) |
                         ((uint32_t)input[i + 1] << 8) | input[i + 2];
        result[cursor++] = base64_alphabet[(value >> 18) & 63];
        result[cursor++] = base64_alphabet[(value >> 12) & 63];
        result[cursor++] = base64_alphabet[(value >> 6) & 63];
        result[cursor++] = base64_alphabet[value & 63];
    }
    if (i < input_len) {
        uint32_t value = (uint32_t)input[i] << 16;
        result[cursor++] = base64_alphabet[(value >> 18) & 63];
        if (i + 1 < input_len) {
            value |= (uint32_t)input[i + 1] << 8;
            result[cursor++] = base64_alphabet[(value >> 12) & 63];
            result[cursor++] = base64_alphabet[(value >> 6) & 63];
            result[cursor++] = '=';
        } else {
            result[cursor++] = base64_alphabet[(value >> 12) & 63];
            result[cursor++] = '=';
            result[cursor++] = '=';
        }
    }
    result[cursor] = '\0';
    *output = result;
    *output_len = cursor;
    return 0;
}

static int base64_value(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

int idroid_base64_decode(const char *input, size_t input_len, uint8_t **output,
                        size_t *output_len) {
    size_t useful = 0;
    size_t i;
    size_t cursor = 0;
    size_t decoded_capacity;
    uint8_t *result;
    if (output == NULL || output_len == NULL || (input_len != 0 && input == NULL)) return -EINVAL;
    for (i = 0; i < input_len; ++i) {
        if (!isspace((unsigned char)input[i])) ++useful;
    }
    if (useful == 0) {
        result = (uint8_t *)malloc(1);
        if (result == NULL) return -ENOMEM;
        *output = result;
        *output_len = 0;
        return 0;
    }
    if (useful % 4 != 0) return -EINVAL;
    if (useful / 4 > SIZE_MAX / 3) return -EOVERFLOW;
    decoded_capacity = (useful / 4) * 3;
    result = (uint8_t *)malloc(decoded_capacity == 0 ? 1 : decoded_capacity);
    if (result == NULL) return -ENOMEM;
    {
        char quartet[4];
        size_t q = 0;
        int finished = 0;
        for (i = 0; i < input_len; ++i) {
            char c = input[i];
            int a, b, d, e;
            if (isspace((unsigned char)c)) continue;
            if (finished) {
                free(result);
                return -EINVAL;
            }
            quartet[q++] = c;
            if (q != 4) continue;
            a = base64_value(quartet[0]);
            b = base64_value(quartet[1]);
            d = quartet[2] == '=' ? -2 : base64_value(quartet[2]);
            e = quartet[3] == '=' ? -2 : base64_value(quartet[3]);
            if (a < 0 || b < 0 || d == -1 || e == -1 ||
                (d == -2 && e != -2)) {
                free(result);
                return -EINVAL;
            }
            result[cursor++] = (uint8_t)((a << 2) | (b >> 4));
            if (d == -2) {
                if ((b & 15) != 0) {
                    free(result);
                    return -EINVAL;
                }
                finished = 1;
            } else {
                result[cursor++] = (uint8_t)((b << 4) | (d >> 2));
                if (e == -2) {
                    if ((d & 3) != 0) {
                        free(result);
                        return -EINVAL;
                    }
                    finished = 1;
                } else {
                    result[cursor++] = (uint8_t)((d << 6) | e);
                }
            }
            q = 0;
        }
        if (q != 0) {
            free(result);
            return -EINVAL;
        }
    }
    *output = result;
    *output_len = cursor;
    return 0;
}

static int json_hex_value(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int json_append_char(char *out, size_t cap, size_t *length, char value) {
    if (*length + 1 >= cap) return -EOVERFLOW;
    out[(*length)++] = value;
    return 0;
}

static int json_parse_string(const char **cursor, const char *end, char *out,
                             size_t out_capacity) {
    const char *p = *cursor;
    size_t length = 0;
    int result;
    if (p >= end || *p != '"') return -EINVAL;
    ++p;
    while (p < end) {
        unsigned codepoint;
        if (*p == '"') {
            out[length] = '\0';
            *cursor = p + 1;
            return 0;
        }
        if ((unsigned char)*p < 0x20) return -EINVAL;
        if (*p != '\\') {
            result = json_append_char(out, out_capacity, &length, *p++);
            if (result < 0) return result;
            continue;
        }
        ++p;
        if (p >= end) return -EINVAL;
        switch (*p++) {
            case '"': result = json_append_char(out, out_capacity, &length, '"'); break;
            case '\\': result = json_append_char(out, out_capacity, &length, '\\'); break;
            case '/': result = json_append_char(out, out_capacity, &length, '/'); break;
            case 'b': result = json_append_char(out, out_capacity, &length, '\b'); break;
            case 'f': result = json_append_char(out, out_capacity, &length, '\f'); break;
            case 'n': result = json_append_char(out, out_capacity, &length, '\n'); break;
            case 'r': result = json_append_char(out, out_capacity, &length, '\r'); break;
            case 't': result = json_append_char(out, out_capacity, &length, '\t'); break;
            case 'u':
                if (end - p < 4) return -EINVAL;
                {
                    int h0 = json_hex_value(p[0]);
                    int h1 = json_hex_value(p[1]);
                    int h2 = json_hex_value(p[2]);
                    int h3 = json_hex_value(p[3]);
                    if (h0 < 0 || h1 < 0 || h2 < 0 || h3 < 0) return -EINVAL;
                    codepoint = (unsigned)((h0 << 12) | (h1 << 8) | (h2 << 4) | h3);
                    p += 4;
                    if (codepoint < 0x80) {
                        result = json_append_char(out, out_capacity, &length, (char)codepoint);
                    } else if (codepoint < 0x800) {
                        result = json_append_char(out, out_capacity, &length,
                                                  (char)(0xc0 | (codepoint >> 6)));
                        if (result == 0) result = json_append_char(out, out_capacity, &length,
                                                                     (char)(0x80 | (codepoint & 63)));
                    } else {
                        result = json_append_char(out, out_capacity, &length,
                                                  (char)(0xe0 | (codepoint >> 12)));
                        if (result == 0) result = json_append_char(out, out_capacity, &length,
                                                                     (char)(0x80 | ((codepoint >> 6) & 63)));
                        if (result == 0) result = json_append_char(out, out_capacity, &length,
                                                                     (char)(0x80 | (codepoint & 63)));
                    }
                }
                break;
            default: return -EINVAL;
        }
        if (result < 0) return result;
    }
    return -EINVAL;
}

static void json_skip_space(const char **cursor, const char *end) {
    while (*cursor < end && isspace((unsigned char)**cursor)) ++*cursor;
}

static int json_skip_value(const char **cursor, const char *end, unsigned depth);

static int json_skip_compound(const char **cursor, const char *end, char open,
                              char close, unsigned depth) {
    int first = 1;
    ++*cursor;
    while (1) {
        json_skip_space(cursor, end);
        if (*cursor >= end) return -EINVAL;
        if (**cursor == close) {
            ++*cursor;
            return 0;
        }
        if (!first) {
            if (**cursor != ',') return -EINVAL;
            ++*cursor;
            json_skip_space(cursor, end);
        }
        if (open == '{') {
            char key[256];
            if (json_parse_string(cursor, end, key, sizeof(key)) < 0) return -EINVAL;
            json_skip_space(cursor, end);
            if (*cursor >= end || **cursor != ':') return -EINVAL;
            ++*cursor;
            json_skip_space(cursor, end);
        }
        if (json_skip_value(cursor, end, depth + 1) < 0) return -EINVAL;
        first = 0;
    }
}

static int json_skip_value(const char **cursor, const char *end, unsigned depth) {
    const char *start;
    if (depth > 16) return -ELOOP;
    json_skip_space(cursor, end);
    if (*cursor >= end) return -EINVAL;
    if (**cursor == '"') {
        ++*cursor;
        while (*cursor < end) {
            if ((unsigned char)**cursor < 0x20) return -EINVAL;
            if (**cursor == '\\') {
                ++*cursor;
                if (*cursor >= end) return -EINVAL;
                if (**cursor == 'u') {
                    size_t escape_index;
                    if (end - *cursor < 5) return -EINVAL;
                    for (escape_index = 1; escape_index < 5; ++escape_index) {
                        if (json_hex_value((*cursor)[escape_index]) < 0) return -EINVAL;
                    }
                    *cursor += 5;
                } else if (**cursor == '"' || **cursor == '\\' || **cursor == '/' ||
                           **cursor == 'b' || **cursor == 'f' || **cursor == 'n' ||
                           **cursor == 'r' || **cursor == 't') {
                    ++*cursor;
                } else {
                    return -EINVAL;
                }
            } else if (**cursor == '"') {
                ++*cursor;
                return 0;
            } else {
                ++*cursor;
            }
        }
        return -EINVAL;
    }
    if (**cursor == '{') return json_skip_compound(cursor, end, '{', '}', depth);
    if (**cursor == '[') return json_skip_compound(cursor, end, '[', ']', depth);
    start = *cursor;
    while (*cursor < end && **cursor != ',' && **cursor != '}' && **cursor != ']' &&
           !isspace((unsigned char)**cursor)) ++*cursor;
    if (*cursor == start) return -EINVAL;
    if ((size_t)(*cursor - start) == 0) return -EINVAL;
    return 0;
}

typedef struct json_field {
    const char *name;
    char *value;
    size_t value_capacity;
} json_field_t;

static int parse_known_object(const char *json, size_t json_len, json_field_t *fields,
                              size_t field_count) {
    const char *cursor = json;
    const char *end;
    int first = 1;
    int result;
    char key[256];
    size_t i;
    unsigned seen = 0;
    int ok = 0;
    if (json == NULL || field_count >= 32) return -EINVAL;
    end = json + json_len;
    json_skip_space(&cursor, end);
    if (cursor >= end || *cursor != '{') return -EINVAL;
    ++cursor;
    while (1) {
        json_skip_space(&cursor, end);
        if (cursor >= end) return -EINVAL;
        if (*cursor == '}') {
            ++cursor;
            break;
        }
        if (!first) {
            if (*cursor != ',') return -EINVAL;
            ++cursor;
            json_skip_space(&cursor, end);
        }
        result = json_parse_string(&cursor, end, key, sizeof(key));
        if (result < 0) return result;
        json_skip_space(&cursor, end);
        if (cursor >= end || *cursor != ':') return -EINVAL;
        ++cursor;
        json_skip_space(&cursor, end);
        if (strcmp(key, "ok") == 0) {
            if (ok || end - cursor < 4 || memcmp(cursor, "true", 4)) return -EINVAL;
            cursor += 4;
            ok = 1;
        } else {
            for (i = 0; i < field_count; ++i) {
                if (strcmp(key, fields[i].name) == 0) break;
            }
            if (i == field_count) {
                result = json_skip_value(&cursor, end, 0);
            } else {
                if (seen & (1u << i)) return -EINVAL;
                seen |= 1u << i;
                result = json_parse_string(&cursor, end, fields[i].value, fields[i].value_capacity);
            }
            if (result < 0) return result;
        }
        first = 0;
    }
    json_skip_space(&cursor, end);
    return cursor == end && ok && seen == (1u << field_count) - 1 ? 0 : -EINVAL;
}

int idroid_auth_parse_success(const char *json, size_t json_len) {
    return parse_known_object(json, json_len, NULL, 0);
}

int idroid_auth_parse_anisette_json(const char *json, size_t json_len,
                                    idroid_anisette_t *anisette) {
    if (anisette == NULL) return -EINVAL;
    json_field_t fields[] = {
        {"X-Apple-I-MD", anisette->x_apple_i_md, sizeof(anisette->x_apple_i_md)},
        {"X-Apple-I-MD-M", anisette->x_apple_i_md_m, sizeof(anisette->x_apple_i_md_m)},
        {"X-Apple-I-MD-RINFO", anisette->x_apple_i_md_rinfo, sizeof(anisette->x_apple_i_md_rinfo)},
        {"X-Apple-I-MD-LU", anisette->x_apple_i_md_lu, sizeof(anisette->x_apple_i_md_lu)},
        {"X-Mme-Device-Id", anisette->x_mme_device_id, sizeof(anisette->x_mme_device_id)},
        {"X-MMe-Client-Info", anisette->x_mme_client_info, sizeof(anisette->x_mme_client_info)},
        {"X-Apple-I-SRL-NO", anisette->x_apple_i_srl_no, sizeof(anisette->x_apple_i_srl_no)},
        {"X-Apple-I-TimeZone", anisette->x_apple_i_timezone, sizeof(anisette->x_apple_i_timezone)},
        {"X-Apple-Locale", anisette->x_apple_locale, sizeof(anisette->x_apple_locale)},
        {"X-Apple-I-Client-Time", anisette->x_apple_i_client_time, sizeof(anisette->x_apple_i_client_time)}
    };
    memset(anisette, 0, sizeof(*anisette));
    int result = parse_known_object(json, json_len, fields, sizeof(fields) / sizeof(fields[0]));
    if (result < 0) return result;
    return *anisette->x_apple_i_md && *anisette->x_apple_i_md_m ? 0 : -EINVAL;
}

int idroid_auth_parse_nac_json(const char *json, size_t json_len,
                               idroid_nac_response_t *nac) {
    if (nac == NULL) return -EINVAL;
    json_field_t fields[] = {
        {"signature", nac->signature, sizeof(nac->signature)},
        {"session_info", nac->session_info, sizeof(nac->session_info)}
    };
    memset(nac, 0, sizeof(*nac));
    int result = parse_known_object(json, json_len, fields, sizeof(fields) / sizeof(fields[0]));
    if (result < 0) return result;
    return *nac->signature && *nac->session_info ? 0 : -EINVAL;
}

int idroid_parse_anisette_json(const char *json, size_t json_len,
                               idroid_anisette_t *anisette) {
    return idroid_auth_parse_anisette_json(json, json_len, anisette);
}

int idroid_parse_nac_response(const char *json, size_t json_len,
                              idroid_nac_response_t *nac) {
    return idroid_auth_parse_nac_json(json, json_len, nac);
}

static int json_append_raw(char *output, size_t capacity, size_t *length,
                           const char *value) {
    size_t value_length;
    if (value == NULL) return -EINVAL;
    value_length = strlen(value);
    if (*length + value_length >= capacity) return -EOVERFLOW;
    memcpy(output + *length, value, value_length);
    *length += value_length;
    return 0;
}

static int json_append_escaped(char *output, size_t capacity, size_t *length,
                               const char *value) {
    const unsigned char *p = (const unsigned char *)value;
    if (value == NULL) return -EINVAL;
    while (*p != '\0') {
        const char *escape = NULL;
        char escaped[7];
        switch (*p) {
            case '"': escape = "\\\""; break;
            case '\\': escape = "\\\\"; break;
            case '\b': escape = "\\b"; break;
            case '\f': escape = "\\f"; break;
            case '\n': escape = "\\n"; break;
            case '\r': escape = "\\r"; break;
            case '\t': escape = "\\t"; break;
            default: break;
        }
        if (escape != NULL) {
            size_t n = strlen(escape);
            if (*length + n >= capacity) return -EOVERFLOW;
            memcpy(output + *length, escape, n);
            *length += n;
        } else if (*p < 0x20) {
            int n = snprintf(escaped, sizeof(escaped), "\\u%04x", *p);
            if (n < 0 || *length + (size_t)n >= capacity) return -EOVERFLOW;
            memcpy(output + *length, escaped, (size_t)n);
            *length += (size_t)n;
        } else {
            if (*length + 1 >= capacity) return -EOVERFLOW;
            output[(*length)++] = (char)*p;
        }
        ++p;
    }
    return 0;
}

int idroid_auth_build_json_request(const char *field, const uint8_t *payload,
                                   size_t payload_len, char **output,
                                   size_t *output_len) {
    char *encoded = NULL;
    size_t encoded_length = 0;
    size_t capacity;
    size_t cursor = 0;
    char *result;
    int status;
    if (field == NULL || *field == '\0' || output == NULL || output_len == NULL ||
        (payload_len != 0 && payload == NULL)) return -EINVAL;
    status = idroid_base64_encode(payload, payload_len, &encoded, &encoded_length);
    if (status < 0) return status;
    capacity = strlen(field) + encoded_length + 16;
    result = (char *)malloc(capacity);
    if (result == NULL) {
        free(encoded);
        return -ENOMEM;
    }
    result[cursor++] = '{';
    result[cursor++] = '"';
    status = json_append_escaped(result, capacity, &cursor, field);
    if (status == 0) status = json_append_raw(result, capacity, &cursor, "\":\"");
    if (status == 0) status = json_append_escaped(result, capacity, &cursor, encoded);
    if (status == 0) status = json_append_raw(result, capacity, &cursor, "\"}");
    if (status == 0) {
        result[cursor] = '\0';
        *output = result;
        *output_len = cursor;
    } else {
        free(result);
    }
    free(encoded);
    return status;
}

int idroid_auth_build_reprovision_json(const uint8_t *payload, size_t payload_len,
                                       char **output, size_t *output_len) {
    return idroid_auth_build_json_request("data", payload, payload_len, output, output_len);
}

int idroid_auth_build_absinthe_json(const uint8_t *payload, size_t payload_len,
                                    const char *session_info, char **output,
                                    size_t *output_len) {
    char *encoded = NULL;
    size_t encoded_length = 0;
    size_t capacity;
    size_t cursor = 0;
    char *result;
    int status;
    if (session_info == NULL || !*session_info)
        return idroid_auth_build_json_request("data", payload, payload_len, output, output_len);
    if (output == NULL || output_len == NULL ||
        (payload_len != 0 && payload == NULL)) return -EINVAL;
    status = idroid_base64_encode(payload, payload_len, &encoded, &encoded_length);
    if (status < 0) return status;
    capacity = encoded_length + strlen(session_info) * 2 + 64;
    result = (char *)malloc(capacity);
    if (result == NULL) {
        free(encoded);
        return -ENOMEM;
    }
    result[cursor++] = '{';
    result[cursor++] = '"';
    status = json_append_escaped(result, capacity, &cursor, "data");
    if (status == 0) status = json_append_raw(result, capacity, &cursor, "\":\"");
    if (status == 0) status = json_append_escaped(result, capacity, &cursor, encoded);
    if (status == 0) status = json_append_raw(result, capacity, &cursor, "\",\"session_info\":\"");
    if (status == 0) status = json_append_escaped(result, capacity, &cursor, session_info);
    if (status == 0) status = json_append_raw(result, capacity, &cursor, "\"}");
    if (status == 0) {
        result[cursor] = '\0';
        *output = result;
        *output_len = cursor;
    } else {
        free(result);
    }
    free(encoded);
    return status;
}

void idroid_auth_backoff_init(idroid_auth_backoff_t *state) {
    if (state == NULL) return;
    state->blocked_until_milliseconds = 0;
    state->failures = 0;
}

int idroid_auth_backoff_ready(const idroid_auth_backoff_t *state,
                              int64_t now_milliseconds) {
    if (state == NULL) return 1;
    return now_milliseconds >= state->blocked_until_milliseconds;
}

void idroid_auth_backoff_failure(idroid_auth_backoff_t *state,
                                 int64_t now_milliseconds) {
    if (state == NULL) return;
    if (state->failures != UINT_MAX) ++state->failures;
    if (now_milliseconds > INT64_MAX - IDROID_AUTH_BACKOFF_MILLISECONDS) {
        state->blocked_until_milliseconds = INT64_MAX;
    } else {
        state->blocked_until_milliseconds = now_milliseconds + IDROID_AUTH_BACKOFF_MILLISECONDS;
    }
}

void idroid_auth_backoff_success(idroid_auth_backoff_t *state) {
    if (state == NULL) return;
    state->blocked_until_milliseconds = 0;
    state->failures = 0;
}

static const char *process_basename(const char *process_name) {
    const char *slash;
    if (process_name == NULL) return "";
    slash = strrchr(process_name, '/');
    return slash == NULL ? process_name : slash + 1;
}

static int process_name_matches(const char *name, const char *const *names, size_t count) {
    const char *base = process_basename(name);
    size_t i;
    for (i = 0; i < count; ++i) {
        if (strcmp(base, names[i]) == 0) return 1;
    }
    return 0;
}

int idroid_auth_is_denied_proc(const char *process_name) {
    static const char *const denied[] = {
        "GSSCred", "usermanagerd", "logd", "notifyd", "launchd",
        "idroid-daemon", "idroid-installd"
    };
    return process_name_matches(process_name, denied, sizeof(denied) / sizeof(denied[0]));
}

int idroid_auth_is_auth_proc(const char *process_name) {
    static const char *const auth[] = {
        "akd", "adid", "accountsd", "appleaccountd", "cdpd", "mobileactivationd",
        "Preferences", "Setup", "PurpleBuddy", "cloudd", "apsd", "ind",
        "identityservicesd", "familycircled", "AuthenticationServicesAgent",
        "AuthKitUIService", "AuthenticationServicesUI", "AuthorizationPromptService"
    };
    if (idroid_auth_is_denied_proc(process_name)) return 0;
    return process_name_matches(process_name, auth, sizeof(auth) / sizeof(auth[0]));
}

int idroid_auth_is_store_proc(const char *process_name) {
    static const char *const store[] = {
        "AppStore", "appstored", "amsaccountsd", "itunesstored", "amsengagementd",
        "storekitd", "jetpackassetd", "MobileStore", "Weather", "weatherd",
        "WeatherWidget", "Stocks", "Music"
    };
    if (idroid_auth_is_denied_proc(process_name)) return 0;
    return process_name_matches(process_name, store, sizeof(store) / sizeof(store[0]));
}

int idroid_auth_is_install_proc(const char *process_name) {
    static const char *const install[] = {"installd"};
    if (idroid_auth_is_denied_proc(process_name)) return 0;
    return process_name_matches(process_name, install, sizeof(install) / sizeof(install[0]));
}

int idroid_auth_process_allowed(const char *process_name) {
    return idroid_auth_is_auth_proc(process_name) ||
           idroid_auth_is_store_proc(process_name) ||
           idroid_auth_is_install_proc(process_name);
}

int idroid_auth_is_apple_auth_host(const char *host) {
    char normalized[512];
    size_t length;
    size_t i;
    if (host == NULL || *host == '\0') return 0;
    length = strlen(host);
    while (length > 0 && host[length - 1] == '.') --length;
    if (length == 0 || length >= sizeof(normalized)) return 0;
    for (i = 0; i < length; ++i) {
        unsigned char c = (unsigned char)host[i];
        if (c == ':' || c == '/' || isspace(c)) return 0;
        normalized[i] = (char)tolower(c);
    }
    normalized[length] = '\0';
    if (strcmp(normalized, "gsa.apple.com") == 0 ||
        strcmp(normalized, "apple.com") == 0 ||
        strcmp(normalized, "icloud.com") == 0 ||
        strcmp(normalized, "icloud.com.cn") == 0) return 1;
    if (length > strlen(".apple.com") &&
        strcmp(normalized + length - strlen(".apple.com"), ".apple.com") == 0) return 1;
    if (length > strlen(".icloud.com") &&
        strcmp(normalized + length - strlen(".icloud.com"), ".icloud.com") == 0) return 1;
    if (length > strlen(".icloud.com.cn") &&
        strcmp(normalized + length - strlen(".icloud.com.cn"), ".icloud.com.cn") == 0) return 1;
    return 0;
}

int idroid_auth_current_process_allowed(void) {
#if defined(__APPLE__)
    extern const char *getprogname(void);
    const char *name = getprogname();
    return idroid_auth_process_allowed(name);
#else
    char process_name[PATH_MAX];
    FILE *file;
    file = fopen("/proc/self/comm", "r");
    if (file == NULL) return 0;
    if (fgets(process_name, sizeof(process_name), file) == NULL) {
        fclose(file);
        return 0;
    }
    fclose(file);
    process_name[strcspn(process_name, "\r\n")] = '\0';
    return idroid_auth_process_allowed(process_name);
#endif
}

static pthread_mutex_t log_lock = PTHREAD_MUTEX_INITIALIZER;
static char log_path[PATH_MAX] = "/private/var/tmp/idroid-apple-auth.log";

void idroid_auth_set_log_path(const char *path) {
    pthread_mutex_lock(&log_lock);
    if (path == NULL || *path == '\0') {
        strncpy(log_path, "/private/var/tmp/idroid-apple-auth.log", sizeof(log_path) - 1);
    } else {
        strncpy(log_path, path, sizeof(log_path) - 1);
    }
    log_path[sizeof(log_path) - 1] = '\0';
    pthread_mutex_unlock(&log_lock);
}

static int string_has_prefix_ci(const char *value, size_t length, const char *prefix) {
    size_t prefix_length = strlen(prefix);
    return length >= prefix_length && strncasecmp(value, prefix, prefix_length) == 0;
}

static int log_sensitive_key(const char *value, size_t length) {
    static const char *const keys[] = {
        "token", "secret", "password", "passwd", "cookie", "authorization",
        "credential", "session", "signature", "email", "appleid", "account"
    };
    size_t i;
    for (i = 0; i < sizeof(keys) / sizeof(keys[0]); ++i) {
        size_t key_length = strlen(keys[i]);
        if (length >= key_length && strncasecmp(value, keys[i], key_length) == 0) return 1;
    }
    return 0;
}

static size_t redact_log_text(const char *input, char *output, size_t capacity) {
    size_t in = 0;
    size_t out = 0;
    size_t input_length = strlen(input);
    while (in < input_length && out + 1 < capacity) {
        size_t start;
        size_t end;
        if (string_has_prefix_ci(input + in, input_length - in, "bearer ")) {
            size_t n = 7;
            while (in + n < input_length && !isspace((unsigned char)input[in + n]) &&
                   input[in + n] != ',' && input[in + n] != ';') ++n;
            if (out + 12 >= capacity) break;
            memcpy(output + out, "Bearer [REDACTED]", 17);
            out += 17;
            in += n;
            continue;
        }
        /* Replace an entire email-like token, retaining surrounding punctuation. */
        if (input[in] != '@' && (isalnum((unsigned char)input[in]) || input[in] == '_' ||
                                 input[in] == '.' || input[in] == '-' || input[in] == '+')) {
            start = in;
            while (in < input_length && (isalnum((unsigned char)input[in]) || input[in] == '_' ||
                                         input[in] == '.' || input[in] == '-' || input[in] == '+' ||
                                         input[in] == '@')) ++in;
            end = in;
            if (memchr(input + start, '@', end - start) != NULL) {
                const char replacement[] = "[REDACTED_EMAIL]";
                size_t n = sizeof(replacement) - 1;
                if (out + n >= capacity) break;
                memcpy(output + out, replacement, n);
                out += n;
                continue;
            }
            in = start;
        }
        if (log_sensitive_key(input + in, input_length - in)) {
            size_t key_end = in;
            while (key_end < input_length &&
                   (isalnum((unsigned char)input[key_end]) || input[key_end] == '_' || input[key_end] == '-')) ++key_end;
            while (key_end < input_length && (input[key_end] == ' ' || input[key_end] == '\t')) ++key_end;
            if (key_end < input_length && (input[key_end] == '=' || input[key_end] == ':')) {
                size_t value_start;
                size_t value_end;
                ++key_end;
                while (key_end < input_length && (input[key_end] == ' ' || input[key_end] == '\t')) ++key_end;
                value_start = key_end;
                if (key_end < input_length && (input[key_end] == '"' || input[key_end] == '\'')) {
                    char quote = input[key_end++];
                    value_start = key_end;
                    while (key_end < input_length && input[key_end] != quote) ++key_end;
                    value_end = key_end;
                    if (key_end < input_length) ++key_end;
                } else {
                    while (key_end < input_length && input[key_end] != ',' && input[key_end] != ';' &&
                           input[key_end] != '}' && input[key_end] != ']' &&
                           !isspace((unsigned char)input[key_end])) ++key_end;
                    value_end = key_end;
                }
                if (out + (key_end - in > 0 ? 11 : 0) >= capacity) break;
                memcpy(output + out, "[REDACTED]", 10);
                out += 10;
                (void)value_start;
                (void)value_end;
                in = key_end;
                continue;
            }
        }
        output[out++] = input[in++];
    }
    output[out] = '\0';
    return out;
}

void idroid_auth_log(const char *level, const char *format, ...) {
    char message[16384];
    char redacted[16384];
    char redacted_level[128];
    char line[17000];
    char rotated[PATH_MAX + 4];
    va_list arguments;
    FILE *file;
    long existing;
    size_t line_length;
    time_t now;
    struct tm tm_now;
    const char *selected_level = level == NULL ? "INFO" : level;
    const char *selected_format = format == NULL ? "" : format;

    va_start(arguments, format);
    vsnprintf(message, sizeof(message), selected_format, arguments);
    va_end(arguments);
    redact_log_text(message, redacted, sizeof(redacted));
    redact_log_text(selected_level, redacted_level, sizeof(redacted_level));
    now = time(NULL);
    gmtime_r(&now, &tm_now);
    snprintf(line, sizeof(line), "%04d-%02d-%02dT%02d:%02d:%02dZ [%s] %s\n",
             tm_now.tm_year + 1900, tm_now.tm_mon + 1, tm_now.tm_mday,
             tm_now.tm_hour, tm_now.tm_min, tm_now.tm_sec, redacted_level, redacted);
    line_length = strlen(line);

    pthread_mutex_lock(&log_lock);
    if (getenv("IDROID_APPLE_AUTH_LOG") != NULL && *getenv("IDROID_APPLE_AUTH_LOG") != '\0') {
        strncpy(log_path, getenv("IDROID_APPLE_AUTH_LOG"), sizeof(log_path) - 1);
        log_path[sizeof(log_path) - 1] = '\0';
    }
    file = fopen(log_path, "ab+");
    if (file == NULL) {
        pthread_mutex_unlock(&log_lock);
        return;
    }
    if (fseek(file, 0, SEEK_END) != 0) {
        fclose(file);
        pthread_mutex_unlock(&log_lock);
        return;
    }
    existing = ftell(file);
    if (existing < 0) existing = 0;
    if ((size_t)existing + line_length > IDROID_AUTH_LOG_LIMIT) {
        fclose(file);
        snprintf(rotated, sizeof(rotated), "%s.1", log_path);
        (void)unlink(rotated);
        (void)rename(log_path, rotated);
        file = fopen(log_path, "wb");
        if (file == NULL) {
            pthread_mutex_unlock(&log_lock);
            return;
        }
    }
    if (line_length > IDROID_AUTH_LOG_LIMIT) line_length = IDROID_AUTH_LOG_LIMIT;
    (void)fwrite(line, 1, line_length, file);
    (void)fflush(file);
    fclose(file);
    pthread_mutex_unlock(&log_lock);
}
