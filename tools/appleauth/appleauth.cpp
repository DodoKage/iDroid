// SPDX-License-Identifier: GPL-3.0-or-later

#include "appleauth.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <cerrno>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <iomanip>
#include <limits>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <random>
#include <sstream>
#include <stdexcept>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <thread>
#include <unistd.h>

#include <apple_auth/core.hpp>
#include <apple_auth/store_core.hpp>

#include <mbedtls/ctr_drbg.h>
#include <mbedtls/entropy.h>
#include <mbedtls/net_sockets.h>
#include <mbedtls/ssl.h>
#include <mbedtls/sha256.h>
#include <mbedtls/x509_crt.h>

namespace idroid::appleauth {
namespace {

using Clock = std::chrono::steady_clock;

constexpr std::size_t maximum_identity_size = 64 * 1024;
constexpr std::size_t maximum_profile_size = 16 * 1024 * 1024;
constexpr std::size_t log_rotation_size = 512 * 1024;
constexpr std::string_view apple_account_sha256 =
    "3ce4f8abcfadbd1728983b7f55b23098ef2ac14a3ea6f821d43e47dd79bbd145";
constexpr std::size_t apple_account_size = 4771992;

std::int64_t unix_time() {
    return std::chrono::duration_cast<std::chrono::seconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

std::vector<std::uint8_t> random_bytes(std::size_t size) {
    std::vector<std::uint8_t> result(size);
    const int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        std::size_t offset = 0;
        while (offset < size) {
            const auto count = read(fd, result.data() + offset, size - offset);
            if (count <= 0) {
                break;
            }
            offset += static_cast<std::size_t>(count);
        }
        close(fd);
        if (offset == size) {
            return result;
        }
    }
    std::random_device source;
    for (auto& byte : result) {
        byte = static_cast<std::uint8_t>(source());
    }
    return result;
}

std::string hex(const std::vector<std::uint8_t>& bytes, bool uppercase = false) {
    std::string result;
    result.reserve(bytes.size() * 2);
    constexpr char lower_digits[] = "0123456789abcdef";
    constexpr char upper_digits[] = "0123456789ABCDEF";
    const char* digits = uppercase ? upper_digits : lower_digits;
    for (const auto byte : bytes) {
        result.push_back(digits[byte >> 4]);
        result.push_back(digits[byte & 0xf]);
    }
    return result;
}

std::vector<std::uint8_t> unhex(std::string_view input) {
    if (input.size() % 2 != 0) {
        return {};
    }
    std::vector<std::uint8_t> result(input.size() / 2);
    auto nibble = [](char value) -> int {
        if (value >= '0' && value <= '9') return value - '0';
        if (value >= 'a' && value <= 'f') return value - 'a' + 10;
        if (value >= 'A' && value <= 'F') return value - 'A' + 10;
        return -1;
    };
    for (std::size_t i = 0; i < result.size(); ++i) {
        const int high = nibble(input[i * 2]);
        const int low = nibble(input[i * 2 + 1]);
        if (high < 0 || low < 0) return {};
        result[i] = static_cast<std::uint8_t>((high << 4) | low);
    }
    return result;
}

std::string uuid() {
    auto bytes = random_bytes(16);
    bytes[6] = static_cast<std::uint8_t>((bytes[6] & 0x0f) | 0x40);
    bytes[8] = static_cast<std::uint8_t>((bytes[8] & 0x3f) | 0x80);
    const auto value = hex(bytes, true);
    return value.substr(0, 8) + "-" + value.substr(8, 4) + "-" + value.substr(12, 4) +
           "-" + value.substr(16, 4) + "-" + value.substr(20);
}

std::string utc_time(std::int64_t value) {
    const auto timestamp = static_cast<std::time_t>(value);
    std::tm calendar{};
#if defined(_WIN32)
    gmtime_s(&calendar, &timestamp);
#else
    gmtime_r(&timestamp, &calendar);
#endif
    char buffer[32]{};
    std::strftime(buffer, sizeof(buffer), "%Y-%m-%dT%H:%M:%SZ", &calendar);
    return buffer;
}

std::string lower(std::string value) {
    std::transform(value.begin(), value.end(), value.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return value;
}

std::string trim(std::string value) {
    const auto first = value.find_first_not_of(" \t\r\n");
    if (first == std::string::npos) return {};
    const auto last = value.find_last_not_of(" \t\r\n");
    return value.substr(first, last - first + 1);
}

bool valid_serial(std::string_view value) {
    if (value.size() > 128) return false;
    return std::all_of(value.begin(), value.end(), [](unsigned char c) {
        return std::isalnum(c) || c == '-' || c == '_' || c == '.';
    });
}

std::optional<std::string> json_string_field(std::string_view json, std::string_view key) {
    const std::string needle = "\"" + std::string(key) + "\"";
    const auto begin = json.find(needle);
    if (begin == std::string_view::npos) return {};
    auto cursor = begin + needle.size();
    while (cursor < json.size() && std::isspace(static_cast<unsigned char>(json[cursor]))) ++cursor;
    if (cursor >= json.size() || json[cursor] != ':') return {};
    ++cursor;
    while (cursor < json.size() && std::isspace(static_cast<unsigned char>(json[cursor]))) ++cursor;
    if (cursor >= json.size() || json[cursor] != '"') return {};
    ++cursor;
    std::string result;
    while (cursor < json.size()) {
        const char c = json[cursor++];
        if (c == '"') return result;
        if (c == '\\') {
            if (cursor >= json.size()) return {};
            const char escaped = json[cursor++];
            switch (escaped) {
            case '"': result.push_back('"'); break;
            case '\\': result.push_back('\\'); break;
            case '/': result.push_back('/'); break;
            case 'b': result.push_back('\b'); break;
            case 'f': result.push_back('\f'); break;
            case 'n': result.push_back('\n'); break;
            case 'r': result.push_back('\r'); break;
            case 't': result.push_back('\t'); break;
            default: return {};
            }
        } else if (static_cast<unsigned char>(c) < 0x20) {
            return {};
        } else {
            result.push_back(c);
        }
    }
    return {};
}

std::optional<std::int64_t> json_integer_field(std::string_view json, std::string_view key) {
    const std::string needle = "\"" + std::string(key) + "\"";
    const auto begin = json.find(needle);
    if (begin == std::string_view::npos) return {};
    auto cursor = begin + needle.size();
    while (cursor < json.size() && std::isspace(static_cast<unsigned char>(json[cursor]))) ++cursor;
    if (cursor >= json.size() || json[cursor] != ':') return {};
    ++cursor;
    while (cursor < json.size() && std::isspace(static_cast<unsigned char>(json[cursor]))) ++cursor;
    const auto end = json.find_first_not_of("0123456789-", cursor);
    const auto text = json.substr(cursor, end == std::string_view::npos ? end : end - cursor);
    if (text.empty()) return {};
    std::int64_t value = 0;
    const auto parsed = std::from_chars(text.data(), text.data() + text.size(), value);
    if (parsed.ec != std::errc{} || parsed.ptr != text.data() + text.size()) return {};
    return value;
}

std::vector<std::uint8_t> digest_bytes(std::string_view prefix,
                                       const std::vector<std::uint8_t>& data) {
    std::vector<std::uint8_t> result(32);
    mbedtls_sha256_context context;
    mbedtls_sha256_init(&context);
    const bool ok = mbedtls_sha256_starts(&context, 0) == 0 &&
                    mbedtls_sha256_update(&context,
                                         reinterpret_cast<const unsigned char*>(prefix.data()),
                                         prefix.size()) == 0 &&
                    mbedtls_sha256_update(&context, data.data(), data.size()) == 0 &&
                    mbedtls_sha256_finish(&context, result.data()) == 0;
    mbedtls_sha256_free(&context);
    if (!ok) throw std::runtime_error("SHA-256 unavailable");
    return result;
}

std::string json_map(const std::map<std::string, std::string>& values) {
    std::string result = "{";
    bool first = true;
    for (const auto& [key, value] : values) {
        if (!first) result += ',';
        first = false;
        result += json_string(key) + ':' + json_string(value);
    }
    result += '}';
    return result;
}

HttpResponse json_response(int status, std::string body) {
    HttpResponse response;
    response.status = status;
    response.body = std::move(body);
    return response;
}

const char* status_text(int status) {
    switch (status) {
    case 200: return "OK";
    case 400: return "Bad Request";
    case 404: return "Not Found";
    case 405: return "Method Not Allowed";
    case 413: return "Payload Too Large";
    case 429: return "Too Many Requests";
    case 500: return "Internal Server Error";
    case 503: return "Service Unavailable";
    default: return "Error";
    }
}

void write_all(int fd, const void* data, std::size_t size) {
    const auto* bytes = static_cast<const std::uint8_t*>(data);
    while (size != 0) {
        const auto count = send(fd, bytes, size, MSG_NOSIGNAL);
        if (count <= 0) return;
        bytes += count;
        size -= static_cast<std::size_t>(count);
    }
}


namespace {

std::string lower_header_name(std::string value) {
    std::transform(value.begin(), value.end(), value.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return value;
}

std::optional<std::string> header_value(const std::map<std::string, std::string>& headers,
                                        std::string_view name) {
    const auto wanted = lower_header_name(std::string(name));
    for (const auto& [key, value] : headers) {
        if (lower_header_name(key) == wanted) return value;
    }
    return std::nullopt;
}

struct ParsedUrl {
    std::string scheme;
    std::string host;
    std::string port;
    std::string path;
};

std::optional<ParsedUrl> parse_url(std::string_view value) {
    const auto scheme_end = value.find("://");
    if (scheme_end == std::string_view::npos) return std::nullopt;
    const auto authority_start = scheme_end + 3;
    const auto path_start = value.find('/', authority_start);
    const auto authority = value.substr(authority_start,
                                        path_start == std::string_view::npos
                                            ? std::string_view::npos
                                            : path_start - authority_start);
    if (authority.empty() || authority.find_first_of("@\\\r\n") != std::string_view::npos) {
        return std::nullopt;
    }
    ParsedUrl result;
    result.scheme = lower_header_name(std::string(value.substr(0, scheme_end)));
    result.path = path_start == std::string_view::npos ? "/" : std::string(value.substr(path_start));
    const auto colon = authority.rfind(':');
    if (colon != std::string_view::npos && authority.find(':') == colon) {
        result.host = std::string(authority.substr(0, colon));
        result.port = std::string(authority.substr(colon + 1));
    } else {
        result.host = std::string(authority);
        result.port = result.scheme == "https" ? "443" : "80";
    }
    if (result.host.empty() || result.port.empty() ||
        result.path.find_first_of(" \t\r\n") != std::string::npos ||
        result.host.find_first_of(" \t\r\n") != std::string::npos ||
        result.port.find_first_not_of("0123456789") != std::string::npos) {
        return std::nullopt;
    }
    return result;
}

std::string resolve_redirect_url(std::string_view base, std::string_view location) {
    if (location.starts_with("https://")) return std::string(location);
    const auto parsed = parse_url(base);
    if (!parsed) return {};
    if (location.starts_with('/')) {
        return parsed->scheme + "://" + parsed->host + ":" + parsed->port + std::string(location);
    }
    const auto slash = parsed->path.rfind('/');
    const auto prefix = slash == std::string::npos ? std::string("/") : parsed->path.substr(0, slash + 1);
    return parsed->scheme + "://" + parsed->host + ":" + parsed->port + prefix + std::string(location);
}

const char* proxy_environment_value() {
    const char* value = std::getenv("HTTPS_PROXY");
    if (!value || !*value) value = std::getenv("https_proxy");
    if (!value || !*value) value = std::getenv("ALL_PROXY");
    return value;
}

std::optional<std::pair<std::string, std::string>> proxy_endpoint() {
    const char* value = proxy_environment_value();
    if (!value || !*value) return std::nullopt;
    std::string sanitized(value);
    const auto scheme_end = sanitized.find("://");
    if (scheme_end == std::string::npos) return std::nullopt;
    const auto authority_start = scheme_end + 3;
    const auto path_start = sanitized.find('/', authority_start);
    const auto authority_end = path_start == std::string::npos ? sanitized.size() : path_start;
    const auto at = sanitized.rfind('@', authority_end);
    if (at != std::string::npos && at >= authority_start) {
        sanitized.erase(authority_start, at + 1 - authority_start);
    }
    auto parsed = parse_url(sanitized);
    if (!parsed || (parsed->scheme != "http" && parsed->scheme != "https")) return std::nullopt;
    return std::make_pair(parsed->host, parsed->port);
}

std::optional<std::string> proxy_authorization() {
    const char* value = proxy_environment_value();
    if (!value || !*value) return std::nullopt;
    const std::string proxy(value);
    const auto scheme_end = proxy.find("://");
    if (scheme_end == std::string::npos) return std::nullopt;
    const auto authority_start = scheme_end + 3;
    const auto path_start = proxy.find('/', authority_start);
    const auto authority_end = path_start == std::string::npos ? proxy.size() : path_start;
    const auto at = proxy.rfind('@', authority_end);
    if (at == std::string::npos || at <= authority_start) return std::nullopt;
    const auto credentials = proxy.substr(authority_start, at - authority_start);
    const std::vector<std::uint8_t> bytes(credentials.begin(), credentials.end());
    return "Basic " + base64_encode(bytes);
}

bool no_proxy_for(std::string_view host) {
    const char* value = std::getenv("NO_PROXY");
    if (!value || !*value) value = std::getenv("no_proxy");
    if (!value || !*value) return false;
    std::string list(value);
    std::size_t start = 0;
    while (start <= list.size()) {
        const auto end = list.find(',', start);
        auto item = trim(list.substr(start, end == std::string::npos ? end : end - start));
        if (!item.empty() && (item == host || (item.front() == '.' && host.ends_with(item)))) return true;
        if (end == std::string::npos) break;
        start = end + 1;
    }
    return false;
}

std::vector<std::uint8_t> decode_chunked(std::vector<std::uint8_t> body) {
    std::vector<std::uint8_t> result;
    std::size_t cursor = 0;
    while (cursor < body.size()) {
        constexpr std::string_view crlf = "\r\n";
        const auto line_end = std::search(body.begin() + static_cast<std::ptrdiff_t>(cursor), body.end(),
                                          crlf.begin(), crlf.end());
        if (line_end == body.end()) throw std::runtime_error("invalid chunked response");
        const std::string line(body.begin() + static_cast<std::ptrdiff_t>(cursor), line_end);
        std::size_t size = 0;
        const auto semi = line.find(';');
        const auto size_text = line.substr(0, semi);
        const auto parsed = std::from_chars(size_text.data(), size_text.data() + size_text.size(), size, 16);
        if (parsed.ec != std::errc{} || parsed.ptr != size_text.data() + size_text.size()) {
            throw std::runtime_error("invalid chunk size");
        }
        cursor = static_cast<std::size_t>(line_end - body.begin()) + 2;
        if (size == 0) break;
        if (size > body.size() - cursor || body.size() - cursor - size < 2) {
            throw std::runtime_error("truncated chunk");
        }
        result.insert(result.end(), body.begin() + static_cast<std::ptrdiff_t>(cursor),
                      body.begin() + static_cast<std::ptrdiff_t>(cursor + size));
        cursor += size + 2;
    }
    return result;
}

class MbedTlsTransport final : public HttpTransport {
  public:
    explicit MbedTlsTransport(std::filesystem::path ca_bundle) : ca_bundle_(std::move(ca_bundle)) {
        if (ca_bundle_.empty()) {
            use_system_roots_ = true;
            const std::filesystem::path android_cacerts("/system/etc/security/cacerts");
            const std::filesystem::path linux_bundle("/etc/ssl/certs/ca-certificates.crt");
            if (std::filesystem::is_directory(android_cacerts)) ca_bundle_ = android_cacerts;
            else if (std::filesystem::is_regular_file(linux_bundle)) ca_bundle_ = linux_bundle;
        }
    }
    TransportResponse request(const TransportRequest& request) override {
        const auto target = parse_url(request.url);
        const bool is_apple_pki_host =
            target && (target->host == "gsa.apple.com" || target->host == "setup.icloud.com" ||
                       target->host.ends_with(".apple.com") || target->host.ends_with(".icloud.com") ||
                       target->host.ends_with(".icloud.com.cn"));
        if (use_system_roots_ && is_apple_pki_host && target->host != "www.apple.com") {
            // GSA uses the Apple Inc. Root published at www.apple.com/certificateauthority/.
            // Some Linux and Android stores only have the public Web PKI roots.
            std::call_once(root_once_, [this] {
                const auto root = request_redirect(
                    {"GET", "https://www.apple.com/appleca/AppleIncRootCertificate.cer", {}, {}}, 0);
                if (root.status != 200 || hex(digest_bytes("", root.body)) !=
                    "b0b1730ecbc7ff4505142c49f1295e6eda6bcaed7e2c68c5be91b5a11001f024") {
                    throw std::runtime_error("Apple root certificate verification failed");
                }
                apple_root_ = root.body;
            });
        }
        return request_redirect(request, 0);
    }

  private:
    TransportResponse request_redirect(const TransportRequest& request, unsigned depth) {
        if (depth > 4) throw std::runtime_error("too many HTTPS redirects");
        const auto parsed = parse_url(request.url);
        if (!parsed || parsed->scheme != "https") throw std::runtime_error("Apple URL is not HTTPS");
        if (parsed->host != "gsa.apple.com" && !parsed->host.ends_with(".apple.com") &&
            !parsed->host.ends_with(".icloud.com") && !parsed->host.ends_with(".icloud.com.cn") &&
            !parsed->host.ends_with(".cdn-apple.com")) {
            throw std::runtime_error("Apple URL host rejected");
        }
        mbedtls_net_context net;
        mbedtls_net_init(&net);
        mbedtls_ssl_context ssl;
        mbedtls_ssl_init(&ssl);
        mbedtls_ssl_config config;
        mbedtls_ssl_config_init(&config);
        mbedtls_ctr_drbg_context random;
        mbedtls_ctr_drbg_init(&random);
        mbedtls_entropy_context entropy;
        mbedtls_entropy_init(&entropy);
        mbedtls_x509_crt certificate;
        mbedtls_x509_crt_init(&certificate);
        TransportResponse result;
        try {
            const auto seed = reinterpret_cast<const unsigned char*>("idroid-appleauth-http");
            if (mbedtls_ctr_drbg_seed(&random, mbedtls_entropy_func, &entropy, seed, 21) != 0) {
                throw std::runtime_error("TLS random setup failed");
            }
            int ca_result = -1;
            if (!ca_bundle_.empty() && std::filesystem::is_regular_file(ca_bundle_)) {
                ca_result = mbedtls_x509_crt_parse_file(&certificate, ca_bundle_.c_str());
            } else if (!ca_bundle_.empty() && std::filesystem::is_directory(ca_bundle_)) {
                ca_result = mbedtls_x509_crt_parse_path(&certificate, ca_bundle_.c_str());
            }
            // A positive result counts skipped entries in a file or directory.
            // CONNECT still requires a trusted certificate for the destination.
            if (ca_result < 0 || certificate.raw.p == nullptr)
                throw std::runtime_error("no usable TLS trust roots");
            if ((parsed->host == "gsa.apple.com" || parsed->host == "setup.icloud.com" ||
                 parsed->host.ends_with(".apple.com") || parsed->host.ends_with(".icloud.com") ||
                 parsed->host.ends_with(".icloud.com.cn")) &&
                !apple_root_.empty() &&
                mbedtls_x509_crt_parse_der(&certificate, apple_root_.data(), apple_root_.size()) != 0)
                throw std::runtime_error("invalid Apple root certificate");
            const auto proxy = no_proxy_for(parsed->host) ? std::nullopt : proxy_endpoint();
            const std::string connect_host = proxy ? proxy->first : parsed->host;
            const std::string connect_port = proxy ? proxy->second : parsed->port;
            if (mbedtls_net_connect(&net, connect_host.c_str(), connect_port.c_str(),
                                    MBEDTLS_NET_PROTO_TCP) != 0) {
                throw std::runtime_error("HTTPS connection failed");
            }
            timeval timeout{30, 0};
            setsockopt(net.fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
            setsockopt(net.fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
            if (proxy) {
                std::string connect = "CONNECT " + parsed->host + ":" + parsed->port +
                                      " HTTP/1.1\r\nHost: " + parsed->host + ":" +
                                      parsed->port + "\r\nConnection: close\r\n";
                if (const auto authorization = proxy_authorization()) {
                    connect += "Proxy-Authorization: " + *authorization + "\r\n";
                }
                connect += "\r\n";
                std::size_t sent = 0;
                while (sent < connect.size()) {
                    const auto count = send(net.fd, connect.data() + sent, connect.size() - sent, MSG_NOSIGNAL);
                    if (count <= 0) throw std::runtime_error("HTTPS proxy CONNECT failed");
                    sent += static_cast<std::size_t>(count);
                }
                std::string proxy_reply;
                std::array<char, 1024> proxy_chunk{};
                while (proxy_reply.find("\r\n\r\n") == std::string::npos && proxy_reply.size() < 16 * 1024) {
                    const auto count = recv(net.fd, proxy_chunk.data(), proxy_chunk.size(), 0);
                    if (count <= 0) throw std::runtime_error("HTTPS proxy closed CONNECT");
                    proxy_reply.append(proxy_chunk.data(), static_cast<std::size_t>(count));
                }
                if (proxy_reply.rfind("HTTP/1.1 200", 0) != 0 && proxy_reply.rfind("HTTP/1.0 200", 0) != 0) {
                    throw std::runtime_error("HTTPS proxy rejected CONNECT");
                }
            }
            if (mbedtls_ssl_config_defaults(&config, MBEDTLS_SSL_IS_CLIENT,
                                            MBEDTLS_SSL_TRANSPORT_STREAM,
                                            MBEDTLS_SSL_PRESET_DEFAULT) != 0) {
                throw std::runtime_error("TLS configuration failed");
            }
            mbedtls_ssl_conf_authmode(&config, MBEDTLS_SSL_VERIFY_REQUIRED);
            mbedtls_ssl_conf_ca_chain(&config, &certificate, nullptr);
            mbedtls_ssl_conf_rng(&config, mbedtls_ctr_drbg_random, &random);
            if (mbedtls_ssl_setup(&ssl, &config) != 0 ||
                mbedtls_ssl_set_hostname(&ssl, parsed->host.c_str()) != 0) {
                throw std::runtime_error("TLS setup failed");
            }
            mbedtls_ssl_set_bio(&ssl, &net, mbedtls_net_send, mbedtls_net_recv, nullptr);
            int handshake = 0;
            while ((handshake = mbedtls_ssl_handshake(&ssl)) != 0) {
                if (handshake != MBEDTLS_ERR_SSL_WANT_READ && handshake != MBEDTLS_ERR_SSL_WANT_WRITE) {
                    throw std::runtime_error("TLS handshake failed (" + std::to_string(handshake) + ")");
                }
            }
            std::string wire = request.method + " " + parsed->path + " HTTP/1.1\r\nHost: " +
                               parsed->host + "\r\nConnection: close\r\n";
            bool content_length = false;
            for (const auto& [name, value] : request.headers) {
                const auto lower = lower_header_name(name);
                if (lower == "host" || lower == "connection") continue;
                if (lower == "content-length") content_length = true;
                wire += name + ": " + value + "\r\n";
            }
            if (!content_length && request.method != "GET" && request.method != "HEAD") {
                wire += "Content-Length: " + std::to_string(request.body.size()) + "\r\n";
            }
            wire += "\r\n";
            wire.append(reinterpret_cast<const char*>(request.body.data()), request.body.size());
            std::size_t written = 0;
            while (written < wire.size()) {
                const int count = mbedtls_ssl_write(
                    &ssl, reinterpret_cast<const unsigned char*>(wire.data() + written),
                    wire.size() - written);
                if (count <= 0) throw std::runtime_error("HTTPS write failed");
                written += static_cast<std::size_t>(count);
            }
            std::vector<std::uint8_t> raw;
            std::array<std::uint8_t, 8192> chunk{};
            for (;;) {
                const int count = mbedtls_ssl_read(&ssl, chunk.data(), chunk.size());
                if (count == 0 || count == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) break;
                if (count < 0 && count != MBEDTLS_ERR_SSL_WANT_READ &&
                    count != MBEDTLS_ERR_SSL_WANT_WRITE) break;
                if (count > 0) {
                    raw.insert(raw.end(), chunk.begin(), chunk.begin() + count);
                    if (raw.size() > 64 * 1024 * 1024) throw std::runtime_error("HTTPS response too large");
                }
            }
            constexpr std::string_view delimiter = "\r\n\r\n";
            const auto separator = std::search(raw.begin(), raw.end(), delimiter.begin(), delimiter.end());
            if (separator == raw.end()) throw std::runtime_error("malformed HTTPS response");
            const auto header_size = static_cast<std::size_t>(separator - raw.begin()) + 4;
            const std::string headers(raw.begin(), raw.begin() + static_cast<std::ptrdiff_t>(header_size));
            std::istringstream lines(headers);
            std::string line;
            if (!std::getline(lines, line)) throw std::runtime_error("missing HTTPS status");
            if (!line.empty() && line.back() == '\r') line.pop_back();
            std::istringstream status_line(line);
            std::string version;
            if (!(status_line >> version >> result.status) || result.status < 100 || result.status > 599) {
                throw std::runtime_error("invalid HTTPS status");
            }
            while (std::getline(lines, line)) {
                if (!line.empty() && line.back() == '\r') line.pop_back();
                const auto colon = line.find(':');
                if (colon == std::string::npos) continue;
                result.headers[lower_header_name(trim(line.substr(0, colon)))] = trim(line.substr(colon + 1));
            }
            result.final_url = request.url;
            result.body.assign(raw.begin() + static_cast<std::ptrdiff_t>(header_size), raw.end());
            if (const auto transfer = header_value(result.headers, "transfer-encoding");
                transfer && lower_header_name(*transfer).find("chunked") != std::string::npos) {
                result.body = decode_chunked(std::move(result.body));
            } else if (const auto length = header_value(result.headers, "content-length")) {
                std::size_t expected = 0;
                const auto parsed_length = std::from_chars(length->data(), length->data() + length->size(), expected);
                if (parsed_length.ec == std::errc{} && parsed_length.ptr == length->data() + length->size() &&
                    result.body.size() >= expected) {
                    result.body.resize(expected);
                }
            }
            if (result.status == 301 || result.status == 302 || result.status == 307 || result.status == 308) {
                if (const auto location = header_value(result.headers, "location")) {
                    auto redirected = request;
                    redirected.url = resolve_redirect_url(request.url, *location);
                    if (redirected.url.empty()) throw std::runtime_error("invalid redirect");
                    result = request_redirect(redirected, depth + 1);
                }
            }
        } catch (...) {
            mbedtls_x509_crt_free(&certificate);
            mbedtls_entropy_free(&entropy);
            mbedtls_ctr_drbg_free(&random);
            mbedtls_ssl_config_free(&config);
            mbedtls_ssl_free(&ssl);
            mbedtls_net_free(&net);
            throw;
        }
        mbedtls_x509_crt_free(&certificate);
        mbedtls_entropy_free(&entropy);
        mbedtls_ctr_drbg_free(&random);
        mbedtls_ssl_config_free(&config);
        mbedtls_ssl_free(&ssl);
        mbedtls_net_free(&net);
        return result;
    }
    std::filesystem::path ca_bundle_;
    bool use_system_roots_ = false;
    std::once_flag root_once_;
    std::vector<std::uint8_t> apple_root_;
};

std::optional<std::string> xml_field(std::string_view xml, std::string_view key) {
    const std::string marker = "<key>" + std::string(key) + "</key>";
    const auto key_pos = xml.find(marker);
    if (key_pos == std::string_view::npos) return {};
    const auto value_start = xml.find('<', key_pos + marker.size());
    if (value_start == std::string_view::npos) return {};
    const auto tag_end = xml.find('>', value_start + 1);
    if (tag_end == std::string_view::npos) return {};
    const auto tag = xml.substr(value_start + 1, tag_end - value_start - 1);
    const std::string close = "</" + std::string(tag) + ">";
    const auto value_end = xml.find(close, tag_end + 1);
    if (value_end == std::string_view::npos) return {};
    return std::string(xml.substr(tag_end + 1, value_end - tag_end - 1));
}

std::optional<std::vector<std::uint8_t>> xml_data_field(std::string_view xml,
                                                        std::string_view key) {
    const auto text = xml_field(xml, key);
    if (!text) return {};
    std::string compact;
    for (const unsigned char c : *text) {
        if (!std::isspace(c)) compact.push_back(static_cast<char>(c));
    }
    auto decoded = base64_decode(compact);
    if (!decoded) return {};
    return decoded;
}

std::optional<std::int64_t> xml_integer_field(std::string_view xml, std::string_view key) {
    const auto text = xml_field(xml, key);
    if (!text) return {};
    std::int64_t value = 0;
    const auto clean = trim(*text);
    const auto parsed = std::from_chars(clean.data(), clean.data() + clean.size(), value);
    if (parsed.ec != std::errc{} || parsed.ptr != clean.data() + clean.size()) return {};
    return value;
}

std::string xml_escape(std::string_view value) {
    std::string result;
    result.reserve(value.size() + 16);
    for (const char c : value) {
        switch (c) {
        case '&': result += "&amp;"; break;
        case '<': result += "&lt;"; break;
        case '>': result += "&gt;"; break;
        case '\"': result += "&quot;"; break;
        case '\'': result += "&apos;"; break;
        default: result.push_back(c); break;
        }
    }
    return result;
}

constexpr std::string_view provisioning_start_body =
    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
    "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" "
    "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">"
    "<plist version=\"1.0\"><dict><key>Header</key><dict/>"
    "<key>Request</key><dict/></dict></plist>";

std::string provisioning_finish_body(std::string_view cpim) {
    return std::string(
               "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
               "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" "
               "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">"
               "<plist version=\"1.0\"><dict><key>Header</key><dict/>"
               "<key>Request</key><dict><key>cpim</key><string>") +
           xml_escape(cpim) + "</string></dict></dict></plist>";
}

} // namespace

bool safe_regular_file(const std::filesystem::path& path) {
    struct stat info{};
    return lstat(path.c_str(), &info) == 0 && S_ISREG(info.st_mode);
}

void remove_private_file(const std::filesystem::path& path) {
    if (!safe_regular_file(path)) return;
    const int fd = open(path.c_str(), O_WRONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd >= 0) {
        struct stat info{};
        if (fstat(fd, &info) == 0 && info.st_size > 0) {
            std::array<std::uint8_t, 4096> zeros{};
            off_t remaining = info.st_size;
            while (remaining > 0) {
                const auto count = ::write(fd, zeros.data(),
                                           static_cast<std::size_t>(std::min<off_t>(
                                               remaining, static_cast<off_t>(zeros.size()))));
                if (count <= 0) break;
                remaining -= count;
            }
            fsync(fd);
        }
        close(fd);
    }
    std::error_code error;
    std::filesystem::remove(path, error);
}

} // namespace

std::string json_escape(std::string_view value) {
    std::string result;
    result.reserve(value.size() + 8);
    constexpr char digits[] = "0123456789abcdef";
    for (const unsigned char byte : value) {
        switch (byte) {
        case '"': result += "\\\""; break;
        case '\\': result += "\\\\"; break;
        case '\b': result += "\\b"; break;
        case '\f': result += "\\f"; break;
        case '\n': result += "\\n"; break;
        case '\r': result += "\\r"; break;
        case '\t': result += "\\t"; break;
        default:
            if (byte < 0x20) {
                result += "\\u00";
                result.push_back(digits[byte >> 4]);
                result.push_back(digits[byte & 0xf]);
            } else {
                result.push_back(static_cast<char>(byte));
            }
            break;
        }
    }
    return result;
}

std::string json_string(std::string_view value) {
    return "\"" + json_escape(value) + "\"";
}

std::string json_bool(bool value) {
    return value ? "true" : "false";
}

std::string base64_encode(std::vector<std::uint8_t> value) {
    constexpr char alphabet[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string result;
    result.reserve((value.size() + 2) / 3 * 4);
    std::size_t index = 0;
    while (index + 3 <= value.size()) {
        const std::uint32_t word = (static_cast<std::uint32_t>(value[index]) << 16) |
                                   (static_cast<std::uint32_t>(value[index + 1]) << 8) |
                                   value[index + 2];
        result.push_back(alphabet[(word >> 18) & 63]);
        result.push_back(alphabet[(word >> 12) & 63]);
        result.push_back(alphabet[(word >> 6) & 63]);
        result.push_back(alphabet[word & 63]);
        index += 3;
    }
    const std::size_t remaining = value.size() - index;
    if (remaining != 0) {
        std::uint32_t word = static_cast<std::uint32_t>(value[index]) << 16;
        if (remaining == 2) word |= static_cast<std::uint32_t>(value[index + 1]) << 8;
        result.push_back(alphabet[(word >> 18) & 63]);
        result.push_back(alphabet[(word >> 12) & 63]);
        result.push_back(remaining == 2 ? alphabet[(word >> 6) & 63] : '=');
        result.push_back('=');
    }
    return result;
}

std::optional<std::vector<std::uint8_t>> base64_decode(std::string_view value) {
    std::array<int, 256> table{};
    table.fill(-1);
    constexpr std::string_view alphabet =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    for (std::size_t i = 0; i < alphabet.size(); ++i) {
        table[static_cast<unsigned char>(alphabet[i])] = static_cast<int>(i);
    }
    if (value.empty() || value.size() % 4 != 0) return std::nullopt;
    std::vector<std::uint8_t> result;
    result.reserve(value.size() / 4 * 3);
    for (std::size_t i = 0; i < value.size(); i += 4) {
        const char a = value[i], b = value[i + 1], c = value[i + 2], d = value[i + 3];
        if (a == '=' || b == '=') return std::nullopt;
        const int va = table[static_cast<unsigned char>(a)];
        const int vb = table[static_cast<unsigned char>(b)];
        const int vc = c == '=' ? 0 : table[static_cast<unsigned char>(c)];
        const int vd = d == '=' ? 0 : table[static_cast<unsigned char>(d)];
        if (va < 0 || vb < 0 || vc < 0 || vd < 0) return std::nullopt;
        const std::uint32_t word = (static_cast<std::uint32_t>(va) << 18) |
                                   (static_cast<std::uint32_t>(vb) << 12) |
                                   (static_cast<std::uint32_t>(vc) << 6) |
                                   static_cast<std::uint32_t>(vd);
        result.push_back(static_cast<std::uint8_t>(word >> 16));
        if (c != '=') result.push_back(static_cast<std::uint8_t>(word >> 8));
        if (d != '=') result.push_back(static_cast<std::uint8_t>(word));
        if ((c == '=' && d != '=') ||
            ((c == '=' || d == '=') && i + 4 != value.size())) {
            return std::nullopt;
        }
    }
    return result;
}

Logger::Logger(std::filesystem::path path) : path_(std::move(path)) {}

void Logger::set_path(std::filesystem::path path) {
    std::lock_guard lock(mutex_);
    path_ = std::move(path);
}

std::filesystem::path Logger::path() const {
    std::lock_guard lock(mutex_);
    return path_;
}

void Logger::rotate_if_needed_locked() {
    if (path_.empty() || !safe_regular_file(path_)) return;
    std::error_code error;
    const auto size = std::filesystem::file_size(path_, error);
    if (error || size < log_rotation_size) return;
    const auto rotated = path_.string() + ".1";
    std::filesystem::remove(rotated, error);
    std::filesystem::rename(path_, rotated, error);
}

void Logger::write(std::string_view event) {
    std::lock_guard lock(mutex_);
    if (path_.empty()) return;
    std::error_code error;
    std::filesystem::create_directories(path_.parent_path(), error);
    rotate_if_needed_locked();
    const int fd = open(path_.c_str(), O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC | O_NOFOLLOW,
                        0600);
    if (fd < 0) return;
    std::string line;
    line.reserve(event.size() + 32);
    line += utc_time(unix_time());
    line += " ";
    line.append(event.data(), event.size());
    line += "\n";
    std::size_t offset = 0;
    while (offset < line.size()) {
        const auto count = ::write(fd, line.data() + offset, line.size() - offset);
        if (count <= 0) break;
        offset += static_cast<std::size_t>(count);
    }
    fchmod(fd, 0600);
    close(fd);
}

IdentityStore::IdentityStore(std::filesystem::path directory, std::string serial)
    : directory_(std::move(directory)), requested_serial_(std::move(serial)) {
    if (!valid_serial(requested_serial_)) {
        throw std::invalid_argument("invalid serial number");
    }
}

const std::filesystem::path& IdentityStore::directory() const noexcept {
    return directory_;
}

std::vector<std::uint8_t> IdentityStore::read_bytes(const std::filesystem::path& path) const {
    std::ifstream input(path, std::ios::binary);
    if (!input) return {};
    input.seekg(0, std::ios::end);
    const auto end = input.tellg();
    if (end < 0 || static_cast<std::uintmax_t>(end) > maximum_profile_size) return {};
    input.seekg(0, std::ios::beg);
    std::vector<std::uint8_t> result(static_cast<std::size_t>(end));
    if (!result.empty()) {
        input.read(reinterpret_cast<char*>(result.data()), result.size());
        if (!input) return {};
    }
    return result;
}

void IdentityStore::write_private(const std::filesystem::path& path,
                                  const std::vector<std::uint8_t>& bytes) const {
    std::error_code error;
    std::filesystem::create_directories(directory_, error);
    if (error) throw std::runtime_error("cannot create state directory");
    const auto temporary = directory_ / ("." + path.filename().string() + ".tmp-" +
                                         std::to_string(static_cast<long long>(getpid())) + "-" +
                                         hex(random_bytes(4)));
    const int fd = open(temporary.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW,
                        0600);
    if (fd < 0) throw std::runtime_error("cannot create state file");
    try {
        std::size_t offset = 0;
        while (offset < bytes.size()) {
            const auto count = write(fd, bytes.data() + offset, bytes.size() - offset);
            if (count <= 0) throw std::runtime_error("cannot write state file");
            offset += static_cast<std::size_t>(count);
        }
        if (fsync(fd) != 0) throw std::runtime_error("cannot sync state file");
    } catch (...) {
        close(fd);
        remove_private_file(temporary);
        throw;
    }
    if (close(fd) != 0 || rename(temporary.c_str(), path.c_str()) != 0) {
        remove_private_file(temporary);
        throw std::runtime_error("cannot commit state file");
    }
}

Identity IdentityStore::make_identity() const {
    const auto hardware = random_bytes(20);
    Identity result;
    result.schema = 2;
    result.device_id = uuid();
    result.local_user_hash = base64_encode(
        std::vector<std::uint8_t>(result.device_id.begin(), result.device_id.end()));
    result.hardware_hash = hex(hardware);
    result.routing_info = "0";
    result.serial_number = requested_serial_;
    result.client_info = "<MacBookPro13,3> <Mac OS X;26.6;25F84> <com.apple.AuthKit/1 (com.apple.akd/1.0)>";
    result.timezone = "UTC";
    result.locale = "en_US";
    result.created_at = unix_time();
    return result;
}

Identity IdentityStore::read_identity() const {
    const auto bytes = read_bytes(directory_ / "identity.json");
    if (bytes.empty() || bytes.size() > maximum_identity_size) {
        throw std::runtime_error("invalid identity file");
    }
    const std::string text(bytes.begin(), bytes.end());
    const auto schema = json_integer_field(text, "schema").value_or(
        json_integer_field(text, "version").value_or(0));
    const auto device_id = json_string_field(text, "device_id");
    const auto local = json_string_field(text, "local_user_hash");
    const auto hardware = json_string_field(text, "hardware_hash");
    if (schema != 2 || !device_id || !local || !hardware ||
        device_id->size() != 36 || hardware->size() != 40 || unhex(*hardware).size() != 20) {
        throw std::runtime_error("unsupported identity schema");
    }
    Identity result;
    result.schema = 2;
    result.device_id = *device_id;
    result.local_user_hash = *local;
    result.hardware_hash = *hardware;
    result.routing_info = json_string_field(text, "routing_info").value_or("0");
    result.serial_number = json_string_field(text, "serial_number").value_or("");
    result.client_info = json_string_field(text, "client_info").value_or(
        "<MacBookPro13,3> <Mac OS X;26.6;25F84> <com.apple.AuthKit/1 (com.apple.akd/1.0)>");
    result.timezone = json_string_field(text, "timezone").value_or("UTC");
    result.locale = json_string_field(text, "locale").value_or("en_US");
    result.created_at = json_integer_field(text, "created_at").value_or(0);
    if (!valid_serial(result.serial_number)) throw std::runtime_error("invalid identity serial");
    return result;
}

void IdentityStore::save_identity() {
    std::string text = "{\n";
    text += "  \"schema\":2,\n";
    text += "  \"version\":2,\n";
    text += "  \"device_id\":" + json_string(identity_.device_id) + ",\n";
    text += "  \"local_user_hash\":" + json_string(identity_.local_user_hash) + ",\n";
    text += "  \"hardware_hash\":" + json_string(identity_.hardware_hash) + ",\n";
    text += "  \"routing_info\":" + json_string(identity_.routing_info) + ",\n";
    text += "  \"serial_number\":" + json_string(identity_.serial_number) + ",\n";
    text += "  \"client_info\":" + json_string(identity_.client_info) + ",\n";
    text += "  \"timezone\":" + json_string(identity_.timezone) + ",\n";
    text += "  \"locale\":" + json_string(identity_.locale) + ",\n";
    text += "  \"created_at\":" + std::to_string(identity_.created_at) + "\n";
    text += "}\n";
    const std::vector<std::uint8_t> bytes(text.begin(), text.end());
    write_private(directory_ / "identity.json", bytes);
}

Identity IdentityStore::load_or_create() {
    std::lock_guard lock(mutex_);
    std::error_code error;
    std::filesystem::create_directories(directory_, error);
    if (error) throw std::runtime_error("cannot create state directory");
    if (safe_regular_file(directory_ / "identity.json")) {
        identity_ = read_identity();
        bool changed = false;
        const std::string expected_lu = base64_encode(
            std::vector<std::uint8_t>(identity_.device_id.begin(), identity_.device_id.end()));
        if (identity_.local_user_hash != expected_lu) {
            identity_.local_user_hash = expected_lu;
            remove_private_file(directory_ / "gsa_profile.bin");
            changed = true;
        }
        const std::string expected_client_info = "<MacBookPro13,3> <Mac OS X;26.6;25F84> <com.apple.AuthKit/1 (com.apple.akd/1.0)>";
        if (identity_.client_info.rfind("<iPhone", 0) == 0 || identity_.client_info.empty()) {
            identity_.client_info = expected_client_info;
            remove_private_file(directory_ / "gsa_profile.bin");
            changed = true;
        }
        if (!requested_serial_.empty() && identity_.serial_number != requested_serial_) {
            identity_.serial_number = requested_serial_;
            changed = true;
        }
        if (changed) save_identity();
    } else {
        identity_ = make_identity();
        save_identity();
    }
    loaded_ = true;
    return identity_;
}

const Identity& IdentityStore::identity() const noexcept {
    return identity_;
}

void IdentityStore::set_routing_info(std::string value) {
    if (value.empty() || value.size() > 4096 ||
        value.find_first_of("\r\n") != std::string::npos) {
        throw std::invalid_argument("invalid routing information");
    }
    std::lock_guard lock(mutex_);
    identity_.routing_info = std::move(value);
    save_identity();
}

std::vector<std::uint8_t> IdentityStore::profile_bytes() const {
    std::lock_guard lock(mutex_);
    return read_bytes(directory_ / "gsa_profile.bin");
}

void IdentityStore::save_gsa_profile(const std::vector<std::uint8_t>& bytes) {
    if (bytes.empty() || bytes.size() > maximum_profile_size) {
        throw std::invalid_argument("invalid GSA profile");
    }
    std::lock_guard lock(mutex_);
    write_private(directory_ / "gsa_profile.bin", bytes);
}

bool IdentityStore::gsa_profile_valid() const {
    std::lock_guard lock(mutex_);
    return safe_regular_file(directory_ / "gsa_profile.bin") &&
           !read_bytes(directory_ / "gsa_profile.bin").empty();
}

bool IdentityStore::apple_account_cached() const {
    std::lock_guard lock(mutex_);
    const auto bytes = read_bytes(directory_ / "AppleAccount_26A434");
    if (bytes.size() != apple_account_size) return false;
    const auto digest = hex(digest_bytes("", bytes));
    return digest == apple_account_sha256;
}

void IdentityStore::regenerate() {
    std::lock_guard lock(mutex_);
    identity_ = make_identity();
    loaded_ = true;
    save_identity();
    remove_private_file(directory_ / "gsa_profile.bin");
    remove_private_file(directory_ / "store_profile.bin");
    std::error_code error;
    if (std::filesystem::is_directory(directory_, error)) {
        for (const auto& entry : std::filesystem::directory_iterator(directory_, error)) {
            const auto name = entry.path().filename().string();
            if (name.starts_with("md_") && name.ends_with(".bin")) remove_private_file(entry.path());
        }
    }
}

void IdentityStore::clear_gsa_profile() {
    std::lock_guard lock(mutex_);
    remove_private_file(directory_ / "gsa_profile.bin");
}

void IdentityStore::reset() {
    std::lock_guard lock(mutex_);
    std::error_code error;
    std::filesystem::create_directories(directory_, error);
    const std::array<std::string_view, 7> names = {
        "identity.json", "gsa_profile.bin", "store_profile.bin", "AppleAccount_26A434",
        "apple-auth.log", "apple-auth.log.1", ".identity.json.tmp"};
    for (const auto name : names) remove_private_file(directory_ / name);
    if (std::filesystem::is_directory(directory_, error)) {
        for (const auto& entry : std::filesystem::directory_iterator(directory_, error)) {
            const auto name = entry.path().filename().string();
            if (name.starts_with("md_") && name.ends_with(".bin")) remove_private_file(entry.path());
        }
    }
    loaded_ = false;
}

Daemon::Daemon(DaemonConfig config)
    : config_(std::move(config)),
      store_(config_.state_dir, config_.serial),
      logger_(config_.log_file.empty() ? config_.state_dir / "apple-auth.log" : config_.log_file) {
    if (config_.state_dir.empty()) throw std::invalid_argument("state directory is required");
    if (!config_.monotonic_clock) {
        config_.monotonic_clock = [] { return Clock::now(); };
    }
    if (!config_.sleeper) {
        config_.sleeper = [](std::chrono::milliseconds delay) {
            std::this_thread::sleep_for(delay);
        };
    }
    if (!config_.transport) config_.transport = std::make_shared<MbedTlsTransport>(config_.ca_bundle);
    const auto identity = store_.load_or_create();
    if (!config_.nac_signer && config_.nac_port != 0) {
        install_iosstore_http_client(config_.transport);
        config_.nac_signer = make_iosstore_nac_signer(
            config_.transport, identity.device_id, identity.hardware_hash, config_.state_dir);
    }
}

Daemon::~Daemon() {
    stop();
}

void Daemon::reset_identity() {
    store_.reset();
}

void Daemon::provision_gsa() {
    const auto& current = store_.identity();
    const auto hardware_bytes = unhex(current.hardware_hash);
    if (hardware_bytes.size() != 20) throw std::runtime_error("invalid device hardware identity");
    apple_auth::HardwareId hardware{};
    std::copy(hardware_bytes.begin(), hardware_bytes.end(), hardware.begin());
    const auto now = unix_time();
    if (now < 0 || static_cast<std::uint64_t>(now) > UINT32_MAX) {
        throw std::runtime_error("device clock is outside ADI range");
    }
    std::map<std::string, std::string> headers = {
        {"User-Agent", "akd/1.0 CFNetwork/811.5.4 Darwin/16.7.0"},
        {"Content-Type", "application/x-www-form-urlencoded"},
        {"X-Mme-Device-Id", current.device_id},
        {"X-Apple-I-MD-LU", current.local_user_hash},
        {"X-MMe-Client-Info", current.client_info},
        {"X-Apple-Client-App-Name", "Setup"},
        {"X-Apple-I-Client-Time", utc_time(now)},
        {"X-Apple-I-TimeZone", "UTC"},
        {"X-Apple-Locale", "en_US"}};
    if (!current.serial_number.empty()) {
        headers["X-Apple-I-SRL-NO"] = current.serial_number;
    }
    auto request = [&](std::string method, std::string url, std::string body = {}) {
        TransportRequest value;
        value.method = std::move(method);
        value.url = std::move(url);
        value.headers = headers;
        if (!body.empty()) value.body.assign(body.begin(), body.end());
        return config_.transport->request(value);
    };
    constexpr std::string_view lookup_url =
        "https://gsa.apple.com/grandslam/GsService2/lookup";
    const auto lookup = request("GET", std::string(lookup_url));
    if (lookup.status != 200 || lookup.body.empty()) {
        throw std::runtime_error("GSA lookup failed");
    }
    const std::string lookup_body(lookup.body.begin(), lookup.body.end());
    const auto start_value = xml_field(lookup_body, "midStartProvisioning");
    const auto finish_value = xml_field(lookup_body, "midFinishProvisioning");
    if (!start_value || !finish_value) throw std::runtime_error("GSA lookup omitted provisioning URLs");
    const auto start_url = resolve_redirect_url(lookup_url, trim(*start_value));
    const auto finish_url = resolve_redirect_url(lookup_url, trim(*finish_value));
    if (start_url.empty() || finish_url.empty()) {
        throw std::runtime_error("GSA returned invalid provisioning URLs");
    }
    const auto start = request("POST", start_url, std::string(provisioning_start_body));
    if (start.status != 200 || start.body.empty()) throw std::runtime_error("GSA start failed");
    const std::string start_body(start.body.begin(), start.body.end());
    const auto spim = xml_data_field(start_body, "spim");
    if (!spim || spim->empty()) throw std::runtime_error("GSA start omitted SPIM");
    apple_auth::ProvisioningSession session(*spim, hardware, static_cast<std::uint32_t>(now),
                                            apple_auth::ProfilePlatform::mac);
    const auto cpim = apple_auth::base64(session.request());
    const auto finish = request("POST", finish_url, provisioning_finish_body(cpim));
    if (finish.status != 200 || finish.body.empty()) throw std::runtime_error("GSA finish failed");
    const std::string finish_body(finish.body.begin(), finish.body.end());
    const auto error_code = xml_integer_field(finish_body, "ec");
    if (!error_code || *error_code != 0) throw std::runtime_error("GSA rejected provisioning");
    const auto ptm = xml_data_field(finish_body, "ptm");
    const auto trust = xml_data_field(finish_body, "tk");
    if (!ptm || ptm->empty() || !trust || trust->size() != 16) {
        throw std::runtime_error("GSA finish omitted profile data");
    }
    apple_auth::Block trust_key{};
    std::copy(trust->begin(), trust->end(), trust_key.begin());
    const auto profile = session.finish(*ptm, trust_key);
    const auto encoded = profile.export_file(hardware, "adi.pb");
    store_.save_gsa_profile(encoded);
    if (const auto routing = xml_field(finish_body, "X-Apple-I-MD-RINFO"); routing && !routing->empty()) {
        store_.set_routing_info(trim(*routing));
    }
    gsa_hits_.fetch_add(1, std::memory_order_relaxed);
}

const Identity& Daemon::identity() const noexcept {
    return store_.identity();
}

bool Daemon::nac_ready() const noexcept {
    return nac_ready_.load(std::memory_order_relaxed);
}

std::uint64_t Daemon::gsa_hits() const noexcept {
    return gsa_hits_.load(std::memory_order_relaxed);
}

std::pair<std::string_view, std::string_view> Daemon::split_target(std::string_view target) {
    const auto query = target.find('?');
    if (query == std::string_view::npos) return {target, {}};
    return {target.substr(0, query), target.substr(query + 1)};
}

std::uint64_t Daemon::query_dsid(std::string_view query) const {
    if (query.empty()) return 0;
    std::string_view value;
    const auto key = query.find("dsid=");
    if (key == std::string_view::npos) throw std::invalid_argument("missing DSID");
    value = query.substr(key + 5);
    const auto ampersand = value.find('&');
    if (ampersand != std::string_view::npos) value = value.substr(0, ampersand);
    if (value.empty() || value.size() > 20 ||
        value.find_first_not_of("0123456789") != std::string_view::npos) {
        throw std::invalid_argument("invalid DSID");
    }
    std::uint64_t result = 0;
    const auto parsed = std::from_chars(value.data(), value.data() + value.size(), result);
    if (parsed.ec != std::errc{} || parsed.ptr != value.data() + value.size() || result == 0) {
        throw std::invalid_argument("invalid DSID");
    }
    return result;
}

std::string Daemon::error_json(std::string_view message) const {
    return "{\"ok\":false,\"error\":" + json_string(message) + "}";
}

HttpResponse Daemon::health_response(bool nac_listener) const {
    if (nac_listener) {
        std::string body = "{\"ok\":true,\"ready\":" +
                           json_bool(nac_ready_.load(std::memory_order_relaxed)) +
                           ",\"binary_cached\":" + json_bool(store_.apple_account_cached()) +
                           ",\"session_ready\":" +
                           json_bool(session_ready_.load(std::memory_order_relaxed)) + "}";
        return json_response(200, std::move(body));
    }
    const auto& identity = store_.identity();
    std::string body = "{\"ok\":true,\"version\":" + json_string(daemon_version) +
                       ",\"provisioned\":" + json_bool(store_.gsa_profile_valid()) +
                       ",\"gsa_hits\":" + std::to_string(gsa_hits()) +
                       ",\"nac_ready\":" + json_bool(nac_ready()) +
                       ",\"device_id\":" + json_string(identity.device_id) +
                       ",\"routing_info\":" + json_string(identity.routing_info) +
                       ",\"serial_number\":" + json_string(identity.serial_number) + "}";
    return json_response(200, std::move(body));
}

std::map<std::string, std::string> Daemon::anisette_headers() {
    if (!store_.gsa_profile_valid()) provision_gsa();
    const auto profile_bytes = store_.profile_bytes();
    const auto hardware_bytes = unhex(store_.identity().hardware_hash);
    if (hardware_bytes.size() != 20) throw std::runtime_error("invalid device hardware identity");
    apple_auth::HardwareId hardware{};
    std::copy(hardware_bytes.begin(), hardware_bytes.end(), hardware.begin());
    const auto profile = apple_auth::Profile::import_file(profile_bytes, hardware, "adi.pb");
    const auto& identity = store_.identity();
    const auto now = unix_time();
    return {
        {"X-Apple-I-MD", profile.otp_header(apple_auth::time_counter(now))},
        {"X-Apple-I-MD-M", profile.machine_id_header()},
        {"X-Apple-I-MD-RINFO", identity.routing_info},
        {"X-Apple-I-MD-LU", identity.local_user_hash},
        {"X-Mme-Device-Id", identity.device_id},
        {"X-MMe-Client-Info", identity.client_info},
        {"X-Apple-I-SRL-NO", identity.serial_number},
        {"X-Apple-I-TimeZone", identity.timezone},
        {"X-Apple-Locale", identity.locale},
        {"X-Apple-I-Client-Time", utc_time(now)}};
}

HttpResponse Daemon::root_response() {
    std::map<std::string, std::string> headers;
    try {
        headers = anisette_headers();
    } catch (const std::exception&) {
        return json_response(503, error_json("GSA provisioning unavailable"));
    }
    HttpResponse response;
    response.status = 200;
    response.headers = headers;
    std::string body = "{\"ok\":true,\"provisioned\":true";
    for (const auto& [key, value] : headers) {
        body += ',' + json_string(key) + ':' + json_string(value);
    }
    body += ",\"headers\":" + json_map(headers) + "}";
    response.body = std::move(body);
    return response;
}

HttpResponse Daemon::store_headers_response(std::string_view query) {
    try {
        (void)query_dsid(query);
        return json_response(503, error_json("Store provisioning unavailable"));
    } catch (const std::exception&) {
        return json_response(400, error_json("invalid store DSID"));
    }
}

HttpResponse Daemon::kbsync_response(std::string_view body) {
    std::uint64_t dsid = 0;
    if (!trim(std::string(body)).empty()) {
        const auto value = json_string_field(body, "dsid");
        if (!value || value->empty() || value->find_first_not_of("0123456789") != std::string::npos) {
            return json_response(400, error_json("invalid DSID"));
        }
        const auto parsed = std::from_chars(value->data(), value->data() + value->size(), dsid);
        if (parsed.ec != std::errc{} || parsed.ptr != value->data() + value->size() || dsid == 0) {
            return json_response(400, error_json("invalid DSID"));
        }
    }
    if (dsid == 0) dsid = 1;
    auto hardware = unhex(store_.identity().hardware_hash);
    if (hardware.size() > 6) hardware.resize(6);
    std::vector<std::uint8_t> packet;
    try {
        packet = apple_auth::generate_kbsync(dsid, hardware);
    } catch (const std::exception&) {
        packet.clear();
    }
    if (packet.empty()) return json_response(503, error_json("kbSync unavailable"));
    return json_response(200, "{\"ok\":true,\"kbsync\":" + json_string(base64_encode(packet)) + "}");
}

HttpResponse Daemon::reprovision_response() {
    const auto now = config_.monotonic_clock();
    unsigned attempt = 0;
    std::chrono::milliseconds delay{};
    bool fresh = false;
    {
        std::lock_guard lock(state_mutex_);
        if (!reprovision_window_active_ ||
            now - reprovision_window_ >= std::chrono::seconds(60)) {
            reprovision_window_ = now;
            reprovision_window_active_ = true;
            reprovision_calls_ = 0;
        }
        if (reprovision_calls_ >= 6) {
            return json_response(429, error_json("reprovision rate limit"));
        }
        attempt = ++reprovision_calls_;
        if (attempt == 1) {
            store_.clear_gsa_profile();
            fresh = true;
        } else {
            delay = config_.backoff.delays[attempt - 2];
        }
    }
    if (delay.count() > 0) config_.sleeper(delay);
    if (!store_.gsa_profile_valid()) {
        try {
            provision_gsa();
        } catch (const std::exception&) {
            return json_response(503, error_json("GSA provisioning unavailable"));
        }
    }
    return json_response(200, "{\"ok\":true,\"reprovisioned\":" +
                                  json_bool(fresh) + ",\"attempt\":" +
                                  std::to_string(attempt) + "}");
}

std::vector<std::uint8_t> Daemon::absinthe_input(
    std::string_view content_type, const std::vector<std::uint8_t>& body) const {
    if (body.empty() || body.size() > maximum_http_body) throw std::invalid_argument("empty data");
    if (lower(std::string(content_type)).find("application/json") != std::string::npos) {
        const std::string text(body.begin(), body.end());
        const auto data = json_string_field(text, "data");
        if (!data) throw std::invalid_argument("missing data");
        if (data->empty()) return {};
        const auto decoded = base64_decode(*data);
        if (!decoded) throw std::invalid_argument("invalid base64 data");
        return *decoded;
    }
    return body;
}

HttpResponse Daemon::absinthe_response(std::string_view content_type,
                                       const std::vector<std::uint8_t>& body) {
    std::vector<std::uint8_t> input;
    try {
        input = absinthe_input(content_type, body);
    } catch (const std::exception&) {
        return json_response(400, error_json("invalid absinthe request"));
    }
    if (!config_.nac_signer) return json_response(503, error_json("NAC signer is unavailable"));
    try {
        const auto result = config_.nac_signer->sign(input);
        if (result.signature.empty() || result.session_info.empty()) {
            throw std::runtime_error("incomplete NAC response");
        }
        session_ready_.store(true, std::memory_order_relaxed);
        nac_ready_.store(true, std::memory_order_relaxed);
        return json_response(200, "{\"ok\":true,\"signature\":" +
                                      json_string(base64_encode(result.signature)) +
                                      ",\"session_info\":" +
                                      json_string(base64_encode(result.session_info)) + "}");
    } catch (const std::exception&) {
        session_ready_.store(false, std::memory_order_relaxed);
        return json_response(503, error_json("NAC signing failed"));
    }
}

HttpResponse Daemon::route_anisette(const HttpRequest& request) {
    const auto [path, query] = split_target(request.target);
    if (path == "/health") {
        if (request.method != "GET") return json_response(405, error_json("method not allowed"));
        return health_response(false);
    }
    if (path == "/") {
        if (request.method != "GET") return json_response(405, error_json("method not allowed"));
        return root_response();
    }
    if (path == "/reprovision") {
        if (request.method != "POST") return json_response(405, error_json("method not allowed"));
        return reprovision_response();
    }
    if (path == "/v1/store/headers") {
        if (request.method != "GET") return json_response(405, error_json("method not allowed"));
        return store_headers_response(query);
    }
    if (path == "/v1/store/kbsync") {
        if (request.method != "POST") return json_response(405, error_json("method not allowed"));
        return kbsync_response(std::string_view(reinterpret_cast<const char*>(request.body.data()),
                                                request.body.size()));
    }
    return json_response(404, error_json("not found"));
}

HttpResponse Daemon::route_nac(const HttpRequest& request) {
    const auto [path, query] = split_target(request.target);
    (void)query;
    if (path == "/health") {
        if (request.method != "GET") return json_response(405, error_json("method not allowed"));
        return health_response(true);
    }
    if (path == "/absinthe-sign") {
        if (request.method != "POST") return json_response(405, error_json("method not allowed"));
        std::string content_type;
        if (const auto found = request.headers.find("content-type"); found != request.headers.end()) {
            content_type = found->second;
        }
        return absinthe_response(content_type, request.body);
    }
    return json_response(404, error_json("not found"));
}

HttpResponse Daemon::route(const HttpRequest& request, bool nac_listener) {
    HttpResponse response;
    try {
        if (request.method.empty() || request.target.empty() || request.target.size() > 8192) {
            response = json_response(400, error_json("malformed request"));
        } else {
            response = nac_listener ? route_nac(request) : route_anisette(request);
        }
    } catch (const std::exception&) {
        response = json_response(500, error_json("request failed"));
    }
    log_request(request, response.status);
    return response;
}

void Daemon::log_request(const HttpRequest& request, int status) {
    // Deliberately omit target query strings and all headers and bodies. This keeps DSIDs,
    // anisette values, cookies, credentials, and signing material out of the log.
    const auto [path, unused] = split_target(request.target);
    (void)unused;
    const bool known_route = path == "/health" || path == "/" || path == "/reprovision" ||
                             path == "/v1/store/headers" || path == "/v1/store/kbsync" ||
                             path == "/absinthe-sign";
    const auto safe_method = request.method == "GET" || request.method == "POST"
                                 ? request.method
                                 : std::string("?");
    std::string event = "request method=" + safe_method +
                        " route=" + (known_route ? std::string(path) : std::string("/unknown")) +
                        " status=" + std::to_string(status);
    logger_.write(event);
}

int Daemon::make_listener(std::uint16_t port) const {
    const int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) throw std::runtime_error("cannot create listener");
    int reuse = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = htons(port);
    if (inet_pton(AF_INET, "127.0.0.1", &address.sin_addr) != 1 ||
        bind(fd, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) != 0 || listen(fd, 16) != 0) {
        close(fd);
        throw std::runtime_error("cannot bind loopback listener");
    }
    return fd;
}

void Daemon::handle_client(int fd, bool nac_listener) {
    timeval timeout{5, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
    const auto reject = [&](int status, std::string_view reason) {
        const auto body = error_json(reason);
        const auto wire = "HTTP/1.1 " + std::to_string(status) + " " + status_text(status) +
                          "\r\nContent-Type: application/json\r\nContent-Length: " +
                          std::to_string(body.size()) + "\r\nConnection: close\r\n\r\n" + body;
        write_all(fd, wire.data(), wire.size());
    };
    std::string input;
    input.reserve(8192);
    std::array<char, 4096> chunk{};
    std::size_t header_end = std::string::npos;
    while (input.size() <= 64 * 1024) {
        const auto count = recv(fd, chunk.data(), chunk.size(), 0);
        if (count <= 0) return;
        input.append(chunk.data(), static_cast<std::size_t>(count));
        header_end = input.find("\r\n\r\n");
        if (header_end != std::string::npos) break;
    }
    if (header_end == std::string::npos || header_end > 64 * 1024) {
        reject(400, "malformed request");
        return;
    }
    const auto head = input.substr(0, header_end);
    const auto body_start = header_end + 4;
    std::istringstream lines(head);
    std::string line;
    if (!std::getline(lines, line)) return;
    if (!line.empty() && line.back() == '\r') line.pop_back();
    std::istringstream first(line);
    HttpRequest request;
    std::string version;
    if (!(first >> request.method >> request.target >> version) ||
        (version != "HTTP/1.0" && version != "HTTP/1.1") || request.target.empty() ||
        request.target.front() != '/' || !(first >> std::ws).eof()) {
        reject(400, "malformed request");
        return;
    }
    std::size_t content_length = 0;
    bool has_content_length = false;
    bool malformed_header = false;
    while (std::getline(lines, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty()) continue;
        const auto separator = line.find(':');
        if (separator == std::string::npos || separator == 0) {
            malformed_header = true;
            break;
        }
        auto name = lower(trim(line.substr(0, separator)));
        auto value = trim(line.substr(separator + 1));
        if (name.empty() || name.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789-") !=
                                std::string::npos || value.size() > 64 * 1024) {
            malformed_header = true;
            break;
        }
        if (name == "transfer-encoding") {
            malformed_header = true;
            break;
        }
        if (name == "content-length") {
            if (has_content_length) {
                malformed_header = true;
                break;
            }
            const auto parsed = std::from_chars(value.data(), value.data() + value.size(), content_length);
            if (content_length > maximum_http_body) {
                reject(413, "payload too large");
                return;
            }
            if (parsed.ec != std::errc{} || parsed.ptr != value.data() + value.size()) {
                malformed_header = true;
                break;
            }
            has_content_length = true;
        }
        request.headers[name] = std::move(value);
    }
    if (malformed_header) {
        reject(400, "malformed header");
        return;
    }
    if (input.size() - body_start > content_length) {
        request.body.assign(input.begin() + static_cast<std::ptrdiff_t>(body_start),
                            input.begin() + static_cast<std::ptrdiff_t>(body_start + content_length));
    } else {
        request.body.assign(input.begin() + static_cast<std::ptrdiff_t>(body_start), input.end());
        while (request.body.size() < content_length) {
            const auto needed = std::min<std::size_t>(chunk.size(), content_length - request.body.size());
            const auto count = recv(fd, chunk.data(), needed, 0);
            if (count <= 0) break;
            request.body.insert(request.body.end(), chunk.data(), chunk.data() + count);
        }
    }
    if (request.body.size() != content_length) {
        reject(400, "truncated request body");
        return;
    }
    const auto response = route(request, nac_listener);
    std::string wire = "HTTP/1.1 " + std::to_string(response.status) + " " + status_text(response.status) +
                       "\r\nContent-Type: " + response.content_type + "\r\nContent-Length: " +
                       std::to_string(response.body.size()) + "\r\nConnection: close\r\n";
    for (const auto& [name, value] : response.headers) {
        if (name.empty() || value.find_first_of("\r\n") != std::string::npos) continue;
        wire += name + ": " + value + "\r\n";
    }
    wire += "\r\n";
    wire += response.body;
    write_all(fd, wire.data(), wire.size());
}

void Daemon::serve_listener(int fd, bool nac_listener) {
    while (!stopping_.load(std::memory_order_relaxed)) {
        pollfd descriptor{fd, POLLIN, 0};
        const int status = poll(&descriptor, 1, 250);
        if (status <= 0) continue;
        if ((descriptor.revents & POLLIN) == 0) continue;
        const int client = accept4(fd, nullptr, nullptr, SOCK_CLOEXEC);
        if (client < 0) {
            if (errno == EINTR) continue;
            break;
        }
        handle_client(client, nac_listener);
        close(client);
    }
    shutdown(fd, SHUT_RDWR);
    close(fd);
    if (nac_listener) {
        nac_fd_.store(-1, std::memory_order_relaxed);
        nac_ready_.store(false, std::memory_order_relaxed);
    } else {
        anisette_fd_.store(-1, std::memory_order_relaxed);
    }
}

int Daemon::serve() {
    stopping_.store(false, std::memory_order_relaxed);
    const int anisette = make_listener(config_.port);
    anisette_fd_.store(anisette, std::memory_order_relaxed);
    sockaddr_in anisette_address{};
    socklen_t anisette_length = sizeof(anisette_address);
    if (getsockname(anisette, reinterpret_cast<sockaddr*>(&anisette_address), &anisette_length) == 0) {
        std::fprintf(stderr, "idroid-appleauth anisette-listening 127.0.0.1:%u\n",
                     static_cast<unsigned>(ntohs(anisette_address.sin_port)));
        std::fflush(stderr);
    }
    int nac = -1;
    if (config_.nac_port != 0) {
        try {
            nac = make_listener(config_.nac_port);
            nac_fd_.store(nac, std::memory_order_relaxed);
            nac_ready_.store(config_.nac_signer != nullptr, std::memory_order_relaxed);
            sockaddr_in nac_address{};
            socklen_t nac_length = sizeof(nac_address);
            if (getsockname(nac, reinterpret_cast<sockaddr*>(&nac_address), &nac_length) == 0) {
                std::fprintf(stderr, "idroid-appleauth nac-listening 127.0.0.1:%u\n",
                             static_cast<unsigned>(ntohs(nac_address.sin_port)));
                std::fflush(stderr);
            }
        } catch (const std::exception&) {
            close(anisette);
            anisette_fd_.store(-1, std::memory_order_relaxed);
            throw;
        }
    }
    std::thread anisette_thread([this, anisette] { serve_listener(anisette, false); });
    std::thread nac_thread;
    if (nac >= 0) nac_thread = std::thread([this, nac] { serve_listener(nac, true); });
    anisette_thread.join();
    stopping_.store(true, std::memory_order_relaxed);
    if (nac_thread.joinable()) {
        if (nac_fd_.load(std::memory_order_relaxed) >= 0) {
            shutdown(nac_fd_.load(std::memory_order_relaxed), SHUT_RDWR);
        }
        nac_thread.join();
    }
    return 0;
}

void Daemon::stop() noexcept {
    if (stopping_.exchange(true, std::memory_order_relaxed)) return;
    const int anisette = anisette_fd_.exchange(-1, std::memory_order_relaxed);
    const int nac = nac_fd_.exchange(-1, std::memory_order_relaxed);
    if (anisette >= 0) shutdown(anisette, SHUT_RDWR);
    if (nac >= 0) shutdown(nac, SHUT_RDWR);
}

} // namespace idroid::appleauth
