// SPDX-License-Identifier: GPL-3.0-or-later

#include "appleauth.hpp"
#include "fairplay_service.hpp"
#include "store_service.hpp"

#include <zlib.h>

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

std::string hex_upper(const std::vector<std::uint8_t>& bytes) {
    static constexpr char kHex[] = "0123456789ABCDEF";
    std::string out;
    out.reserve(bytes.size() * 2);
    for (const auto byte : bytes) {
        out.push_back(kHex[byte >> 4]);
        out.push_back(kHex[byte & 0x0fu]);
    }
    return out;
}

bool is_hex_string(std::string_view value, std::size_t expected_len) {
    if (value.size() != expected_len) return false;
    for (const char c : value) {
        const bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
                        (c >= 'A' && c <= 'F');
        if (!ok) return false;
    }
    return true;
}

std::vector<std::uint8_t> gunzip_bytes(const std::vector<std::uint8_t>& input) {
    if (input.empty()) return {};
    z_stream strm{};
    if (inflateInit2(&strm, 16 + MAX_WBITS) != Z_OK) return input;
    strm.next_in = const_cast<Bytef*>(reinterpret_cast<const Bytef*>(input.data()));
    strm.avail_in = static_cast<uInt>(input.size());
    std::vector<std::uint8_t> out;
    std::array<std::uint8_t, 16384> buf{};
    int ret = Z_OK;
    while (ret == Z_OK) {
        strm.next_out = buf.data();
        strm.avail_out = static_cast<uInt>(buf.size());
        ret = inflate(&strm, Z_NO_FLUSH);
        const std::size_t produced = buf.size() - strm.avail_out;
        if (produced > 0) {
            out.insert(out.end(), buf.begin(), buf.begin() + static_cast<std::ptrdiff_t>(produced));
            if (out.size() > 64 * 1024 * 1024) {
                inflateEnd(&strm);
                throw std::runtime_error("gzip response too large");
            }
        }
    }
    inflateEnd(&strm);
    return (ret == Z_STREAM_END) ? out : input;
}

bool is_allowed_apple_https_host(std::string_view host) {
    return host == "gsa.apple.com" || host == "apple.com" ||
           host.ends_with(".apple.com") || host.ends_with(".icloud.com") ||
           host.ends_with(".icloud.com.cn") || host.ends_with(".mzstatic.com") ||
           host.ends_with(".cdn-apple.com") || host.ends_with(".akamaized.net") ||
           host.ends_with(".edgesuite.net");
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
        ensure_apple_root_if_needed(request.url);
        return request_redirect(request, 0);
    }

    DownloadResult download_to_file(const std::string& url,
                                    const std::map<std::string, std::string>& headers,
                                    const std::filesystem::path& output_path,
                                    const DownloadCallbacks& callbacks,
                                    bool allow_insecure_url) override {
        DownloadResult final_res;
        constexpr int kMaxAttempts = 3;
        std::uint64_t received_so_far = 0;
        std::string current_url = url;

        for (int attempt = 1; attempt <= kMaxAttempts; ++attempt) {
            if (callbacks.is_cancelled && callbacks.is_cancelled()) {
                final_res.error = "cancelled";
                return final_res;
            }
            const bool resuming = (attempt > 1 && received_so_far > 0);
            DownloadResult res = download_once(
                current_url, headers, output_path, received_so_far, resuming,
                callbacks, allow_insecure_url, 0);
            if (res.error.empty() && res.status >= 200 && res.status < 300) {
                return res;
            }
            final_res = res;
            if (!res.retryable || attempt >= kMaxAttempts) break;
            if (callbacks.is_cancelled && callbacks.is_cancelled()) {
                final_res.error = "cancelled";
                return final_res;
            }
            struct stat st{};
            if (stat(output_path.c_str(), &st) == 0 && st.st_size > 0) {
                received_so_far = static_cast<std::uint64_t>(st.st_size);
            } else {
                received_so_far = 0;
            }
            std::this_thread::sleep_for(std::chrono::seconds(1 << (attempt - 1)));
        }
        return final_res;
    }

  private:
    void ensure_apple_root_if_needed(const std::string& url) {
        const auto target = parse_url(url);
        const bool is_apple_pki_host =
            target && (target->host == "gsa.apple.com" || target->host == "setup.icloud.com" ||
                       target->host.ends_with(".apple.com") || target->host.ends_with(".icloud.com") ||
                       target->host.ends_with(".icloud.com.cn"));
        if (use_system_roots_ && is_apple_pki_host && target->host != "www.apple.com") {
            std::call_once(root_once_, [this] {
                // Immutable Apple Inc. Root Certificate (DER, 1215 bytes, SHA-256 pinned).
                // Embedded locally so SAP-200 (/v1/mescal-sign) and NAC (/absinthe-sign) never
                // fail with 503 if www.apple.com/appleca/ is redirected, blocked, or flaky.
                static constexpr std::uint8_t kAppleIncRootCertDer[] = {
                0x30, 0x82, 0x04, 0xbb, 0x30, 0x82, 0x03, 0xa3, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x01, 0x02,
                0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05, 0x05, 0x00, 0x30,
                0x62, 0x31, 0x0b, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x06, 0x13, 0x02, 0x55, 0x53, 0x31, 0x13,
                0x30, 0x11, 0x06, 0x03, 0x55, 0x04, 0x0a, 0x13, 0x0a, 0x41, 0x70, 0x70, 0x6c, 0x65, 0x20, 0x49,
                0x6e, 0x63, 0x2e, 0x31, 0x26, 0x30, 0x24, 0x06, 0x03, 0x55, 0x04, 0x0b, 0x13, 0x1d, 0x41, 0x70,
                0x70, 0x6c, 0x65, 0x20, 0x43, 0x65, 0x72, 0x74, 0x69, 0x66, 0x69, 0x63, 0x61, 0x74, 0x69, 0x6f,
                0x6e, 0x20, 0x41, 0x75, 0x74, 0x68, 0x6f, 0x72, 0x69, 0x74, 0x79, 0x31, 0x16, 0x30, 0x14, 0x06,
                0x03, 0x55, 0x04, 0x03, 0x13, 0x0d, 0x41, 0x70, 0x70, 0x6c, 0x65, 0x20, 0x52, 0x6f, 0x6f, 0x74,
                0x20, 0x43, 0x41, 0x30, 0x1e, 0x17, 0x0d, 0x30, 0x36, 0x30, 0x34, 0x32, 0x35, 0x32, 0x31, 0x34,
                0x30, 0x33, 0x36, 0x5a, 0x17, 0x0d, 0x33, 0x35, 0x30, 0x32, 0x30, 0x39, 0x32, 0x31, 0x34, 0x30,
                0x33, 0x36, 0x5a, 0x30, 0x62, 0x31, 0x0b, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x06, 0x13, 0x02,
                0x55, 0x53, 0x31, 0x13, 0x30, 0x11, 0x06, 0x03, 0x55, 0x04, 0x0a, 0x13, 0x0a, 0x41, 0x70, 0x70,
                0x6c, 0x65, 0x20, 0x49, 0x6e, 0x63, 0x2e, 0x31, 0x26, 0x30, 0x24, 0x06, 0x03, 0x55, 0x04, 0x0b,
                0x13, 0x1d, 0x41, 0x70, 0x70, 0x6c, 0x65, 0x20, 0x43, 0x65, 0x72, 0x74, 0x69, 0x66, 0x69, 0x63,
                0x61, 0x74, 0x69, 0x6f, 0x6e, 0x20, 0x41, 0x75, 0x74, 0x68, 0x6f, 0x72, 0x69, 0x74, 0x79, 0x31,
                0x16, 0x30, 0x14, 0x06, 0x03, 0x55, 0x04, 0x03, 0x13, 0x0d, 0x41, 0x70, 0x70, 0x6c, 0x65, 0x20,
                0x52, 0x6f, 0x6f, 0x74, 0x20, 0x43, 0x41, 0x30, 0x82, 0x01, 0x22, 0x30, 0x0d, 0x06, 0x09, 0x2a,
                0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00, 0x03, 0x82, 0x01, 0x0f, 0x00, 0x30,
                0x82, 0x01, 0x0a, 0x02, 0x82, 0x01, 0x01, 0x00, 0xe4, 0x91, 0xa9, 0x09, 0x1f, 0x91, 0xdb, 0x1e,
                0x47, 0x50, 0xeb, 0x05, 0xed, 0x5e, 0x79, 0x84, 0x2d, 0xeb, 0x36, 0xa2, 0x57, 0x4c, 0x55, 0xec,
                0x8b, 0x19, 0x89, 0xde, 0xf9, 0x4b, 0x6c, 0xf5, 0x07, 0xab, 0x22, 0x30, 0x02, 0xe8, 0x18, 0x3e,
                0xf8, 0x50, 0x09, 0xd3, 0x7f, 0x41, 0xa8, 0x98, 0xf9, 0xd1, 0xca, 0x66, 0x9c, 0x24, 0x6b, 0x11,
                0xd0, 0xa3, 0xbb, 0xe4, 0x1b, 0x2a, 0xc3, 0x1f, 0x95, 0x9e, 0x7a, 0x0c, 0xa4, 0x47, 0x8b, 0x5b,
                0xd4, 0x16, 0x37, 0x33, 0xcb, 0xc4, 0x0f, 0x4d, 0xce, 0x14, 0x69, 0xd1, 0xc9, 0x19, 0x72, 0xf5,
                0x5d, 0x0e, 0xd5, 0x7f, 0x5f, 0x9b, 0xf2, 0x25, 0x03, 0xba, 0x55, 0x8f, 0x4d, 0x5d, 0x0d, 0xf1,
                0x64, 0x35, 0x23, 0x15, 0x4b, 0x15, 0x59, 0x1d, 0xb3, 0x94, 0xf7, 0xf6, 0x9c, 0x9e, 0xcf, 0x50,
                0xba, 0xc1, 0x58, 0x50, 0x67, 0x8f, 0x08, 0xb4, 0x20, 0xf7, 0xcb, 0xac, 0x2c, 0x20, 0x6f, 0x70,
                0xb6, 0x3f, 0x01, 0x30, 0x8c, 0xb7, 0x43, 0xcf, 0x0f, 0x9d, 0x3d, 0xf3, 0x2b, 0x49, 0x28, 0x1a,
                0xc8, 0xfe, 0xce, 0xb5, 0xb9, 0x0e, 0xd9, 0x5e, 0x1c, 0xd6, 0xcb, 0x3d, 0xb5, 0x3a, 0xad, 0xf4,
                0x0f, 0x0e, 0x00, 0x92, 0x0b, 0xb1, 0x21, 0x16, 0x2e, 0x74, 0xd5, 0x3c, 0x0d, 0xdb, 0x62, 0x16,
                0xab, 0xa3, 0x71, 0x92, 0x47, 0x53, 0x55, 0xc1, 0xaf, 0x2f, 0x41, 0xb3, 0xf8, 0xfb, 0xe3, 0x70,
                0xcd, 0xe6, 0xa3, 0x4c, 0x45, 0x7e, 0x1f, 0x4c, 0x6b, 0x50, 0x96, 0x41, 0x89, 0xc4, 0x74, 0x62,
                0x0b, 0x10, 0x83, 0x41, 0x87, 0x33, 0x8a, 0x81, 0xb1, 0x30, 0x58, 0xec, 0x5a, 0x04, 0x32, 0x8c,
                0x68, 0xb3, 0x8f, 0x1d, 0xde, 0x65, 0x73, 0xff, 0x67, 0x5e, 0x65, 0xbc, 0x49, 0xd8, 0x76, 0x9f,
                0x33, 0x14, 0x65, 0xa1, 0x77, 0x94, 0xc9, 0x2d, 0x02, 0x03, 0x01, 0x00, 0x01, 0xa3, 0x82, 0x01,
                0x7a, 0x30, 0x82, 0x01, 0x76, 0x30, 0x0e, 0x06, 0x03, 0x55, 0x1d, 0x0f, 0x01, 0x01, 0xff, 0x04,
                0x04, 0x03, 0x02, 0x01, 0x06, 0x30, 0x0f, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04,
                0x05, 0x30, 0x03, 0x01, 0x01, 0xff, 0x30, 0x1d, 0x06, 0x03, 0x55, 0x1d, 0x0e, 0x04, 0x16, 0x04,
                0x14, 0x2b, 0xd0, 0x69, 0x47, 0x94, 0x76, 0x09, 0xfe, 0xf4, 0x6b, 0x8d, 0x2e, 0x40, 0xa6, 0xf7,
                0x47, 0x4d, 0x7f, 0x08, 0x5e, 0x30, 0x1f, 0x06, 0x03, 0x55, 0x1d, 0x23, 0x04, 0x18, 0x30, 0x16,
                0x80, 0x14, 0x2b, 0xd0, 0x69, 0x47, 0x94, 0x76, 0x09, 0xfe, 0xf4, 0x6b, 0x8d, 0x2e, 0x40, 0xa6,
                0xf7, 0x47, 0x4d, 0x7f, 0x08, 0x5e, 0x30, 0x82, 0x01, 0x11, 0x06, 0x03, 0x55, 0x1d, 0x20, 0x04,
                0x82, 0x01, 0x08, 0x30, 0x82, 0x01, 0x04, 0x30, 0x82, 0x01, 0x00, 0x06, 0x09, 0x2a, 0x86, 0x48,
                0x86, 0xf7, 0x63, 0x64, 0x05, 0x01, 0x30, 0x81, 0xf2, 0x30, 0x2a, 0x06, 0x08, 0x2b, 0x06, 0x01,
                0x05, 0x05, 0x07, 0x02, 0x01, 0x16, 0x1e, 0x68, 0x74, 0x74, 0x70, 0x73, 0x3a, 0x2f, 0x2f, 0x77,
                0x77, 0x77, 0x2e, 0x61, 0x70, 0x70, 0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d, 0x2f, 0x61, 0x70, 0x70,
                0x6c, 0x65, 0x63, 0x61, 0x2f, 0x30, 0x81, 0xc3, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07,
                0x02, 0x02, 0x30, 0x81, 0xb6, 0x1a, 0x81, 0xb3, 0x52, 0x65, 0x6c, 0x69, 0x61, 0x6e, 0x63, 0x65,
                0x20, 0x6f, 0x6e, 0x20, 0x74, 0x68, 0x69, 0x73, 0x20, 0x63, 0x65, 0x72, 0x74, 0x69, 0x66, 0x69,
                0x63, 0x61, 0x74, 0x65, 0x20, 0x62, 0x79, 0x20, 0x61, 0x6e, 0x79, 0x20, 0x70, 0x61, 0x72, 0x74,
                0x79, 0x20, 0x61, 0x73, 0x73, 0x75, 0x6d, 0x65, 0x73, 0x20, 0x61, 0x63, 0x63, 0x65, 0x70, 0x74,
                0x61, 0x6e, 0x63, 0x65, 0x20, 0x6f, 0x66, 0x20, 0x74, 0x68, 0x65, 0x20, 0x74, 0x68, 0x65, 0x6e,
                0x20, 0x61, 0x70, 0x70, 0x6c, 0x69, 0x63, 0x61, 0x62, 0x6c, 0x65, 0x20, 0x73, 0x74, 0x61, 0x6e,
                0x64, 0x61, 0x72, 0x64, 0x20, 0x74, 0x65, 0x72, 0x6d, 0x73, 0x20, 0x61, 0x6e, 0x64, 0x20, 0x63,
                0x6f, 0x6e, 0x64, 0x69, 0x74, 0x69, 0x6f, 0x6e, 0x73, 0x20, 0x6f, 0x66, 0x20, 0x75, 0x73, 0x65,
                0x2c, 0x20, 0x63, 0x65, 0x72, 0x74, 0x69, 0x66, 0x69, 0x63, 0x61, 0x74, 0x65, 0x20, 0x70, 0x6f,
                0x6c, 0x69, 0x63, 0x79, 0x20, 0x61, 0x6e, 0x64, 0x20, 0x63, 0x65, 0x72, 0x74, 0x69, 0x66, 0x69,
                0x63, 0x61, 0x74, 0x69, 0x6f, 0x6e, 0x20, 0x70, 0x72, 0x61, 0x63, 0x74, 0x69, 0x63, 0x65, 0x20,
                0x73, 0x74, 0x61, 0x74, 0x65, 0x6d, 0x65, 0x6e, 0x74, 0x73, 0x2e, 0x30, 0x0d, 0x06, 0x09, 0x2a,
                0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05, 0x05, 0x00, 0x03, 0x82, 0x01, 0x01, 0x00, 0x5c,
                0x36, 0x99, 0x4c, 0x2d, 0x78, 0xb7, 0xed, 0x8c, 0x9b, 0xdc, 0xf3, 0x77, 0x9b, 0xf2, 0x76, 0xd2,
                0x77, 0x30, 0x4f, 0xc1, 0x1f, 0x85, 0x83, 0x85, 0x1b, 0x99, 0x3d, 0x47, 0x37, 0xf2, 0xa9, 0x9b,
                0x40, 0x8e, 0x2c, 0xd4, 0xb1, 0x90, 0x12, 0xd8, 0xbe, 0xf4, 0x73, 0x9b, 0xee, 0xd2, 0x64, 0x0f,
                0xcb, 0x79, 0x4f, 0x34, 0xd8, 0xa2, 0x3e, 0xf9, 0x78, 0xff, 0x6b, 0xc8, 0x07, 0xec, 0x7d, 0x39,
                0x83, 0x8b, 0x53, 0x20, 0xd3, 0x38, 0xc4, 0xb1, 0xbf, 0x9a, 0x4f, 0x0a, 0x6b, 0xff, 0x2b, 0xfc,
                0x59, 0xa7, 0x05, 0x09, 0x7c, 0x17, 0x40, 0x56, 0x11, 0x1e, 0x74, 0xd3, 0xb7, 0x8b, 0x23, 0x3b,
                0x47, 0xa3, 0xd5, 0x6f, 0x24, 0xe2, 0xeb, 0xd1, 0xb7, 0x70, 0xdf, 0x0f, 0x45, 0xe1, 0x27, 0xca,
                0xf1, 0x6d, 0x78, 0xed, 0xe7, 0xb5, 0x17, 0x17, 0xa8, 0xdc, 0x7e, 0x22, 0x35, 0xca, 0x25, 0xd5,
                0xd9, 0x0f, 0xd6, 0x6b, 0xd4, 0xa2, 0x24, 0x23, 0x11, 0xf7, 0xa1, 0xac, 0x8f, 0x73, 0x81, 0x60,
                0xc6, 0x1b, 0x5b, 0x09, 0x2f, 0x92, 0xb2, 0xf8, 0x44, 0x48, 0xf0, 0x60, 0x38, 0x9e, 0x15, 0xf5,
                0x3d, 0x26, 0x67, 0x20, 0x8a, 0x33, 0x6a, 0xf7, 0x0d, 0x82, 0xcf, 0xde, 0xeb, 0xa3, 0x2f, 0xf9,
                0x53, 0x6a, 0x5b, 0x64, 0xc0, 0x63, 0x33, 0x77, 0xf7, 0x3a, 0x07, 0x2c, 0x56, 0xeb, 0xda, 0x0f,
                0x21, 0x0e, 0xda, 0xba, 0x73, 0x19, 0x4f, 0xb5, 0xd9, 0x36, 0x7f, 0xc1, 0x87, 0x55, 0xd9, 0xa7,
                0x99, 0xb9, 0x32, 0x42, 0xfb, 0xd8, 0xd5, 0x71, 0x9e, 0x7e, 0xa1, 0x52, 0xb7, 0x1b, 0xbd, 0x93,
                0x42, 0x24, 0x12, 0x2a, 0xc7, 0x0f, 0x1d, 0xb6, 0x4d, 0x9c, 0x5e, 0x63, 0xc8, 0x4b, 0x80, 0x17,
                0x50, 0xaa, 0x8a, 0xd5, 0xda, 0xe4, 0xfc, 0xd0, 0x09, 0x07, 0x37, 0xb0, 0x75, 0x75, 0x21,
                };
                std::vector<std::uint8_t> embedded(
                    std::begin(kAppleIncRootCertDer), std::end(kAppleIncRootCertDer));
                if (hex(digest_bytes("", embedded)) !=
                    "b0b1730ecbc7ff4505142c49f1295e6eda6bcaed7e2c68c5be91b5a11001f024") {
                    throw std::runtime_error("Apple root certificate verification failed");
                }
                apple_root_ = std::move(embedded);
            });
        }
    }

    void setup_tls_roots(mbedtls_x509_crt& certificate, const std::string& host) {
        int ca_result = -1;
        if (!ca_bundle_.empty() && std::filesystem::is_regular_file(ca_bundle_)) {
            ca_result = mbedtls_x509_crt_parse_file(&certificate, ca_bundle_.c_str());
        } else if (!ca_bundle_.empty() && std::filesystem::is_directory(ca_bundle_)) {
            ca_result = mbedtls_x509_crt_parse_path(&certificate, ca_bundle_.c_str());
        }
        if (ca_result < 0 || certificate.raw.p == nullptr) {
            throw std::runtime_error("no usable TLS trust roots");
        }
        if ((host == "gsa.apple.com" || host == "setup.icloud.com" ||
             host.ends_with(".apple.com") || host.ends_with(".icloud.com") ||
             host.ends_with(".icloud.com.cn")) &&
            !apple_root_.empty() &&
            mbedtls_x509_crt_parse_der(&certificate, apple_root_.data(), apple_root_.size()) != 0) {
            throw std::runtime_error("invalid Apple root certificate");
        }
    }

    TransportResponse request_redirect(const TransportRequest& request, unsigned depth) {
        if (depth > 5) throw std::runtime_error("too many HTTPS redirects");
        const auto parsed = parse_url(request.url);
        if (!parsed || parsed->scheme != "https") throw std::runtime_error("Apple URL is not HTTPS");
        if (!is_allowed_apple_https_host(parsed->host)) {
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
            setup_tls_roots(certificate, parsed->host);
            if (mbedtls_net_connect(&net, parsed->host.c_str(), parsed->port.c_str(), MBEDTLS_NET_PROTO_TCP) != 0) {
                throw std::runtime_error("Apple HTTPS connect failed");
            }
            timeval tv{25, 0};
            setsockopt(net.fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
            setsockopt(net.fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
            if (mbedtls_ssl_config_defaults(&config, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_TRANSPORT_STREAM,
                                            MBEDTLS_SSL_PRESET_DEFAULT) != 0) {
                throw std::runtime_error("TLS config failed");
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
                    throw std::runtime_error("Apple TLS handshake failed");
                }
            }
            std::string wire = request.method + " " + parsed->path + " HTTP/1.1\r\nHost: " + parsed->host +
                               "\r\nConnection: close\r\n";
            bool has_accept_encoding = false;
            for (const auto& [name, value] : request.headers) {
                if (lower_header_name(name) == "host" || lower_header_name(name) == "content-length" ||
                    lower_header_name(name) == "connection") {
                    continue;
                }
                if (lower_header_name(name) == "accept-encoding") has_accept_encoding = true;
                wire += name + ": " + value + "\r\n";
            }
            if (!has_accept_encoding) wire += "Accept-Encoding: identity\r\n";
            if (!request.body.empty() || request.method == "POST") {
                wire += "Content-Length: " + std::to_string(request.body.size()) + "\r\n";
            }
            wire += "\r\n";
            std::vector<std::uint8_t> outbound(wire.begin(), wire.end());
            outbound.insert(outbound.end(), request.body.begin(), request.body.end());
            std::size_t sent = 0;
            while (sent < outbound.size()) {
                const int count = mbedtls_ssl_write(&ssl, outbound.data() + sent, outbound.size() - sent);
                if (count == MBEDTLS_ERR_SSL_WANT_READ || count == MBEDTLS_ERR_SSL_WANT_WRITE) continue;
                if (count <= 0) throw std::runtime_error("Apple HTTPS write failed");
                sent += static_cast<std::size_t>(count);
            }
            std::vector<std::uint8_t> raw;
            std::array<std::uint8_t, 16384> chunk{};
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
                const std::string key = lower_header_name(trim(line.substr(0, colon)));
                const std::string val = trim(line.substr(colon + 1));
                if (key == "set-cookie") {
                    result.set_cookies.push_back(val);
                }
                result.headers[key] = val;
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
            if (const auto enc = header_value(result.headers, "content-encoding");
                enc && lower_header_name(*enc).find("gzip") != std::string::npos) {
                result.body = gunzip_bytes(result.body);
            }
            if (request.follow_redirects &&
                (result.status == 301 || result.status == 302 || result.status == 307 || result.status == 308)) {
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

    DownloadResult download_once(const std::string& url,
                                 const std::map<std::string, std::string>& headers,
                                 const std::filesystem::path& output_path,
                                 std::uint64_t resume_offset,
                                 bool resuming,
                                 const DownloadCallbacks& callbacks,
                                 bool allow_insecure_url,
                                 unsigned depth) {
        DownloadResult res;
        if (depth > 5) {
            res.error = "too many redirects";
            return res;
        }
        const auto parsed = parse_url(url);
        if (!parsed) {
            res.error = "invalid URL";
            return res;
        }
        const bool use_tls = (parsed->scheme == "https");
        if (!use_tls && !(allow_insecure_url && parsed->scheme == "http")) {
            res.error = "URL is not HTTPS";
            return res;
        }
        if (!allow_insecure_url && !is_allowed_apple_https_host(parsed->host)) {
            res.error = "host rejected";
            return res;
        }
        if (use_tls) {
            try {
                ensure_apple_root_if_needed(url);
            } catch (const std::exception& e) {
                res.error = e.what();
                res.retryable = true;
                return res;
            }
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
        int out_fd = -1;

        auto cleanup = [&] {
            if (out_fd >= 0) close(out_fd);
            mbedtls_x509_crt_free(&certificate);
            mbedtls_entropy_free(&entropy);
            mbedtls_ctr_drbg_free(&random);
            mbedtls_ssl_config_free(&config);
            mbedtls_ssl_free(&ssl);
            mbedtls_net_free(&net);
        };

        auto read_net = [&](std::uint8_t* dst, std::size_t cap) -> int {
            if (use_tls) {
                for (;;) {
                    const int n = mbedtls_ssl_read(&ssl, dst, cap);
                    if (n == MBEDTLS_ERR_SSL_WANT_READ || n == MBEDTLS_ERR_SSL_WANT_WRITE) continue;
                    if (n == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) return 0;
                    return n;
                }
            }
            for (;;) {
                const ssize_t n = recv(net.fd, dst, cap, 0);
                if (n < 0 && errno == EINTR) continue;
                return static_cast<int>(n);
            }
        };

        auto write_net = [&](const std::uint8_t* src, std::size_t len) -> bool {
            std::size_t sent = 0;
            while (sent < len) {
                int n = 0;
                if (use_tls) {
                    n = mbedtls_ssl_write(&ssl, src + sent, len - sent);
                    if (n == MBEDTLS_ERR_SSL_WANT_READ || n == MBEDTLS_ERR_SSL_WANT_WRITE) continue;
                } else {
                    n = static_cast<int>(send(net.fd, src + sent, len - sent, MSG_NOSIGNAL));
                    if (n < 0 && errno == EINTR) continue;
                }
                if (n <= 0) return false;
                sent += static_cast<std::size_t>(n);
            }
            return true;
        };

        try {
            if (mbedtls_net_connect(&net, parsed->host.c_str(), parsed->port.c_str(), MBEDTLS_NET_PROTO_TCP) != 0) {
                res.error = "connect failed";
                res.retryable = true;
                cleanup();
                return res;
            }
            timeval tv{30, 0};
            setsockopt(net.fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
            setsockopt(net.fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

            if (use_tls) {
                const auto seed = reinterpret_cast<const unsigned char*>("idroid-appleauth-dl");
                if (mbedtls_ctr_drbg_seed(&random, mbedtls_entropy_func, &entropy, seed, 19) != 0) {
                    throw std::runtime_error("TLS random setup failed");
                }
                setup_tls_roots(certificate, parsed->host);
                if (mbedtls_ssl_config_defaults(&config, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_TRANSPORT_STREAM,
                                                MBEDTLS_SSL_PRESET_DEFAULT) != 0) {
                    throw std::runtime_error("TLS config failed");
                }
                mbedtls_ssl_conf_authmode(&config, MBEDTLS_SSL_VERIFY_REQUIRED);
                mbedtls_ssl_conf_ca_chain(&config, &certificate, nullptr);
                mbedtls_ssl_conf_rng(&config, mbedtls_ctr_drbg_random, &random);
                if (mbedtls_ssl_setup(&ssl, &config) != 0 ||
                    mbedtls_ssl_set_hostname(&ssl, parsed->host.c_str()) != 0) {
                    throw std::runtime_error("TLS setup failed");
                }
                mbedtls_ssl_set_bio(&ssl, &net, mbedtls_net_send, mbedtls_net_recv, nullptr);
                int hs = 0;
                while ((hs = mbedtls_ssl_handshake(&ssl)) != 0) {
                    if (hs != MBEDTLS_ERR_SSL_WANT_READ && hs != MBEDTLS_ERR_SSL_WANT_WRITE) {
                        res.error = "TLS handshake failed";
                        res.retryable = true;
                        cleanup();
                        return res;
                    }
                }
            }

            std::string wire = "GET " + parsed->path + " HTTP/1.1\r\nHost: " + parsed->host +
                               "\r\nConnection: close\r\nAccept-Encoding: identity\r\n";
            for (const auto& [name, value] : headers) {
                const auto low = lower_header_name(name);
                if (low == "host" || low == "connection" || low == "accept-encoding" || low == "range") continue;
                wire += name + ": " + value + "\r\n";
            }
            if (resuming && resume_offset > 0) {
                wire += "Range: bytes=" + std::to_string(resume_offset) + "-\r\n";
            }
            wire += "\r\n";
            if (!write_net(reinterpret_cast<const std::uint8_t*>(wire.data()), wire.size())) {
                res.error = "write failed";
                res.retryable = true;
                cleanup();
                return res;
            }

            std::vector<std::uint8_t> head_buf;
            std::array<std::uint8_t, 65536> buf{};
            std::size_t header_end = std::string::npos;
            while (header_end == std::string::npos) {
                if (callbacks.is_cancelled && callbacks.is_cancelled()) {
                    res.error = "cancelled";
                    cleanup();
                    return res;
                }
                const int n = read_net(buf.data(), buf.size());
                if (n <= 0) {
                    res.error = "unexpected EOF in headers";
                    res.retryable = true;
                    cleanup();
                    return res;
                }
                head_buf.insert(head_buf.end(), buf.begin(), buf.begin() + n);
                constexpr std::string_view delim = "\r\n\r\n";
                const auto it = std::search(head_buf.begin(), head_buf.end(), delim.begin(), delim.end());
                if (it != head_buf.end()) {
                    header_end = static_cast<std::size_t>(it - head_buf.begin()) + 4;
                    break;
                }
                if (head_buf.size() > 65536) {
                    res.error = "headers too large";
                    cleanup();
                    return res;
                }
            }

            const std::string hdr_str(head_buf.begin(),
                                      head_buf.begin() + static_cast<std::ptrdiff_t>(header_end));
            std::istringstream lines(hdr_str);
            std::string line;
            if (!std::getline(lines, line)) {
                res.error = "missing status";
                cleanup();
                return res;
            }
            if (!line.empty() && line.back() == '\r') line.pop_back();
            std::istringstream sl(line);
            std::string ver;
            if (!(sl >> ver >> res.status) || res.status < 100 || res.status > 599) {
                res.error = "invalid HTTP status";
                cleanup();
                return res;
            }
            std::map<std::string, std::string> resp_hdrs;
            while (std::getline(lines, line)) {
                if (!line.empty() && line.back() == '\r') line.pop_back();
                const auto colon = line.find(':');
                if (colon == std::string::npos) continue;
                resp_hdrs[lower_header_name(trim(line.substr(0, colon)))] = trim(line.substr(colon + 1));
            }

            if (res.status == 301 || res.status == 302 || res.status == 307 || res.status == 308) {
                const auto loc = header_value(resp_hdrs, "location");
                cleanup();
                if (!loc || loc->empty()) {
                    res.error = "redirect without location";
                    return res;
                }
                const std::string next_url = resolve_redirect_url(url, *loc);
                if (next_url.empty()) {
                    res.error = "invalid redirect URL";
                    return res;
                }
                return download_once(next_url, headers, output_path, resume_offset, resuming,
                                     callbacks, allow_insecure_url, depth + 1);
            }

            const bool is_partial = (resuming && res.status == 206);
            if (res.status != 200 && !is_partial) {
                res.error = "HTTP " + std::to_string(res.status);
                res.retryable = (res.status >= 500 || res.status == 429);
                cleanup();
                return res;
            }

            std::uint64_t expected_body = 0;
            bool have_length = false;
            if (const auto cl = header_value(resp_hdrs, "content-length")) {
                std::uint64_t v = 0;
                const auto r = std::from_chars(cl->data(), cl->data() + cl->size(), v);
                if (r.ec == std::errc{} && r.ptr == cl->data() + cl->size()) {
                    expected_body = v;
                    have_length = true;
                }
            }
            const bool chunked = [&] {
                const auto te = header_value(resp_hdrs, "transfer-encoding");
                return te && lower_header_name(*te).find("chunked") != std::string::npos;
            }();

            const int flags = is_partial ? (O_WRONLY | O_APPEND | O_CLOEXEC)
                                         : (O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC);
            out_fd = open(output_path.c_str(), flags, 0600);
            if (out_fd < 0) {
                res.error = "cannot open output file";
                cleanup();
                return res;
            }

            std::uint64_t base_received = is_partial ? resume_offset : 0;
            std::uint64_t total_expected = have_length ? (base_received + expected_body) : 0;
            std::uint64_t body_written = 0;

            auto write_file_chunk = [&](const std::uint8_t* data, std::size_t n) -> bool {
                std::size_t off = 0;
                while (off < n) {
                    const ssize_t w = write(out_fd, data + off, n - off);
                    if (w < 0 && errno == EINTR) continue;
                    if (w <= 0) return false;
                    off += static_cast<std::size_t>(w);
                }
                body_written += n;
                if (callbacks.on_progress) {
                    callbacks.on_progress(base_received + body_written, total_expected);
                }
                return true;
            };

            if (!chunked) {
                if (head_buf.size() > header_end) {
                    std::size_t avail = head_buf.size() - header_end;
                    if (have_length && avail > expected_body) avail = static_cast<std::size_t>(expected_body);
                    if (!write_file_chunk(head_buf.data() + header_end, avail)) {
                        res.error = "disk write failed";
                        cleanup();
                        return res;
                    }
                }
                while (!have_length || body_written < expected_body) {
                    if (callbacks.is_cancelled && callbacks.is_cancelled()) {
                        res.error = "cancelled";
                        cleanup();
                        return res;
                    }
                    const int n = read_net(buf.data(), buf.size());
                    if (n == 0) break;
                    if (n < 0) {
                        res.error = "network read interrupted";
                        res.retryable = true;
                        cleanup();
                        return res;
                    }
                    std::size_t take = static_cast<std::size_t>(n);
                    if (have_length && body_written + take > expected_body) {
                        take = static_cast<std::size_t>(expected_body - body_written);
                    }
                    if (!write_file_chunk(buf.data(), take)) {
                        res.error = "disk write failed";
                        cleanup();
                        return res;
                    }
                }
                if (have_length && body_written < expected_body) {
                    res.error = "truncated download";
                    res.retryable = true;
                    cleanup();
                    return res;
                }
            } else {
                std::vector<std::uint8_t> cbuf(
                    head_buf.begin() + static_cast<std::ptrdiff_t>(header_end), head_buf.end());
                std::size_t pos = 0;
                auto ensure_bytes = [&](std::size_t need) -> bool {
                    while (cbuf.size() - pos < need) {
                        if (pos > 65536) {
                            cbuf.erase(cbuf.begin(), cbuf.begin() + static_cast<std::ptrdiff_t>(pos));
                            pos = 0;
                        }
                        if (callbacks.is_cancelled && callbacks.is_cancelled()) return false;
                        const int n = read_net(buf.data(), buf.size());
                        if (n <= 0) return false;
                        cbuf.insert(cbuf.end(), buf.begin(), buf.begin() + n);
                    }
                    return true;
                };
                for (;;) {
                    std::size_t crlf = std::string::npos;
                    for (;;) {
                        for (std::size_t i = pos; i + 1 < cbuf.size(); ++i) {
                            if (cbuf[i] == '\r' && cbuf[i + 1] == '\n') {
                                crlf = i;
                                break;
                            }
                        }
                        if (crlf != std::string::npos) break;
                        if (!ensure_bytes((cbuf.size() - pos) + 1)) {
                            res.error = "truncated chunked download";
                            res.retryable = true;
                            cleanup();
                            return res;
                        }
                    }
                    std::string len_str(reinterpret_cast<const char*>(cbuf.data() + pos), crlf - pos);
                    const auto semi = len_str.find(';');
                    if (semi != std::string::npos) len_str.resize(semi);
                    len_str = trim(len_str);
                    std::size_t chunk_len = 0;
                    const auto pr = std::from_chars(len_str.data(), len_str.data() + len_str.size(), chunk_len, 16);
                    if (pr.ec != std::errc{} || pr.ptr != len_str.data() + len_str.size()) {
                        res.error = "invalid chunk size";
                        cleanup();
                        return res;
                    }
                    pos = crlf + 2;
                    if (chunk_len == 0) break;
                    std::size_t rem = chunk_len;
                    while (rem > 0) {
                        if (pos == cbuf.size()) {
                            cbuf.clear();
                            pos = 0;
                            if (!ensure_bytes(1)) {
                                res.error = "truncated chunk data";
                                res.retryable = true;
                                cleanup();
                                return res;
                            }
                        }
                        const std::size_t take = std::min(rem, cbuf.size() - pos);
                        if (!write_file_chunk(cbuf.data() + pos, take)) {
                            res.error = "disk write failed";
                            cleanup();
                            return res;
                        }
                        pos += take;
                        rem -= take;
                    }
                    if (!ensure_bytes(2)) {
                        res.error = "missing chunk trailer";
                        res.retryable = true;
                        cleanup();
                        return res;
                    }
                    pos += 2;
                }
            }

            (void)fchmod(out_fd, 0600);
            res.bytes = base_received + body_written;
            cleanup();
            return res;
        } catch (const std::exception& e) {
            res.error = e.what();
            res.retryable = true;
            cleanup();
            return res;
        }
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

std::string derive_nac_serial_number(std::string_view hardware_hex, std::string_view device_id) {
    std::string hw_lower(hardware_hex);
    for (char& c : hw_lower) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    const std::string seed = hw_lower + ":" + std::string(device_id) + ":nac-arm64-v1";
    const auto digest = digest_bytes("", std::vector<std::uint8_t>(seed.begin(), seed.end()));
    static constexpr char kAlpha[] = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    char ser[11];
    for (int i = 0; i < 10; ++i) ser[i] = kAlpha[digest[static_cast<std::size_t>(16 + i)] & 31u];
    ser[10] = '\0';
    return std::string(ser);
}

DownloadResult HttpTransport::download_to_file(const std::string& url,
                                               const std::map<std::string, std::string>& headers,
                                               const std::filesystem::path& output_path,
                                               const DownloadCallbacks& callbacks,
                                               bool allow_insecure_url) {
    (void)allow_insecure_url;
    DownloadResult out;
    if (callbacks.is_cancelled && callbacks.is_cancelled()) {
        out.error = "cancelled";
        return out;
    }
    try {
        TransportRequest req;
        req.method = "GET";
        req.url = url;
        req.headers = headers;
        const auto resp = request(req);
        out.status = resp.status;
        if (resp.status < 200 || resp.status >= 300) {
            out.error = "HTTP " + std::to_string(resp.status);
            return out;
        }
        const int fd = open(output_path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        if (fd < 0) {
            out.error = "cannot open output file";
            return out;
        }
        std::size_t off = 0;
        while (off < resp.body.size()) {
            const ssize_t w = write(fd, resp.body.data() + off, resp.body.size() - off);
            if (w < 0 && errno == EINTR) continue;
            if (w <= 0) {
                close(fd);
                out.error = "write failed";
                return out;
            }
            off += static_cast<std::size_t>(w);
        }
        close(fd);
        out.bytes = resp.body.size();
        if (callbacks.on_progress) callbacks.on_progress(out.bytes, out.bytes);
    } catch (const std::exception& e) {
        out.error = e.what();
    }
    return out;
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
    const auto lu_raw = random_bytes(32);
    const auto sg_raw = random_bytes(6);
    Identity result;
    result.schema = 2;
    result.device_id = uuid();
    result.hardware_hash = hex(hardware);
    result.local_user_hash = hex_upper(lu_raw);
    result.store_guid = hex_upper(sg_raw);
    result.routing_info = "0";
    result.serial_number = derive_nac_serial_number(result.hardware_hash, result.device_id);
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
        json_integer_field(text, "schema_version").value_or(
            json_integer_field(text, "version").value_or(0)));
    const auto device_id = json_string_field(text, "device_id");
    const auto local = json_string_field(text, "local_user_hash");
    auto hardware = json_string_field(text, "hardware_hash");
    if (!hardware) hardware = json_string_field(text, "hardware_hex");
    if (schema != 2 || !device_id || !local || !hardware ||
        device_id->size() != 36 || hardware->size() != 40 || unhex(*hardware).size() != 20) {
        throw std::runtime_error("unsupported identity schema");
    }
    Identity result;
    result.schema = 2;
    result.device_id = *device_id;
    result.local_user_hash = *local;
    result.hardware_hash = lower(*hardware);
    result.store_guid = json_string_field(text, "store_guid").value_or("");
    result.routing_info = json_string_field(text, "routing_info").value_or("0");
    result.serial_number = json_string_field(text, "serial_number").value_or("");
    result.client_info = json_string_field(text, "client_info").value_or(
        "<MacBookPro13,3> <Mac OS X;26.6;25F84> <com.apple.AuthKit/1 (com.apple.akd/1.0)>");
    result.timezone = json_string_field(text, "timezone").value_or("UTC");
    result.locale = json_string_field(text, "locale").value_or("en_US");
    result.created_at = json_integer_field(text, "created_at").value_or(0);
    return result;
}

void IdentityStore::save_identity() {
    std::string text = "{\n";
    text += "  \"schema\":2,\n";
    text += "  \"schema_version\":2,\n";
    text += "  \"version\":2,\n";
    text += "  \"device_id\":" + json_string(identity_.device_id) + ",\n";
    text += "  \"local_user_hash\":" + json_string(identity_.local_user_hash) + ",\n";
    text += "  \"hardware_hash\":" + json_string(identity_.hardware_hash) + ",\n";
    text += "  \"hardware_hex\":" + json_string(identity_.hardware_hash) + ",\n";
    text += "  \"store_guid\":" + json_string(identity_.store_guid) + ",\n";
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
        bool clear_gsa = false;
        if (!is_hex_string(identity_.local_user_hash, 64)) {
            identity_.local_user_hash = hex_upper(random_bytes(32));
            changed = true;
            clear_gsa = true;
        }
        if (!is_hex_string(identity_.store_guid, 12)) {
            identity_.store_guid = hex_upper(random_bytes(6));
            changed = true;
        }
        const std::string expected_serial =
            derive_nac_serial_number(identity_.hardware_hash, identity_.device_id);
        if (identity_.serial_number != expected_serial) {
            identity_.serial_number = expected_serial;
            changed = true;
            clear_gsa = true;
        }
        const std::string expected_client_info =
            "<MacBookPro13,3> <Mac OS X;26.6;25F84> <com.apple.AuthKit/1 (com.apple.akd/1.0)>";
        if (identity_.client_info.rfind("<iPhone", 0) == 0 || identity_.client_info.empty()) {
            identity_.client_info = expected_client_info;
            changed = true;
            clear_gsa = true;
        }
        if (clear_gsa) {
            remove_private_file(directory_ / "gsa_profile.bin");
            identity_.routing_info = "0";
        }
        if (changed) save_identity();
        loaded_ = true;
        return identity_;
    }
    identity_ = make_identity();
    save_identity();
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
    store_service_ = std::make_unique<StoreService>(
        config_.state_dir, store_, config_.transport, logger_);
    fairplay_service_ = std::make_unique<FairPlayService>(
        config_.state_dir, config_.fairplay_port, config_.transport, logger_,
        config_.allow_insecure_url);
    store_service_->set_gsa_headers_provider([this]() -> std::map<std::string, std::string> {
        try {
            return anisette_headers();
        } catch (const std::exception&) {
            return {};
        }
    });
    store_service_->set_fairplay_hooks(
        [this]() { return fairplay_service_ && fairplay_service_->available(); },
        [this](const std::vector<std::uint8_t>& cred, std::string& err) {
            if (!fairplay_service_) {
                err = "FairPlay service unavailable";
                return false;
            }
            return fairplay_service_->import_credential_bytes_direct(cred, err);
        });
    fairplay_service_->set_auto_enroll_hooks(
        [this](const std::vector<std::uint8_t>& body) {
            return store_service_->handle_fairplay_auto_enroll(body);
        },
        [this]() { return store_service_->handle_fairplay_auto_enroll_status(); },
        [this]() { return store_service_->try_auto_enroll_from_saved(); },
        [this]() { store_service_->on_fairplay_erased(); });
}

Daemon::~Daemon() {
    stop();
}

void Daemon::reset_identity() {
    store_.reset();
    if (store_service_) store_service_->reload_after_identity_reset();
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
    // Serial is aligned with the NAC identity and sent on auth/iCloud requests.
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
        std::string body = "{\"ok\":true,\"version\":" + json_string(daemon_version) +
                           ",\"nac_ready\":" +
                           json_bool(nac_ready_.load(std::memory_order_relaxed)) +
                           ",\"binary_cached\":" + json_bool(store_.apple_account_cached()) +
                           ",\"session_ready\":" +
                           json_bool(session_ready_.load(std::memory_order_relaxed)) + "}";
        return json_response(200, std::move(body));
    }
    const auto& identity = store_.identity();
    const auto st = store_service_ ? store_service_->health_stats() : StoreService::HealthStats{};
    const bool fp_avail = fairplay_service_ && fairplay_service_->available();
    std::string body = "{\"ok\":true,\"version\":" + json_string(daemon_version) +
                       ",\"apple_auth_version\":" + json_string(apple_auth::version()) +
                       ",\"provisioned\":" + json_bool(store_.gsa_profile_valid()) +
                       ",\"store_provisioned\":" + json_bool(st.store_provisioned) +
                       ",\"sap_ready\":" + json_bool(st.sap_ready) +
                       ",\"configurator_authenticated\":" + json_bool(st.configurator_authenticated) +
                       ",\"fairplay_available\":" + json_bool(fp_avail) +
                       ",\"nac_ready\":" + json_bool(nac_ready()) +
                       ",\"device_id\":" + json_string(identity.device_id) +
                       ",\"serial_number\":" + json_string(identity.serial_number) +
                       ",\"hardware_hex\":" + json_string(identity.hardware_hash) +
                       ",\"store_guid\":" + json_string(identity.store_guid) +
                       ",\"routing_info\":" + json_string(identity.routing_info) +
                       ",\"gsa_hits\":" + std::to_string(gsa_hits()) +
                       ",\"store_hits\":" + std::to_string(st.store_hits) +
                       ",\"md_hits\":" + std::to_string(st.md_hits) +
                       ",\"md_profiles\":" + std::to_string(st.md_profiles) +
                       ",\"kbsync_hits\":" + std::to_string(st.kbsync_hits) +
                       ",\"sap_hits\":" + std::to_string(st.sap_hits) +
                       ",\"cfg_hits\":" + std::to_string(st.cfg_hits) + "}";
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
    const std::string rinfo =
        (identity.routing_info.empty() || identity.routing_info == "0") ? "17106176" : identity.routing_info;
    return {
        {"X-Apple-I-MD", profile.otp_header(apple_auth::time_counter(now))},
        {"X-Apple-I-MD-M", profile.machine_id_header()},
        {"X-Apple-I-MD-RINFO", rinfo},
        {"X-Apple-I-MD-LU", identity.local_user_hash},
        {"X-Mme-Device-Id", identity.device_id},
        {"X-MMe-Client-Info", identity.client_info},
        {"X-Idroid-GSA-Device-Id", identity.device_id},
        {"X-Idroid-GSA-Client-Info", identity.client_info},
        {"X-Apple-I-SRL-NO", identity.serial_number},
        {"X-Apple-I-TimeZone", identity.timezone},
        {"X-Apple-Locale", identity.locale},
        {"X-Apple-I-Client-Time", utc_time(now)}};
}

HttpResponse Daemon::root_response(bool force_reprovision) {
    std::map<std::string, std::string> headers;
    try {
        if (force_reprovision) {
            std::lock_guard lock(state_mutex_);
            store_.clear_gsa_profile();
        }
        headers = anisette_headers();
    } catch (const std::exception&) {
        return json_response(503, error_json("GSA provisioning unavailable"));
    }
    HttpResponse response;
    response.status = 200;
    response.headers = headers;
    const std::string& mid = headers["X-Apple-I-MD-M"];
    const std::string& otp = headers["X-Apple-I-MD"];
    std::uint64_t rinfo_num = 17106176;
    const std::string& rinfo_str = headers["X-Apple-I-MD-RINFO"];
    (void)std::from_chars(rinfo_str.data(), rinfo_str.data() + rinfo_str.size(), rinfo_num);
    std::string body = "{\"ok\":true,\"provisioned\":true";
    for (const auto& [key, value] : headers) {
        body += ',' + json_string(key) + ':' + json_string(value);
    }
    body += ",\"mid\":" + json_string(mid) +
            ",\"otp\":" + json_string(otp) +
            ",\"routing\":" + std::to_string(rinfo_num) +
            ",\"headers\":" + json_map(headers) + "}";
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
    auto hardware = unhex(store_.identity().store_guid);
    if (hardware.size() != 6) {
        hardware = unhex(store_.identity().hardware_hash);
        if (hardware.size() > 6) hardware.resize(6);
    }
    std::vector<std::uint8_t> packet;
    try {
        packet = apple_auth::generate_kbsync(dsid, hardware);
    } catch (const std::exception&) {
        return json_response(503, error_json("KBSYNC unavailable"));
    }
    return json_response(200, "{\"ok\":true,\"kbsync\":" + json_string(base64_encode(packet)) + "}");
}

HttpResponse Daemon::reprovision_response() {
    std::chrono::milliseconds delay{0};
    {
        std::lock_guard lock(state_mutex_);
        const auto now = config_.monotonic_clock();
        if (!reprovision_window_active_ || now - reprovision_window_ >= std::chrono::seconds(60)) {
            reprovision_window_ = now;
            reprovision_window_active_ = true;
            reprovision_calls_ = 0;
        }
        ++reprovision_calls_;
        if (reprovision_calls_ == 1) {
            store_.clear_gsa_profile();
        } else if (reprovision_calls_ <= 6) {
            delay = config_.backoff.delays[reprovision_calls_ - 2];
        } else {
            return json_response(429, error_json("reprovision rate limit reached"));
        }
    }
    if (delay.count() > 0) config_.sleeper(delay);
    return root_response(false);
}

std::vector<std::uint8_t> Daemon::absinthe_input(
    std::string_view content_type, const std::vector<std::uint8_t>& body) const {
    if (body.size() > maximum_http_body) throw std::invalid_argument("body too large");
    if (lower(std::string(content_type)).find("application/json") != std::string::npos) {
        if (body.empty()) throw std::invalid_argument("empty data");
        const std::string text(body.begin(), body.end());
        const auto data = json_string_field(text, "data");
        if (!data) throw std::invalid_argument("missing data");
        if (data->empty()) return {};
        const auto decoded = base64_decode(*data);
        if (!decoded) throw std::invalid_argument("invalid base64 data");
        return *decoded;
    }
    if (body.empty() && lower(std::string(content_type)).find("application/octet-stream") == std::string::npos) {
        throw std::invalid_argument("empty data");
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
        if (lower(std::string(content_type)).find("application/octet-stream") != std::string::npos) {
            HttpResponse raw;
            raw.status = 200;
            raw.content_type = "application/octet-stream";
            raw.body.assign(reinterpret_cast<const char*>(result.signature.data()), result.signature.size());
            raw.headers["Cache-Control"] = "no-store";
            return raw;
        }
        return json_response(200, "{\"ok\":true,\"signature\":" +
                                      json_string(base64_encode(result.signature)) +
                                      ",\"session_info\":" +
                                      json_string(base64_encode(result.session_info)) + "}");
    } catch (const std::exception& ex) {
        session_ready_.store(false, std::memory_order_relaxed);
        logger_.write(std::string("nac signing failed: ") + ex.what());
        return json_response(503, error_json("NAC signing failed"));
    }
}

HttpResponse Daemon::route_anisette(const HttpRequest& request) {
    const auto [path, query] = split_target(request.target);
    if (path == "/health") {
        if (request.method != "GET") return json_response(405, error_json("method not allowed"));
        return health_response(false);
    }
    if (path == "/" || path == "/v1/anisette" || path == "/anisette") {
        if (request.method != "GET") return json_response(405, error_json("method not allowed"));
        return root_response(false);
    }
    if (path == "/reprovision") {
        if (request.method == "POST" || request.method == "GET") return reprovision_response();
        return json_response(405, error_json("method not allowed"));
    }
    if (path == "/v1/erase") {
        if (request.method != "POST") return json_response(405, error_json("method not allowed"));
        {
            std::lock_guard lock(state_mutex_);
            store_.clear_gsa_profile();
            store_.set_routing_info("0");
        }
        return json_response(200, "{\"ok\":true,\"erased\":true}");
    }
    if (path == "/store") {
        if (request.method != "GET") return json_response(405, error_json("method not allowed"));
        return store_service_->handle_store_amd();
    }
    if (path == "/store/erase") {
        if (request.method != "POST" && request.method != "GET")
            return json_response(405, error_json("method not allowed"));
        return store_service_->handle_store_erase();
    }
    if (path == "/store/start") {
        if (request.method != "POST") return json_response(405, error_json("method not allowed"));
        return store_service_->handle_store_start(request.body);
    }
    if (path == "/store/finish") {
        if (request.method != "POST") return json_response(405, error_json("method not allowed"));
        return store_service_->handle_store_finish(query, request.body);
    }
    if (path == "/md") {
        if (request.method == "GET") return store_service_->handle_md_get(query);
        if (request.method == "DELETE") return store_service_->handle_md_erase(query);
        return json_response(405, error_json("method not allowed"));
    }
    if (path == "/md/erase") {
        if (request.method != "POST" && request.method != "GET")
            return json_response(405, error_json("method not allowed"));
        return store_service_->handle_md_erase(query);
    }
    if (path == "/md/start") {
        if (request.method != "POST") return json_response(405, error_json("method not allowed"));
        return store_service_->handle_md_start(query, request.body);
    }
    if (path == "/md/finish") {
        if (request.method != "POST") return json_response(405, error_json("method not allowed"));
        return store_service_->handle_md_finish(query, request.body);
    }
    if (path == "/kbsync" || path == "/v1/kbsync") {
        if (request.method != "GET") return json_response(405, error_json("method not allowed"));
        return store_service_->handle_kbsync_get(query);
    }
    if (path == "/v1/mescal-sign" || path == "/sign") {
        if (request.method != "POST") return json_response(405, error_json("method not allowed"));
        return store_service_->handle_mescal_sign(request.body);
    }
    if (path == "/v1/configurator/status") {
        if (request.method != "GET") return json_response(405, error_json("method not allowed"));
        return store_service_->handle_configurator_status();
    }
    if (path == "/v1/configurator/erase") {
        if (request.method != "POST") return json_response(405, error_json("method not allowed"));
        return store_service_->handle_configurator_erase();
    }
    if (path == "/v1/configurator/auth") {
        if (request.method != "POST") return json_response(405, error_json("method not allowed"));
        return store_service_->handle_configurator_auth(request.body);
    }
    if (path == "/v1/configurator/acquire") {
        if (request.method != "POST") return json_response(405, error_json("method not allowed"));
        return store_service_->handle_configurator_acquire(request.body);
    }
    if (path == "/v1/fairplay/auto_enroll") {
        if (request.method != "POST") return json_response(405, error_json("method not allowed"));
        return store_service_->handle_fairplay_auto_enroll(request.body);
    }
    if (path == "/v1/fairplay/auto_enroll/status") {
        if (request.method != "GET") return json_response(405, error_json("method not allowed"));
        return store_service_->handle_fairplay_auto_enroll_status();
    }
    if (path == "/v1/config") {
        if (request.method == "GET") return store_service_->handle_config_get();
        if (request.method == "POST") return store_service_->handle_config_post(request.body);
        return json_response(405, error_json("method not allowed"));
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
    if (path == "/health" || path == "/absinthe-healthz") {
        if (request.method != "GET") return json_response(405, error_json("method not allowed"));
        return health_response(true);
    }
    if (path == "/absinthe-sign" || path == "/absinthe") {
        if (request.method != "POST") return json_response(405, error_json("method not allowed"));
        std::string content_type;
        if (const auto found = request.headers.find("content-type"); found != request.headers.end()) {
            content_type = found->second;
        }
        return absinthe_response(content_type, request.body);
    }
    return json_response(404, error_json("not found"));
}

HttpResponse Daemon::route_fairplay(const HttpRequest& request) {
    if (!fairplay_service_) return json_response(503, error_json("FairPlay service unavailable"));
    return fairplay_service_->handle_request_for_test(request);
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
    const auto [path, unused] = split_target(request.target);
    (void)unused;
    const bool known_route =
        path == "/health" || path == "/" || path == "/v1/anisette" || path == "/anisette" ||
        path == "/reprovision" || path == "/v1/erase" || path == "/store" ||
        path == "/store/erase" || path == "/store/start" || path == "/store/finish" ||
        path == "/md" || path == "/md/erase" || path == "/md/start" || path == "/md/finish" ||
        path == "/kbsync" || path == "/v1/kbsync" || path == "/v1/mescal-sign" ||
        path == "/sign" || path == "/v1/configurator/status" || path == "/v1/configurator/auth" ||
        path == "/v1/configurator/acquire" || path == "/v1/configurator/erase" ||
        path == "/v1/config" || path == "/v1/store/headers" || path == "/v1/store/kbsync" ||
        path == "/v1/fairplay/auto_enroll" || path == "/v1/fairplay/auto_enroll/status" ||
        path == "/absinthe-sign" || path == "/absinthe" || path == "/absinthe-healthz";
    const auto safe_method = (request.method == "GET" || request.method == "POST" ||
                              request.method == "DELETE")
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
        bind(fd, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) != 0 ||
        listen(fd, 32) != 0) {
        close(fd);
        throw std::runtime_error("cannot bind loopback listener");
    }
    return fd;
}

void Daemon::handle_client(int fd, bool nac_listener) {
    timeval timeout{30, 0};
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
    while (header_end == std::string::npos) {
        const auto count = recv(fd, chunk.data(), chunk.size(), 0);
        if (count <= 0) return;
        input.append(chunk.data(), static_cast<std::size_t>(count));
        header_end = input.find("\r\n\r\n");
        if (input.size() > 65536 && header_end == std::string::npos) {
            reject(431, "headers too large");
            return;
        }
    }
    std::istringstream lines(input.substr(0, header_end));
    std::string request_line;
    if (!std::getline(lines, request_line)) {
        reject(400, "malformed request");
        return;
    }
    if (!request_line.empty() && request_line.back() == '\r') request_line.pop_back();
    std::istringstream parts(request_line);
    HttpRequest request;
    std::string version;
    if (!(parts >> request.method >> request.target >> version) || !version.starts_with("HTTP/1.")) {
        reject(400, "malformed request");
        return;
    }
    std::size_t content_length = 0;
    std::string line;
    while (std::getline(lines, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        const auto colon = line.find(':');
        if (colon == std::string::npos) continue;
        const auto name = lower_header_name(trim(line.substr(0, colon)));
        const auto value = trim(line.substr(colon + 1));
        if (name == "transfer-encoding") {
            reject(400, "chunked requests are unsupported");
            return;
        }
        if (name == "content-length") {
            const auto parsed = std::from_chars(value.data(), value.data() + value.size(), content_length);
            if (parsed.ec != std::errc{} || parsed.ptr != value.data() + value.size() ||
                content_length > maximum_http_body) {
                reject(413, "request body too large");
                return;
            }
        }
        request.headers[name] = value;
    }
    const auto initial_body = input.substr(header_end + 4);
    if (initial_body.size() > content_length) {
        request.body.assign(initial_body.begin(),
                            initial_body.begin() + static_cast<std::ptrdiff_t>(content_length));
    } else {
        request.body.assign(initial_body.begin(), initial_body.end());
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
        std::thread([this, client, nac_listener] {
            handle_client(client, nac_listener);
            close(client);
        }).detach();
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
    if (fairplay_service_ && config_.fairplay_port != 0) {
        if (!fairplay_service_->start()) {
            if (nac >= 0) close(nac);
            close(anisette);
            anisette_fd_.store(-1, std::memory_order_relaxed);
            nac_fd_.store(-1, std::memory_order_relaxed);
            throw std::runtime_error("cannot start FairPlay listener");
        }
    }
    std::thread anisette_thread([this, anisette] { serve_listener(anisette, false); });
    std::thread nac_thread;
    if (nac >= 0) nac_thread = std::thread([this, nac] { serve_listener(nac, true); });
    anisette_thread.join();
    stopping_.store(true, std::memory_order_relaxed);
    if (fairplay_service_) fairplay_service_->stop();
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
    if (fairplay_service_) fairplay_service_->stop();
}

} // namespace idroid::appleauth
