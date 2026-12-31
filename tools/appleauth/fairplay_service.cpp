// SPDX-License-Identifier: GPL-3.0-or-later

#include "fairplay_service.hpp"

#include "core/bytes.h"
#include "core/crypto.h"
#include "core/error.h"
#include "core/fs.h"
#include "core/json.h"
#include "core/plist.h"
#include "core/strings.h"
#include "core/zip.h"
#include "fairplay/fairplay_api.h"
#include "fairplay/fairplay_authorization.h"
#include "fairplay/fairplay_credential.h"

#include <arpa/inet.h>
#include <dirent.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <optional>
#include <set>

namespace idroid::appleauth {

namespace {

constexpr std::size_t kMaxHttpBodyBytes = 4 * 1024 * 1024;
constexpr std::size_t kMaxImportBytes = 2 * 1024 * 1024;
constexpr std::size_t kMaxConcurrentJobs = 3;
constexpr std::size_t kMaxSinfCount = 64;
constexpr std::size_t kMaxSingleSinfBytes = 64 * 1024;
constexpr std::size_t kMaxTotalSinfBytes = 512 * 1024;
constexpr std::int64_t kJobTtlSeconds = 1800;      // 30 min
constexpr std::int64_t kVerifiedTtlSeconds = 900;  // 15 min

std::int64_t monotonic_ms() {
    struct timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<std::int64_t>(ts.tv_sec) * 1000 + ts.tv_nsec / 1000000;
}

std::string lower_ascii(std::string_view s) {
    std::string out(s);
    for (char& c : out) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return out;
}

std::string hex_lower(const std::uint8_t* data, std::size_t n) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string s;
    s.resize(n * 2);
    for (std::size_t i = 0; i < n; ++i) {
        s[2 * i] = kHex[data[i] >> 4];
        s[2 * i + 1] = kHex[data[i] & 0x0fu];
    }
    return s;
}

std::string random_token_hex() {
    std::array<std::uint8_t, 16> b{};
    ipa::crypto::random_bytes(b.data(), b.size());
    return hex_lower(b.data(), b.size());
}

bool file_exists(const std::filesystem::path& p) {
    struct stat st{};
    return stat(p.c_str(), &st) == 0 && S_ISREG(st.st_mode);
}

bool ensure_state_dir(const std::filesystem::path& p) {
    struct stat st{};
    if (stat(p.c_str(), &st) == 0) return S_ISDIR(st.st_mode);
    std::error_code ec;
    std::filesystem::create_directories(p, ec);
    return !ec && stat(p.c_str(), &st) == 0 && S_ISDIR(st.st_mode);
}

bool ensure_private_dir(const std::filesystem::path& p) {
    struct stat st{};
    if (stat(p.c_str(), &st) != 0) {
        if (mkdir(p.c_str(), 0700) != 0) {
            if (errno != EEXIST || stat(p.c_str(), &st) != 0 || !S_ISDIR(st.st_mode)) return false;
        } else {
            (void)chmod(p.c_str(), 0700);
            if (stat(p.c_str(), &st) != 0) return false;
        }
    }
    if (!S_ISDIR(st.st_mode) || st.st_uid != geteuid()) return false;
    if ((st.st_mode & 0077) != 0) {
        if (chmod(p.c_str(), 0700) != 0) return false;
        if (stat(p.c_str(), &st) != 0) return false;
    }
    return (st.st_mode & 0077) == 0;
}

bool send_all(int fd, const void* data, std::size_t len) {
    const auto* p = static_cast<const std::uint8_t*>(data);
    while (len > 0) {
        const ssize_t w = send(fd, p, len, MSG_NOSIGNAL);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) return false;
        p += w;
        len -= static_cast<std::size_t>(w);
    }
    return true;
}

const char* http_reason(int code) {
    switch (code) {
        case 200: return "OK";
        case 206: return "Partial Content";
        case 400: return "Bad Request";
        case 404: return "Not Found";
        case 405: return "Method Not Allowed";
        case 409: return "Conflict";
        case 415: return "Unsupported Media Type";
        case 416: return "Range Not Satisfiable";
        case 429: return "Too Many Requests";
        case 500: return "Internal Server Error";
        case 503: return "Service Unavailable";
        default: return "OK";
    }
}

void reply_raw(int fd, int code, const char* content_type,
               const void* body, std::size_t len, const char* extra = nullptr) {
    char hdr[1024];
    const int hlen = std::snprintf(hdr, sizeof(hdr),
                                   "HTTP/1.1 %d %s\r\n"
                                   "Content-Type: %s\r\n"
                                   "Content-Length: %zu\r\n"
                                   "Cache-Control: no-store\r\n"
                                   "Connection: close\r\n"
                                   "%s\r\n",
                                   code, http_reason(code), content_type, len, extra ? extra : "");
    if (hlen > 0) send_all(fd, hdr, static_cast<std::size_t>(hlen));
    if (body && len > 0) send_all(fd, body, len);
}

HttpResponse make_json(int status, const ipa::Json& doc) {
    HttpResponse r;
    r.status = status;
    r.content_type = "application/json";
    r.body = doc.dump();
    r.headers["Cache-Control"] = "no-store";
    return r;
}

HttpResponse make_error(int status, std::string_view message) {
    ipa::Json j = ipa::Json::object();
    j.set("ok", false);
    j.set("error", std::string(message));
    return make_json(status, j);
}

std::string query_param(std::string_view query, std::string_view key) {
    if (query.empty()) return {};
    std::size_t pos = 0;
    while (pos <= query.size()) {
        const auto amp = query.find('&', pos);
        const auto pair = amp == std::string_view::npos ? query.substr(pos)
                                                        : query.substr(pos, amp - pos);
        const auto eq = pair.find('=');
        if (eq != std::string_view::npos && pair.substr(0, eq) == key) {
            return std::string(pair.substr(eq + 1));
        }
        if (amp == std::string_view::npos) break;
        pos = amp + 1;
    }
    return {};
}

std::string header_lookup_ci(const std::map<std::string, std::string>& headers,
                             std::string_view key) {
    const std::string want = lower_ascii(key);
    for (const auto& [k, v] : headers) {
        if (lower_ascii(k) == want) return v;
    }
    return {};
}

bool is_ip_or_local_host(const std::string& low) {
    if (low.empty()) return true;
    if (low == "localhost" || low.ends_with(".localhost") ||
        low.ends_with(".local") || low.ends_with(".internal")) {
        return true;
    }
    in_addr v4{};
    in6_addr v6{};
    if (inet_pton(AF_INET, low.c_str(), &v4) == 1) return true;
    if (inet_pton(AF_INET6, low.c_str(), &v6) == 1) return true;
    if (low.front() == '[' && low.back() == ']') return true;
    return false;
}

bool is_allowed_download_url(const std::string& url, bool allow_insecure) {
    const auto sep = url.find("://");
    if (sep == std::string::npos) return false;
    const std::string scheme = lower_ascii(url.substr(0, sep));
    if (allow_insecure) {
        if (scheme != "http" && scheme != "https") return false;
    } else {
        if (scheme != "https") return false;
    }
    std::string rest = url.substr(sep + 3);
    const auto slash = rest.find_first_of("/?#");
    if (slash != std::string::npos) rest.resize(slash);
    if (rest.find('@') != std::string::npos) return false;
    const auto colon = rest.rfind(':');
    if (colon != std::string::npos && rest.find(']') == std::string::npos) {
        rest.resize(colon);
    }
    const std::string host = lower_ascii(rest);
    if (allow_insecure) return !host.empty();
    if (is_ip_or_local_host(host)) return false;
    return host == "apple.com" || host.ends_with(".apple.com") ||
           host.ends_with(".mzstatic.com") || host.ends_with(".cdn-apple.com") ||
           host.ends_with(".akamaized.net") || host.ends_with(".edgesuite.net") ||
           host.ends_with(".icloud.com") || host.ends_with(".icloud.com.cn");
}

bool is_macho_magic4(const std::uint8_t b[4]) {
    const std::uint32_t le = ipa::le32(b);
    const std::uint32_t be = ipa::be32(b);
    return le == 0xfeedfaceu || le == 0xfeedfacfu ||
           be == 0xcafebabeu || be == 0xcafebabfu ||
           be == 0xbebafecau || be == 0xbfbafecau;
}

std::string hash_file_sha256(const std::string& path) {
    const int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return {};
    ipa::crypto::Sha256 sha;
    std::vector<std::uint8_t> buf(256 * 1024);
    for (;;) {
        const ssize_t n = read(fd, buf.data(), buf.size());
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) {
            close(fd);
            return {};
        }
        if (n == 0) break;
        sha.update(buf.data(), static_cast<std::size_t>(n));
    }
    close(fd);
    const auto digest = sha.finish();
    return hex_lower(digest.data(), digest.size());
}

bool is_safe_relative_ipa_path(const std::string& rel) {
    if (rel.empty() || rel.front() == '/' || rel.find('\\') != std::string::npos ||
        rel.find('\0') != std::string::npos) {
        return false;
    }
    for (const auto& part : ipa::str::split(rel, '/')) {
        if (part.empty() || part == "." || part == "..") return false;
    }
    return true;
}

bool inject_sinfs_if_needed(const std::string& source,
                            const std::string& patched,
                            const std::vector<std::vector<std::uint8_t>>& sinfs,
                            bool& used_patched,
                            std::string& error) {
    used_patched = false;
    if (sinfs.empty()) return true;
    try {
        ipa::zip::Archive archive = ipa::zip::Archive::open_file(source);
        std::optional<std::string> bundle;
        std::optional<std::size_t> info_index;
        std::optional<std::size_t> manifest_index;
        std::set<std::string> nonempty_entries;
        for (std::size_t i = 0; i < archive.size(); ++i) {
            const ipa::zip::Entry& e = archive.entry(i);
            const std::string name = ipa::str::utf8_lossy(e.name);
            const auto parts = ipa::str::split(name, '/');
            if (parts.size() == 3 && parts[0] == "Payload" && parts[1].ends_with(".app") &&
                parts[1].size() > 4 && parts[2] == "Info.plist" && !info_index) {
                bundle = parts[1];
                info_index = i;
            }
            if (e.size > 0) nonempty_entries.insert(name);
        }
        if (!bundle || !info_index) return true;

        const std::string manifest_path = "Payload/" + *bundle + "/SC_Info/Manifest.plist";
        for (std::size_t i = 0; i < archive.size(); ++i) {
            if (ipa::str::utf8_lossy(archive.entry(i).name) == manifest_path) {
                manifest_index = i;
                break;
            }
        }

        std::vector<std::string> target_paths;
        if (manifest_index) {
            const ipa::Bytes mbytes = archive.read(*manifest_index, 4 * 1024 * 1024);
            const ipa::Plist manifest = ipa::Plist::parse(mbytes);
            const ipa::Plist* sp = manifest.get("SinfPaths");
            const ipa::Plist::Array* arr = sp ? sp->as_array() : nullptr;
            if (arr && !arr->empty()) {
                for (const ipa::Plist& v : *arr) {
                    const std::string* rel = v.as_string();
                    if (!rel || !is_safe_relative_ipa_path(*rel)) {
                        error = "invalid IPA SINF manifest path";
                        return false;
                    }
                    target_paths.push_back("Payload/" + *bundle + "/" + *rel);
                }
            }
        }
        if (target_paths.empty()) {
            const ipa::Bytes ibytes = archive.read(*info_index, 4 * 1024 * 1024);
            const ipa::Plist info = ipa::Plist::parse(ibytes);
            const ipa::Plist* exec = info.get("CFBundleExecutable");
            const std::string* name = exec ? exec->as_string() : nullptr;
            if (!name || !is_safe_relative_ipa_path(*name) || name->find('/') != std::string::npos) {
                return true;
            }
            target_paths.push_back("Payload/" + *bundle + "/SC_Info/" + *name + ".sinf");
        }

        bool all_present = true;
        for (const auto& p : target_paths) {
            if (!nonempty_entries.contains(p)) {
                all_present = false;
                break;
            }
        }
        if (all_present) return true;

        if (sinfs.size() < target_paths.size()) {
            error = "store SINF count does not match IPA Manifest.plist SinfPaths";
            return false;
        }

        std::map<std::string, const std::vector<std::uint8_t>*> replacements;
        for (std::size_t i = 0; i < target_paths.size(); ++i) {
            if (!nonempty_entries.contains(target_paths[i])) {
                replacements.emplace(target_paths[i], &sinfs[i]);
            }
        }
        if (replacements.empty()) return true;

        unlink(patched.c_str());
        {
            ipa::fs::File out_file = ipa::fs::File::create(patched, 0600);
            ipa::zip::Writer writer(out_file);
            for (std::size_t i = 0; i < archive.size(); ++i) {
                const std::string name = ipa::str::utf8_lossy(archive.entry(i).name);
                if (replacements.contains(name)) continue;
                writer.raw_copy(archive, i);
            }
            ipa::zip::FileOptions opts;
            opts.method = ipa::zip::kDeflated;
            opts.unix_mode = 0644;
            for (const auto& [path, bytes] : replacements) {
                writer.start_file(path, opts);
                writer.write(*bytes);
            }
            writer.finish();
            out_file.sync();
        }
        (void)chmod(patched.c_str(), 0600);
        used_patched = true;
        return true;
    } catch (const ipa::Error& e) {
        unlink(patched.c_str());
        error = e.full();
        return false;
    } catch (const std::exception& e) {
        unlink(patched.c_str());
        error = e.what();
        return false;
    }
}

bool parse_sinf_payload(const ipa::Json& doc,
                        std::vector<std::vector<std::uint8_t>>& out,
                        std::string& error) {
    out.clear();
    std::vector<std::string> encoded;
    if (const ipa::Json* sinfs_obj = doc.get("sinfs"); sinfs_obj && !sinfs_obj->is_null()) {
        const auto* arr = sinfs_obj->as_array();
        if (!arr) {
            error = "sinfs must be an array of base64 strings";
            return false;
        }
        for (const auto& item : *arr) {
            const auto* s = item.as_string();
            if (!s || s->empty()) {
                error = "sinfs entries must be non-empty base64 strings";
                return false;
            }
            encoded.push_back(*s);
        }
    } else if (const ipa::Json* sinf_obj = doc.get("sinf"); sinf_obj && !sinf_obj->is_null()) {
        const auto* s = sinf_obj->as_string();
        if (!s || s->empty()) {
            error = "sinf must be a non-empty base64 string";
            return false;
        }
        encoded.push_back(*s);
    }
    if (encoded.size() > kMaxSinfCount) {
        error = "too many sinf entries";
        return false;
    }
    std::size_t total = 0;
    for (const auto& b64 : encoded) {
        const auto raw = base64_decode(b64);
        if (!raw || raw->empty() || raw->size() > kMaxSingleSinfBytes) {
            for (auto& s : out) ipa::secure_zero(s);
            out.clear();
            error = "invalid sinf base64 payload";
            return false;
        }
        total += raw->size();
        if (total > kMaxTotalSinfBytes) {
            for (auto& s : out) ipa::secure_zero(s);
            out.clear();
            error = "total sinf payload too large";
            return false;
        }
        out.push_back(*raw);
    }
    return true;
}

bool parse_http_request(int fd, HttpRequest& out) {
    std::vector<std::uint8_t> buf;
    buf.reserve(4096);
    std::array<std::uint8_t, 4096> tmp{};
    std::size_t header_end = std::string::npos;
    std::size_t content_length = 0;
    bool have_headers = false;
    while (true) {
        if (!have_headers) {
            const std::string_view sv(reinterpret_cast<const char*>(buf.data()), buf.size());
            const auto pos = sv.find("\r\n\r\n");
            if (pos != std::string_view::npos) {
                header_end = pos + 4;
                const std::string hdrs(sv.substr(0, pos));
                const auto eol = hdrs.find("\r\n");
                if (eol == std::string::npos) return false;
                const std::string line = hdrs.substr(0, eol);
                const auto sp1 = line.find(' ');
                const auto sp2 = sp1 == std::string::npos ? std::string::npos : line.find(' ', sp1 + 1);
                if (sp1 == std::string::npos || sp2 == std::string::npos) return false;
                out.method = line.substr(0, sp1);
                out.target = line.substr(sp1 + 1, sp2 - sp1 - 1);
                std::size_t lp = eol;
                while (lp != std::string::npos) {
                    const std::size_t start = lp + 2;
                    const auto next = hdrs.find("\r\n", start);
                    const std::string h = next == std::string::npos ? hdrs.substr(start)
                                                                    : hdrs.substr(start, next - start);
                    const auto colon = h.find(':');
                    if (colon != std::string::npos) {
                        const std::string key = lower_ascii(h.substr(0, colon));
                        const std::string val = std::string(ipa::str::trim(h.substr(colon + 1)));
                        if (key == "transfer-encoding") return false;
                        if (key == "content-length") {
                            if (!ipa::str::all_digits(val)) return false;
                            const auto parsed = ipa::str::parse_u64(val);
                            if (!parsed || *parsed > kMaxHttpBodyBytes) return false;
                            content_length = static_cast<std::size_t>(*parsed);
                        }
                        out.headers[key] = val;
                    }
                    lp = next;
                }
                have_headers = true;
            } else if (buf.size() > 65536) {
                return false;
            }
        }
        if (have_headers && buf.size() >= header_end + content_length) break;
        const ssize_t r = read(fd, tmp.data(), tmp.size());
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) return false;
        buf.insert(buf.end(), tmp.begin(), tmp.begin() + r);
        if (!have_headers && buf.size() > 65536) return false;
    }
    if (header_end == std::string::npos) return false;
    if (content_length > 0) {
        out.body.assign(buf.begin() + static_cast<std::ptrdiff_t>(header_end),
                        buf.begin() + static_cast<std::ptrdiff_t>(header_end + content_length));
    }
    ipa::secure_zero(buf);
    return true;
}

}  // namespace

FairPlayService::FairPlayService(std::filesystem::path state_dir,
                                 std::uint16_t port,
                                 std::shared_ptr<HttpTransport> transport,
                                 Logger& logger,
                                 bool allow_insecure_url)
    : state_dir_(std::move(state_dir)),
      configured_port_(port),
      transport_(std::move(transport)),
      logger_(logger),
      allow_insecure_url_(allow_insecure_url) {
    (void)prepare_dirs();
    (void)clear_work_files();
}

FairPlayService::~FairPlayService() {
    stop();
}

bool FairPlayService::prepare_dirs() const {
    return ensure_state_dir(state_dir_) &&
           ensure_private_dir(fairplay_dir()) &&
           ensure_private_dir(work_dir());
}

bool FairPlayService::start() {
    if (configured_port_ == 0) return true;
    const int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return false;
    const int reuse = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(configured_port_);
    if (bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 ||
        listen(fd, 32) != 0) {
        close(fd);
        return false;
    }
    socklen_t len = sizeof(addr);
    if (getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &len) == 0) {
        bound_port_.store(ntohs(addr.sin_port), std::memory_order_relaxed);
    } else {
        bound_port_.store(configured_port_, std::memory_order_relaxed);
    }
    stopping_.store(false, std::memory_order_relaxed);
    listen_fd_.store(fd, std::memory_order_relaxed);
    std::fprintf(stderr, "idroid-appleauth fairplay-listening 127.0.0.1:%u\n",
                 static_cast<unsigned>(bound_port_.load(std::memory_order_relaxed)));
    std::fflush(stderr);
    accept_thread_ = std::thread([this, fd] { accept_loop(fd); });
    cleanup_thread_ = std::thread([this] { cleanup_loop(); });
    return true;
}

void FairPlayService::stop() noexcept {
    if (stopping_.exchange(true, std::memory_order_relaxed)) return;
    const int fd = listen_fd_.exchange(-1, std::memory_order_relaxed);
    if (fd >= 0) shutdown(fd, SHUT_RDWR);
    if (accept_thread_.joinable()) accept_thread_.join();
    if (cleanup_thread_.joinable()) cleanup_thread_.join();
    cleanup_jobs(true);
    (void)clear_work_files();
}

bool FairPlayService::available() const {
    return auth_info().available;
}

bool FairPlayService::import_credential_bytes_direct(const std::vector<std::uint8_t>& bytes,
                                                     std::string& error) {
    return import_credential_bytes(bytes, error);
}

void FairPlayService::set_auto_enroll_hooks(AutoEnrollHandler enroll_handler,
                                            AutoEnrollStatusHandler status_handler,
                                            AutoEnrollTrigger try_auto_trigger,
                                            std::function<void()> on_erased) {
    std::lock_guard lock(hooks_mu_);
    auto_enroll_handler_ = std::move(enroll_handler);
    auto_enroll_status_handler_ = std::move(status_handler);
    auto_enroll_trigger_ = std::move(try_auto_trigger);
    on_erased_hook_ = std::move(on_erased);
}

FairPlayService::AuthInfo FairPlayService::auth_info() const {
    std::lock_guard lock(auth_mu_);
    AuthInfo out;
    const std::string state = state_dir_.string();
    const std::string path = ipa::fairplay::authorization_saved_path_for(state);
    out.authorization_file = file_exists(path);
    if (out.authorization_file) {
        try {
            out.authorization_valid = ipa::fairplay::authorization_saved_available(state);
        } catch (const std::exception& e) {
            out.authorization_error = e.what();
        } catch (...) {
            out.authorization_error = "authorization parse failed";
        }
    }
    try {
        out.credentials = ipa::fairplay::credentials_saved_load(state).size();
    } catch (...) {
        out.credentials = 0;
    }
    out.available = out.authorization_valid || out.credentials > 0;
    return out;
}

bool FairPlayService::import_authorization_bytes(const std::vector<std::uint8_t>& bytes,
                                                 bool replace,
                                                 std::string& error) {
    if (bytes.empty() || bytes.size() > kMaxImportBytes) {
        error = "invalid authorization size";
        return false;
    }
    std::lock_guard lock(auth_mu_);
    if (!prepare_dirs()) {
        error = "cannot prepare authorization directory";
        return false;
    }
    const std::filesystem::path staged =
        fairplay_dir() / (".import." + random_token_hex() + ".fpauth");
    unlink(staged.c_str());
    const int fd = open(staged.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd < 0) {
        error = "cannot stage authorization";
        return false;
    }
    std::size_t off = 0;
    bool ok = true;
    while (off < bytes.size()) {
        const ssize_t w = write(fd, bytes.data() + off, bytes.size() - off);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) {
            ok = false;
            break;
        }
        off += static_cast<std::size_t>(w);
    }
    if (ok && fchmod(fd, 0600) != 0) ok = false;
    close(fd);
    if (!ok) {
        unlink(staged.c_str());
        error = "cannot write staged authorization";
        return false;
    }
    try {
        ipa::fairplay::authorization_import_saved(state_dir_.string(), staged.string(), replace);
    } catch (const std::exception& e) {
        unlink(staged.c_str());
        error = e.what();
        return false;
    }
    unlink(staged.c_str());
    return true;
}

bool FairPlayService::import_credential_bytes(const std::vector<std::uint8_t>& bytes,
                                              std::string& error) {
    std::lock_guard lock(auth_mu_);
    if (!prepare_dirs()) {
        error = "cannot prepare authorization directory";
        return false;
    }
    try {
        ipa::fairplay::credential_import_saved(
            state_dir_.string(), ipa::BytesView(bytes.data(), bytes.size()));
        return true;
    } catch (const std::exception& e) {
        error = e.what();
        return false;
    }
}

std::size_t FairPlayService::erase_authorization() {
    std::lock_guard lock(auth_mu_);
    std::size_t removed = 0;
    const std::string state = state_dir_.string();
    const std::string path = ipa::fairplay::authorization_saved_path_for(state);
    if (unlink(path.c_str()) == 0) ++removed;
    removed += ipa::fairplay::credentials_remove_saved(state);
    return removed;
}

std::size_t FairPlayService::clear_work_files() {
    std::size_t removed = 0;
    DIR* d = opendir(work_dir().c_str());
    if (d) {
        struct dirent* e = nullptr;
        while ((e = readdir(d)) != nullptr) {
            if (e->d_name[0] == '.') continue;
            const auto p = work_dir() / e->d_name;
            if (unlink(p.c_str()) == 0) ++removed;
        }
        closedir(d);
    }
    return removed;
}

void FairPlayService::prune_verified_locked(std::int64_t now) {
    for (auto it = verified_binaries_.begin(); it != verified_binaries_.end();) {
        if (it->second <= now) it = verified_binaries_.erase(it);
        else ++it;
    }
}

void FairPlayService::clear_verified() {
    std::lock_guard lock(verified_mu_);
    verified_binaries_.clear();
}

bool FairPlayService::is_verified_binary_sha256(const std::string& sha256) {
    if (sha256.size() != 64) return false;
    for (char c : sha256) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    }
    const std::int64_t now = monotonic_ms();
    std::lock_guard lock(verified_mu_);
    prune_verified_locked(now);
    const auto it = verified_binaries_.find(sha256);
    return it != verified_binaries_.end() && it->second > now;
}

std::size_t FairPlayService::register_verified_machos_from_ipa(const std::string& ipa_path) {
    std::vector<std::string> hashes;
    try {
        ipa::zip::Archive archive = ipa::zip::Archive::open_file(ipa_path);
        std::vector<std::uint8_t> buf(64 * 1024);
        for (std::size_t i = 0; i < archive.size(); ++i) {
            const ipa::zip::Entry& e = archive.entry(i);
            if (e.is_dir() || e.size < 4) continue;
            if (!e.name.starts_with("Payload/")) continue;
            auto reader = archive.open(i);
            std::uint8_t head[4];
            std::size_t got = 0;
            while (got < 4) {
                const std::size_t n = reader->read(head + got, 4 - got);
                if (n == 0) break;
                got += n;
            }
            if (got < 4 || !is_macho_magic4(head)) continue;
            ipa::crypto::Sha256 sha;
            sha.update(head, 4);
            for (;;) {
                const std::size_t n = reader->read(buf.data(), buf.size());
                if (n == 0) break;
                sha.update(buf.data(), n);
            }
            const auto digest = sha.finish();
            hashes.push_back(hex_lower(digest.data(), digest.size()));
        }
    } catch (...) {
        return 0;
    }
    if (hashes.empty()) return 0;
    const std::int64_t now = monotonic_ms();
    const std::int64_t exp = now + kVerifiedTtlSeconds * 1000;
    std::lock_guard lock(verified_mu_);
    prune_verified_locked(now);
    for (const auto& h : hashes) verified_binaries_[h] = exp;
    return hashes.size();
}

bool FairPlayService::job_is_active(const std::string& id) {
    std::lock_guard lock(jobs_mu_);
    return jobs_.find(id) != jobs_.end();
}

bool FairPlayService::update_job_if_active(const std::string& id, const Job& value) {
    std::lock_guard lock(jobs_mu_);
    const auto it = jobs_.find(id);
    if (it == jobs_.end()) return false;
    const std::int64_t prev_access = it->second.last_access_ms;
    it->second = value;
    if (prev_access > it->second.last_access_ms) it->second.last_access_ms = prev_access;
    return true;
}

void FairPlayService::cleanup_jobs(bool remove_all) {
    const std::int64_t now = monotonic_ms();
    std::vector<std::string> files;
    {
        std::lock_guard lock(jobs_mu_);
        for (auto it = jobs_.begin(); it != jobs_.end();) {
            Job& j = it->second;
            const bool idle = (j.state == "ready" || j.state == "failed") &&
                              (now - std::max(j.updated_ms, j.last_access_ms) > kJobTtlSeconds * 1000);
            if (remove_all || idle) {
                if (!j.path.empty()) files.push_back(j.path);
                it = jobs_.erase(it);
            } else {
                ++it;
            }
        }
    }
    for (const auto& p : files) unlink(p.c_str());
    {
        std::lock_guard lock(verified_mu_);
        prune_verified_locked(now);
    }
}

std::string FairPlayService::job_url(const std::string& id) const {
    std::uint16_t p = bound_port_.load(std::memory_order_relaxed);
    if (p == 0) p = configured_port_;
    return "http://127.0.0.1:" + std::to_string(p) + "/v1/fairplay/asset/" + id;
}

std::string FairPlayService::job_status_json(const Job& j) const {
    ipa::Json d = ipa::Json::object();
    d.set("ok", true);
    d.set("id", j.id);
    d.set("state", j.state);
    if (!j.error.empty()) d.set("error", j.error);
    else d.set("error", nullptr);
    d.set("bytes", j.size);
    d.set("source_received", j.source_received);
    d.set("source_total", j.source_total);
    d.set("encrypted_images", j.encrypted_images);
    d.set("decrypted_pages", j.decrypted_pages);
    d.set("plaintext_verified", j.plaintext_verified);
    d.set("passthrough", j.passthrough);
    if (!j.sha256.empty()) d.set("sha256", j.sha256);
    if (j.state == "ready" && !j.id.empty()) d.set("url", job_url(j.id));
    d.set("item_id", std::to_string(j.item_id));
    if (!j.bundle_id.empty()) d.set("bundle_id", j.bundle_id);
    return d.dump();
}

void FairPlayService::job_worker(std::string id,
                                 std::string url,
                                 std::map<std::string, std::string> headers,
                                 std::vector<std::vector<std::uint8_t>> sinfs,
                                 std::uint64_t item_id,
                                 std::string bundle_id) {
    auto wipe_sinfs = [&] {
        for (auto& s : sinfs) ipa::secure_zero(s);
        sinfs.clear();
    };
    const std::filesystem::path source = work_dir() / (id + ".source.ipa");
    const std::filesystem::path patched = work_dir() / (id + ".patched.ipa");
    const std::filesystem::path output = work_dir() / (id + ".ipa");
    auto cleanup_temp = [&] {
        unlink(source.c_str());
        unlink(patched.c_str());
    };
    cleanup_temp();
    unlink(output.c_str());

    Job job;
    {
        std::lock_guard lock(jobs_mu_);
        const auto it = jobs_.find(id);
        if (it == jobs_.end()) {
            wipe_sinfs();
            return;
        }
        job = it->second;
    }

    DownloadCallbacks cbs;
    cbs.on_progress = [&](std::uint64_t received, std::uint64_t total) {
        job.source_received = received;
        job.source_total = total;
        update_job_if_active(id, job);
    };
    cbs.is_cancelled = [&]() { return !job_is_active(id) || stopping_.load(std::memory_order_relaxed); };

    DownloadResult dl;
    if (transport_) {
        dl = transport_->download_to_file(url, headers, source, cbs, allow_insecure_url_);
    } else {
        dl.error = "HTTP transport unavailable";
    }
    if (!job_is_active(id)) {
        cleanup_temp();
        unlink(output.c_str());
        wipe_sinfs();
        return;
    }
    if (!dl.error.empty() || dl.status < 200 || dl.status >= 300) {
        job.state = "failed";
        job.error = "download: " + (dl.error.empty() ? ("HTTP " + std::to_string(dl.status)) : dl.error);
        job.updated_ms = job.last_access_ms = monotonic_ms();
        update_job_if_active(id, job);
        cleanup_temp();
        wipe_sinfs();
        return;
    }

    struct stat source_st{};
    if (stat(source.c_str(), &source_st) != 0 || source_st.st_size <= 0) {
        job.state = "failed";
        job.error = "downloaded IPA is empty";
        job.updated_ms = job.last_access_ms = monotonic_ms();
        update_job_if_active(id, job);
        cleanup_temp();
        wipe_sinfs();
        return;
    }

    ipa::fairplay::IpaDecryptResult result{};
    bool passthrough = false;
    bool ok = false;
    std::string err;

    {
        std::lock_guard dec_lock(decrypt_mu_);
        if (!job_is_active(id)) {
            cleanup_temp();
            unlink(output.c_str());
            wipe_sinfs();
            return;
        }
        bool used_patched = false;
        if (!inject_sinfs_if_needed(source.string(), patched.string(), sinfs, used_patched, err)) {
            job.state = "failed";
            job.error = err.empty() ? "SINF injection failed" : ("sinf: " + err);
            job.updated_ms = job.last_access_ms = monotonic_ms();
            update_job_if_active(id, job);
            cleanup_temp();
            unlink(output.c_str());
            wipe_sinfs();
            return;
        }
        wipe_sinfs();
        if (!job_is_active(id)) {
            cleanup_temp();
            unlink(output.c_str());
            return;
        }
        const std::string decrypt_input = used_patched ? patched.string() : source.string();
        const std::string state = state_dir_.string();
        bool have_auth = false;
        bool have_cred = false;
        {
            std::lock_guard auth_lock(auth_mu_);
            try { have_auth = ipa::fairplay::authorization_saved_available(state); } catch (...) {}
            try { have_cred = ipa::fairplay::credentials_saved_available(state); } catch (...) {}
        }
        if (!have_auth && !have_cred) {
            err = "no FairPlay authorization imported";
        } else {
            try {
                if (have_auth) {
                    try {
                        result = ipa::fairplay::decrypt_ipa_with_authorization(
                            decrypt_input, output.string(),
                            ipa::fairplay::authorization_saved_path_for(state),
                            std::nullopt, false);
                        ok = true;
                    } catch (const ipa::Error& e) {
                        const bool fallback =
                            e.is(ipa::ErrorKind::AuthorizationMissing) ||
                            e.is(ipa::ErrorKind::AuthorizationInvalid) ||
                            e.is(ipa::ErrorKind::AuthorizationNoMatch);
                        if (!(fallback && have_cred)) throw;
                    }
                }
                if (!ok && have_cred) {
                    result = ipa::fairplay::decrypt_ipa_with_credentials(
                        decrypt_input, output.string(), state, std::nullopt, false);
                    ok = true;
                }
            } catch (const ipa::Error& e) {
                if (e.chain_contains("no supported encrypted Mach-O images") ||
                    e.chain_contains("contains no supported encrypted Mach-O images")) {
                    passthrough = true;
                } else {
                    err = e.full();
                }
            } catch (const std::exception& e) {
                err = e.what();
            }
        }
        if (used_patched) unlink(patched.c_str());
    }

    if (!job_is_active(id)) {
        cleanup_temp();
        unlink(output.c_str());
        return;
    }

    if (!ok && passthrough) {
        unlink(output.c_str());
        if (rename(source.c_str(), output.c_str()) != 0) {
            job.state = "failed";
            job.error = std::string("passthrough rename failed: ") + std::strerror(errno);
            job.updated_ms = job.last_access_ms = monotonic_ms();
            update_job_if_active(id, job);
            cleanup_temp();
            return;
        }
        (void)chmod(output.c_str(), 0600);
        job.passthrough = true;
        job.plaintext_verified = false;
        job.encrypted_images = 0;
        job.decrypted_pages = 0;
        job.sha256 = hash_file_sha256(output.string());
    } else if (!ok) {
        job.state = "failed";
        job.error = err.empty() ? "decryption failed" : err;
        job.updated_ms = job.last_access_ms = monotonic_ms();
        update_job_if_active(id, job);
        cleanup_temp();
        unlink(output.c_str());
        return;
    } else {
        (void)chmod(output.c_str(), 0600);
        job.passthrough = false;
        job.plaintext_verified = result.plaintext_verified;
        job.encrypted_images = result.encrypted_images;
        job.decrypted_pages = result.decrypted_pages;
        job.sha256 = result.output_sha256;
        unlink(source.c_str());
    }

    struct stat out_st{};
    if (stat(output.c_str(), &out_st) != 0 || out_st.st_size <= 0) {
        job.state = "failed";
        job.error = "decrypted IPA is missing";
        job.updated_ms = job.last_access_ms = monotonic_ms();
        update_job_if_active(id, job);
        unlink(output.c_str());
        return;
    }

    std::size_t verified_hashes = 0;
    if (!job.passthrough) {
        verified_hashes = register_verified_machos_from_ipa(output.string());
    }
    job.path = output.string();
    job.size = static_cast<std::uint64_t>(out_st.st_size);
    job.state = "ready";
    job.error.clear();
    job.updated_ms = job.last_access_ms = monotonic_ms();
    if (!update_job_if_active(id, job)) {
        cleanup_temp();
        unlink(output.c_str());
        return;
    }
    logger_.write("fairplay ready item=" + std::to_string(item_id) +
                  " bundle=" + bundle_id +
                  " images=" + std::to_string(job.encrypted_images) +
                  " pages=" + std::to_string(job.decrypted_pages) +
                  " verified=" + std::to_string(verified_hashes));
}

bool FairPlayService::serve_job_file(int fd, const std::string& id, const HttpRequest& req) {
    Job job;
    {
        std::lock_guard lock(jobs_mu_);
        const auto it = jobs_.find(id);
        if (it == jobs_.end()) return false;
        job = it->second;
        it->second.last_access_ms = monotonic_ms();
    }
    if (job.state != "ready" || job.path.empty()) {
        const auto r = make_error(409, "asset is not ready");
        reply_raw(fd, r.status, r.content_type.c_str(), r.body.data(), r.body.size());
        return true;
    }
    const int file_fd = open(job.path.c_str(), O_RDONLY | O_CLOEXEC);
    if (file_fd < 0) {
        const auto r = make_error(404, "asset file missing");
        reply_raw(fd, r.status, r.content_type.c_str(), r.body.data(), r.body.size());
        return true;
    }
    struct stat st{};
    if (fstat(file_fd, &st) != 0) {
        close(file_fd);
        const auto r = make_error(500, "stat failed");
        reply_raw(fd, r.status, r.content_type.c_str(), r.body.data(), r.body.size());
        return true;
    }
    const std::uint64_t size = static_cast<std::uint64_t>(st.st_size);
    std::uint64_t start = 0;
    std::uint64_t end = size > 0 ? size - 1 : 0;
    bool have_range = false;
    int code = 200;

    const std::string range_hdr = header_lookup_ci(req.headers, "range");
    if (range_hdr.starts_with("bytes=")) {
        if (size == 0) {
            reply_raw(fd, 416, "application/json", "{}", 2, "Content-Range: bytes */0\r\n");
            close(file_fd);
            return true;
        }
        const std::string v = std::string(ipa::str::trim(range_hdr.substr(6)));
        if (v.find(',') == std::string::npos) {
            const auto dash = v.find('-');
            if (dash != std::string::npos) {
                const std::string a = v.substr(0, dash);
                const std::string b = v.substr(dash + 1);
                if (a.empty() && !b.empty() && ipa::str::all_digits(b)) {
                    if (const auto suffix = ipa::str::parse_u64(b)) {
                        start = *suffix >= size ? 0 : size - *suffix;
                        end = size - 1;
                        have_range = true;
                    }
                } else if (!a.empty() && ipa::str::all_digits(a) &&
                           (b.empty() || ipa::str::all_digits(b))) {
                    const auto sa = ipa::str::parse_u64(a);
                    const auto sb = b.empty() ? std::optional<std::uint64_t>(size - 1)
                                              : ipa::str::parse_u64(b);
                    if (sa && sb) {
                        start = *sa;
                        end = *sb;
                        have_range = true;
                    }
                }
            }
        }
        if (have_range) {
            if (start >= size || end < start) {
                char cr[128];
                std::snprintf(cr, sizeof(cr), "Content-Range: bytes */%llu\r\n",
                              static_cast<unsigned long long>(size));
                reply_raw(fd, 416, "application/json", "{}", 2, cr);
                close(file_fd);
                return true;
            }
            if (end >= size) end = size - 1;
            code = 206;
        }
    }

    const std::uint64_t length = have_range ? (end - start + 1) : size;
    std::string extra = "Accept-Ranges: bytes\r\n";
    if (have_range) {
        char cr[160];
        std::snprintf(cr, sizeof(cr), "Content-Range: bytes %llu-%llu/%llu\r\n",
                      static_cast<unsigned long long>(start),
                      static_cast<unsigned long long>(end),
                      static_cast<unsigned long long>(size));
        extra += cr;
    }
    char hdr[768];
    const int hlen = std::snprintf(hdr, sizeof(hdr),
                                   "HTTP/1.1 %d %s\r\n"
                                   "Content-Type: application/octet-stream\r\n"
                                   "Content-Length: %llu\r\n"
                                   "Cache-Control: no-store\r\n"
                                   "Connection: close\r\n"
                                   "%s\r\n",
                                   code, http_reason(code),
                                   static_cast<unsigned long long>(length),
                                   extra.c_str());
    bool ok = hlen > 0 && send_all(fd, hdr, static_cast<std::size_t>(hlen));
    if (ok && req.method != "HEAD") {
        std::vector<std::uint8_t> buf(256 * 1024);
        std::uint64_t at = start;
        std::uint64_t left = length;
        while (ok && left > 0) {
            const std::size_t want = static_cast<std::size_t>(std::min<std::uint64_t>(left, buf.size()));
            const ssize_t n = pread(file_fd, buf.data(), want, static_cast<off_t>(at));
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) {
                ok = false;
                break;
            }
            ok = send_all(fd, buf.data(), static_cast<std::size_t>(n));
            at += static_cast<std::uint64_t>(n);
            left -= static_cast<std::uint64_t>(n);
        }
    }
    close(file_fd);
    {
        std::lock_guard lock(jobs_mu_);
        if (const auto it = jobs_.find(id); it != jobs_.end()) {
            it->second.last_access_ms = monotonic_ms();
        }
    }
    return true;
}

HttpResponse FairPlayService::route_non_streaming(const HttpRequest& req) {
    const auto qpos = req.target.find('?');
    const std::string path = qpos == std::string::npos ? req.target : req.target.substr(0, qpos);
    const std::string query = qpos == std::string::npos ? std::string{} : req.target.substr(qpos + 1);

    const bool mutating = req.method == "POST" &&
                          (path == "/v1/fairplay/import" || path == "/v1/fairplay/erase" ||
                           path == "/v1/fairplay/asset" || path == "/v1/fairplay/asset/remove");
    if (mutating) {
        std::string ct = lower_ascii(header_lookup_ci(req.headers, "content-type"));
        const auto semi = ct.find(';');
        if (semi != std::string::npos) ct.resize(semi);
        ct = std::string(ipa::str::trim(ct));
        const bool allowed = (path == "/v1/fairplay/import")
                                 ? (ct == "application/octet-stream")
                                 : (ct == "application/json");
        if (!allowed) return make_error(415, "unsupported content type");
    }

    if (req.method == "GET" && path == "/v1/fairplay/auto_enroll/status") {
        AutoEnrollStatusHandler handler;
        {
            std::lock_guard lock(hooks_mu_);
            handler = auto_enroll_status_handler_;
        }
        if (!handler) return make_error(503, "auto-enroll unavailable");
        return handler();
    }

    if (req.method == "POST" && path == "/v1/fairplay/auto_enroll") {
        AutoEnrollHandler handler;
        {
            std::lock_guard lock(hooks_mu_);
            handler = auto_enroll_handler_;
        }
        if (!handler) return make_error(503, "auto-enroll unavailable");
        return handler(req.body);
    }

    if (req.method == "GET" && (path == "/health" || path == "/v1/fairplay/status")) {
        AuthInfo a = auth_info();
        if (!a.available && path == "/v1/fairplay/status") {
            AutoEnrollTrigger trigger;
            {
                std::lock_guard lock(hooks_mu_);
                trigger = auto_enroll_trigger_;
            }
            if (trigger && trigger()) {
                a = auth_info();
            }
        }
        ipa::Json d = ipa::Json::object();
        d.set("ok", true);
        d.set("available", a.available);
        d.set("authorization", a.authorization_valid);
        d.set("authorization_file", a.authorization_file);
        d.set("credentials", static_cast<std::uint64_t>(a.credentials));
        if (!a.authorization_error.empty()) d.set("authorization_error", a.authorization_error);
        return make_json(200, d);
    }

    if (req.method == "GET" && path == "/v1/fairplay/verified") {
        const std::string hash = lower_ascii(query_param(query, "sha256"));
        ipa::Json d = ipa::Json::object();
        d.set("ok", true);
        d.set("verified", is_verified_binary_sha256(hash));
        return make_json(200, d);
    }

    if (req.method == "POST" && path == "/v1/fairplay/import") {
        const bool replace = query_param(query, "replace") == "1";
        std::string err;
        bool ok = false;
        const char* kind = "authorization";
        if (req.body.size() == 16) {
            kind = "credential";
            ok = import_credential_bytes(req.body, err);
        } else {
            ok = import_authorization_bytes(req.body, replace, err);
        }
        if (!ok) return make_error(400, err.empty() ? "import failed" : err);
        ipa::Json d = ipa::Json::object();
        d.set("ok", true);
        d.set("kind", kind);
        return make_json(200, d);
    }

    if (req.method == "POST" && path == "/v1/fairplay/erase") {
        const std::size_t removed = erase_authorization();
        {
            std::lock_guard lock(jobs_mu_);
            jobs_.clear();
        }
        clear_verified();
        (void)clear_work_files();
        std::function<void()> on_erased;
        {
            std::lock_guard lock(hooks_mu_);
            on_erased = on_erased_hook_;
        }
        if (on_erased) on_erased();
        ipa::Json d = ipa::Json::object();
        d.set("ok", true);
        d.set("removed", static_cast<std::uint64_t>(removed));
        return make_json(200, d);
    }

    if (req.method == "POST" && path == "/v1/fairplay/asset") {
        if (!auth_info().available) {
            return make_error(409, "no FairPlay authorization imported");
        }
        std::string url;
        std::uint64_t item_id = 0;
        std::string bundle_id;
        std::map<std::string, std::string> headers;
        std::vector<std::vector<std::uint8_t>> sinfs;
        try {
            const std::string text(reinterpret_cast<const char*>(req.body.data()), req.body.size());
            const ipa::Json body = ipa::Json::parse(text);
            if (!body.is_object()) return make_error(400, "invalid JSON body");
            if (const auto* u = body.get("url"); u && u->as_string()) url = *u->as_string();
            if (url.empty() || !is_allowed_download_url(url, allow_insecure_url_)) {
                return make_error(400, "invalid or disallowed asset URL");
            }
            if (const auto* iid = body.get("item_id")) {
                if (const auto u = iid->as_u64()) item_id = *u;
                else if (const auto* s = iid->as_string(); s && ipa::str::all_digits(*s)) {
                    item_id = ipa::str::parse_u64(*s).value_or(0);
                }
            }
            if (const auto* bid = body.get("bundle_id"); bid && bid->as_string()) {
                bundle_id = *bid->as_string();
            }
            if (const auto* h = body.get("headers"); h && h->is_object()) {
                if (const auto* obj = h->as_object()) {
                    for (const auto& [k, v] : *obj) {
                        if (const auto* vs = v.as_string()) headers[k] = *vs;
                    }
                }
            }
            std::string sinf_err;
            if (!parse_sinf_payload(body, sinfs, sinf_err)) {
                return make_error(400, sinf_err);
            }
        } catch (const std::exception&) {
            return make_error(400, "invalid JSON body");
        }

        if (!prepare_dirs()) return make_error(500, "cannot prepare work directory");
        const std::string id = random_token_hex();
        Job job;
        job.id = id;
        job.state = "running";
        job.item_id = item_id;
        job.bundle_id = bundle_id;
        job.created_ms = job.updated_ms = job.last_access_ms = monotonic_ms();
        {
            std::lock_guard lock(jobs_mu_);
            std::size_t running = 0;
            for (const auto& [_, j] : jobs_) {
                if (j.state == "running") ++running;
            }
            if (running >= kMaxConcurrentJobs) {
                return make_error(429, "too many decryption jobs running");
            }
            jobs_[id] = job;
        }
        std::thread([this, id, url = std::move(url), headers = std::move(headers),
                     sinfs = std::move(sinfs), item_id, bundle_id = std::move(bundle_id)]() mutable {
            job_worker(std::move(id), std::move(url), std::move(headers),
                       std::move(sinfs), item_id, std::move(bundle_id));
        }).detach();

        HttpResponse r;
        r.status = 200;
        r.content_type = "application/json";
        r.body = job_status_json(job);
        r.headers["Cache-Control"] = "no-store";
        return r;
    }

    if (req.method == "GET" && path == "/v1/fairplay/asset/status") {
        const std::string id = query_param(query, "id");
        if (id.empty()) return make_error(400, "missing id");
        std::lock_guard lock(jobs_mu_);
        const auto it = jobs_.find(id);
        if (it == jobs_.end()) return make_error(404, "unknown job");
        it->second.last_access_ms = monotonic_ms();
        HttpResponse r;
        r.status = 200;
        r.content_type = "application/json";
        r.body = job_status_json(it->second);
        r.headers["Cache-Control"] = "no-store";
        return r;
    }

    if (req.method == "POST" && path == "/v1/fairplay/asset/remove") {
        std::string id;
        try {
            const std::string text(reinterpret_cast<const char*>(req.body.data()), req.body.size());
            const ipa::Json body = ipa::Json::parse(text);
            if (const auto* s = body.get("id"); s && s->as_string()) id = *s->as_string();
        } catch (const std::exception&) {
            return make_error(400, "invalid JSON body");
        }
        if (id.empty()) return make_error(400, "missing id");
        std::string file_path;
        bool found = false;
        {
            std::lock_guard lock(jobs_mu_);
            if (const auto it = jobs_.find(id); it != jobs_.end()) {
                file_path = it->second.path;
                jobs_.erase(it);
                found = true;
            }
        }
        if (!file_path.empty()) unlink(file_path.c_str());
        ipa::Json d = ipa::Json::object();
        d.set("ok", true);
        d.set("removed", found);
        return make_json(200, d);
    }

    return make_error(404, "not found");
}

HttpResponse FairPlayService::handle_request_for_test(const HttpRequest& req) {
    return route_non_streaming(req);
}

void FairPlayService::handle_client(int fd) {
    struct timeval rtv{30, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &rtv, sizeof(rtv));
    struct timeval stv{120, 0};
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &stv, sizeof(stv));

    HttpRequest req;
    if (!parse_http_request(fd, req)) {
        const auto r = make_error(400, "malformed request");
        reply_raw(fd, r.status, r.content_type.c_str(), r.body.data(), r.body.size());
        return;
    }

    const auto qpos = req.target.find('?');
    const std::string path = qpos == std::string::npos ? req.target : req.target.substr(0, qpos);
    static constexpr std::string_view kAssetPrefix = "/v1/fairplay/asset/";
    if ((req.method == "GET" || req.method == "HEAD") && path.starts_with(kAssetPrefix) &&
        path != "/v1/fairplay/asset/status" && path != "/v1/fairplay/asset/remove") {
        const std::string id = path.substr(kAssetPrefix.size());
        if (!serve_job_file(fd, id, req)) {
            const auto r = make_error(404, "unknown asset");
            reply_raw(fd, r.status, r.content_type.c_str(), r.body.data(), r.body.size());
        }
        return;
    }

    const HttpResponse r = route_non_streaming(req);
    reply_raw(fd, r.status, r.content_type.c_str(), r.body.data(), r.body.size());
}

void FairPlayService::accept_loop(int listen_fd) {
    while (!stopping_.load(std::memory_order_relaxed)) {
        pollfd pfd{listen_fd, POLLIN, 0};
        const int rc = poll(&pfd, 1, 250);
        if (rc <= 0) continue;
        if ((pfd.revents & POLLIN) == 0) continue;
        const int client = accept4(listen_fd, nullptr, nullptr, SOCK_CLOEXEC);
        if (client < 0) {
            if (errno == EINTR) continue;
            break;
        }
        std::thread([this, client] {
            handle_client(client);
            close(client);
        }).detach();
    }
    shutdown(listen_fd, SHUT_RDWR);
    close(listen_fd);
    listen_fd_.store(-1, std::memory_order_relaxed);
}

void FairPlayService::cleanup_loop() {
    while (!stopping_.load(std::memory_order_relaxed)) {
        for (int i = 0; i < 60 && !stopping_.load(std::memory_order_relaxed); ++i) {
            std::this_thread::sleep_for(std::chrono::seconds(1));
        }
        if (!stopping_.load(std::memory_order_relaxed)) cleanup_jobs(false);
    }
}

}  // namespace idroid::appleauth
