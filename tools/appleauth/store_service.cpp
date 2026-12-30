// SPDX-License-Identifier: GPL-3.0-or-later

#include "store_service.hpp"

#include <apple_auth/store_core.hpp>

#include "core/crypto.h"
#include "core/json.h"
#include "core/plist.h"

#include <algorithm>
#include <array>
#include <charconv>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fcntl.h>
#include <limits>
#include <sstream>
#include <sys/stat.h>
#include <unistd.h>

namespace idroid::appleauth {

namespace {

constexpr const char* kProfileFilename = "adi.pb";
constexpr const char* kDefaultRinfo = "17106176";
constexpr const char* kDefaultStorefront = "143465-19,29";
constexpr const char* kDefaultAuthNativeMode = "mac-fast";

constexpr const char* kProvUserAgent =
    "akd/1.0 CFNetwork/811.5.4 Darwin/16.7.0";
constexpr const char* kStoreProvUserAgent =
    "Configurator/2.17 (Macintosh; OS X 15.2; 24C101) AppleWebKit/0620.1.16.11.6";
constexpr const char* kStoreFinishUrl =
    "https://auth.itunes.apple.com/auth/v1/otp/1.5/finish";
constexpr const char* kStoreUserAgent =
    "MacAppStore/3.0 TestFlight/4.4.0 (Macintosh; OS X 13.1; 22C65) AppleWebKit/8614.3.7.1.5 AMS/1 (dt:1)";
constexpr const char* kConfiguratorUserAgent =
    "Configurator/2.21 (Macintosh; OS X 27.0.1; 26A434) AppleWebKit/0625.2.5.11.6";
constexpr const char* kConfiguratorClientApp = "me.majd.ipatool";
constexpr const char* kConfiguratorSapSetupUrl =
    "https://fpinit.itunes.apple.com/v1/signSapSetup/legacy";
constexpr const char* kConfiguratorSapCertUrl =
    "https://s.mzstatic.com/sap/setupCert.plist";
constexpr const char* kConfiguratorAuthFallback =
    "https://buy.itunes.apple.com/WebObjects/MZFinance.woa/wa/authenticate/";
constexpr const char* kEntDownloadUrl =
    "https://downloaddispatch.itunes.apple.com/WebObjects/DownloadDispatch.woa/wa/ent/download";
constexpr const char* kRedownloadUrl =
    "https://downloaddispatch.itunes.apple.com/r/redownload";

std::string lower_ascii(std::string_view value) {
    std::string out(value);
    for (char& c : out) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return out;
}

std::string trim_ascii(std::string_view value) {
    std::size_t start = 0;
    while (start < value.size() && std::isspace(static_cast<unsigned char>(value[start]))) ++start;
    std::size_t end = value.size();
    while (end > start && std::isspace(static_cast<unsigned char>(value[end - 1]))) --end;
    return std::string(value.substr(start, end - start));
}

bool is_all_digits(std::string_view s) {
    if (s.empty()) return false;
    for (char c : s) {
        if (c < '0' || c > '9') return false;
    }
    return true;
}

bool parse_hex_bytes(std::string_view hex, std::vector<std::uint8_t>& out) {
    if (hex.empty() || (hex.size() % 2) != 0) return false;
    out.resize(hex.size() / 2);
    auto nib = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (std::size_t i = 0; i < out.size(); ++i) {
        const int hi = nib(hex[2 * i]);
        const int lo = nib(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) return false;
        out[i] = static_cast<std::uint8_t>((hi << 4) | lo);
    }
    return true;
}

std::string utc_iso8601_now() {
    const std::time_t now = std::time(nullptr);
    std::tm utc{};
    gmtime_r(&now, &utc);
    char buf[80];
    std::snprintf(buf, sizeof(buf), "%04d-%02d-%02dT%02d:%02d:%02dZ",
                  utc.tm_year + 1900, utc.tm_mon + 1, utc.tm_mday,
                  utc.tm_hour, utc.tm_min, utc.tm_sec);
    return buf;
}

std::string random_uuid_upper() {
    std::array<std::uint8_t, 16> b{};
    ipa::crypto::random_bytes(b.data(), b.size());
    b[6] = static_cast<std::uint8_t>((b[6] & 0x0fu) | 0x40u);
    b[8] = static_cast<std::uint8_t>((b[8] & 0x3fu) | 0x80u);
    char buf[40];
    std::snprintf(buf, sizeof(buf),
                  "%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X",
                  b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
                  b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]);
    return buf;
}

bool read_file_bytes_limited(const std::filesystem::path& path, std::vector<std::uint8_t>& out) {
    out.clear();
    const int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return false;
    struct stat st{};
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0 || st.st_size > (4 << 20)) {
        close(fd);
        return false;
    }
    out.resize(static_cast<std::size_t>(st.st_size));
    std::size_t off = 0;
    while (off < out.size()) {
        const ssize_t r = read(fd, out.data() + off, out.size() - off);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) {
            close(fd);
            out.clear();
            return false;
        }
        off += static_cast<std::size_t>(r);
    }
    close(fd);
    return true;
}

bool write_file_atomic_0600(const std::filesystem::path& path, const void* data, std::size_t len) {
    std::error_code ec;
    std::filesystem::create_directories(path.parent_path(), ec);
    const std::string tmp = path.string() + ".tmp." + std::to_string(getpid());
    const int fd = open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) return false;
    const auto* p = static_cast<const std::uint8_t*>(data);
    std::size_t rem = len;
    while (rem > 0) {
        const ssize_t w = write(fd, p, rem);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) {
            close(fd);
            unlink(tmp.c_str());
            return false;
        }
        p += w;
        rem -= static_cast<std::size_t>(w);
    }
    (void)fchmod(fd, 0600);
    (void)fsync(fd);
    close(fd);
    if (rename(tmp.c_str(), path.c_str()) != 0) {
        unlink(tmp.c_str());
        return false;
    }
    return true;
}

HttpResponse make_json_resp(int status, const ipa::Json& doc) {
    HttpResponse r;
    r.status = status;
    r.content_type = "application/json";
    r.body = doc.dump();
    r.headers["Cache-Control"] = "no-store";
    return r;
}

HttpResponse make_error_resp(int status, std::string_view message) {
    ipa::Json j = ipa::Json::object();
    j.set("ok", false);
    j.set("error", std::string(message));
    return make_json_resp(status, j);
}

std::string json_scalar_str(const ipa::Json* node) {
    if (!node) return {};
    if (const auto* s = node->as_string()) return *s;
    if (const auto u = node->as_u64()) return std::to_string(*u);
    if (const auto i = node->as_i64()) return std::to_string(*i);
    if (const auto b = node->as_bool()) return *b ? "true" : "false";
    return {};
}

std::optional<std::vector<std::uint8_t>> extract_plist_binary(const ipa::Plist& dict,
                                                              std::string_view key) {
    const ipa::Plist* v = dict.get(key);
    if (!v) return std::nullopt;
    if (const auto* data = v->as_data()) return *data;
    if (const auto* s = v->as_string()) return base64_decode(*s);
    return std::nullopt;
}

std::optional<std::vector<std::uint8_t>> extract_json_binary(const ipa::Json& dict,
                                                             std::string_view key) {
    const ipa::Json* v = dict.get(key);
    if (!v) return std::nullopt;
    if (const auto* s = v->as_string()) return base64_decode(*s);
    return std::nullopt;
}

std::string header_lookup_ci(const std::map<std::string, std::string>& headers,
                             std::string_view key) {
    const std::string want = lower_ascii(key);
    for (const auto& [k, v] : headers) {
        if (lower_ascii(k) == want) return v;
    }
    return {};
}

std::string extract_host_from_url(std::string_view url) {
    const auto scheme_end = url.find("://");
    if (scheme_end == std::string_view::npos) return {};
    auto rest = url.substr(scheme_end + 3);
    const auto slash = rest.find_first_of("/?#");
    if (slash != std::string_view::npos) rest = rest.substr(0, slash);
    const auto colon = rest.rfind(':');
    if (colon != std::string_view::npos) rest = rest.substr(0, colon);
    return lower_ascii(rest);
}

std::string resolve_url(std::string_view base, std::string_view location) {
    if (location.starts_with("https://") || location.starts_with("http://")) {
        return std::string(location);
    }
    const auto scheme_end = base.find("://");
    if (scheme_end == std::string_view::npos) return {};
    const auto path_start = base.find('/', scheme_end + 3);
    const std::string origin = path_start == std::string_view::npos
                                   ? std::string(base)
                                   : std::string(base.substr(0, path_start));
    if (location.starts_with("/")) return origin + std::string(location);
    return origin + "/" + std::string(location);
}

bool is_apple_store_host(std::string_view host) {
    const std::string low = lower_ascii(host);
    if (low.empty()) return false;
    return low == "apple.com" || low.ends_with(".apple.com") ||
           low.ends_with(".mzstatic.com") || low.ends_with(".cdn-apple.com");
}

std::string extract_pod_from_host(std::string_view host) {
    const std::string low = lower_ascii(host);
    constexpr std::string_view suffix = "-buy.itunes.apple.com";
    if (low.size() > 1 + suffix.size() && low[0] == 'p' && low.ends_with(suffix)) {
        const std::string p = low.substr(1, low.size() - 1 - suffix.size());
        if (is_all_digits(p)) return p;
    }
    return {};
}

std::string country_code_for_storefront(std::string_view sf) {
    static constexpr std::pair<const char*, const char*> kMap[] = {
        {"143441", "us"}, {"143442", "fr"}, {"143443", "de"}, {"143444", "gb"},
        {"143445", "at"}, {"143446", "be"}, {"143447", "fi"}, {"143448", "gr"},
        {"143449", "ie"}, {"143450", "it"}, {"143451", "lu"}, {"143452", "nl"},
        {"143453", "pt"}, {"143454", "es"}, {"143455", "ca"}, {"143456", "se"},
        {"143457", "no"}, {"143458", "dk"}, {"143459", "ch"}, {"143460", "au"},
        {"143461", "nz"}, {"143462", "jp"}, {"143463", "hk"}, {"143464", "sg"},
        {"143465", "cn"}, {"143466", "kr"}, {"143467", "in"}, {"143468", "mx"},
        {"143469", "ru"}, {"143470", "tw"}, {"143471", "vn"}, {"143472", "za"},
        {"143473", "my"}, {"143474", "ph"}, {"143475", "th"}, {"143476", "id"},
        {"143477", "pk"}, {"143478", "pl"}, {"143479", "sa"}, {"143480", "tr"},
        {"143481", "ae"}, {"143482", "hu"}, {"143483", "cl"}, {"143487", "ro"},
        {"143489", "cz"}, {"143491", "il"}, {"143492", "ua"}, {"143503", "br"},
        {"143505", "ar"}, {"143515", "mo"},
    };
    const auto dash = sf.find('-');
    const std::string_view id = (dash == std::string_view::npos) ? sf : sf.substr(0, dash);
    for (const auto& [code, cc] : kMap) {
        if (id == code) return cc;
    }
    return "cn";
}

std::string storefront_for_country_code(std::string_view cc_raw) {
    const std::string cc = lower_ascii(trim_ascii(cc_raw));
    if (cc.empty()) return {};
    static constexpr std::pair<const char*, const char*> kCcMap[] = {
        {"us", "143441-1,29"},  {"fr", "143442-3,29"},  {"de", "143443-4,29"},
        {"gb", "143444-2,29"},  {"uk", "143444-2,29"},  {"at", "143445-4,29"},
        {"be", "143446-3,29"},  {"fi", "143447-1,29"},  {"gr", "143448-1,29"},
        {"ie", "143449-2,29"},  {"it", "143450-7,29"},  {"lu", "143451-1,29"},
        {"nl", "143452-10,29"}, {"pt", "143453-1,29"},  {"es", "143454-8,29"},
        {"ca", "143455-6,29"},  {"se", "143456-17,29"}, {"no", "143457-1,29"},
        {"dk", "143458-1,29"},  {"ch", "143459-4,29"},  {"au", "143460-27,29"},
        {"nz", "143461-27,29"}, {"jp", "143462-9,29"},  {"hk", "143463-19,29"},
        {"sg", "143464-1,29"},  {"cn", "143465-19,29"}, {"kr", "143466-13,29"},
        {"in", "143467-1,29"},  {"mx", "143468-28,29"}, {"ru", "143469-16,29"},
        {"tw", "143470-19,29"}, {"vn", "143471-1,29"},  {"za", "143472-1,29"},
        {"my", "143473-1,29"},  {"ph", "143474-1,29"},  {"th", "143475-1,29"},
        {"id", "143476-1,29"},  {"pk", "143477-1,29"},  {"pl", "143478-1,29"},
        {"sa", "143479-1,29"},  {"tr", "143480-1,29"},  {"ae", "143481-1,29"},
        {"hu", "143482-1,29"},  {"cl", "143483-28,29"}, {"ro", "143487-1,29"},
        {"cz", "143489-1,29"},  {"il", "143491-1,29"},  {"ua", "143492-1,29"},
        {"co", "143501-28,29"}, {"br", "143503-15,29"}, {"ar", "143505-28,29"},
        {"mo", "143515-19,29"}, {"eg", "143516-1,29"},  {"ng", "143561-1,29"},
    };
    for (const auto& [code, sf] : kCcMap) {
        if (cc == code) return sf;
    }
    return {};
}

bool is_valid_storefront(std::string_view sf) {
    if (sf.size() < 6 || sf.size() > 32) return false;
    for (int i = 0; i < 6; ++i) {
        if (sf[i] < '0' || sf[i] > '9') return false;
    }
    for (char c : sf) {
        if (!((c >= '0' && c <= '9') || c == '-' || c == ',')) return false;
    }
    return true;
}

std::string format_cookie_map(const std::map<std::string, std::string>& jar) {
    std::string out;
    for (const auto& [k, v] : jar) {
        if (k.empty()) continue;
        if (!out.empty()) out += "; ";
        out += k + "=" + v;
    }
    return out;
}

void merge_set_cookies(std::map<std::string, std::string>& jar,
                       const std::vector<std::string>& set_cookies) {
    for (const auto& raw : set_cookies) {
        const auto semi = raw.find(';');
        const std::string pair = trim_ascii(semi == std::string::npos ? std::string_view(raw)
                                                                      : std::string_view(raw).substr(0, semi));
        const auto eq = pair.find('=');
        if (eq == std::string::npos || eq == 0) continue;
        const std::string name = trim_ascii(std::string_view(pair).substr(0, eq));
        const std::string val = trim_ascii(std::string_view(pair).substr(eq + 1));
        if (name.empty()) continue;
        const std::string low = lower_ascii(raw);
        if (low.find("max-age=0") != std::string::npos ||
            low.find("expires=thu, 01 jan 1970") != std::string::npos) {
            jar.erase(name);
        } else {
            jar[name] = val;
        }
    }
}

std::uint64_t parse_u64_strict(std::string_view s) {
    if (s.empty() || !is_all_digits(s)) return 0;
    std::uint64_t v = 0;
    const auto res = std::from_chars(s.data(), s.data() + s.size(), v);
    if (res.ec != std::errc{} || res.ptr != s.data() + s.size()) return 0;
    return v;
}

std::uint32_t parse_u32_strict(std::string_view s) {
    if (s.empty() || !is_all_digits(s)) return 0;
    std::uint32_t v = 0;
    const auto res = std::from_chars(s.data(), s.data() + s.size(), v);
    if (res.ec != std::errc{} || res.ptr != s.data() + s.size()) return 0;
    return v;
}

}  // namespace

std::string StoreService::query_param(std::string_view query, std::string_view key) {
    if (query.empty()) return {};
    std::size_t pos = 0;
    while (pos <= query.size()) {
        const auto amp = query.find('&', pos);
        const auto pair = (amp == std::string_view::npos)
                              ? query.substr(pos)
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

StoreService::StoreService(std::filesystem::path state_dir,
                           IdentityStore& identity_store,
                           std::shared_ptr<HttpTransport> transport,
                           Logger& logger)
    : state_dir_(std::move(state_dir)),
      identity_store_(identity_store),
      transport_(std::move(transport)),
      logger_(logger) {
    std::lock_guard lock(mutex_);
    load_saved_state_locked();
}

void StoreService::reload_after_identity_reset() {
    std::lock_guard lock(mutex_);
    store_profile_.reset();
    md_profiles_.clear();
    sap_.reset();
    cfg_sap_.reset();
    cfg_session_ = ConfiguratorSession{};
    cfg_signed_in_at_ = {};
    for (auto& slot : store_prov_slots_) {
        slot.active = false;
        slot.ps.reset();
    }
    std::error_code ec;
    std::filesystem::remove(store_profile_path(), ec);
    std::filesystem::remove(configurator_session_path(), ec);
    if (std::filesystem::is_directory(state_dir_, ec)) {
        for (const auto& entry : std::filesystem::directory_iterator(state_dir_, ec)) {
            const std::string name = entry.path().filename().string();
            if (name.starts_with("md_") && name.ends_with(".bin")) {
                std::filesystem::remove(entry.path(), ec);
            }
        }
    }
}

std::filesystem::path StoreService::md_profile_path(std::uint64_t dsid) const {
    return state_dir_ / ("md_" + std::to_string(dsid) + ".bin");
}

apple_auth::HardwareId StoreService::hardware_id_locked() const {
    std::vector<std::uint8_t> hb;
    apple_auth::HardwareId hw{};
    if (parse_hex_bytes(identity_store_.identity().hardware_hash, hb) && hb.size() == 20) {
        std::copy(hb.begin(), hb.end(), hw.begin());
    }
    return hw;
}

void StoreService::load_saved_state_locked() {
    const auto hw = hardware_id_locked();
    std::vector<std::uint8_t> raw;
    if (read_file_bytes_limited(store_profile_path(), raw) && !raw.empty()) {
        try {
            auto p = apple_auth::Profile::import_file(
                apple_auth::ByteView(raw.data(), raw.size()), hw, kProfileFilename);
            store_profile_ = std::make_unique<apple_auth::Profile>(std::move(p));
        } catch (const std::exception&) {
            store_profile_.reset();
            std::error_code ec;
            std::filesystem::remove(store_profile_path(), ec);
        }
    }
    load_configurator_session_locked();
}

apple_auth::Profile* StoreService::load_md_profile_locked(std::uint64_t dsid) {
    if (const auto it = md_profiles_.find(dsid); it != md_profiles_.end() && it->second) {
        return it->second.get();
    }
    std::vector<std::uint8_t> raw;
    if (!read_file_bytes_limited(md_profile_path(dsid), raw) || raw.empty()) return nullptr;
    try {
        const auto hw = hardware_id_locked();
        auto p = apple_auth::Profile::import_file(
            apple_auth::ByteView(raw.data(), raw.size()), hw, kProfileFilename);
        auto up = std::make_unique<apple_auth::Profile>(std::move(p));
        apple_auth::Profile* ptr = up.get();
        md_profiles_[dsid] = std::move(up);
        return ptr;
    } catch (const std::exception&) {
        std::error_code ec;
        std::filesystem::remove(md_profile_path(dsid), ec);
        return nullptr;
    }
}

void StoreService::load_configurator_session_locked() {
    std::vector<std::uint8_t> raw;
    if (!read_file_bytes_limited(configurator_session_path(), raw) || raw.empty()) return;
    try {
        const std::string text(reinterpret_cast<const char*>(raw.data()), raw.size());
        const ipa::Json doc = ipa::Json::parse(text);
        if (!doc.is_object()) return;
        const std::string g = json_scalar_str(doc.get("guid"));
        const std::string dsid = json_scalar_str(doc.get("dsid"));
        const std::string tok = json_scalar_str(doc.get("password_token"));
        if (g != identity_store_.identity().store_guid || dsid.empty() || tok.empty()) return;
        ConfiguratorSession s;
        s.guid = g;
        s.dsid = dsid;
        s.password_token = tok;
        s.pod = json_scalar_str(doc.get("pod"));
        s.storefront = json_scalar_str(doc.get("storefront"));
        if (const auto* ck = doc.get("cookies"); ck && ck->is_object()) {
            if (const auto* obj = ck->as_object()) {
                for (const auto& [k, v] : *obj) {
                    if (const auto* vs = v.as_string()) s.cookies[k] = *vs;
                }
            }
        }
        cfg_session_ = std::move(s);
    } catch (const std::exception&) {
        cfg_session_ = ConfiguratorSession{};
    }
}

void StoreService::save_configurator_session_locked() const {
    ipa::Json ck = ipa::Json::object();
    for (const auto& [k, v] : cfg_session_.cookies) ck.set(k, v);
    ipa::Json doc = ipa::Json::object();
    doc.set("guid", cfg_session_.guid);
    doc.set("dsid", cfg_session_.dsid);
    doc.set("password_token", cfg_session_.password_token);
    doc.set("pod", cfg_session_.pod);
    doc.set("storefront", cfg_session_.storefront);
    doc.set("cookies", std::move(ck));
    const std::string dumped = doc.dump();
    (void)write_file_atomic_0600(configurator_session_path(), dumped.data(), dumped.size());
}

void StoreService::erase_configurator_session_locked(const std::string& rejected_token) {
    if (!rejected_token.empty() && cfg_session_.password_token != rejected_token) return;
    cfg_session_ = ConfiguratorSession{};
    cfg_signed_in_at_ = {};
    cfg_sap_.reset();
    std::error_code ec;
    std::filesystem::remove(configurator_session_path(), ec);
}

bool StoreService::fetch_gsa_spim(std::vector<std::uint8_t>& spim_out, std::string& err_out) {
    spim_out.clear();
    if (!transport_) {
        err_out = "HTTP transport unavailable";
        return false;
    }
    const auto id = identity_store_.identity();
    const std::map<std::string, std::string> hdrs = {
        {"User-Agent", kProvUserAgent},
        {"Content-Type", "application/x-www-form-urlencoded"},
        {"X-Mme-Device-Id", id.device_id},
        {"X-Apple-I-MD-LU", id.local_user_hash},
        {"X-MMe-Client-Info", id.client_info},
        {"X-Apple-Client-App-Name", "Setup"},
        {"X-Apple-I-Client-Time", utc_iso8601_now()},
        {"X-Apple-I-TimeZone", "UTC"},
        {"X-Apple-Locale", "en_US"},
    };
    try {
        TransportRequest lookup_req;
        lookup_req.method = "GET";
        lookup_req.url = "https://gsa.apple.com/grandslam/GsService2/lookup";
        lookup_req.headers = hdrs;
        const auto lookup_resp = transport_->request(lookup_req);
        if (lookup_resp.status != 200 || lookup_resp.body.empty()) {
            err_out = "GSA lookup HTTP " + std::to_string(lookup_resp.status);
            return false;
        }
        const ipa::Plist lookup = ipa::Plist::parse(lookup_resp.body);
        const ipa::Plist* urls = lookup.get("urls");
        const ipa::Plist* start_node = urls ? urls->get("midStartProvisioning") : nullptr;
        const std::string* start_url = start_node ? start_node->as_string() : nullptr;
        if (!start_url || start_url->empty()) {
            err_out = "GSA lookup missing midStartProvisioning";
            return false;
        }

        ipa::Plist start_plist = ipa::Plist::dictionary();
        start_plist.set("Header", ipa::Plist::dictionary());
        start_plist.set("Request", ipa::Plist::dictionary());
        const auto start_xml = start_plist.to_xml();

        TransportRequest start_req;
        start_req.method = "POST";
        start_req.url = *start_url;
        start_req.headers = hdrs;
        start_req.body = start_xml;
        const auto start_resp = transport_->request(start_req);
        if (start_resp.status != 200 || start_resp.body.empty()) {
            err_out = "midStartProvisioning HTTP " + std::to_string(start_resp.status);
            return false;
        }
        const ipa::Plist start_doc = ipa::Plist::parse(start_resp.body);
        const ipa::Plist* resp_node = start_doc.get("Response");
        auto spim = resp_node ? extract_plist_binary(*resp_node, "spim") : std::nullopt;
        if (!spim || spim->empty()) {
            err_out = "midStartProvisioning missing spim";
            return false;
        }
        spim_out = std::move(*spim);
        return true;
    } catch (const std::exception& e) {
        err_out = e.what();
        return false;
    }
}

bool StoreService::provision_store_locked(std::string& err_out) {
    std::vector<std::uint8_t> spim;
    if (!fetch_gsa_spim(spim, err_out)) return false;
    const auto hw = hardware_id_locked();
    const std::string guid = identity_store_.identity().store_guid;
    std::unique_ptr<apple_auth::ProvisioningSession> ps;
    std::string cpim_b64;
    try {
        ps = std::make_unique<apple_auth::ProvisioningSession>(
            apple_auth::ByteView(spim.data(), spim.size()),
            hw, static_cast<std::uint32_t>(std::time(nullptr)), apple_auth::ProfileKind::store);
        cpim_b64 = apple_auth::base64(ps->request());
    } catch (const std::exception& e) {
        err_out = std::string("Store ProvisioningSession init failed: ") + e.what();
        return false;
    }

    try {
        ipa::Plist body = ipa::Plist::dictionary();
        body.set("clientData", cpim_b64);
        body.set("guid", guid);

        TransportRequest req;
        req.method = "POST";
        req.url = kStoreFinishUrl;
        req.headers = {
            {"User-Agent", kStoreProvUserAgent},
            {"Content-Type", "application/x-apple-plist"},
            {"Accept-Language", "en-US"},
        };
        req.body = body.to_xml();
        const auto resp = transport_->request(req);
        if (resp.status != 200 || resp.body.empty()) {
            err_out = "Store AMD finish HTTP " + std::to_string(resp.status);
            return false;
        }
        const ipa::Plist doc = ipa::Plist::parse(resp.body);
        const auto si = extract_plist_binary(doc, "settingInfo");
        const auto tk = extract_plist_binary(doc, "transportKey");
        if (!si || si->empty() || !tk || tk->size() != 16) {
            err_out = "Store AMD finish missing settingInfo/transportKey";
            return false;
        }
        apple_auth::Block tk_blk{};
        std::copy(tk->begin(), tk->end(), tk_blk.begin());
        auto prof = ps->finish(apple_auth::ByteView(si->data(), si->size()), tk_blk);
        const auto blob = prof.export_file(hw, kProfileFilename);
        (void)write_file_atomic_0600(store_profile_path(), blob.data(), blob.size());
        store_profile_ = std::make_unique<apple_auth::Profile>(std::move(prof));
        logger_.write("store amd provisioned");
        return true;
    } catch (const std::exception& e) {
        err_out = std::string("Store AMD finish failed: ") + e.what();
        return false;
    }
}

bool StoreService::get_store_amd_headers(bool force_reprovision,
                                         std::map<std::string, std::string>& out_headers,
                                         std::string& err_out) {
    out_headers.clear();
    std::lock_guard lock(mutex_);
    if (force_reprovision) {
        store_profile_.reset();
        std::error_code ec;
        std::filesystem::remove(store_profile_path(), ec);
    }
    if (!store_profile_) {
        if (!provision_store_locked(err_out)) return false;
    }
    try {
        const std::int64_t now = static_cast<std::int64_t>(std::time(nullptr));
        const std::string otp = store_profile_->otp_header(apple_auth::time_counter(now));
        const std::string mid = store_profile_->machine_id_header();
        const std::string ri = identity_store_.identity().routing_info;
        const std::string rinfo = (ri.empty() || ri == "0") ? std::string(kDefaultRinfo) : ri;
        ++store_hits_;
        out_headers["X-Apple-AMD"] = otp;
        out_headers["X-Apple-AMD-M"] = mid;
        out_headers["X-Apple-AMD-RINFO"] = rinfo;
        return true;
    } catch (const std::exception& e) {
        err_out = e.what();
        return false;
    }
}

HttpResponse StoreService::handle_store_amd() {
    std::map<std::string, std::string> hdrs;
    std::string err;
    if (!get_store_amd_headers(false, hdrs, err)) {
        return make_error_resp(503, err.empty() ? "Store AMD unavailable" : err);
    }
    ipa::Json j = ipa::Json::object();
    j.set("ok", true);
    for (const auto& [k, v] : hdrs) j.set(k, v);
    return make_json_resp(200, j);
}

HttpResponse StoreService::handle_store_erase() {
    std::lock_guard lock(mutex_);
    store_profile_.reset();
    std::error_code ec;
    std::filesystem::remove(store_profile_path(), ec);
    for (auto& s : store_prov_slots_) {
        if (s.active && s.is_store_amd) {
            s.active = false;
            s.session_id = 0;
            s.dsid = 0;
            s.ps.reset();
        }
    }
    ipa::Json j = ipa::Json::object();
    j.set("ok", true);
    j.set("erased", true);
    return make_json_resp(200, j);
}

HttpResponse StoreService::start_prov(std::uint64_t dsid, bool is_store_amd,
                                      const std::vector<std::uint8_t>& body) {
    if (!is_store_amd &&
        (dsid == 0 || dsid == std::numeric_limits<std::uint64_t>::max() ||
         dsid == std::numeric_limits<std::uint64_t>::max() - 1)) {
        return make_error_resp(400, "invalid dsid");
    }
    if (body.empty()) return make_error_resp(400, "empty spim");

    std::vector<std::uint8_t> spim;
    if (body[0] == '{') {
        try {
            const std::string text(reinterpret_cast<const char*>(body.data()), body.size());
            const ipa::Json doc = ipa::Json::parse(text);
            const auto dec = extract_json_binary(doc, "spim");
            if (!dec || dec->empty()) return make_error_resp(400, "invalid spim json");
            spim = *dec;
        } catch (const std::exception&) {
            return make_error_resp(400, "invalid spim json");
        }
    } else {
        spim = body;
    }
    if (spim.size() < 64 || spim.size() > 4096) {
        return make_error_resp(400, "invalid spim size");
    }

    const std::uint64_t eff_dsid =
        is_store_amd ? std::numeric_limits<std::uint64_t>::max() : dsid;
    std::lock_guard lock(mutex_);
    const std::int64_t now = static_cast<std::int64_t>(std::time(nullptr));
    try {
        const auto hw = hardware_id_locked();
        auto ps = std::make_unique<apple_auth::ProvisioningSession>(
            apple_auth::ByteView(spim.data(), spim.size()),
            hw, static_cast<std::uint32_t>(now), eff_dsid);
        const std::string cpim_b64 = apple_auth::base64(ps->request());
        std::size_t slot = 0;
        std::int64_t oldest = std::numeric_limits<std::int64_t>::max();
        for (std::size_t i = 0; i < kMaxProvSlots; ++i) {
            if (!store_prov_slots_[i].active || (now - store_prov_slots_[i].created_at) > 300) {
                slot = i;
                break;
            }
            if (store_prov_slots_[i].created_at < oldest) {
                oldest = store_prov_slots_[i].created_at;
                slot = i;
            }
        }
        std::uint32_t sid = ++next_prov_sid_;
        if (sid == 0) sid = ++next_prov_sid_;
        store_prov_slots_[slot].active = true;
        store_prov_slots_[slot].is_store_amd = is_store_amd;
        store_prov_slots_[slot].dsid = eff_dsid;
        store_prov_slots_[slot].session_id = sid;
        store_prov_slots_[slot].created_at = now;
        store_prov_slots_[slot].ps = std::move(ps);

        ipa::Json j = ipa::Json::object();
        j.set("ok", true);
        j.set("session_id", static_cast<std::uint64_t>(sid));
        j.set("cpim", cpim_b64);
        return make_json_resp(200, j);
    } catch (const std::exception& e) {
        return make_error_resp(400, e.what());
    }
}

HttpResponse StoreService::finish_prov(std::uint64_t dsid, bool is_store_amd, std::uint32_t sid,
                                       const std::vector<std::uint8_t>& body) {
    if (!is_store_amd &&
        (dsid == 0 || dsid == std::numeric_limits<std::uint64_t>::max() ||
         dsid == std::numeric_limits<std::uint64_t>::max() - 1)) {
        return make_error_resp(400, "invalid dsid");
    }
    std::vector<std::uint8_t> si;
    std::vector<std::uint8_t> tk;
    try {
        const std::string text(reinterpret_cast<const char*>(body.data()), body.size());
        const ipa::Json doc = ipa::Json::parse(text);
        if (!doc.is_object()) return make_error_resp(400, "invalid json");
        const auto si_opt = extract_json_binary(doc, "settingInfo");
        const auto tk_opt = extract_json_binary(doc, "transportKey");
        if (!si_opt || si_opt->empty() || !tk_opt || tk_opt->size() != 16) {
            return make_error_resp(400, "missing settingInfo/transportKey");
        }
        si = *si_opt;
        tk = *tk_opt;
    } catch (const std::exception&) {
        return make_error_resp(400, "invalid json");
    }

    apple_auth::Block tk_blk{};
    std::copy(tk.begin(), tk.end(), tk_blk.begin());
    const std::uint64_t eff_dsid =
        is_store_amd ? std::numeric_limits<std::uint64_t>::max() : dsid;

    std::lock_guard lock(mutex_);
    StoreProvSlot* found = nullptr;
    for (auto& s : store_prov_slots_) {
        if (s.active && s.session_id == sid && s.is_store_amd == is_store_amd &&
            s.dsid == eff_dsid && s.ps) {
            found = &s;
            break;
        }
    }
    if (!found) return make_error_resp(404, "session not found");

    try {
        const auto hw = hardware_id_locked();
        auto prof = found->ps->finish(apple_auth::ByteView(si.data(), si.size()), tk_blk);
        const auto blob = prof.export_file(hw, kProfileFilename);
        if (is_store_amd) {
            (void)write_file_atomic_0600(store_profile_path(), blob.data(), blob.size());
            store_profile_ = std::make_unique<apple_auth::Profile>(std::move(prof));
        } else {
            (void)write_file_atomic_0600(md_profile_path(dsid), blob.data(), blob.size());
            md_profiles_[dsid] = std::make_unique<apple_auth::Profile>(std::move(prof));
        }
        found->active = false;
        found->session_id = 0;
        found->dsid = 0;
        found->ps.reset();
        ipa::Json j = ipa::Json::object();
        j.set("ok", true);
        j.set("status", "ok");
        return make_json_resp(200, j);
    } catch (const std::exception& e) {
        found->active = false;
        found->session_id = 0;
        found->dsid = 0;
        found->ps.reset();
        return make_error_resp(500, e.what());
    }
}

HttpResponse StoreService::handle_store_start(const std::vector<std::uint8_t>& body) {
    return start_prov(std::numeric_limits<std::uint64_t>::max(), true, body);
}

HttpResponse StoreService::handle_store_finish(std::string_view query,
                                               const std::vector<std::uint8_t>& body) {
    const std::uint32_t sid = parse_u32_strict(query_param(query, "session_id"));
    return finish_prov(std::numeric_limits<std::uint64_t>::max(), true, sid, body);
}

HttpResponse StoreService::handle_md_get(std::string_view query) {
    const std::uint64_t dsid = parse_u64_strict(query_param(query, "dsid"));
    if (dsid == 0 || dsid == std::numeric_limits<std::uint64_t>::max() ||
        dsid == std::numeric_limits<std::uint64_t>::max() - 1) {
        return make_error_resp(400, "missing or invalid dsid");
    }
    std::lock_guard lock(mutex_);
    apple_auth::Profile* p = load_md_profile_locked(dsid);
    if (!p) {
        ipa::Json j = ipa::Json::object();
        j.set("ok", false);
        j.set("provisioned", false);
        return make_json_resp(404, j);
    }
    try {
        const std::int64_t now = static_cast<std::int64_t>(std::time(nullptr));
        const std::string otp = p->otp_header(apple_auth::time_counter(now));
        const std::string mid = p->machine_id_header();
        ++md_hits_;
        ipa::Json j = ipa::Json::object();
        j.set("ok", true);
        j.set("X-Apple-MD", otp);
        j.set("X-Apple-MD-M", mid);
        return make_json_resp(200, j);
    } catch (const std::exception& e) {
        return make_error_resp(500, e.what());
    }
}

HttpResponse StoreService::handle_md_erase(std::string_view query) {
    const std::uint64_t dsid = parse_u64_strict(query_param(query, "dsid"));
    if (dsid == 0) return make_error_resp(400, "missing dsid");
    std::lock_guard lock(mutex_);
    md_profiles_.erase(dsid);
    std::error_code ec;
    std::filesystem::remove(md_profile_path(dsid), ec);
    for (auto& s : store_prov_slots_) {
        if (s.active && !s.is_store_amd && s.dsid == dsid) {
            s.active = false;
            s.session_id = 0;
            s.dsid = 0;
            s.ps.reset();
        }
    }
    ipa::Json j = ipa::Json::object();
    j.set("ok", true);
    j.set("erased", true);
    return make_json_resp(200, j);
}

HttpResponse StoreService::handle_md_start(std::string_view query,
                                           const std::vector<std::uint8_t>& body) {
    const std::uint64_t dsid = parse_u64_strict(query_param(query, "dsid"));
    return start_prov(dsid, false, body);
}

HttpResponse StoreService::handle_md_finish(std::string_view query,
                                            const std::vector<std::uint8_t>& body) {
    const std::uint64_t dsid = parse_u64_strict(query_param(query, "dsid"));
    const std::uint32_t sid = parse_u32_strict(query_param(query, "session_id"));
    return finish_prov(dsid, false, sid, body);
}

HttpResponse StoreService::handle_kbsync_get(std::string_view query) {
    const std::uint64_t dsid = parse_u64_strict(query_param(query, "dsid"));
    if (dsid == 0) return make_error_resp(400, "missing dsid");
    const std::string hw_opt = query_param(query, "hw");

    std::lock_guard lock(mutex_);
    const std::string store_guid = identity_store_.identity().store_guid;
    std::vector<std::uint8_t> hw_bytes;
    std::string used_guid = store_guid;
    if (!hw_opt.empty()) {
        std::vector<std::uint8_t> cand;
        if (parse_hex_bytes(hw_opt, cand) && (cand.size() == 6 || cand.size() == 20)) {
            hw_bytes = std::move(cand);
            used_guid = hw_opt;
        }
    }
    if (hw_bytes.empty()) {
        if (!parse_hex_bytes(store_guid, hw_bytes) || hw_bytes.size() != 6) {
            const auto hw = hardware_id_locked();
            hw_bytes.assign(hw.begin(), hw.begin() + 6);
        }
    }
    try {
        const auto pkt = apple_auth::generate_kbsync(
            dsid, apple_auth::ByteView(hw_bytes.data(), hw_bytes.size()));
        const std::string b64 = apple_auth::base64(pkt);
        ++kbsync_hits_;
        ipa::Json j = ipa::Json::object();
        j.set("ok", true);
        j.set("kbsync", b64);
        j.set("bytes", static_cast<std::uint64_t>(pkt.size()));
        j.set("dsid", std::to_string(dsid));
        j.set("guid", used_guid);
        return make_json_resp(200, j);
    } catch (const std::exception& e) {
        return make_error_resp(500, e.what());
    }
}

bool StoreService::prepare_sap_locked(std::string& err_out) {
    if (!transport_) {
        err_out = "HTTP transport unavailable";
        return false;
    }
    try {
        TransportRequest bag_req;
        bag_req.method = "GET";
        bag_req.url = "https://init.itunes.apple.com/bag.xml?ix=6";
        bag_req.headers = {{"User-Agent", kStoreUserAgent}};
        const auto bag_resp = transport_->request(bag_req);
        if (bag_resp.status != 200 || bag_resp.body.empty()) {
            err_out = "Store bag HTTP " + std::to_string(bag_resp.status);
            return false;
        }
        const ipa::Plist bag = ipa::Plist::parse(bag_resp.body);
        const ipa::Plist* inner = bag.get("urlBag") ? bag.get("urlBag") : &bag;
        const auto* cert_node = inner->get("sign-sap-setup-cert");
        const auto* setup_node = inner->get("sign-sap-setup");
        const std::string* cert_url = cert_node ? cert_node->as_string() : nullptr;
        const std::string* setup_url = setup_node ? setup_node->as_string() : nullptr;
        if (!cert_url || !setup_url || cert_url->empty() || setup_url->empty()) {
            err_out = "Store bag missing SAP URLs";
            return false;
        }

        TransportRequest cert_req;
        cert_req.method = "GET";
        cert_req.url = *cert_url;
        cert_req.headers = {{"User-Agent", kStoreUserAgent}};
        const auto cert_resp = transport_->request(cert_req);
        if (cert_resp.status != 200 || cert_resp.body.empty()) {
            err_out = "SAP cert HTTP " + std::to_string(cert_resp.status);
            return false;
        }
        const ipa::Plist cert_doc = ipa::Plist::parse(cert_resp.body);
        const auto cert_bytes = extract_plist_binary(cert_doc, "sign-sap-setup-cert");
        if (!cert_bytes || cert_bytes->empty()) {
            err_out = "SAP cert missing sign-sap-setup-cert";
            return false;
        }

        auto pending = std::make_unique<apple_auth::SapSession>(
            apple_auth::ByteView(cert_bytes->data(), cert_bytes->size()),
            apple_auth::SapPlatform::macos);
        const auto req_view = pending->request();
        ipa::Plist setup_plist = ipa::Plist::dictionary();
        setup_plist.set("sign-sap-setup-buffer",
                        ipa::Bytes(req_view.begin(), req_view.end()));

        TransportRequest setup_req;
        setup_req.method = "POST";
        setup_req.url = *setup_url;
        setup_req.headers = {
            {"User-Agent", kStoreUserAgent},
            {"Content-Type", "application/x-plist"},
        };
        setup_req.body = setup_plist.to_xml();
        const auto setup_resp = transport_->request(setup_req);
        if (setup_resp.status != 200 || setup_resp.body.empty()) {
            err_out = "SAP setup HTTP " + std::to_string(setup_resp.status);
            return false;
        }
        const ipa::Plist setup_doc = ipa::Plist::parse(setup_resp.body);
        const auto reply_buf = extract_plist_binary(setup_doc, "sign-sap-setup-buffer");
        if (!reply_buf || reply_buf->empty()) {
            err_out = "SAP setup missing reply buffer";
            return false;
        }
        pending->finish(apple_auth::ByteView(reply_buf->data(), reply_buf->size()));
        sap_ = std::move(pending);
        logger_.write("sap-200 session ready");
        return true;
    } catch (const std::exception& e) {
        err_out = e.what();
        return false;
    }
}

HttpResponse StoreService::handle_mescal_sign(const std::vector<std::uint8_t>& body) {
    std::lock_guard lock(mutex_);
    std::string err;
    if (!sap_ || !sap_->ready()) {
        if (!prepare_sap_locked(err)) {
            return make_error_resp(503, err.empty() ? "SAP unavailable" : err);
        }
    }
    try {
        const auto sig = sap_->sign(apple_auth::ByteView(body.data(), body.size()));
        ++sap_hits_;
        HttpResponse r;
        r.status = 200;
        r.content_type = "application/octet-stream";
        r.body.assign(reinterpret_cast<const char*>(sig.data()), sig.size());
        r.headers["Cache-Control"] = "no-store";
        return r;
    } catch (const std::exception& e) {
        sap_.reset();
        return make_error_resp(503, e.what());
    }
}

bool StoreService::prepare_configurator_sap(const std::string& cert_url,
                                            const std::string& setup_url,
                                            std::string& err_out) {
    {
        std::lock_guard lock(mutex_);
        if (cfg_sap_ && cfg_sap_->ready()) return true;
    }
    if (!transport_) {
        err_out = "HTTP transport unavailable";
        return false;
    }
    try {
        TransportRequest cert_req;
        cert_req.method = "GET";
        cert_req.url = cert_url;
        cert_req.headers = {
            {"User-Agent", kConfiguratorUserAgent},
            {"Accept-Language", "en"},
            {"X-Apple-Client-Application", kConfiguratorClientApp},
        };
        const auto cert_resp = transport_->request(cert_req);
        if (cert_resp.status != 200 || cert_resp.body.empty()) {
            err_out = "Configurator SAP cert HTTP " + std::to_string(cert_resp.status);
            return false;
        }
        const ipa::Plist cert_doc = ipa::Plist::parse(cert_resp.body);
        const auto cert_bytes = extract_plist_binary(cert_doc, "sign-sap-setup-cert");
        if (!cert_bytes || cert_bytes->empty()) {
            err_out = "Configurator SAP cert missing sign-sap-setup-cert";
            return false;
        }

        const std::array<std::string, 2> candidates = {kConfiguratorSapSetupUrl, setup_url};
        std::string last_err = "Configurator SAP setup failed";
        for (std::size_t i = 0; i < candidates.size(); ++i) {
            const std::string& su = candidates[i];
            if (su.empty() || (i == 1 && su == candidates[0])) continue;
            try {
                auto pending = std::make_unique<apple_auth::SapSession>(
                    apple_auth::ByteView(cert_bytes->data(), cert_bytes->size()),
                    apple_auth::SapPlatform::macos);
                const auto req_view = pending->request();
                ipa::Plist setup_plist = ipa::Plist::dictionary();
                setup_plist.set("sign-sap-setup-buffer",
                                ipa::Bytes(req_view.begin(), req_view.end()));

                TransportRequest sreq;
                sreq.method = "POST";
                sreq.url = su;
                sreq.headers = {
                    {"User-Agent", kConfiguratorUserAgent},
                    {"Content-Type", "application/x-plist"},
                    {"Accept-Language", "en"},
                    {"X-Apple-Client-Application", kConfiguratorClientApp},
                };
                sreq.body = setup_plist.to_xml();
                const auto sresp = transport_->request(sreq);
                if (sresp.status != 200 || sresp.body.empty()) {
                    last_err = "Configurator SAP setup HTTP " + std::to_string(sresp.status);
                    continue;
                }
                const ipa::Plist sdoc = ipa::Plist::parse(sresp.body);
                const auto reply_buf = extract_plist_binary(sdoc, "sign-sap-setup-buffer");
                if (!reply_buf || reply_buf->empty()) {
                    last_err = "Configurator SAP setup missing reply buffer";
                    continue;
                }
                pending->finish(apple_auth::ByteView(reply_buf->data(), reply_buf->size()));
                {
                    std::lock_guard lock(mutex_);
                    cfg_sap_ = std::move(pending);
                }
                logger_.write("configurator sap-200 ready");
                return true;
            } catch (const std::exception& e) {
                last_err = std::string("Configurator SapSession failed: ") + e.what();
            }
        }
        err_out = last_err;
        return false;
    } catch (const std::exception& e) {
        err_out = e.what();
        return false;
    }
}

HttpResponse StoreService::handle_configurator_status() {
    std::lock_guard lock(mutex_);
    const bool ok = cfg_session_.valid();
    std::int64_t age = -1;
    if (ok && cfg_signed_in_at_ != std::chrono::steady_clock::time_point{}) {
        age = std::chrono::duration_cast<std::chrono::seconds>(
                  std::chrono::steady_clock::now() - cfg_signed_in_at_)
                  .count();
    }
    ipa::Json j = ipa::Json::object();
    j.set("ok", true);
    j.set("authenticated", ok);
    j.set("authenticating", cfg_auth_running_.load(std::memory_order_relaxed) > 0);
    j.set("age", age);
    j.set("dsid", cfg_session_.dsid);
    j.set("pod", cfg_session_.pod);
    j.set("storefront", cfg_session_.storefront);
    j.set("cookies", static_cast<std::uint64_t>(cfg_session_.cookies.size()));
    j.set("guid", identity_store_.identity().store_guid);
    j.set("hits", cfg_hits_);
    return make_json_resp(200, j);
}

HttpResponse StoreService::handle_configurator_erase() {
    std::lock_guard lock(mutex_);
    erase_configurator_session_locked();
    ipa::Json j = ipa::Json::object();
    j.set("ok", true);
    j.set("erased", true);
    return make_json_resp(200, j);
}

HttpResponse StoreService::handle_configurator_auth(const std::vector<std::uint8_t>& body) {
    struct RunningGuard {
        std::atomic<int>& count;
        explicit RunningGuard(std::atomic<int>& c) : count(c) { ++count; }
        ~RunningGuard() { --count; }
    } running(cfg_auth_running_);

    std::string email;
    std::string password;
    std::string code;
    try {
        const std::string text(reinterpret_cast<const char*>(body.data()), body.size());
        const ipa::Json doc = ipa::Json::parse(text);
        if (!doc.is_object()) return make_error_resp(400, "invalid JSON body");
        email = json_scalar_str(doc.get("email"));
        if (email.empty()) email = json_scalar_str(doc.get("apple_id"));
        password = json_scalar_str(doc.get("password"));
        code = json_scalar_str(doc.get("code"));
    } catch (const std::exception&) {
        return make_error_resp(400, "invalid JSON body");
    }
    if (email.empty() || password.empty()) {
        return make_error_resp(400, "missing email or password");
    }

    const std::string guid = identity_store_.identity().store_guid;
    std::string auth_url = kConfiguratorAuthFallback;
    std::string cert_url = kConfiguratorSapCertUrl;
    std::string setup_url = kConfiguratorSapSetupUrl;

    try {
        TransportRequest bag_req;
        bag_req.method = "GET";
        bag_req.url = "https://init.itunes.apple.com/bag.xml?ix=6&guid=" + guid;
        bag_req.headers = {
            {"User-Agent", kConfiguratorUserAgent},
            {"Accept", "application/xml"},
            {"Accept-Language", "en"},
            {"X-Apple-Client-Application", kConfiguratorClientApp},
        };
        bag_req.follow_redirects = false;
        const auto bag_resp = transport_->request(bag_req);
        if (bag_resp.status == 200 && !bag_resp.body.empty()) {
            const ipa::Plist bag_doc = ipa::Plist::parse(bag_resp.body);
            const ipa::Plist* inner = bag_doc.get("urlBag") ? bag_doc.get("urlBag") : &bag_doc;
            if (const auto* ep_node = inner->get("authenticateAccount")) {
                if (const auto* ep = ep_node->as_string(); ep && !ep->empty()) {
                    std::string s = *ep;
                    const std::string h = extract_host_from_url(s);
                    if (h != "auth.itunes.apple.com" && !s.ends_with("/")) s.push_back('/');
                    auth_url = std::move(s);
                }
            }
            if (const auto* cn = inner->get("sign-sap-setup-cert")) {
                if (const auto* s = cn->as_string(); s && !s->empty()) cert_url = *s;
            }
            if (const auto* sn = inner->get("sign-sap-setup")) {
                if (const auto* s = sn->as_string(); s && !s->empty()) setup_url = *s;
            }
        }
    } catch (const std::exception&) {
        // Fall back to default URLs.
    }

    std::string sap_err;
    if (!prepare_configurator_sap(cert_url, setup_url, sap_err)) {
        return make_error_resp(503, sap_err.empty() ? "Configurator SAP failed" : sap_err);
    }

    ipa::Plist pw_settings = ipa::Plist::dictionary();
    pw_settings.set("free", "always");
    pw_settings.set("paid", "always");

    ipa::Plist auth_payload = ipa::Plist::dictionary();
    auth_payload.set("attempt", code.empty() ? "1" : "2");
    auth_payload.set("appleId", email);
    auth_payload.set("password", code.empty() ? password : (password + code));
    auth_payload.set("rmp", "0");
    auth_payload.set("createSession", true);
    auth_payload.set("credentialSource", 0);
    auth_payload.set("deviceOffersCheck", "true");
    auth_payload.set("isSilentAuthentication", false);
    auth_payload.set("passwordSettings", std::move(pw_settings));
    auth_payload.set("why", "signIn");
    auth_payload.set("guid", guid);
    const auto plist_body = auth_payload.to_xml();

    std::string sig_b64;
    {
        std::lock_guard lock(mutex_);
        if (!cfg_sap_ || !cfg_sap_->ready()) {
            return make_error_resp(503, "Configurator SAP unavailable");
        }
        try {
            const auto sig = cfg_sap_->sign(apple_auth::ByteView(plist_body.data(), plist_body.size()));
            sig_b64 = base64_encode(sig);
        } catch (const std::exception& e) {
            cfg_sap_.reset();
            return make_error_resp(503, e.what());
        }
    }

    std::map<std::string, std::string> amd_hdrs;
    std::string amd_err;
    (void)get_store_amd_headers(false, amd_hdrs, amd_err);

    std::map<std::string, std::string> cookies;
    std::string pod;
    std::string storefront;
    std::string cur_url = auth_url;
    TransportResponse last_resp;

    for (int hop = 0; hop < 5; ++hop) {
        const std::string host = extract_host_from_url(cur_url);
        if (!is_apple_store_host(host)) {
            return make_error_resp(502, "invalid auth redirect host");
        }
        if (const std::string p = extract_pod_from_host(host); !p.empty()) pod = p;

        TransportRequest req;
        req.method = "POST";
        req.url = cur_url;
        req.follow_redirects = false;
        req.body = plist_body;
        req.headers = {
            {"User-Agent", kConfiguratorUserAgent},
            {"Content-Type", "application/x-www-form-urlencoded; charset=utf-8"},
            {"Accept-Language", "en"},
            {"X-Apple-Client-Application", kConfiguratorClientApp},
            {"X-Apple-TZ", "0"},
            {"X-Apple-ActionSignature", sig_b64},
        };
        for (const auto& [k, v] : amd_hdrs) {
            if (!v.empty()) req.headers[k] = v;
        }
        const std::string ck = format_cookie_map(cookies);
        if (!ck.empty()) req.headers["Cookie"] = ck;

        try {
            last_resp = transport_->request(req);
        } catch (const std::exception& e) {
            return make_error_resp(502, e.what());
        }

        if (!last_resp.set_cookies.empty()) merge_set_cookies(cookies, last_resp.set_cookies);
        if (const std::string sf = header_lookup_ci(last_resp.headers, "x-set-apple-store-front"); !sf.empty()) {
            storefront = sf;
        }
        if (const std::string ph = header_lookup_ci(last_resp.headers, "pod"); is_all_digits(ph)) {
            pod = ph;
        }

        if (last_resp.status == 302 || last_resp.status == 307) {
            const std::string loc = header_lookup_ci(last_resp.headers, "location");
            if (!loc.empty()) {
                const std::string next = resolve_url(cur_url, loc);
                if (!next.empty() && is_apple_store_host(extract_host_from_url(next))) {
                    cur_url = next;
                    continue;
                }
            }
        }
        break;
    }

    if (last_resp.status != 200 || last_resp.body.empty()) {
        return make_error_resp(502, "Store auth HTTP " + std::to_string(last_resp.status));
    }

    try {
        const ipa::Plist res_doc = ipa::Plist::parse(last_resp.body);
        const std::string dsid_str = res_doc.string_or_int("dsPersonId");
        const std::string tok_str = res_doc.string_or_int("passwordToken");
        const std::string fail_str = res_doc.string_or_int("failureType");
        const std::string err_code = res_doc.string_or_int("errorCode");
        const std::string cust_msg = res_doc.string_or_int("customerMessage");
        const auto* st_node = res_doc.get("status");
        const bool status_zero = st_node && st_node->as_integer() && *st_node->as_integer() == 0;
        const auto* ma_node = res_doc.get("m-allowed");
        const bool m_allowed = ma_node && ma_node->as_bool() && *ma_node->as_bool();

        if ((status_zero || m_allowed) && !dsid_str.empty() && !tok_str.empty()) {
            if (storefront.empty()) storefront = kDefaultStorefront;
            ConfiguratorSession sess;
            sess.dsid = dsid_str;
            sess.password_token = tok_str;
            sess.pod = pod;
            sess.storefront = storefront;
            sess.guid = guid;
            sess.cookies = std::move(cookies);
            {
                std::lock_guard lock(mutex_);
                cfg_session_ = sess;
                cfg_signed_in_at_ = std::chrono::steady_clock::now();
                save_configurator_session_locked();
                if (is_valid_storefront(sess.storefront)) {
                    (void)write_file_atomic_0600(storefront_path(),
                                                 sess.storefront.data(),
                                                 sess.storefront.size());
                }
            }
            logger_.write("configurator authenticated dsid=" + sess.dsid);
            ipa::Json j = ipa::Json::object();
            j.set("ok", true);
            j.set("authenticated", true);
            j.set("dsid", sess.dsid);
            j.set("pod", sess.pod);
            j.set("storefront", sess.storefront);
            return make_json_resp(200, j);
        }

        const bool needs_2fa =
            (err_code == "-22947") ||
            (fail_str.empty() && cust_msg == "MZFinance.BadLogin.Configurator_message");
        ipa::Json j = ipa::Json::object();
        j.set("ok", false);
        j.set("needs_2fa", needs_2fa);
        j.set("failure_type", fail_str);
        j.set("error", needs_2fa ? std::string("2FA code required")
                                 : (cust_msg.empty() ? std::string("Store auth rejected") : cust_msg));
        return make_json_resp(401, j);
    } catch (const std::exception&) {
        return make_error_resp(502, "invalid Store auth plist");
    }
}

std::string StoreService::lookup_ios_external_version(std::uint64_t item_id, const std::string& cc) {
    if (!transport_) return {};
    static constexpr const char* kPlatforms[3] = {"enterprisestore", "iphone", "ipad"};
    const std::string id_key = std::to_string(item_id);
    for (const char* plat : kPlatforms) {
        try {
            TransportRequest req;
            req.method = "GET";
            req.url = "https://uclient-api.itunes.apple.com/WebObjects/MZStorePlatform.woa/wa/lookup"
                      "?version=2&id=" + id_key + "&p=mdm-lockup&caller=MDM&platform=" +
                      std::string(plat) + "&cc=" + cc + "&l=en";
            req.headers = {
                {"User-Agent", kConfiguratorUserAgent},
                {"Accept", "application/json"},
            };
            const auto resp = transport_->request(req);
            if (resp.status != 200 || resp.body.empty()) continue;
            const std::string text(reinterpret_cast<const char*>(resp.body.data()), resp.body.size());
            const ipa::Json doc = ipa::Json::parse(text);
            const ipa::Json* results = doc.get("results");
            const ipa::Json* entry = results ? results->get(id_key) : nullptr;
            const ipa::Json* offers = entry ? entry->get("offers") : nullptr;
            const auto* arr = offers ? offers->as_array() : nullptr;
            if (!arr || arr->empty()) continue;
            const ipa::Json* ver = (*arr)[0].get("version");
            const std::string ext_id = json_scalar_str(ver ? ver->get("externalId") : nullptr);
            if (!ext_id.empty() && ext_id != "0" && is_all_digits(ext_id)) return ext_id;
        } catch (const std::exception&) {
            continue;
        }
    }
    return {};
}

std::vector<std::uint64_t> StoreService::lookup_bundle_items(std::uint64_t item_id, const std::string& cc) {
    std::vector<std::uint64_t> items;
    if (!transport_) return items;
    try {
        TransportRequest req;
        req.method = "GET";
        req.url = "https://apps.apple.com/" + cc + "/app-bundle/id" + std::to_string(item_id);
        req.headers = {
            {"User-Agent", kConfiguratorUserAgent},
            {"Accept", "text/html"},
        };
        const auto resp = transport_->request(req);
        if (resp.status != 200 || resp.body.empty()) return items;
        const std::string_view html(reinterpret_cast<const char*>(resp.body.data()), resp.body.size());
        constexpr std::string_view head = "id=\"serialized-server-data\">";
        constexpr std::string_view tail = "</script>";
        const auto from = html.find(head);
        if (from == std::string_view::npos) return items;
        const auto start = from + head.size();
        const auto to = html.find(tail, start);
        if (to == std::string_view::npos) return items;

        const ipa::Json root = ipa::Json::parse(html.substr(start, to - start));
        const ipa::Json* data = root.get("data");
        const auto* data_arr = data ? data->as_array() : nullptr;
        if (!data_arr || data_arr->empty()) return items;
        const ipa::Json* node = &(*data_arr)[0];
        for (const char* key : {"data", "shelfMapping", "bundleChildren", "items"}) {
            node = node ? node->get(key) : nullptr;
        }
        const auto* children = node ? node->as_array() : nullptr;
        if (!children) return items;
        for (const auto& child : *children) {
            const std::uint64_t child_id = parse_u64_strict(json_scalar_str(child.get("adamId")));
            if (child_id != 0 && child_id != item_id &&
                std::find(items.begin(), items.end(), child_id) == items.end()) {
                items.push_back(child_id);
            }
        }
    } catch (const std::exception&) {
    }
    return items;
}

HttpResponse StoreService::handle_configurator_acquire(const std::vector<std::uint8_t>& body) {
    auto fail_resp = [](int status, bool needs_auth, std::string_view err,
                        const std::vector<std::uint64_t>& bundle = {}) {
        ipa::Json j = ipa::Json::object();
        j.set("ok", false);
        j.set("needs_auth", needs_auth);
        j.set("error", std::string(err));
        ipa::Json arr = ipa::Json::array();
        for (std::uint64_t id : bundle) arr.push(id);
        j.set("bundle_items", std::move(arr));
        return make_json_resp(status, j);
    };

    std::uint64_t item_id = 0;
    std::string req_evid;
    std::string req_dsid;
    std::string req_pod;
    std::string req_sf;
    std::string req_tok;
    std::string req_cookie;
    bool auto_purchase = true;
    bool saved_session_only = false;

    try {
        const std::string text(reinterpret_cast<const char*>(body.data()), body.size());
        const ipa::Json j = ipa::Json::parse(text);
        if (!j.is_object()) return fail_resp(400, false, "invalid JSON body");
        item_id = parse_u64_strict(json_scalar_str(j.get("item_id")));
        if (item_id == 0) return fail_resp(400, false, "missing item_id");
        req_evid = json_scalar_str(j.get("external_version_id"));
        if (req_evid == "0") req_evid.clear();
        req_dsid = json_scalar_str(j.get("dsid"));
        req_pod = json_scalar_str(j.get("pod"));
        if (!req_pod.empty() && !is_all_digits(req_pod)) req_pod = extract_pod_from_host(req_pod);
        req_sf = json_scalar_str(j.get("storefront"));
        req_tok = json_scalar_str(j.get("x_token"));
        req_cookie = json_scalar_str(j.get("cookie"));
        if (const auto* ap = j.get("auto_purchase"); ap && ap->as_bool()) auto_purchase = *ap->as_bool();
        if (const auto* sso = j.get("saved_session_only"); sso && sso->as_bool()) {
            saved_session_only = *sso->as_bool();
        }
    } catch (const std::exception&) {
        return fail_resp(400, false, "invalid JSON body");
    }

    std::string guid;
    std::vector<std::uint8_t> hw6;
    ConfiguratorSession saved_sess;
    {
        std::lock_guard lock(mutex_);
        guid = identity_store_.identity().store_guid;
        (void)parse_hex_bytes(guid, hw6);
        saved_sess = cfg_session_;
    }
    if (hw6.size() != 6) return fail_resp(500, false, "invalid store_guid");

    struct CredCand {
        const char* tag;
        bool is_saved;
        std::string dsid;
        std::string token;
        std::string pod;
        std::string storefront;
        std::string cookie_hdr;
    };
    std::vector<CredCand> cands;
    if (saved_sess.valid() && (req_dsid.empty() || saved_sess.dsid == req_dsid)) {
        cands.push_back({
            "cfg_session", true, saved_sess.dsid, saved_sess.password_token,
            saved_sess.pod.empty() ? req_pod : saved_sess.pod,
            saved_sess.storefront.empty() ? (req_sf.empty() ? kDefaultStorefront : req_sf) : saved_sess.storefront,
            format_cookie_map(saved_sess.cookies),
        });
    }
    if (!saved_session_only && !req_dsid.empty() && !req_tok.empty()) {
        cands.push_back({
            "store_xtoken", false, req_dsid, req_tok, req_pod,
            req_sf.empty() ? kDefaultStorefront : req_sf, req_cookie,
        });
    }
    if (cands.empty()) {
        return fail_resp(401, true, "no Store credentials available for Configurator acquire");
    }

    const std::vector<std::uint8_t> serial9 = {
        0x54, 0xc8, 0xb0, 0xa9, 0x88, hw6[2], hw6[3], hw6[4], hw6[5]};
    const std::string serial_b64 = base64_encode(serial9);

    std::string last_err = "Configurator acquire failed";
    bool any_auth_err = false;

    for (const auto& cred : cands) {
        const std::uint64_t dsid_num = parse_u64_strict(cred.dsid);
        if (dsid_num == 0) continue;

        std::string evid = req_evid;
        if (evid.empty()) {
            const std::string cc = country_code_for_storefront(cred.storefront);
            evid = lookup_ios_external_version(item_id, cc);
            if (evid.empty()) {
                auto bundle_items = lookup_bundle_items(item_id, cc);
                if (!bundle_items.empty()) {
                    return fail_resp(502, false, "app_bundle", bundle_items);
                }
            }
        }

        std::string kbsync_b64;
        try {
            const auto kb = apple_auth::generate_kbsync(
                dsid_num, apple_auth::ByteView(hw6.data(), hw6.size()));
            kbsync_b64 = apple_auth::base64(kb);
        } catch (const std::exception& e) {
            last_err = std::string("kbsync failed: ") + e.what();
            continue;
        }

        auto make_headers = [&](const std::string& content_type) {
            std::map<std::string, std::string> h = {
                {"User-Agent", kConfiguratorUserAgent},
                {"Content-Type", content_type},
                {"Accept", "*/*"},
                {"Accept-Language", "en"},
                {"X-Apple-Client-Application", kConfiguratorClientApp},
                {"X-Apple-TZ", "0"},
                {"X-Dsid", cred.dsid},
                {"iCloud-DSID", cred.dsid},
                {"X-Apple-Store-Front", cred.storefront},
                {"X-Token", cred.token},
            };
            if (!cred.cookie_hdr.empty()) h["Cookie"] = cred.cookie_hdr;
            std::map<std::string, std::string> amd;
            std::string aerr;
            if (get_store_amd_headers(false, amd, aerr)) {
                for (const auto& [k, v] : amd) {
                    if (!v.empty()) h[k] = v;
                }
            }
            return h;
        };

        auto post_with_amd_retry = [&](const std::string& url,
                                       const std::string& content_type,
                                       const ipa::Plist& plist_dict) -> TransportResponse {
            const auto body_bytes = plist_dict.to_xml();
            TransportRequest req;
            req.method = "POST";
            req.url = url;
            req.follow_redirects = false;
            req.headers = make_headers(content_type);
            req.body = body_bytes;
            TransportResponse r;
            try {
                r = transport_->request(req);
            } catch (const std::exception&) {
                return r;
            }
            bool need_reprov = !header_lookup_ci(r.headers, "x-apple-amd-action").empty();
            if (!need_reprov && r.status == 200 && !r.body.empty()) {
                try {
                    const ipa::Plist doc = ipa::Plist::parse(r.body);
                    if (doc.string_or_int("failureType") == "5392") need_reprov = true;
                } catch (const std::exception&) {
                }
            }
            if (need_reprov) {
                std::map<std::string, std::string> amd;
                std::string aerr;
                (void)get_store_amd_headers(true, amd, aerr);
                req.headers = make_headers(content_type);
                try {
                    r = transport_->request(req);
                } catch (const std::exception&) {
                }
            }
            return r;
        };

        HttpResponse success_resp;
        auto try_extract_songlist = [&](const TransportResponse& resp,
                                        std::string& fail_out,
                                        std::string& msg_out) -> bool {
            fail_out.clear();
            msg_out.clear();
            if (resp.status != 200 || resp.body.empty()) {
                msg_out = "HTTP " + std::to_string(resp.status);
                return false;
            }
            try {
                ipa::Plist doc = ipa::Plist::parse(resp.body);
                fail_out = doc.string_or_int("failureType");
                msg_out = doc.string_or_int("customerMessage");
                if (!fail_out.empty()) return false;
                const ipa::Plist* songs_node = doc.get("songList");
                const auto* songs = songs_node ? songs_node->as_array() : nullptr;
                if (!songs || songs->empty()) return false;
                const ipa::Plist& it0 = (*songs)[0];
                if (it0.get("dpInfo") != nullptr || it0.get("dp-info") != nullptr) {
                    msg_out = "has_dpinfo";
                    return false;
                }
                const std::string url_str = it0.string_or_int("URL");
                if (!url_str.starts_with("https://")) {
                    msg_out = "bad_asset_url";
                    return false;
                }
                const std::string asset_host = extract_host_from_url(url_str);
                if (!is_apple_store_host(asset_host)) {
                    msg_out = "bad_asset_url";
                    return false;
                }
                if (asset_host == "osxapps.itunes.apple.com") {
                    msg_out = "mac_asset";
                    return false;
                }

                doc.set("status", 0);
                doc.set("jingleDocType", "purchaseSuccess");
                if (doc.get("dsPersonId") == nullptr) doc.set("dsPersonId", cred.dsid);
                doc.remove("failureType");
                doc.remove("dialog");
                doc.remove("authorized");
                const auto encoded = doc.to_xml();
                if (encoded.empty()) return false;

                {
                    std::lock_guard lock(mutex_);
                    ++cfg_hits_;
                }
                success_resp.status = 200;
                success_resp.content_type = "application/x-apple-plist";
                success_resp.body.assign(reinterpret_cast<const char*>(encoded.data()), encoded.size());
                success_resp.headers["Cache-Control"] = "no-store";
                logger_.write("configurator acquire ok item=" + std::to_string(item_id));
                return true;
            } catch (const std::exception&) {
                msg_out = "not_plist";
                return false;
            }
        };

        auto run_ent_download = [&](std::string& fail_out, std::string& msg_out) -> bool {
            if (evid.empty()) {
                msg_out = "no_evid";
                return false;
            }
            ipa::Plist payload = ipa::Plist::dictionary();
            payload.set("creditDisplay", "");
            payload.set("guid", guid);
            payload.set("kbsync", kbsync_b64);
            payload.set("salableAdamId", std::to_string(item_id));
            payload.set("serialNumber", serial_b64);
            payload.set("externalVersionId", evid);
            const auto r = post_with_amd_retry(
                std::string(kEntDownloadUrl) + "?guid=" + guid,
                "application/x-www-form-urlencoded; charset=utf-8",
                payload);
            return try_extract_songlist(r, fail_out, msg_out);
        };

        auto run_free_purchase = [&](std::string& fail_out, std::string& msg_out) -> bool {
            const std::string host = cred.pod.empty()
                                         ? "buy.itunes.apple.com"
                                         : ("p" + cred.pod + "-buy.itunes.apple.com");
            const std::string url = "https://" + host + "/WebObjects/MZFinance.woa/wa/buyProduct";
            static constexpr const char* kPricings[2] = {"STDQ", "GAME"};
            for (int pi = 0; pi < 2; ++pi) {
                ipa::Plist payload = ipa::Plist::dictionary();
                payload.set("appExtVrsId", "0");
                payload.set("buyWithoutAuthorization", "true");
                payload.set("clientCorrelationKey", random_uuid_upper());
                payload.set("guid", guid);
                payload.set("hasAskedToFulfillPreorder", "true");
                payload.set("hasBeenAuthedForBuy", true);
                payload.set("hasDoneAgeCheck", "true");
                payload.set("needDiv", "0");
                payload.set("origPage", "Software-" + std::to_string(item_id));
                payload.set("origPageLocation", "Buy");
                payload.set("price", "0");
                payload.set("pricingParameters", kPricings[pi]);
                payload.set("productType", "C");
                payload.set("salableAdamId", static_cast<std::int64_t>(item_id));
                const auto r = post_with_amd_retry(url, "application/x-apple-plist", payload);
                fail_out.clear();
                msg_out.clear();
                if (r.status == 500) return true;
                if (r.status != 200 || r.body.empty()) {
                    msg_out = "HTTP " + std::to_string(r.status);
                    return false;
                }
                try {
                    const ipa::Plist doc = ipa::Plist::parse(r.body);
                    fail_out = doc.string_or_int("failureType");
                    msg_out = doc.string_or_int("customerMessage");
                    const std::string jdt = doc.string_or_int("jingleDocType");
                    const auto* st_node = doc.get("status");
                    const bool st0 = st_node && st_node->as_integer() && *st_node->as_integer() == 0;
                    if (fail_out == "5002" || (fail_out.empty() && jdt == "purchaseSuccess" && st0)) {
                        return true;
                    }
                    if (fail_out == "2059" && pi == 0) continue;
                    return false;
                } catch (const std::exception&) {
                    msg_out = "not_plist";
                    return false;
                }
            }
            return false;
        };

        std::string fail_code;
        std::string fail_msg;

        auto run_ent_licensed = [&]() -> bool {
            if (run_ent_download(fail_code, fail_msg)) return true;
            if (fail_code != "9610" || !auto_purchase) return false;
            std::string p_fail;
            std::string p_msg;
            if (!run_free_purchase(p_fail, p_msg)) {
                fail_code = p_fail;
                fail_msg = p_msg;
                return false;
            }
            return run_ent_download(fail_code, fail_msg);
        };

        if (run_ent_licensed()) return success_resp;

        if (!req_evid.empty() && fail_code.empty() && fail_msg != "HTTP 401") {
            const std::string cc = country_code_for_storefront(cred.storefront);
            const std::string ios_evid = lookup_ios_external_version(item_id, cc);
            if (!ios_evid.empty() && ios_evid != evid) {
                evid = ios_evid;
                if (run_ent_licensed()) return success_resp;
            }
        }

        const bool is_auth_fail =
            (fail_code == "1008" || fail_code == "2034" || fail_code == "2042" ||
             fail_code == "5002" || fail_msg == "Your password has changed.");
        if (is_auth_fail) {
            any_auth_err = true;
            last_err = "auth failed (" + fail_code + ")";
            if (cred.is_saved) {
                std::lock_guard lock(mutex_);
                erase_configurator_session_locked(cred.token);
            }
            continue;
        }

        // Fallback 1: volumeStoreDownloadProduct
        {
            const std::string host = cred.pod.empty()
                                         ? "buy.itunes.apple.com"
                                         : ("p" + cred.pod + "-buy.itunes.apple.com");
            const std::string url = "https://" + host +
                                    "/WebObjects/MZFinance.woa/wa/volumeStoreDownloadProduct?guid=" + guid;
            ipa::Plist payload = ipa::Plist::dictionary();
            payload.set("creditDisplay", "");
            payload.set("guid", guid);
            payload.set("salableAdamId", static_cast<std::int64_t>(item_id));
            payload.set("serialNumber", "0");
            if (!evid.empty()) payload.set("externalVersionId", evid);
            const auto r = post_with_amd_retry(url, "application/x-apple-plist", payload);
            std::string v_fail;
            std::string v_msg;
            if (try_extract_songlist(r, v_fail, v_msg)) return success_resp;
        }

        // Fallback 2: DownloadDispatch /r/redownload
        {
            const std::string url = std::string(kRedownloadUrl) + "?guid=" + guid;
            ipa::Plist payload = ipa::Plist::dictionary();
            payload.set("creditDisplay", "");
            payload.set("guid", guid);
            payload.set("salableAdamId", static_cast<std::int64_t>(item_id));
            payload.set("serialNumber", "0");
            if (!evid.empty()) payload.set("appExtVrsId", evid);
            const auto r = post_with_amd_retry(url, "application/x-apple-plist", payload);
            std::string r_fail;
            std::string r_msg;
            if (try_extract_songlist(r, r_fail, r_msg)) return success_resp;
        }

        if (!fail_msg.empty()) last_err = fail_msg;
        else if (!fail_code.empty()) last_err = "failureType=" + fail_code;
    }

    return fail_resp(any_auth_err ? 401 : 502, any_auth_err, last_err);
}

HttpResponse StoreService::handle_config_get() {
    std::lock_guard lock(mutex_);
    std::string storefront = kDefaultStorefront;
    bool storefront_explicit = false;
    std::string mode = kDefaultAuthNativeMode;
    std::vector<std::uint8_t> raw;
    if (read_file_bytes_limited(storefront_path(), raw) && !raw.empty()) {
        const std::string s = trim_ascii(std::string_view(reinterpret_cast<const char*>(raw.data()), raw.size()));
        if (!s.empty()) {
            storefront = s;
            storefront_explicit = true;
        }
    }
    if (read_file_bytes_limited(auth_native_mode_path(), raw) && !raw.empty()) {
        const std::string m = trim_ascii(std::string_view(reinterpret_cast<const char*>(raw.data()), raw.size()));
        if (!m.empty()) mode = m;
    }
    ipa::Json j = ipa::Json::object();
    j.set("ok", true);
    j.set("storefront", storefront);
    j.set("storefront_explicit", storefront_explicit);
    j.set("auth_native_mode", mode);
    return make_json_resp(200, j);
}

HttpResponse StoreService::handle_config_post(const std::vector<std::uint8_t>& body) {
    try {
        const std::string text(reinterpret_cast<const char*>(body.data()), body.size());
        const ipa::Json doc = ipa::Json::parse(text);
        if (!doc.is_object()) return make_error_resp(400, "invalid JSON body");
        std::lock_guard lock(mutex_);
        bool if_unset = false;
        if (const auto* iu = doc.get("if_unset"); iu && iu->as_bool()) {
            if_unset = *iu->as_bool();
        }
        bool has_existing_sf = false;
        {
            std::vector<std::uint8_t> cur;
            if (read_file_bytes_limited(storefront_path(), cur) && !cur.empty()) {
                has_existing_sf = !trim_ascii(std::string_view(
                    reinterpret_cast<const char*>(cur.data()), cur.size())).empty();
            }
        }
        std::string next_sf;
        bool clear_sf = false;
        if (const auto* sf = doc.get("storefront"); sf && sf->as_string()) {
            const std::string v = trim_ascii(*sf->as_string());
            if (v.empty()) {
                clear_sf = true;
            } else if (is_valid_storefront(v)) {
                next_sf = v;
            }
        } else if (const auto* cc = doc.get("country"); cc && cc->as_string()) {
            next_sf = storefront_for_country_code(*cc->as_string());
        }
        if (clear_sf && !if_unset) {
            std::error_code ec;
            std::filesystem::remove(storefront_path(), ec);
        } else if (!next_sf.empty() && (!if_unset || !has_existing_sf)) {
            (void)write_file_atomic_0600(storefront_path(), next_sf.data(), next_sf.size());
            logger_.write("storefront updated -> " + next_sf);
        }
        if (const auto* mode = doc.get("auth_native_mode"); mode && mode->as_string()) {
            const std::string v = trim_ascii(*mode->as_string());
            if (v.empty()) {
                std::error_code ec;
                std::filesystem::remove(auth_native_mode_path(), ec);
            } else {
                (void)write_file_atomic_0600(auth_native_mode_path(), v.data(), v.size());
            }
        }
    } catch (const std::exception&) {
        return make_error_resp(400, "invalid JSON body");
    }
    return handle_config_get();
}

StoreService::HealthStats StoreService::health_stats() const {
    std::lock_guard lock(mutex_);
    HealthStats out;
    out.store_provisioned = (store_profile_ != nullptr);
    out.sap_ready = (sap_ != nullptr && sap_->ready());
    out.configurator_authenticated = cfg_session_.valid();
    out.store_hits = store_hits_;
    out.md_hits = md_hits_;
    out.md_profiles = md_profiles_.size();
    out.kbsync_hits = kbsync_hits_;
    out.sap_hits = sap_hits_;
    out.cfg_hits = cfg_hits_;
    return out;
}

}  // namespace idroid::appleauth
