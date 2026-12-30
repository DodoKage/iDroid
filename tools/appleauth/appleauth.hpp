// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace idroid::appleauth {

inline constexpr std::string_view daemon_version = "2.0";
inline constexpr std::size_t maximum_http_body = 4 * 1024 * 1024;

struct Identity {
    int schema = 2;
    std::string device_id;
    std::string local_user_hash;
    std::string hardware_hash;
    std::string store_guid;
    std::string routing_info;
    std::string serial_number;
    std::string client_info;
    std::string timezone = "UTC";
    std::string locale = "en_US";
    std::int64_t created_at = 0;
};

struct HttpRequest {
    std::string method;
    std::string target;
    std::map<std::string, std::string> headers;
    std::vector<std::uint8_t> body;
};

struct HttpResponse {
    int status = 200;
    std::string content_type = "application/json";
    std::string body;
    std::map<std::string, std::string> headers;
};

struct TransportRequest {
    std::string method;
    std::string url;
    std::map<std::string, std::string> headers;
    std::vector<std::uint8_t> body;
    bool follow_redirects = true;
};

struct TransportResponse {
    int status = 0;
    std::string final_url;
    std::map<std::string, std::string> headers;
    std::vector<std::string> set_cookies;
    std::vector<std::uint8_t> body;
};

struct DownloadCallbacks {
    std::function<void(std::uint64_t received, std::uint64_t total)> on_progress;
    std::function<bool()> is_cancelled;
};

struct DownloadResult {
    int status = 0;
    std::uint64_t bytes = 0;
    std::string error;
    bool retryable = false;
};

class HttpTransport {
  public:
    virtual ~HttpTransport() = default;
    virtual TransportResponse request(const TransportRequest& request) = 0;
    virtual DownloadResult download_to_file(const std::string& url,
                                            const std::map<std::string, std::string>& headers,
                                            const std::filesystem::path& output_path,
                                            const DownloadCallbacks& callbacks,
                                            bool allow_insecure_url = false);
};

struct NacResult {
    std::vector<std::uint8_t> signature;
    std::vector<std::uint8_t> session_info;
};

class NacSigner {
  public:
    virtual ~NacSigner() = default;
    virtual NacResult sign(const std::vector<std::uint8_t>& input) = 0;
};

std::string json_escape(std::string_view value);
std::string json_string(std::string_view value);
std::string json_bool(bool value);
std::string base64_encode(std::vector<std::uint8_t> value);
std::optional<std::vector<std::uint8_t>> base64_decode(std::string_view value);
std::string derive_nac_serial_number(std::string_view hardware_hex, std::string_view device_id);

class Logger {
  public:
    explicit Logger(std::filesystem::path path = {});
    void set_path(std::filesystem::path path);
    void write(std::string_view event);
    std::filesystem::path path() const;

  private:
    void rotate_if_needed_locked();
    mutable std::mutex mutex_;
    std::filesystem::path path_;
};

class IdentityStore {
  public:
    explicit IdentityStore(std::filesystem::path directory, std::string serial = {});

    const std::filesystem::path& directory() const noexcept;
    Identity load_or_create();
    const Identity& identity() const noexcept;
    void set_routing_info(std::string value);
    void regenerate();
    void clear_gsa_profile();
    void save_identity();
    void save_gsa_profile(const std::vector<std::uint8_t>& bytes);
    bool gsa_profile_valid() const;
    bool apple_account_cached() const;
    void reset();
    std::vector<std::uint8_t> profile_bytes() const;

  private:
    Identity read_identity() const;
    Identity make_identity() const;
    void write_private(const std::filesystem::path& path,
                      const std::vector<std::uint8_t>& bytes) const;
    std::vector<std::uint8_t> read_bytes(const std::filesystem::path& path) const;
    std::filesystem::path directory_;
    std::string requested_serial_;
    Identity identity_;
    bool loaded_ = false;
    mutable std::mutex mutex_;
};

struct BackoffPolicy {
    std::array<std::chrono::milliseconds, 5> delays{
        std::chrono::seconds(1), std::chrono::seconds(2), std::chrono::seconds(4),
        std::chrono::seconds(8), std::chrono::seconds(16)};
};

struct DaemonConfig {
    std::filesystem::path state_dir;
    std::uint16_t port = 6969;
    std::uint16_t nac_port = 19836;
    std::uint16_t fairplay_port = 6968;
    bool allow_insecure_url = false;
    std::string serial;
    std::filesystem::path log_file;
    std::filesystem::path ca_bundle;
    std::shared_ptr<HttpTransport> transport;
    std::shared_ptr<NacSigner> nac_signer;
    BackoffPolicy backoff;
    std::function<std::chrono::steady_clock::time_point()> monotonic_clock;
    std::function<void(std::chrono::milliseconds)> sleeper;
};

void install_iosstore_http_client(std::shared_ptr<HttpTransport> transport);
std::shared_ptr<NacSigner> make_iosstore_nac_signer(std::shared_ptr<HttpTransport> transport,
                                                    std::string device_id,
                                                    std::string hardware_hex,
                                                    std::filesystem::path state_dir);

class StoreService;
class FairPlayService;

class Daemon {
  public:
    explicit Daemon(DaemonConfig config);
    ~Daemon();
    Daemon(const Daemon&) = delete;
    Daemon& operator=(const Daemon&) = delete;

    void reset_identity();
    HttpResponse route(const HttpRequest& request, bool nac_listener = false);
    HttpResponse route_fairplay(const HttpRequest& request);
    int serve();
    void stop() noexcept;
    const Identity& identity() const noexcept;
    bool nac_ready() const noexcept;
    std::uint64_t gsa_hits() const noexcept;

  private:
    HttpResponse route_anisette(const HttpRequest& request);
    HttpResponse route_nac(const HttpRequest& request);
    HttpResponse health_response(bool nac_listener) const;
    HttpResponse root_response(bool force_reprovision = false);
    HttpResponse reprovision_response();
    HttpResponse store_headers_response(std::string_view query);
    HttpResponse kbsync_response(std::string_view body);
    HttpResponse absinthe_response(std::string_view content_type,
                                   const std::vector<std::uint8_t>& body);
    void provision_gsa();
    std::map<std::string, std::string> anisette_headers();
    std::string error_json(std::string_view message) const;
    void log_request(const HttpRequest& request, int status);
    std::vector<std::uint8_t> absinthe_input(std::string_view content_type,
                                             const std::vector<std::uint8_t>& body) const;
    std::uint64_t query_dsid(std::string_view query) const;
    static std::pair<std::string_view, std::string_view> split_target(std::string_view target);
    int make_listener(std::uint16_t port) const;
    void handle_client(int fd, bool nac_listener);
    void serve_listener(int fd, bool nac_listener);

    DaemonConfig config_;
    IdentityStore store_;
    Logger logger_;
    std::unique_ptr<StoreService> store_service_;
    std::unique_ptr<FairPlayService> fairplay_service_;
    std::atomic<bool> stopping_{false};
    std::atomic<bool> nac_ready_{false};
    std::atomic<bool> session_ready_{false};
    std::atomic<int> anisette_fd_{-1};
    std::atomic<int> nac_fd_{-1};
    std::atomic<std::uint64_t> gsa_hits_{0};
    mutable std::mutex state_mutex_;
    std::chrono::steady_clock::time_point reprovision_window_{};
    bool reprovision_window_active_ = false;
    unsigned reprovision_calls_ = 0;
};

} // namespace idroid::appleauth
