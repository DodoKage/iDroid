// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include "appleauth.hpp"

#include <atomic>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace idroid::appleauth {

class FairPlayService {
  public:
    FairPlayService(std::filesystem::path state_dir,
                    std::uint16_t port,
                    std::shared_ptr<HttpTransport> transport,
                    Logger& logger,
                    bool allow_insecure_url = false);
    ~FairPlayService();

    FairPlayService(const FairPlayService&) = delete;
    FairPlayService& operator=(const FairPlayService&) = delete;

    // Starts the loopback HTTP listener (returns false on bind/listen failure).
    bool start();
    void stop() noexcept;

    std::uint16_t port() const noexcept { return bound_port_.load(std::memory_order_relaxed); }
    bool available() const;
    bool import_credential_bytes_direct(const std::vector<std::uint8_t>& bytes, std::string& error);

    using AutoEnrollHandler = std::function<HttpResponse(const std::vector<std::uint8_t>&)>;
    using AutoEnrollStatusHandler = std::function<HttpResponse()>;
    using AutoEnrollTrigger = std::function<bool()>;
    void set_auto_enroll_hooks(AutoEnrollHandler enroll_handler,
                               AutoEnrollStatusHandler status_handler,
                               AutoEnrollTrigger try_auto_trigger,
                               std::function<void()> on_erased);

    // Direct request handler for unit tests (non-file-streaming endpoints).
    HttpResponse handle_request_for_test(const HttpRequest& req);

    // Direct file-streaming + full HTTP connection handler on an accepted client fd.
    void handle_client(int fd);

  private:
    struct AuthInfo {
        bool authorization_file = false;
        bool authorization_valid = false;
        std::string authorization_error;
        std::size_t credentials = 0;
        bool available = false;
    };

    struct Job {
        std::string id;
        std::string state = "running";
        std::string error;
        std::string path;
        std::uint64_t size = 0;
        std::uint64_t source_received = 0;
        std::uint64_t source_total = 0;
        std::uint64_t encrypted_images = 0;
        std::uint64_t decrypted_pages = 0;
        bool plaintext_verified = false;
        bool passthrough = false;
        std::string sha256;
        std::uint64_t item_id = 0;
        std::string bundle_id;
        std::int64_t created_ms = 0;
        std::int64_t updated_ms = 0;
        std::int64_t last_access_ms = 0;
    };

    std::filesystem::path fairplay_dir() const { return state_dir_ / "fairplay"; }
    std::filesystem::path work_dir() const { return fairplay_dir() / "work"; }

    bool prepare_dirs() const;
    AuthInfo auth_info() const;
    bool import_authorization_bytes(const std::vector<std::uint8_t>& bytes, bool replace, std::string& error);
    bool import_credential_bytes(const std::vector<std::uint8_t>& bytes, std::string& error);
    std::size_t erase_authorization();
    std::size_t clear_work_files();

    void prune_verified_locked(std::int64_t now_ms);
    void clear_verified();
    bool is_verified_binary_sha256(const std::string& sha256);
    std::size_t register_verified_machos_from_ipa(const std::string& ipa_path);

    bool job_is_active(const std::string& id);
    bool update_job_if_active(const std::string& id, const Job& value);
    void cleanup_jobs(bool remove_all);
    std::string job_url(const std::string& id) const;
    std::string job_status_json(const Job& j) const;

    void job_worker(std::string id,
                    std::string url,
                    std::map<std::string, std::string> headers,
                    std::vector<std::vector<std::uint8_t>> sinfs,
                    std::uint64_t item_id,
                    std::string bundle_id);

    bool serve_job_file(int fd, const std::string& id, const HttpRequest& req);
    HttpResponse route_non_streaming(const HttpRequest& req);

    void accept_loop(int listen_fd);
    void cleanup_loop();

    std::filesystem::path state_dir_;
    std::uint16_t configured_port_ = 6968;
    std::atomic<std::uint16_t> bound_port_{0};
    std::shared_ptr<HttpTransport> transport_;
    Logger& logger_;
    bool allow_insecure_url_ = false;

    std::atomic<bool> stopping_{false};
    std::atomic<int> listen_fd_{-1};
    std::thread accept_thread_;
    std::thread cleanup_thread_;

    mutable std::mutex auth_mu_;
    std::mutex decrypt_mu_;
    std::mutex jobs_mu_;
    std::map<std::string, Job> jobs_;
    std::mutex verified_mu_;
    std::map<std::string, std::int64_t> verified_binaries_;
    std::mutex hooks_mu_;
    AutoEnrollHandler auto_enroll_handler_;
    AutoEnrollStatusHandler auto_enroll_status_handler_;
    AutoEnrollTrigger auto_enroll_trigger_;
    std::function<void()> on_erased_hook_;
};

}  // namespace idroid::appleauth
