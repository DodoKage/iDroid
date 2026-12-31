// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include "appleauth.hpp"

#include <apple_auth/core.hpp>

#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <map>
#include <set>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace idroid::appleauth {

struct ConfiguratorSession {
    std::string dsid;
    std::string password_token;
    std::string pod;
    std::string storefront;
    std::string guid;
    std::map<std::string, std::string> cookies;

    bool valid() const { return !dsid.empty() && !password_token.empty(); }
};

class StoreService {
  public:
    StoreService(std::filesystem::path state_dir,
                 IdentityStore& identity_store,
                 std::shared_ptr<HttpTransport> transport,
                 Logger& logger);

    void reload_after_identity_reset();

    // GET /store, POST|GET /store/erase, POST /store/start, POST /store/finish
    HttpResponse handle_store_amd();
    HttpResponse handle_store_erase();
    HttpResponse handle_store_start(const std::vector<std::uint8_t>& body);
    HttpResponse handle_store_finish(std::string_view query, const std::vector<std::uint8_t>& body);

    // GET|DELETE /md, POST|GET /md/erase, POST /md/start, POST /md/finish
    HttpResponse handle_md_get(std::string_view query);
    HttpResponse handle_md_erase(std::string_view query);
    HttpResponse handle_md_start(std::string_view query, const std::vector<std::uint8_t>& body);
    HttpResponse handle_md_finish(std::string_view query, const std::vector<std::uint8_t>& body);

    // GET /kbsync, GET /v1/kbsync
    HttpResponse handle_kbsync_get(std::string_view query);

    // POST /v1/mescal-sign, POST /sign
    HttpResponse handle_mescal_sign(const std::vector<std::uint8_t>& body);

    // GET /v1/configurator/status, POST /v1/configurator/{auth,acquire,erase}
    HttpResponse handle_configurator_status();
    HttpResponse handle_configurator_auth(const std::vector<std::uint8_t>& body);
    HttpResponse handle_configurator_acquire(const std::vector<std::uint8_t>& body);
    HttpResponse handle_configurator_erase();

    // GET|POST /v1/config (storefront & auth_native_mode shared between Android UI and guest)
    HttpResponse handle_config_get();
    HttpResponse handle_config_post(const std::vector<std::uint8_t>& body);

    // Zero-Mac / zero-VM FairPlay machine authorization (commerce/machine/authorize -> 16B credentials)
    using GsaHeadersProvider = std::function<std::map<std::string, std::string>()>;
    using FairPlayHasCredsFn = std::function<bool()>;
    using FairPlayImportCredFn = std::function<bool(const std::vector<std::uint8_t>&, std::string&)>;
    void set_gsa_headers_provider(GsaHeadersProvider fn);
    void set_fairplay_hooks(FairPlayHasCredsFn has_creds, FairPlayImportCredFn import_cred);
    HttpResponse handle_fairplay_auto_enroll(const std::vector<std::uint8_t>& body);
    HttpResponse handle_fairplay_auto_enroll_status();
    bool try_auto_enroll_from_saved();
    void on_fairplay_erased();

    // Summary counters for /health
    struct HealthStats {
        bool store_provisioned = false;
        bool sap_ready = false;
        bool configurator_authenticated = false;
        std::uint64_t store_hits = 0;
        std::uint64_t md_hits = 0;
        std::size_t md_profiles = 0;
        std::uint64_t kbsync_hits = 0;
        std::uint64_t sap_hits = 0;
        std::uint64_t cfg_hits = 0;
    };
    HealthStats health_stats() const;

    static std::string query_param(std::string_view query, std::string_view key);

  private:
    static constexpr std::size_t kMaxProvSlots = 8;

    struct StoreProvSlot {
        bool active = false;
        bool is_store_amd = true;
        std::uint64_t dsid = 0;
        std::uint32_t session_id = 0;
        std::int64_t created_at = 0;
        std::unique_ptr<apple_auth::ProvisioningSession> ps;
    };

    std::filesystem::path store_profile_path() const { return state_dir_ / "store_profile.bin"; }
    std::filesystem::path md_profile_path(std::uint64_t dsid) const;
    std::filesystem::path configurator_session_path() const { return state_dir_ / "configurator_session.json"; }
    std::filesystem::path storefront_path() const { return state_dir_ / "storefront.txt"; }
    std::filesystem::path auth_native_mode_path() const { return state_dir_ / "auth_native_mode.txt"; }
    std::filesystem::path fairplay_enroll_state_path() const { return state_dir_ / "fairplay_enroll_state.json"; }

    apple_auth::HardwareId hardware_id_locked() const;
    apple_auth::Profile* load_md_profile_locked(std::uint64_t dsid);
    void load_saved_state_locked();
    void load_configurator_session_locked();
    void save_configurator_session_locked() const;
    void erase_configurator_session_locked(const std::string& rejected_token = {});

    bool fetch_gsa_spim(std::vector<std::uint8_t>& spim_out, std::string& err_out);
    bool provision_store_locked(std::string& err_out);
    bool get_store_amd_headers(bool force_reprovision,
                               std::map<std::string, std::string>& out_headers,
                               std::string& err_out);
    bool prepare_sap_locked(std::string& err_out);
    bool prepare_configurator_sap(const std::string& cert_url,
                                  const std::string& setup_url,
                                  std::string& err_out);

    HttpResponse start_prov(std::uint64_t dsid, bool is_store_amd, const std::vector<std::uint8_t>& body);
    HttpResponse finish_prov(std::uint64_t dsid, bool is_store_amd, std::uint32_t sid,
                             const std::vector<std::uint8_t>& body);

    std::string lookup_ios_external_version(std::uint64_t item_id, const std::string& cc);
    std::vector<std::uint64_t> lookup_bundle_items(std::uint64_t item_id, const std::string& cc);

    void load_fp_enroll_state_locked();
    void save_fp_enroll_state_locked() const;
    bool has_fairplay_credentials() const;
    void remember_store_cred(const std::string& dsid,
                             const std::string& token,
                             const std::string& pod,
                             const std::string& storefront);
    HttpResponse run_fairplay_auto_enroll(std::uint64_t dsid,
                                          const std::string& x_token,
                                          const std::string& pod,
                                          const std::string& storefront,
                                          const std::string& authorize_url,
                                          const std::string& machine_name,
                                          bool force);
    bool try_auto_enroll_with_cred(const std::string& dsid,
                                   const std::string& x_token,
                                   const std::string& pod,
                                   const std::string& storefront);

    std::filesystem::path state_dir_;
    IdentityStore& identity_store_;
    std::shared_ptr<HttpTransport> transport_;
    Logger& logger_;

    mutable std::mutex mutex_;
    std::unique_ptr<apple_auth::Profile> store_profile_;
    std::unordered_map<std::uint64_t, std::unique_ptr<apple_auth::Profile>> md_profiles_;
    std::unique_ptr<apple_auth::SapSession> sap_;
    std::unique_ptr<apple_auth::SapSession> cfg_sap_;
    std::atomic<int> cfg_auth_running_{0};
    ConfiguratorSession cfg_session_;
    std::chrono::steady_clock::time_point cfg_signed_in_at_{};
    std::array<StoreProvSlot, kMaxProvSlots> store_prov_slots_{};
    std::uint32_t next_prov_sid_ = 0;

    std::uint64_t store_hits_ = 0;
    std::uint64_t md_hits_ = 0;
    std::uint64_t kbsync_hits_ = 0;
    std::uint64_t sap_hits_ = 0;
    std::uint64_t cfg_hits_ = 0;

    mutable std::mutex fp_enroll_mu_;
    GsaHeadersProvider gsa_headers_provider_;
    FairPlayHasCredsFn fp_has_creds_;
    FairPlayImportCredFn fp_import_cred_;
    ConfiguratorSession last_store_cred_;
    std::set<std::uint64_t> fp_enrolled_dsids_;
    std::set<std::uint64_t> fp_limit_reached_dsids_;
    std::uint64_t fp_backoff_dsid_ = 0;
    std::chrono::steady_clock::time_point fp_backoff_until_{};
    std::string fp_last_status_ = "idle";
    std::string fp_last_error_;
    std::uint64_t fp_last_dsid_ = 0;
    std::uint32_t fp_last_user_id_ = 0;
    std::size_t fp_last_keys_written_ = 0;
    std::int64_t fp_last_attempt_ts_ = 0;
};

}  // namespace idroid::appleauth
