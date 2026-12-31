// SPDX-License-Identifier: GPL-3.0-or-later

#include "../appleauth.hpp"
#include "../fairplay_enroll.hpp"
#include "../fairplay_service.hpp"
#include "../store_service.hpp"
#include "auth_protocol.h"

#include <cstdlib>

#include <algorithm>
#include <cassert>
#include <cctype>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <span>
#include <string>
#include <unistd.h>
#include <vector>

using namespace idroid::appleauth;

#include <apple_auth/core.hpp>
#include <apple_auth/store_core.hpp>

namespace {

class TestNacSigner final : public NacSigner {
  public:
    NacResult sign(const std::vector<std::uint8_t>& input) override {
        const auto sig = input.empty() ? std::vector<std::uint8_t>{'0'} : input;
        return NacResult{sig, std::vector<std::uint8_t>{'s', 'e', 's', 's'}};
    }
};

class TestTransport final : public HttpTransport {
  public:
    TransportResponse request(const TransportRequest& request) override {
        requests.push_back(request);
        return TransportResponse{503, request.url, {}, {}, {}};
    }
    std::vector<TransportRequest> requests;
};

std::filesystem::path temporary_directory() {
    const auto root = std::filesystem::temp_directory_path() /
                      ("idroid-appleauth-test-" + std::to_string(static_cast<long long>(getpid())));
    std::error_code error;
    std::filesystem::remove_all(root, error);
    std::filesystem::create_directories(root, error);
    assert(!error);
    return root;
}

bool is_upper_hex(std::string_view value) {
    return !value.empty() && std::all_of(value.begin(), value.end(), [](unsigned char c) {
        return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'F');
    });
}

void test_base64() {
    const std::vector<std::uint8_t> input{'i', 'D', 'r', 'o', 'i', 'd'};
    const auto encoded = base64_encode(input);
    assert(encoded == "aURyb2lk");
    const auto decoded = base64_decode(encoded);
    assert(decoded && *decoded == input);
    assert(!base64_decode("bad"));
}

void test_identity_persistence_and_migration() {
    const auto root = temporary_directory();
    IdentityStore first(root, "LEGACY12CHAR");
    const auto identity = first.load_or_create();
    assert(identity.schema == 2);
    assert(identity.serial_number.size() == 10);
    assert(identity.serial_number ==
           derive_nac_serial_number(identity.hardware_hash, identity.device_id));
    assert(identity.local_user_hash.size() == 64 && is_upper_hex(identity.local_user_hash));
    assert(identity.store_guid.size() == 12 && is_upper_hex(identity.store_guid));
    assert(std::filesystem::is_regular_file(root / "identity.json"));

    IdentityStore second(root, "IGNORED-SERIAL");
    const auto reloaded = second.load_or_create();
    assert(reloaded.device_id == identity.device_id);
    assert(reloaded.serial_number == identity.serial_number);
    assert(reloaded.local_user_hash == identity.local_user_hash);
    assert(reloaded.store_guid == identity.store_guid);
    assert(!second.gsa_profile_valid());

    // Simulate legacy identity.json (12-char serial + 48-char base64 LU + stale gsa_profile.bin)
    {
        std::ofstream out(root / "identity.json");
        out << "{\n"
            << "  \"schema\": 2,\n"
            << "  \"device_id\": \"" << identity.device_id << "\",\n"
            << "  \"local_user_hash\": \""
            << base64_encode(std::vector<std::uint8_t>(identity.device_id.begin(),
                                                       identity.device_id.end()))
            << "\",\n"
            << "  \"hardware_hash\": \"" << identity.hardware_hash << "\",\n"
            << "  \"serial_number\": \"C92GFF0HXG13\",\n"
            << "  \"client_info\": \"<iPhone15,2> <iPhone OS;27.2.1;24B156> <com.apple.AuthKit/1 (com.apple.akd/1.0)>\",\n"
            << "  \"locale\": \"en_US\",\n"
            << "  \"created_at\": 1700000000\n"
            << "}\n";
        std::ofstream(root / "gsa_profile.bin") << "stale-gsa-profile";
    }
    IdentityStore migrated_store(root);
    const auto migrated = migrated_store.load_or_create();
    assert(migrated.device_id == identity.device_id);
    assert(migrated.serial_number == identity.serial_number);
    assert(migrated.local_user_hash.size() == 64 && is_upper_hex(migrated.local_user_hash));
    assert(migrated.store_guid.size() == 12 && is_upper_hex(migrated.store_guid));
    assert(migrated.client_info.find("MacBookPro13,3") != std::string::npos);
    assert(!std::filesystem::exists(root / "gsa_profile.bin"));

    std::ofstream(root / "md_1234.bin") << "stale";
    assert(std::filesystem::is_regular_file(root / "md_1234.bin"));
    migrated_store.reset();
    assert(!std::filesystem::exists(root / "identity.json"));
    assert(!std::filesystem::exists(root / "md_1234.bin"));
    std::filesystem::remove_all(root);
}

void test_routes_and_reprovision() {
    const auto root = temporary_directory();
    DaemonConfig config;
    config.state_dir = root;
    config.fairplay_port = 0;
    for (auto& delay : config.backoff.delays) delay = std::chrono::milliseconds(0);
    auto now = std::chrono::steady_clock::time_point{};
    config.monotonic_clock = [&] { return now; };
    config.sleeper = [](std::chrono::milliseconds) {};
    auto transport = std::make_shared<TestTransport>();
    config.transport = transport;
    {
        DaemonConfig disabled_nac = config;
        disabled_nac.nac_port = 0;
        Daemon unconfigured(disabled_nac);
        const auto unavailable = unconfigured.route({"POST", "/absinthe-sign", {}, {'x'}}, true);
        assert(unavailable.status == 503 && unavailable.body.find("signature") == std::string::npos);
        assert(!unconfigured.nac_ready() && transport->requests.empty());
    }
    {
        auto offline_transport = std::make_shared<TestTransport>();
        DaemonConfig offline_nac = config;
        offline_nac.transport = offline_transport;
        Daemon offline_daemon(offline_nac);
        const auto failed = offline_daemon.route({"POST", "/absinthe-sign", {}, {'x'}}, true);
        assert(failed.status == 503 && failed.body.find("signature") == std::string::npos);
        assert(!offline_daemon.nac_ready());
#if defined(IDROID_APPLEAUTH_HAS_IOSSTORE) && defined(IDROID_APPLEAUTH_HAS_UNICORN)
        assert(!offline_transport->requests.empty());
#endif
    }
    config.nac_signer = std::make_shared<TestNacSigner>();
    Daemon daemon(config);
    auto response = daemon.route({"GET", "/health", {}, {}}, false);
    assert(response.status == 200 && response.body.find("\"schema\"") == std::string::npos);
    assert(response.body.find("\"store_guid\"") != std::string::npos);
    assert(idroid_auth_parse_success(response.body.data(), response.body.size()) == 0);

    response = daemon.route({"GET", "/", {}, {}}, false);
    assert(response.status == 503 && response.body.find("GSA provisioning unavailable") != std::string::npos);
    assert(idroid_auth_parse_success(response.body.data(), response.body.size()) < 0);
    assert(transport->requests.size() == 1);
    assert(transport->requests.front().method == "GET");
    assert(transport->requests.front().url.find("gsa.apple.com/grandslam/GsService2/lookup") != std::string::npos);
    assert(transport->requests.front().headers.at("X-Apple-I-TimeZone") == "UTC");
    assert(transport->requests.front().headers.at("X-Apple-I-MD-LU") ==
           daemon.identity().local_user_hash);

    const std::string saved_device_id = daemon.identity().device_id;
    response = daemon.route({"GET", "/v1/store/headers?dsid=1234", {}, {}}, false);
    assert(response.status == 503 && !std::filesystem::exists(root / "md_1234.bin"));

    response = daemon.route({"GET", "/md?dsid=1234", {}, {}}, false);
    assert(response.status == 404);

    response = daemon.route({"GET", "/v1/kbsync?dsid=123456", {}, {}}, false);
    assert(response.status == 200 && response.body.find("kbsync") != std::string::npos);

    response = daemon.route({"POST", "/v1/store/kbsync", {}, {}}, false);
    assert(response.status == 200 && response.body.find("kbsync") != std::string::npos);

    response = daemon.route({"GET", "/v1/configurator/status", {}, {}}, false);
    assert(response.status == 200 && response.body.find("\"authenticated\":false") != std::string::npos);

    // Config endpoint (storefront, country auto-mapping, if_unset & auth_native_mode)
    response = daemon.route({"GET", "/v1/config", {}, {}}, false);
    assert(response.status == 200 && response.body.find("143465-19,29") != std::string::npos &&
           response.body.find("\"storefront_explicit\":false") != std::string::npos);
    const std::string cc_body = R"({"country":"US"})";
    response = daemon.route({"POST", "/v1/config", {{"content-type", "application/json"}},
                             std::vector<std::uint8_t>(cc_body.begin(), cc_body.end())}, false);
    assert(response.status == 200 && response.body.find("143441-1,29") != std::string::npos &&
           response.body.find("\"storefront_explicit\":true") != std::string::npos);
    const std::string unset_body = R"({"country":"JP","if_unset":true})";
    response = daemon.route({"POST", "/v1/config", {{"content-type", "application/json"}},
                             std::vector<std::uint8_t>(unset_body.begin(), unset_body.end())}, false);
    assert(response.status == 200 && response.body.find("143441-1,29") != std::string::npos);
    const std::string cfg_body = R"({"storefront":"143441-1,29","auth_native_mode":"mac-fast"})";
    response = daemon.route({"POST", "/v1/config", {{"content-type", "application/json"}},
                             std::vector<std::uint8_t>(cfg_body.begin(), cfg_body.end())}, false);
    assert(response.status == 200);
    response = daemon.route({"GET", "/v1/config", {}, {}}, false);
    assert(response.status == 200 && response.body.find("143441-1,29") != std::string::npos);

    response = daemon.route({"POST", "/reprovision", {}, {}}, false);
    assert(response.status == 503 && response.body.find("GSA provisioning unavailable") != std::string::npos);
    assert(daemon.identity().device_id == saved_device_id);
    for (int i = 0; i < 5; ++i) {
        response = daemon.route({"POST", "/reprovision", {}, {}}, false);
        assert(response.status == 503);
    }
    response = daemon.route({"POST", "/reprovision", {}, {}}, false);
    assert(response.status == 429);
    now += std::chrono::seconds(61);
    response = daemon.route({"POST", "/reprovision", {}, {}}, false);
    assert(response.status == 503);

    // Legacy JSON NAC sign mode (no content-type / application/json)
    response = daemon.route({"POST", "/absinthe-sign", {}, {'x'}}, true);
    assert(response.status == 200 && response.body ==
           R"({"ok":true,"signature":"eA==","session_info":"c2Vzcw=="})");

    // Raw binary NAC sign mode (iauth auth_compat.mm sends application/octet-stream)
    response = daemon.route({"POST", "/absinthe-sign",
                             {{"content-type", "application/octet-stream"}}, {'a', 'b', 'c'}}, true);
    assert(response.status == 200 && response.content_type == "application/octet-stream" &&
           response.body == "abc");

    char* payload = nullptr;
    size_t length = 0;
    const uint8_t input[] = {0, 1, 255};
    assert(idroid_auth_build_absinthe_json(input, sizeof(input), nullptr, &payload, &length) == 0);
    assert(std::string_view(payload, length) == R"({"data":"AAH/"})");
    const std::vector<std::uint8_t> request(payload, payload + length);
    std::free(payload);
    response = daemon.route({"POST", "/absinthe-sign", {{"content-type", "application/json"}},
                             request}, true);
    idroid_nac_response_t result{};
    assert(response.status == 200);
    assert(idroid_auth_parse_nac_json(response.body.data(), response.body.size(), &result) == 0);
    assert(std::string_view(result.signature) == "AAH/");
    assert(std::string_view(result.session_info) == "c2Vzcw==");
    for (const auto& path : {"/health", "/", "/reprovision"}) {
        assert(daemon.route({"PUT", path, {}, {}}, false).status == 405);
    }
    assert(daemon.route({"GET", "/absinthe-sign", {}, {}}, true).status == 405);
    assert(daemon.route({"POST", "/absinthe-sign", {}, {'x'}}, false).status == 404);
    assert(daemon.route({"GET", "/", {}, {}}, true).status == 404);
    response = daemon.route({"GET", "/missing", {}, {}}, false);
    assert(response.status == 404);
    response = daemon.route({"", "", {}, {}}, false);
    assert(response.status == 400);
    const std::string empty_json = R"({"data":""})";
    response = daemon.route({"POST", "/absinthe-sign", {{"content-type", "application/json"}},
                             std::vector<std::uint8_t>(empty_json.begin(), empty_json.end())}, true);
    assert(response.status == 200);
    const std::string bad_json = R"({"data":"!"})";
    response = daemon.route({"POST", "/absinthe-sign", {{"content-type", "application/json"}},
                             std::vector<std::uint8_t>(bad_json.begin(), bad_json.end())}, true);
    assert(response.status == 400);
    std::filesystem::remove_all(root);
}

void test_fairplay_service() {
    const auto root = temporary_directory();
    auto transport = std::make_shared<TestTransport>();
    Logger logger(root / "fp.log");
    FairPlayService fp(root, 0, transport, logger, true);

    auto r = fp.handle_request_for_test({"GET", "/health", {}, {}});
    assert(r.status == 200 && r.body.find("\"ok\":true") != std::string::npos);

    r = fp.handle_request_for_test({"GET", "/v1/fairplay/status", {}, {}});
    assert(r.status == 200 && r.body.find("\"available\":false") != std::string::npos);

    // CSRF protection rejects wrong content-type
    const std::vector<std::uint8_t> cred16(16, 0x42);
    r = fp.handle_request_for_test({"POST", "/v1/fairplay/import", {{"content-type", "text/plain"}}, cred16});
    assert(r.status == 415);

    // Import raw 16-byte credential
    r = fp.handle_request_for_test({"POST", "/v1/fairplay/import?replace=1",
                                    {{"content-type", "application/octet-stream"}}, cred16});
    assert(r.status == 200 && r.body.find("\"kind\":\"credential\"") != std::string::npos);

    r = fp.handle_request_for_test({"GET", "/v1/fairplay/status", {}, {}});
    assert(r.status == 200 && r.body.find("\"available\":true") != std::string::npos);

    // Verified hash query (unknown -> false)
    r = fp.handle_request_for_test({"GET", "/v1/fairplay/verified?sha256=" + std::string(64, 'a'), {}, {}});
    assert(r.status == 200 && r.body.find("\"verified\":false") != std::string::npos);

    // Erase
    r = fp.handle_request_for_test({"POST", "/v1/fairplay/erase",
                                    {{"content-type", "application/json"}}, {'{', '}'}});
    assert(r.status == 200 && r.body.find("\"ok\":true") != std::string::npos);
    r = fp.handle_request_for_test({"GET", "/v1/fairplay/status", {}, {}});
    assert(r.status == 200 && r.body.find("\"available\":false") != std::string::npos);

    std::filesystem::remove_all(root);
}

void test_log_rotation() {
    const auto root = temporary_directory();
    DaemonConfig config;
    config.state_dir = root;
    config.fairplay_port = 0;
    config.log_file = root / "log.txt";
    Daemon daemon(config);
    for (int i = 0; i < 60000; ++i) daemon.route({"GET", "/health", {}, {}}, false);
    assert(std::filesystem::exists(root / "log.txt"));
    assert(std::filesystem::exists(root / "log.txt.1"));
    std::ifstream input(root / "log.txt");
    const std::string text((std::istreambuf_iterator<char>(input)), std::istreambuf_iterator<char>());
    assert(text.find("X-Apple-I-MD") == std::string::npos);
    std::filesystem::remove_all(root);
}


void test_fairplay_auto_enroll() {
    // 1. Type-2 machine-authorize kbsync derivation & self-verification
    const std::uint8_t hw6[6] = {0x1e, 0xcd, 0x05, 0xd6, 0xfe, 0xd2};
    const std::uint64_t dsid = 12345678901ULL;
    std::uint8_t kbsync[rw_fp_enroll::kStoreKbsyncBytes] = {};
    std::uint8_t payload[rw_fp_enroll::kSessionPayloadBytes] = {};
    std::string err;
    assert(rw_fp_enroll::derive_machine_authorize(hw6, dsid, kbsync, payload, &err));
    std::vector<std::uint8_t> clear;
    assert(rw_fp_enroll::detail::kbsync_verify_packet(kbsync, sizeof(kbsync), hw6, dsid, &clear));
    assert(clear.size() >= rw_fp_enroll::kSessionPayloadBytes);
    assert(rw_fp_enroll::detail::sidb_root_cursor(hw6) >= 1 &&
           rw_fp_enroll::detail::sidb_root_cursor(hw6) <= 12);

    // 2. End-to-end Daemon route checks: missing session -> 400, status -> 200,
    //    limit_reached (failureType 2015) -> 409 lock, auth expired -> 401 + 429 cooldown
    class MockEnrollTransport : public HttpTransport {
      public:
        int mode = 0; // 0 = limit 2015, 1 = auth expired 401
        int calls = 0;
        TransportResponse request(const TransportRequest& req) override {
            ++calls;
            TransportResponse r;
            if (req.url.find("/commerce/machine/authorize") != std::string::npos) {
                assert(req.method == "POST");
                assert(req.headers.count("X-Token") == 1);
                assert(req.headers.count("X-Dsid") == 1);
                if (mode == 0) {
                    r.status = 200;
                    const std::string xml =
                        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
                        "<plist version=\"1.0\"><dict>"
                        "<key>failureType</key><string>2015</string>"
                        "<key>customerMessage</key><string>You have authorized 5 computers</string>"
                        "</dict></plist>";
                    r.body.assign(xml.begin(), xml.end());
                } else {
                    r.status = 401;
                    const std::string xml =
                        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
                        "<plist version=\"1.0\"><dict>"
                        "<key>failureType</key><string>2034</string>"
                        "</dict></plist>";
                    r.body.assign(xml.begin(), xml.end());
                }
                return r;
            }
            r.status = 404;
            return r;
        }
    };

    const auto root = temporary_directory();
    auto mock = std::make_shared<MockEnrollTransport>();
    DaemonConfig config;
    config.state_dir = root;
    config.fairplay_port = 0;
    config.nac_port = 0;
    config.transport = mock;
    Daemon daemon(config);

    // Status without session
    auto st = daemon.route({"GET", "/v1/fairplay/auto_enroll/status", {}, {}}, false);
    assert(st.status == 200 && st.body.find("\"ok\":true") != std::string::npos);

    // Empty body without session -> 400
    auto empty_r = daemon.route({"POST", "/v1/fairplay/auto_enroll", {{"content-type", "application/json"}}, {'{', '}'}}, false);
    assert(empty_r.status == 400);

    // FailureType 2015 -> 409 limit_reached, subsequent non-force call skipped without hitting transport
    const std::string body1 = R"({"dsid":"12345678","x_token":"tok_abc","pod":"3","storefront":"143441-1,29"})";
    auto lim1 = daemon.route({"POST", "/v1/fairplay/auto_enroll", {{"content-type", "application/json"}},
                              std::vector<std::uint8_t>(body1.begin(), body1.end())}, false);
    assert(lim1.status == 409 && lim1.body.find("limit_reached") != std::string::npos);
    const int calls_after_lim = mock->calls;
    auto lim2 = daemon.route({"POST", "/v1/fairplay/auto_enroll", {{"content-type", "application/json"}},
                              std::vector<std::uint8_t>(body1.begin(), body1.end())}, false);
    assert(lim2.status == 409 && mock->calls == calls_after_lim);

    // Auth expired on another DSID -> 401 then 429 cooldown
    mock->mode = 1;
    const std::string body2 = R"({"dsid":"87654321","x_token":"tok_xyz","pod":"3"})";
    auto exp1 = daemon.route({"POST", "/v1/fairplay/auto_enroll", {{"content-type", "application/json"}},
                              std::vector<std::uint8_t>(body2.begin(), body2.end())}, false);
    assert(exp1.status == 401 && exp1.body.find("session_expired") != std::string::npos);
    auto exp2 = daemon.route({"POST", "/v1/fairplay/auto_enroll", {{"content-type", "application/json"}},
                              std::vector<std::uint8_t>(body2.begin(), body2.end())}, false);
    assert(exp2.status == 429 && exp2.body.find("cooldown") != std::string::npos);

    // FairPlay port route wiring also responds
    auto fp_st = daemon.route_fairplay({"GET", "/v1/fairplay/auto_enroll/status", {}, {}});
    assert(fp_st.status == 200 && fp_st.body.find("\"limit_reached_count\":1") != std::string::npos);

    std::filesystem::remove_all(root);
}

void test_apple_auth_core() {
    const auto hardware20 = apple_auth::local_hardware_id();
    const std::span<const std::uint8_t> hardware6(hardware20.data(), 6);
    const auto packet = apple_auth::generate_kbsync(123456, hardware6);
    assert(packet.size() == 212);
    assert(std::any_of(packet.begin(), packet.end(), [](std::uint8_t byte) { return byte != 0; }));
    assert(apple_auth::time_counter(1700000000) != 0);
}

} // namespace

int main() {
    test_base64();
    test_identity_persistence_and_migration();
    test_routes_and_reprovision();
    test_fairplay_service();
    test_log_rotation();
    test_apple_auth_core();
    test_fairplay_auto_enroll();
    return 0;
}
