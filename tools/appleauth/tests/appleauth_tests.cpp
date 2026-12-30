// SPDX-License-Identifier: GPL-3.0-or-later

#include "../appleauth.hpp"
#include "auth_protocol.h"

#include <cstdlib>

#include <algorithm>
#include <cassert>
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
        return TransportResponse{503, request.url, {}, {}};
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

void test_base64() {
    const std::vector<std::uint8_t> input{'i', 'D', 'r', 'o', 'i', 'd'};
    const auto encoded = base64_encode(input);
    assert(encoded == "aURyb2lk");
    const auto decoded = base64_decode(encoded);
    assert(decoded && *decoded == input);
    assert(!base64_decode("bad"));
}

void test_identity_persistence_and_serial() {
    const auto root = temporary_directory();
    IdentityStore first(root, "SERIAL-1");
    const auto identity = first.load_or_create();
    assert(identity.schema == 2);
    assert(identity.serial_number == "SERIAL-1");
    assert(identity.local_user_hash ==
           base64_encode(std::vector<std::uint8_t>(identity.device_id.begin(),
                                                   identity.device_id.end())));
    assert(std::filesystem::is_regular_file(root / "identity.json"));
    IdentityStore second(root, "SERIAL-2");
    const auto aligned = second.load_or_create();
    assert(aligned.device_id == identity.device_id);
    assert(aligned.serial_number == "SERIAL-2");
    assert(!second.gsa_profile_valid());
    std::ofstream(root / "md_1234.bin") << "stale";
    assert(std::filesystem::is_regular_file(root / "md_1234.bin"));
    second.reset();
    assert(!std::filesystem::exists(root / "identity.json"));
    assert(!std::filesystem::exists(root / "md_1234.bin"));
    std::filesystem::remove_all(root);
}

void test_routes_and_reprovision() {
    const auto root = temporary_directory();
    DaemonConfig config;
    config.state_dir = root;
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
    response = daemon.route({"POST", "/v1/store/kbsync", {}, {}}, false);
    assert(response.status == 200 && response.body.find("kbsync") != std::string::npos);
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
    response = daemon.route({"POST", "/absinthe-sign", {}, {'x'}}, true);
    assert(response.status == 200 && response.body ==
           R"({"ok":true,"signature":"eA==","session_info":"c2Vzcw=="})");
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
    response = daemon.route({"POST", "/absinthe-sign", {{"content-type", "application/json"}},
                            std::vector<std::uint8_t>{'{', '"', 'd', 'a', 't', 'a', '"', ':', '"',
                                                       '!', '"', '}'}}
                            , true);
    assert(response.status == 400);
    std::filesystem::remove_all(root);
}

void test_log_rotation() {
    const auto root = temporary_directory();
    DaemonConfig config;
    config.state_dir = root;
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
    test_identity_persistence_and_serial();
    test_routes_and_reprovision();
    test_log_rotation();
    test_apple_auth_core();
    return 0;
}
