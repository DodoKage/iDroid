// SPDX-License-Identifier: GPL-3.0-or-later

#include "../../guest/appleauth/auth_protocol.h"
#include "../../kernel/apple_auth.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <functional>
#include <iostream>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace {

struct MockResponse {
    int status = 200;
    std::string reason = "OK";
    std::string body;
    bool chunked = false;
    bool eof_framed = false;
    bool delay_after_headers = false;
};

class MockHttpServer {
public:
    using Handler = std::function<MockResponse(const std::string &)>;
    using RequestHandler = std::function<MockResponse(const std::string &, const std::string &)>;

    explicit MockHttpServer(Handler handler)
        : handler_([handler = std::move(handler)](const std::string &path, const std::string &) {
              return handler(path);
          }) {
        start();
    }

    explicit MockHttpServer(RequestHandler handler) : handler_(std::move(handler)) {
        start();
    }

private:
    void start() {
        listen_fd_ = socket(AF_INET, SOCK_STREAM, 0);
        if (listen_fd_ < 0) std::abort();
        int one = 1;
        setsockopt(listen_fd_, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        address.sin_port = 0;
        if (bind(listen_fd_, reinterpret_cast<sockaddr *>(&address), sizeof(address)) != 0) std::abort();
        if (listen(listen_fd_, 8) != 0) std::abort();
        socklen_t length = sizeof(address);
        if (getsockname(listen_fd_, reinterpret_cast<sockaddr *>(&address), &length) != 0) std::abort();
        port_ = ntohs(address.sin_port);
        thread_ = std::thread([this] { serve(); });
    }

public:
    ~MockHttpServer() {
        stop_.store(true);
        shutdown(listen_fd_, SHUT_RDWR);
        close(listen_fd_);
        if (thread_.joinable()) thread_.join();
    }

    uint16_t port() const { return port_; }

private:
    static bool send_all(int fd, const std::string &data) {
        size_t offset = 0;
        while (offset < data.size()) {
            ssize_t count = send(fd, data.data() + offset, data.size() - offset, MSG_NOSIGNAL);
            if (count <= 0) return false;
            offset += static_cast<size_t>(count);
        }
        return true;
    }

    static std::string read_request(int fd) {
        std::string request;
        char buffer[4096];
        size_t expected_body = 0;
        while (request.size() < 65536) {
            ssize_t count = recv(fd, buffer, sizeof(buffer), 0);
            if (count <= 0) break;
            request.append(buffer, static_cast<size_t>(count));
            size_t header_end = request.find("\r\n\r\n");
            if (header_end == std::string::npos) continue;
            size_t content_length = request.find("Content-Length:", 0);
            if (content_length != std::string::npos && content_length < header_end) {
                size_t value_start = content_length + std::strlen("Content-Length:");
                while (value_start < header_end && request[value_start] == ' ') ++value_start;
                expected_body = static_cast<size_t>(std::strtoul(request.c_str() + value_start, nullptr, 10));
            }
            size_t body_start = header_end + 4;
            if (request.size() >= body_start + expected_body) break;
        }
        return request;
    }

    static std::string request_path(const std::string &request) {
        size_t first_space = request.find(' ');
        size_t second_space = first_space == std::string::npos ? std::string::npos : request.find(' ', first_space + 1);
        if (first_space != std::string::npos && second_space != std::string::npos)
            return request.substr(first_space + 1, second_space - first_space - 1);
        return "/";
    }

    void serve() {
        while (!stop_.load()) {
            sockaddr_in peer{};
            socklen_t length = sizeof(peer);
            int fd = accept(listen_fd_, reinterpret_cast<sockaddr *>(&peer), &length);
            if (fd < 0) {
                if (stop_.load()) break;
                continue;
            }
            std::string request = read_request(fd);
            MockResponse response = handler_(request_path(request), request);
            std::string headers = "HTTP/1.1 " + std::to_string(response.status) + " " + response.reason + "\r\n";
            if (response.chunked) {
                headers += "Transfer-Encoding: chunked\r\n";
            } else if (!response.eof_framed) {
                headers += "Content-Length: " + std::to_string(response.body.size()) + "\r\n";
            }
            headers += "Content-Type: application/json\r\n\r\n";
            send_all(fd, headers);
            if (response.delay_after_headers) {
                std::this_thread::sleep_for(std::chrono::milliseconds(500));
            } else if (response.chunked) {
                size_t cursor = 0;
                while (cursor < response.body.size()) {
                    size_t chunk_length = std::min<size_t>(3, response.body.size() - cursor);
                    std::string chunk = "";
                    char size_text[32];
                    std::snprintf(size_text, sizeof(size_text), "%zx", chunk_length);
                    chunk += size_text;
                    chunk += "\r\n";
                    chunk.append(response.body, cursor, chunk_length);
                    chunk += "\r\n";
                    send_all(fd, chunk);
                    cursor += chunk_length;
                }
                send_all(fd, "0\r\n\r\n");
            } else if (!response.body.empty()) {
                send_all(fd, response.body);
            }
            shutdown(fd, SHUT_RDWR);
            close(fd);
        }
    }

    RequestHandler handler_;
    int listen_fd_ = -1;
    uint16_t port_ = 0;
    std::atomic<bool> stop_{false};
    std::thread thread_;
};

int failures = 0;

void check(const char *name, bool condition) {
    if (condition) {
        std::cout << "ok   " << name << '\n';
    } else {
        std::cerr << "FAIL " << name << '\n';
        ++failures;
    }
}

void test_http() {
    MockHttpServer server([](const std::string &path) {
        if (path == "/chunked") return MockResponse{200, "OK", "chunked-body", true, false, false};
        if (path == "/eof") return MockResponse{200, "OK", "eof-body", false, true, false};
        if (path == "/error") return MockResponse{403, "Forbidden", "nope", false, false, false};
        if (path == "/timeout") return MockResponse{200, "OK", "late", false, false, true};
        return MockResponse{200, "OK", "length-body", false, false, false};
    });
    idroid_http_response_t response{};
    int result = idroid_auth_http_request(server.port(), "GET", "/", nullptr, 0,
                                          "application/json", 1000, &response);
    check("HTTP Content-Length response", result == 0 && response.status == 200 &&
          response.body != nullptr && std::string(response.body, response.body_len) == "length-body");
    idroid_http_response_free(&response);

    result = idroid_auth_http_request(server.port(), "POST", "/chunked", "x", 1,
                                      "application/octet-stream", 1000, &response);
    check("HTTP chunked response", result == 0 && response.status == 200 &&
          std::string(response.body, response.body_len) == "chunked-body");
    idroid_http_response_free(&response);

    result = idroid_auth_http_request(server.port(), "GET", "/eof", nullptr, 0,
                                      nullptr, 1000, &response);
    check("HTTP EOF-framed response", result == 0 && response.status == 200 &&
          std::string(response.body, response.body_len) == "eof-body");
    idroid_http_response_free(&response);

    result = idroid_auth_http_request(server.port(), "GET", "/error", nullptr, 0,
                                      nullptr, 1000, &response);
    check("HTTP non-200 preserved", result == 0 && response.status == 403 &&
          std::string(response.body, response.body_len) == "nope");
    idroid_http_response_free(&response);

    result = idroid_auth_http_request(server.port(), "GET", "/timeout", nullptr, 0,
                                      nullptr, 100, &response);
    check("HTTP read timeout fast-fails", result < 0);
    idroid_http_response_free(&response);

    MockHttpServer stopped([](const std::string &) { return MockResponse{}; });
    uint16_t refused_port = stopped.port();
    /* Destruction closes the listener before this request. */
    (void)refused_port;
}

void test_connection_refused() {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = 0;
    bind(fd, reinterpret_cast<sockaddr *>(&address), sizeof(address));
    socklen_t length = sizeof(address);
    getsockname(fd, reinterpret_cast<sockaddr *>(&address), &length);
    uint16_t port = ntohs(address.sin_port);
    close(fd);
    idroid_http_response_t response{};
    int result = idroid_auth_http_request(port, "GET", "/", nullptr, 0, nullptr, 200, &response);
    check("HTTP connection refused", result < 0);
    idroid_http_response_free(&response);
}

void test_json() {
    const char *json = R"json({
        "ok":true, "headers":{"nested":"ignored"}, "X-Apple-I-MD":"md", "X-Apple-I-MD-M":"mdm",
        "X-Apple-I-MD-RINFO":"rinfo", "X-Apple-I-MD-LU":"lu",
        "X-Mme-Device-Id":"device", "X-MMe-Client-Info":"client",
        "X-Apple-I-SRL-NO":"srl", "X-Apple-I-TimeZone":"UTC",
        "X-Apple-Locale":"en_US", "X-Apple-I-Client-Time":"2026-12-30T00:00:00Z"
    })json";
    idroid_anisette_t anisette{};
    int result = idroid_auth_parse_anisette_json(json, std::strlen(json), &anisette);
    check("Anisette parses all ten headers", result == 0 &&
          std::string(anisette.x_apple_i_md) == "md" &&
          std::string(anisette.x_apple_i_md_m) == "mdm" &&
          std::string(anisette.x_apple_i_md_rinfo) == "rinfo" &&
          std::string(anisette.x_apple_i_md_lu) == "lu" &&
          std::string(anisette.x_mme_device_id) == "device" &&
          std::string(anisette.x_mme_client_info) == "client" &&
          std::string(anisette.x_apple_i_srl_no) == "srl" &&
          std::string(anisette.x_apple_i_timezone) == "UTC" &&
          std::string(anisette.x_apple_locale) == "en_US" &&
          std::string(anisette.x_apple_i_client_time).find("2026") == 0);
    const char malformed[] = "{\"X-Apple-I-MD\":";
    check("Malformed Anisette JSON rejected",
          idroid_auth_parse_anisette_json(malformed, sizeof(malformed) - 1, &anisette) < 0);
    const char partial[] = R"({"ok":true,"X-Apple-I-MD":"md"})";
    check("Incomplete Anisette JSON rejected",
          idroid_auth_parse_anisette_json(partial, sizeof(partial) - 1, &anisette) < 0);
    for (const auto *invalid : {R"({"ok":false})", R"({"ok":"true"})",
                                R"({"ok":true,"ok":true})", R"({"error":"oops"})"}) {
        check("Error or invalid success response rejected",
              idroid_auth_parse_success(invalid, std::strlen(invalid)) < 0);
    }
    const char reprovision[] = R"({"ok":true,"reprovisioned":false,"attempt":2})";
    check("Reprovision reuses the current identity",
          idroid_auth_parse_success(reprovision, sizeof(reprovision) - 1) == 0);

    idroid_nac_response_t nac{};
    const char *nac_json = R"json({"ok":true,"signature":"sig","session_info":"session"})json";
    result = idroid_auth_parse_nac_json(nac_json, std::strlen(nac_json), &nac);
    check("NAC signature response parses", result == 0 && std::string(nac.signature) == "sig" &&
          std::string(nac.session_info) == "session");

    const char incomplete[] = R"({"ok":true,"signature":"c2ln"})";
    check("NAC requires session_info", idroid_auth_parse_nac_json(incomplete, sizeof(incomplete) - 1, &nac) < 0);

    const uint8_t binary[] = {0, 1, 2, 0xfe, 0xff};
    char *encoded = nullptr;
    size_t encoded_length = 0;
    uint8_t *decoded = nullptr;
    size_t decoded_length = 0;
    result = idroid_base64_encode(binary, sizeof(binary), &encoded, &encoded_length);
    int decode_result = result == 0 ? idroid_base64_decode(encoded, encoded_length, &decoded, &decoded_length) : -1;
    check("Base64 binary round trip", result == 0 && decode_result == 0 && decoded_length == sizeof(binary) &&
          std::memcmp(decoded, binary, sizeof(binary)) == 0);
    std::free(encoded);
    std::free(decoded);

    char *body = nullptr;
    size_t body_length = 0;
    result = idroid_auth_build_reprovision_json(reinterpret_cast<const uint8_t *>("hello"), 5,
                                                &body, &body_length);
    check("Reprovision JSON contains Base64 payload", result == 0 &&
          std::string(body, body_length) == R"({"data":"aGVsbG8="})");
    std::free(body);
    result = idroid_auth_build_absinthe_json(reinterpret_cast<const uint8_t *>("nac"), 3,
                                             "session-info", &body, &body_length);
    check("Absinthe JSON carries session info", result == 0 &&
          std::string(body, body_length).find(R"("session_info":"session-info")") != std::string::npos);
    std::free(body);
}

void test_nac_payload_and_hosts() {
    const uint8_t expected_payload[] = {0x00, 0x01, 0x7f, 0x80, 0xfe, 0xff};
    std::atomic<bool> payload_ok{false};
    MockHttpServer server([&](const std::string &path, const std::string &request) {
        if (path == "/absinthe-sign") {
            size_t body_start = request.find("\r\n\r\n");
            std::string body = body_start == std::string::npos ? std::string() : request.substr(body_start + 4);
            std::string marker = R"("data":")";
            size_t value_start = body.find(marker);
            if (value_start != std::string::npos) {
                value_start += marker.size();
                size_t value_end = body.find('"', value_start);
                if (value_end != std::string::npos) {
                    uint8_t *decoded = nullptr;
                    size_t decoded_length = 0;
                    if (idroid_base64_decode(body.c_str() + value_start, value_end - value_start,
                                             &decoded, &decoded_length) == 0 &&
                        decoded_length == sizeof(expected_payload) &&
                        std::memcmp(decoded, expected_payload, sizeof(expected_payload)) == 0) {
                        payload_ok.store(true);
                    }
                    std::free(decoded);
                }
            }
            return MockResponse{200, "OK", R"({"ok":true,"signature":"nac-signature","session_info":"session"})"};
        }
        return MockResponse{404, "Not Found", "{}"};
    });
    char *request_body = nullptr;
    size_t request_body_length = 0;
    int result = idroid_auth_build_absinthe_json(expected_payload, sizeof(expected_payload), "session",
                                                 &request_body, &request_body_length);
    idroid_http_response_t response{};
    if (result == 0) {
        result = idroid_auth_http_request(server.port(), "POST", "/absinthe-sign", request_body,
                                          request_body_length, "application/json", 1000, &response);
    }
    check("NAC forwards non-empty binary payload", result == 0 && response.status == 200 && payload_ok.load());
    idroid_http_response_free(&response);
    std::free(request_body);

    check("installd and store procs allowed", idroid_auth_process_allowed("installd") && idroid_auth_process_allowed("MobileStore") && idroid_auth_process_allowed("Music"));
    check("Apple auth host gating", idroid_auth_is_apple_auth_host("gsa.apple.com") &&
          idroid_auth_is_apple_auth_host("setup.icloud.com") &&
          idroid_auth_is_apple_auth_host("setup.icloud.com.cn") &&
          idroid_auth_is_apple_auth_host("icloud.com.cn") &&
          idroid_auth_is_apple_auth_host("IDMS.APPLE.COM") &&
          idroid_auth_is_apple_auth_host("store.apple.com") &&
          !idroid_auth_is_apple_auth_host("example.com") &&
          !idroid_auth_is_apple_auth_host("apple.com.example.com"));
}

void test_ports_backoff_roles() {
    static_assert(IDROID_AUTH_DEFAULT_PORT == idroid::apple_auth::kDefaultPort);
    static_assert(IDROID_NAC_DEFAULT_PORT == idroid::apple_auth::kDefaultNacPort);
    static_assert(IDROID_FAIRPLAY_DEFAULT_PORT == idroid::apple_auth::kDefaultFairplayPort);
    setenv("IDROID_APPLE_AUTH_PORT", "23101", 1);
    setenv("IDROID_APPLE_NAC_PORT", "23102", 1);
    check("Guest honors kernel port variables", idroid_auth_port() == 23101 && idroid_nac_port() == 23102);
    unsetenv("IDROID_APPLE_AUTH_PORT");
    unsetenv("IDROID_APPLE_NAC_PORT");
    for (const auto *name : {"akd", "adid", "Preferences", "AppStore", "Setup", "PurpleBuddy",
                             "amsaccountsd", "amsengagementd", "AuthenticationServicesAgent",
                             "jetpackassetd", "GSSCred", "launchd", "other"}) {
        check("Guest and kernel agree on process scope",
              !!idroid_auth_process_allowed(name) == idroid::apple_auth::should_inject(name));
    }
    setenv("IDROID_TEST_PORT", "12345", 1);
    check("Port environment value", idroid_auth_port_from_env("IDROID_TEST_PORT", 6969) == 12345);
    setenv("IDROID_TEST_PORT", "0", 1);
    check("Port zero rejected", idroid_auth_port_from_env("IDROID_TEST_PORT", 6969) == 6969);
    setenv("IDROID_TEST_PORT", "65536", 1);
    check("Port above range rejected", idroid_auth_port_from_env("IDROID_TEST_PORT", 6969) == 6969);
    setenv("IDROID_TEST_PORT", "12x", 1);
    check("Port suffix rejected", idroid_auth_port_from_env("IDROID_TEST_PORT", 6969) == 6969);
    unsetenv("IDROID_TEST_PORT");

    idroid_auth_backoff_t backoff{};
    idroid_auth_backoff_init(&backoff);
    check("Backoff initially ready", idroid_auth_backoff_ready(&backoff, 1000));
    idroid_auth_backoff_failure(&backoff, 1000);
    check("Backoff blocks immediately", !idroid_auth_backoff_ready(&backoff, 1000));
    check("Backoff lasts five seconds", !idroid_auth_backoff_ready(&backoff, 5999) &&
          idroid_auth_backoff_ready(&backoff, 6000));
    idroid_auth_backoff_success(&backoff);
    check("Backoff success clears gate", idroid_auth_backoff_ready(&backoff, 1000));

    check("Apple auth process allowlist", idroid_auth_is_auth_proc("/usr/libexec/akd"));
    check("Store process allowlist", idroid_auth_is_store_proc("appstored"));
    check("GSSCred explicit denylist", idroid_auth_is_denied_proc("GSSCred") &&
          !idroid_auth_process_allowed("GSSCred"));
    check("system daemon denylist", idroid_auth_is_denied_proc("usermanagerd") &&
          idroid_auth_is_denied_proc("logd") && idroid_auth_is_denied_proc("notifyd") &&
          idroid_auth_is_denied_proc("launchd"));
    check("idroid daemon explicit denylist", idroid_auth_is_denied_proc("idroid-daemon") &&
          idroid_auth_is_denied_proc("idroid-installd"));
}

void test_log() {
    const char *tmp = std::getenv("TMPDIR");
    if (!tmp || !*tmp) tmp = access("/data/local/tmp", W_OK) == 0 ? "/data/local/tmp" : "/tmp";
    std::string name = std::string(tmp) + "/idroid-apple-auth-test-XXXXXX";
    char *path = name.data();
    int fd = mkstemp(path);
    if (fd < 0) {
        check("Create log for rotation test", false);
        return;
    }
    close(fd);
    std::string rotated = std::string(path) + ".1";
    unlink(rotated.c_str());
    setenv("IDROID_APPLE_AUTH_LOG", path, 1);
    idroid_auth_set_log_path(path);
    idroid_auth_log("INFO", "email=user@example.com token=secret-token cookie=session-cookie");
    std::ifstream first(path);
    std::string text((std::istreambuf_iterator<char>(first)), std::istreambuf_iterator<char>());
    check("Logger redacts email and credentials", text.find("user@example.com") == std::string::npos &&
          text.find("secret-token") == std::string::npos && text.find("session-cookie") == std::string::npos &&
          text.find("REDACTED") != std::string::npos);
    std::string large(2000, 'x');
    for (int i = 0; i < 400; ++i) idroid_auth_log("DEBUG", "%s", large.c_str());
    std::ifstream current(path, std::ios::binary | std::ios::ate);
    std::ifstream previous(rotated, std::ios::binary | std::ios::ate);
    check("Logger rotates at 512 KiB", current.good() && previous.good() &&
          current.tellg() <= static_cast<std::streamoff>(IDROID_AUTH_LOG_LIMIT) &&
          previous.tellg() <= static_cast<std::streamoff>(IDROID_AUTH_LOG_LIMIT));
    unlink(path);
    unlink(rotated.c_str());
    unsetenv("IDROID_APPLE_AUTH_LOG");
    idroid_auth_set_log_path(nullptr);
}

} // namespace

int main() {
    test_http();
    test_connection_refused();
    test_json();
    test_nac_payload_and_hosts();
    test_ports_backoff_roles();
    test_log();
    if (failures != 0) {
        std::cerr << failures << " appleauth protocol tests failed\n";
        return 1;
    }
    std::cout << "all appleauth protocol tests passed\n";
    return 0;
}
