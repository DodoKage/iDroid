// SPDX-License-Identifier: GPL-3.0-or-later

#include "appleauth.hpp"

#include <charconv>
#include <cstdlib>
#include <iostream>
#include <string>
#include <string_view>

#include <sys/stat.h>

namespace {

using idroid::appleauth::Daemon;
using idroid::appleauth::DaemonConfig;

void usage(const char* program) {
    std::cerr << "usage: " << program
              << " [--state-dir DIR] [--port N] [--nac-port N] [--fairplay-port N]"
                 " [--serial SERIAL] [--log-file PATH] [--ca-bundle PATH]"
                 " [--backoff-ms A,B,C,D,E] [--allow-insecure-url] [--reset-identity]\n";
}

std::uint16_t parse_port(std::string_view text) {
    unsigned long value = 0;
    const auto parsed = std::from_chars(text.data(), text.data() + text.size(), value);
    if (parsed.ec != std::errc{} || parsed.ptr != text.data() + text.size() || value > 65535) {
        throw std::invalid_argument("invalid port");
    }
    return static_cast<std::uint16_t>(value);
}

void parse_backoff(std::string_view text, DaemonConfig& config) {
    std::size_t start = 0;
    std::size_t index = 0;
    while (start <= text.size() && index < config.backoff.delays.size()) {
        const auto end = text.find(',', start);
        const auto value = text.substr(start, end == std::string_view::npos ? end : end - start);
        unsigned long milliseconds = 0;
        const auto parsed = std::from_chars(value.data(), value.data() + value.size(), milliseconds);
        if (value.empty() || parsed.ec != std::errc{} || parsed.ptr != value.data() + value.size()) {
            throw std::invalid_argument("invalid backoff schedule");
        }
        config.backoff.delays[index++] = std::chrono::milliseconds(milliseconds);
        if (end == std::string_view::npos) break;
        if (index == config.backoff.delays.size()) throw std::invalid_argument("invalid backoff schedule");
        start = end + 1;
    }
    if (index != config.backoff.delays.size()) throw std::invalid_argument("invalid backoff schedule");
}

std::filesystem::path default_state_dir() {
    if (const char* home = std::getenv("HOME"); home && *home) {
        return std::filesystem::path(home) / ".local" / "state" / "idroid-appleauth";
    }
    return "/data/local/tmp/idroid-appleauth";
}

} // namespace

int main(int argc, char** argv) {
    umask(0077);
    DaemonConfig config;
    config.state_dir = default_state_dir();
    bool reset = false;
    try {
        for (int index = 1; index < argc; ++index) {
            const std::string_view argument(argv[index]);
            auto next = [&](std::string_view option) -> std::string {
                if (index + 1 >= argc) throw std::invalid_argument(std::string(option) + " needs a value");
                return argv[++index];
            };
            if (argument == "--state-dir") {
                config.state_dir = next(argument);
            } else if (argument == "--port") {
                config.port = parse_port(next(argument));
            } else if (argument == "--nac-port") {
                config.nac_port = parse_port(next(argument));
            } else if (argument == "--fairplay-port") {
                config.fairplay_port = parse_port(next(argument));
            } else if (argument == "--serial") {
                config.serial = next(argument);
            } else if (argument == "--log-file") {
                config.log_file = next(argument);
            } else if (argument == "--ca-bundle") {
                config.ca_bundle = next(argument);
            } else if (argument == "--backoff-ms") {
                parse_backoff(next(argument), config);
            } else if (argument == "--allow-insecure-url") {
                config.allow_insecure_url = true;
            } else if (argument == "--reset-identity") {
                reset = true;
            } else if (argument == "--help" || argument == "-h") {
                usage(argv[0]);
                return 0;
            } else {
                usage(argv[0]);
                return 2;
            }
        }
        Daemon daemon(config);
        if (reset) {
            daemon.reset_identity();
            return 0;
        }
        return daemon.serve();
    } catch (const std::exception& error) {
        std::cerr << "idroid-appleauth: " << error.what() << '\n';
        return 1;
    }
}
