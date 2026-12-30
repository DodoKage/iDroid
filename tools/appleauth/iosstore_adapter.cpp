// SPDX-License-Identifier: GPL-3.0-or-later

#include "appleauth.hpp"

#if defined(IDROID_APPLEAUTH_HAS_IOSSTORE)
#include "core/error.h"
#include "core/http.h"
#include "core/io.h"

#include <algorithm>
#include <charconv>
#include <memory>
#include <utility>

namespace idroid::appleauth {
namespace {

class BufferedResponse final : public ipa::http::StreamResponse {
  public:
    explicit BufferedResponse(ipa::http::Response response) : body_(std::move(response.body)) {
        status = response.status;
        url = std::move(response.url);
        headers = std::move(response.headers);
        content_length = response.content_length;
    }

    size_t read(std::uint8_t* buffer, size_t size) override {
        const auto count = std::min(size, body_.size() - position_);
        if (count != 0) std::copy_n(body_.data() + position_, count, buffer);
        position_ += count;
        return count;
    }

    void cancel() override { position_ = body_.size(); }

  private:
    ipa::Bytes body_;
    std::size_t position_ = 0;
};

class IpaHttpAdapter final : public ipa::http::Client {
  public:
    explicit IpaHttpAdapter(std::shared_ptr<HttpTransport> transport)
        : transport_(std::move(transport)) {}

    ipa::http::Response send(const ipa::http::Request& request, size_t max_body) override {
        TransportRequest wire;
        wire.method = request.method;
        wire.url = request.url;
        for (const auto& [name, value] : request.headers.items()) wire.headers[name] = value;
        if (request.body) wire.body.assign(request.body->begin(), request.body->end());

        TransportResponse response;
        try {
            response = transport_->request(wire);
        } catch (const std::exception& e) {
            throw ipa::http::network_error(e.what(), "other");
        }
        if (response.body.size() > max_body) {
            ipa::bail("HTTP response exceeds the configured limit");
        }
        ipa::http::Response result;
        result.status = response.status;
        result.url = response.final_url.empty() ? request.url : response.final_url;
        for (const auto& [name, value] : response.headers) result.headers.add(name, value);
        result.body = std::move(response.body);
        if (const auto length = result.headers.get("Content-Length")) {
            std::int64_t parsed = -1;
            const auto res = std::from_chars(length->data(), length->data() + length->size(), parsed);
            if (res.ec == std::errc{} && res.ptr == length->data() + length->size() && parsed >= 0) {
                result.content_length = parsed;
            }
        }
        if (result.content_length < 0) {
            result.content_length = static_cast<std::int64_t>(result.body.size());
        }
        ipa::http::add_bytes_received(result.body.size());
        return result;
    }

    std::unique_ptr<ipa::http::StreamResponse> open(const ipa::http::Request& request) override {
        auto response = send(request, 64ULL << 20);
        return std::make_unique<BufferedResponse>(std::move(response));
    }

  private:
    std::shared_ptr<HttpTransport> transport_;
};

}  // namespace

void install_iosstore_http_client(std::shared_ptr<HttpTransport> transport) {
    ipa::http::set_client(std::make_shared<IpaHttpAdapter>(std::move(transport)));
}

}  // namespace idroid::appleauth
#else
namespace idroid::appleauth {
void install_iosstore_http_client(std::shared_ptr<HttpTransport>) {}
}  // namespace idroid::appleauth
#endif
