// SPDX-License-Identifier: GPL-3.0-or-later
//
// Standalone on-device Absinthe / NAC qualification signer for iDroid.
// Architecture adapted from GPL-3.0-or-later tiann/iauth (src/idroid_nacd.mm)
// and MIT WindySha/iOSStore (core/emu/assets/sap), ported to pure cross-platform
// C++20 + Mbed TLS + Unicorn ARM64 for Linux and Android arm64.

#include "appleauth.hpp"

#if defined(IDROID_APPLEAUTH_HAS_IOSSTORE) && defined(IDROID_APPLEAUTH_HAS_UNICORN)
#include "assets/dyld_export.h"
#include "assets/sap_archive.h"
#include "assets/sap_remote.h"
#include "assets/sap_system_os.h"
#include "core/bytes.h"
#include "core/crypto.h"
#include "core/error.h"
#include "core/fs.h"
#include "core/http.h"
#include "core/json.h"
#include "emu/unicorn_engine.h"
#include "sap/machimage.h"
#include "sap/sap_machine.h"
#include "sap/sap_prelinked.h"
#include "sap/sap_shims.h"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <random>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace idroid::appleauth {
namespace {

using namespace ipa;

constexpr const char* kAppleAccountImagePath =
    "/System/Library/PrivateFrameworks/AppleAccount.framework/Versions/A/AppleAccount";
constexpr std::size_t kAppleAccountExpectedSize = 4771992;
constexpr std::string_view kAppleAccountSha256 =
    "3ce4f8abcfadbd1728983b7f55b23098ef2ac14a3ea6f821d43e47dd79bbd145";
constexpr const char* kNacCertUrl = "https://setup.icloud.com/setup/qualify/cert?ver=P3.13.0";
constexpr const char* kNacSessionUrl = "https://setup.icloud.com/setup/qualify/session";
constexpr auto kSessionTtl = std::chrono::seconds(540);

std::uint32_t random_uniform_u32(std::uint32_t upper) {
    if (upper <= 1) return 0;
    std::random_device rd;
    std::uniform_int_distribution<std::uint32_t> dist(0, upper - 1);
    return dist(rd);
}

std::string format_uuid_v4(const std::array<std::uint8_t, 32>& d) {
    std::array<std::uint8_t, 16> u{};
    std::copy_n(d.begin(), 16, u.begin());
    u[6] = static_cast<std::uint8_t>((u[6] & 0x0fu) | 0x40u);
    u[8] = static_cast<std::uint8_t>((u[8] & 0x3fu) | 0x80u);
    char buf[40];
    std::snprintf(buf, sizeof(buf),
                  "%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X",
                  u[0], u[1], u[2], u[3], u[4], u[5], u[6], u[7],
                  u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]);
    return buf;
}

struct SyntheticIdentity {
    std::string os_version = "26A434";
    std::uint32_t os_revision = 199506u;
    std::string hw_model = "Mac14,2";
    std::string platform_uuid;
    std::string boot_uuid;
    std::string serial_number;
    std::string mlb;
    std::array<std::uint8_t, 4> board_id = {0x04, 0x00, 0x00, 0x00};
    std::array<std::uint8_t, 6> wifi_mac = {};
    std::array<std::uint8_t, 8> ecid_le = {};
    std::string unique_device_id;

    static SyntheticIdentity derive(const std::string& device_id, const std::string& hw_hex) {
        SyntheticIdentity out;
        std::string hw_lower = hw_hex;
        for (char& c : hw_lower) {
            if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
        }
        const std::string seed = hw_lower + ":" + device_id + ":nac-arm64-v1";
        const auto d1 = crypto::sha256(BytesView(reinterpret_cast<const std::uint8_t*>(seed.data()), seed.size()));
        const std::string seed2 = seed + ":2";
        const auto d2 = crypto::sha256(BytesView(reinterpret_cast<const std::uint8_t*>(seed2.data()), seed2.size()));

        out.platform_uuid = device_id.empty() ? format_uuid_v4(d1) : device_id;
        out.boot_uuid = format_uuid_v4(d1);

        static constexpr char kAlpha[] = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
        char ser[11];
        for (int i = 0; i < 10; ++i) ser[i] = kAlpha[d1[16 + i] & 31u];
        ser[10] = '\0';
        out.serial_number = ser;

        char mlb_buf[18];
        mlb_buf[0] = 'C';
        mlb_buf[1] = '0';
        mlb_buf[2] = '2';
        for (int i = 0; i < 14; ++i) mlb_buf[3 + i] = kAlpha[d2[i] & 31u];
        mlb_buf[17] = '\0';
        out.mlb = mlb_buf;

        out.wifi_mac = {0x02, d2[14], d2[15], d2[16], d2[17], d2[18]};

        std::uint64_t ecid = 0;
        for (int i = 0; i < 7; ++i) {
            ecid = (ecid << 8) | static_cast<std::uint64_t>(d2[19 + i]);
        }
        if (ecid == 0) ecid = 1ULL;
        for (int i = 0; i < 8; ++i) {
            out.ecid_le[i] = static_cast<std::uint8_t>((ecid >> (i * 8)) & 0xffu);
        }
        char udid[32];
        std::snprintf(udid, sizeof(udid), "00008112-%016llX", static_cast<unsigned long long>(ecid));
        out.unique_device_id = udid;
        return out;
    }
};

struct NacExtraShims {
    static constexpr std::uint64_t kBase = 0x0000210000000000ULL;
    static constexpr std::uint64_t kSize = 0x10000ULL;
    static constexpr std::uint64_t kSlotSize = 16;

    using Fn = std::function<void(const emu::HookContext&)>;
    std::map<std::string, std::uint64_t> by_name;
    std::vector<std::pair<std::string, Fn>> slots;
    std::uint64_t malloc_addr = 0;

    static std::string read_cstr(const emu::HookContext& ctx, std::uint64_t addr, std::size_t max_len = 4096) {
        if (addr == 0) return {};
        std::string out;
        for (std::size_t off = 0; off < max_len;) {
            const std::uint64_t p = addr + off;
            const std::size_t chunk = std::min<std::size_t>(4096 - (p & 4095), max_len - off);
            const Bytes b = ctx.mem_read(p, chunk);
            for (const std::uint8_t c : b) {
                if (c == 0) return out;
                out.push_back(static_cast<char>(c));
            }
            off += chunk;
        }
        return out;
    }

    std::uint64_t add(const std::string& name, Fn fn) {
        if (const auto it = by_name.find(name); it != by_name.end()) return it->second;
        const std::uint64_t addr = kBase + slots.size() * kSlotSize;
        by_name.emplace(name, addr);
        slots.emplace_back(name, std::move(fn));
        return addr;
    }

    void install(emu::Engine& engine) {
        engine.mem_map(kBase, kSize);
        Bytes code(kSize, 0);
        for (std::size_t off = 0; off < kSize; off += kSlotSize) {
            store_le32(code.data() + off, 0xd65f03c0u);  // RET
        }
        engine.mem_write(kBase, code);
        engine.add_code_hook(kBase, kBase + kSize - 1,
                             [this](const emu::HookContext& ctx, std::uint64_t addr, std::uint32_t) {
                                 const std::uint64_t idx = (addr - kBase) / kSlotSize;
                                 if (idx >= slots.size()) bail("unknown extra NAC shim slot");
                                 slots[idx].second(ctx);
                             });
    }
};

class Arm64NacMachine {
  public:
    Arm64NacMachine(const Bytes& image_bytes, SyntheticIdentity identity)
        : identity_(std::move(identity)) {
        sap::Image image = sap::Image::open("AppleAccount", image_bytes);
        fn_init_ = image.export_address("_KxmB0CKvgWt", image.base());
        fn_keyest_ = image.export_address("_nDYmeMqvWb", image.base());
        fn_sign_ = image.export_address("_t1BoNctgaUu66", image.base());
        fn_dispose_ = image.export_address("_IW1PcFszqNK", image.base());
        fn_free_ = image.export_address("_Be81a395Bf0", image.base());

        shims_.install(machine_.engine());
        extra_.malloc_addr = shims_.resolve("_malloc");

        constexpr std::uint64_t kExtraDataBase = 0x0000210100000000ULL;
        machine_.engine().mem_map(kExtraDataBase, 4096);
        {
            Bytes z(4096, 0);
            machine_.engine().mem_write(kExtraDataBase, z);
        }
        const std::uint64_t kIoMainPortValAddr = kExtraDataBase + 0x00;
        const std::uint64_t kCfAllocDefValAddr = kExtraDataBase + 0x10;
        const std::uint64_t kCfAllocNullValAddr = kExtraDataBase + 0x20;
        constexpr std::uint64_t sha256_di_addr = kExtraDataBase + 0x100;

        extra_.add("_malloc_type_malloc", [this](const emu::HookContext& ctx) {
            ctx.reg_write(emu::REG_PC, extra_.malloc_addr);
        });
        extra_.add("___memcpy_chk", [](const emu::HookContext& ctx) {
            const std::uint64_t dst = ctx.reg_read(emu::REG_X0);
            const std::uint64_t src = ctx.reg_read(emu::REG_X0 + 1);
            const std::uint64_t len = ctx.reg_read(emu::REG_X0 + 2);
            if (len > 0) ctx.mem_write(dst, ctx.mem_read(src, static_cast<std::size_t>(len)));
            ctx.reg_write(emu::REG_X0, dst);
        });
        extra_.add("___memset_chk", [](const emu::HookContext& ctx) {
            const std::uint64_t dst = ctx.reg_read(emu::REG_X0);
            const std::uint8_t val = static_cast<std::uint8_t>(ctx.reg_read(emu::REG_X0 + 1) & 0xffu);
            const std::uint64_t len = ctx.reg_read(emu::REG_X0 + 2);
            if (len > 0) {
                Bytes tmp(static_cast<std::size_t>(len), val);
                ctx.mem_write(dst, tmp);
            }
            ctx.reg_write(emu::REG_X0, dst);
        });
        extra_.add("___strcpy_chk", [](const emu::HookContext& ctx) {
            const std::uint64_t dst = ctx.reg_read(emu::REG_X0);
            const std::string s = NacExtraShims::read_cstr(ctx, ctx.reg_read(emu::REG_X0 + 1));
            Bytes b(s.begin(), s.end());
            b.push_back(0);
            ctx.mem_write(dst, b);
            ctx.reg_write(emu::REG_X0, dst);
        });
        extra_.add("_strlen", [](const emu::HookContext& ctx) {
            ctx.reg_write(emu::REG_X0, NacExtraShims::read_cstr(ctx, ctx.reg_read(emu::REG_X0)).size());
        });
        extra_.add("__platform_strnlen", [](const emu::HookContext& ctx) {
            const std::uint64_t maxlen = ctx.reg_read(emu::REG_X0 + 1);
            const std::string s = NacExtraShims::read_cstr(
                ctx, ctx.reg_read(emu::REG_X0),
                static_cast<std::size_t>(std::min<std::uint64_t>(maxlen, 65536)));
            ctx.reg_write(emu::REG_X0, std::min<std::uint64_t>(s.size(), maxlen));
        });
        extra_.add("_time", [](const emu::HookContext& ctx) {
            const std::uint64_t out = ctx.reg_read(emu::REG_X0);
            const std::uint64_t now = static_cast<std::uint64_t>(std::time(nullptr));
            if (out != 0) {
                std::uint8_t b[8];
                store_le64(b, now);
                ctx.mem_write(out, BytesView(b, 8));
            }
            ctx.reg_write(emu::REG_X0, now);
        });
        extra_.add("_arc4random_uniform", [](const emu::HookContext& ctx) {
            const std::uint32_t upper = static_cast<std::uint32_t>(ctx.reg_read(emu::REG_X0));
            ctx.reg_write(emu::REG_X0, random_uniform_u32(upper));
        });
        extra_.add("_getpid", [](const emu::HookContext& ctx) { ctx.reg_write(emu::REG_X0, 1234); });
        extra_.add("_proc_pidpath", [](const emu::HookContext& ctx) {
            const std::uint64_t buf = ctx.reg_read(emu::REG_X0 + 1);
            const std::uint32_t bufsz = static_cast<std::uint32_t>(ctx.reg_read(emu::REG_X0 + 2));
            const std::string p = kAppleAccountImagePath;
            if (buf != 0 && bufsz > p.size()) {
                Bytes b(p.begin(), p.end());
                b.push_back(0);
                ctx.mem_write(buf, b);
                ctx.reg_write(emu::REG_X0, p.size());
            } else {
                ctx.reg_write(emu::REG_X0, 0);
            }
        });
        extra_.add("_sysctlbyname", [this](const emu::HookContext& ctx) {
            const std::string name = NacExtraShims::read_cstr(ctx, ctx.reg_read(emu::REG_X0));
            const std::uint64_t oldp = ctx.reg_read(emu::REG_X0 + 1);
            const std::uint64_t oldlenp = ctx.reg_read(emu::REG_X0 + 2);
            const std::uint64_t avail = oldlenp ? le64(ctx.mem_read(oldlenp, 8).data()) : 0;
            auto write_bytes = [&](BytesView b) -> bool {
                if (oldlenp == 0) return false;
                if (oldp != 0) {
                    if (avail < b.size()) return false;
                    ctx.mem_write(oldp, b);
                }
                std::uint8_t lbuf[8];
                store_le64(lbuf, b.size());
                ctx.mem_write(oldlenp, BytesView(lbuf, 8));
                return true;
            };
            if (name == "kern.osrevision") {
                std::uint8_t v[4];
                store_le32(v, identity_.os_revision);
                ctx.reg_write(emu::REG_X0, write_bytes(BytesView(v, 4)) ? 0 : UINT64_MAX);
                return;
            }
            if (name == "kern.hv_vmm_present") {
                std::uint8_t v[4] = {};
                ctx.reg_write(emu::REG_X0, write_bytes(BytesView(v, 4)) ? 0 : UINT64_MAX);
                return;
            }
            std::string answer;
            if (name == "kern.osversion") answer = identity_.os_version;
            else if (name == "hw.model") answer = identity_.hw_model;
            else if (name == "hw.machine") answer = "arm64";
            else if (name == "hw.targettype") answer = "J413";
            else if (name == "kern.osrelease") answer = "27.0.0";
            else if (name == "kern.osproductversion") answer = "27.0.1";
            else if (name == "kern.ostype") answer = "Darwin";
            if (!answer.empty()) {
                Bytes b(answer.begin(), answer.end());
                b.push_back(0);
                ctx.reg_write(emu::REG_X0, write_bytes(b) ? 0 : UINT64_MAX);
                return;
            }
            ctx.reg_write(emu::REG_X0, UINT64_MAX);
        });
        extra_.add("___snprintf_chk", [](const emu::HookContext& ctx) {
            const std::uint64_t dst = ctx.reg_read(emu::REG_X0);
            const std::uint64_t maxlen = ctx.reg_read(emu::REG_X0 + 1);
            const std::string fmt = NacExtraShims::read_cstr(ctx, ctx.reg_read(emu::REG_X0 + 4));
            std::string result;
            if (fmt == "%s") {
                const std::uint64_t arg0 = le64(ctx.mem_read(ctx.reg_read(emu::REG_SP), 8).data());
                result = NacExtraShims::read_cstr(ctx, arg0);
            }
            if (dst != 0 && maxlen > 0) {
                const std::size_t n = std::min<std::size_t>(result.size(), static_cast<std::size_t>(maxlen - 1));
                Bytes b(result.begin(), result.begin() + static_cast<std::ptrdiff_t>(n));
                b.push_back(0);
                ctx.mem_write(dst, b);
            }
            ctx.reg_write(emu::REG_X0, result.size());
        });
        extra_.add("_sscanf", [](const emu::HookContext& ctx) {
            const std::string str = NacExtraShims::read_cstr(ctx, ctx.reg_read(emu::REG_X0));
            const std::string fmt = NacExtraShims::read_cstr(ctx, ctx.reg_read(emu::REG_X0 + 1));
            if (fmt == "%2x" || fmt == "%02x" || fmt == "%x") {
                const std::uint64_t out_ptr = le64(ctx.mem_read(ctx.reg_read(emu::REG_SP), 8).data());
                unsigned int val = 0;
                const int n = std::sscanf(str.c_str(), fmt.c_str(), &val);
                if (n == 1 && out_ptr != 0) {
                    std::uint8_t b[4];
                    store_le32(b, val);
                    ctx.mem_write(out_ptr, BytesView(b, 4));
                }
                ctx.reg_write(emu::REG_X0, static_cast<std::uint64_t>(n));
                return;
            }
            ctx.reg_write(emu::REG_X0, 0);
        });
        extra_.add("_IOMasterPort", [](const emu::HookContext& ctx) {
            const std::uint64_t out = ctx.reg_read(emu::REG_X0 + 1);
            if (out != 0) {
                std::uint8_t z[4] = {};
                ctx.mem_write(out, BytesView(z, 4));
            }
            ctx.reg_write(emu::REG_X0, 0);
        });
        extra_.add("_IOServiceMatching", [this](const emu::HookContext& ctx) {
            const std::uint32_t h = next_io_id_++;
            io_objs_[h] = NacExtraShims::read_cstr(ctx, ctx.reg_read(emu::REG_X0));
            ctx.reg_write(emu::REG_X0, h);
        });
        extra_.add("_IOServiceGetMatchingServices", [](const emu::HookContext& ctx) {
            const std::uint64_t out = ctx.reg_read(emu::REG_X0 + 2);
            if (out != 0) {
                std::uint8_t b[4];
                store_le32(b, 0x2001u);
                ctx.mem_write(out, BytesView(b, 4));
            }
            ctx.reg_write(emu::REG_X0, 0);
        });
        extra_.add("_IOIteratorNext", [](const emu::HookContext& ctx) { ctx.reg_write(emu::REG_X0, 0); });
        extra_.add("_IORegistryEntryFromPath", [this](const emu::HookContext& ctx) {
            const std::uint32_t h = next_io_id_++;
            io_objs_[h] = NacExtraShims::read_cstr(ctx, ctx.reg_read(emu::REG_X0 + 1));
            ctx.reg_write(emu::REG_X0, h);
        });
        extra_.add("_IORegistryEntryCreateCFProperty", [this](const emu::HookContext& ctx) {
            const std::uint64_t key_cf = ctx.reg_read(emu::REG_X0 + 1);
            std::string kname;
            if (const auto it = cf_objs_.find(key_cf); it != cf_objs_.end()) {
                kname.assign(it->second.data.begin(), it->second.data.end());
            }
            if (kname == "IOPlatformUUID") {
                ctx.reg_write(emu::REG_X0, make_cf_string(identity_.platform_uuid));
            } else if (kname == "IOPlatformSerialNumber" || kname == "serial-number") {
                ctx.reg_write(emu::REG_X0, make_cf_string(identity_.serial_number));
            } else if (kname == "boot-uuid") {
                Bytes b(identity_.boot_uuid.begin(), identity_.boot_uuid.end());
                b.push_back(0);
                ctx.reg_write(emu::REG_X0, make_cf_data(std::move(b)));
            } else if (kname == "mac-address-wifi0") {
                ctx.reg_write(emu::REG_X0,
                              make_cf_data(Bytes(identity_.wifi_mac.begin(), identity_.wifi_mac.end())));
            } else if (kname == "mlb-serial-number") {
                Bytes b(identity_.mlb.begin(), identity_.mlb.end());
                b.push_back(0);
                ctx.reg_write(emu::REG_X0, make_cf_data(std::move(b)));
            } else if (kname == "unique-chip-id") {
                ctx.reg_write(emu::REG_X0,
                              make_cf_data(Bytes(identity_.ecid_le.begin(), identity_.ecid_le.end())));
            } else if (kname == "board-id") {
                ctx.reg_write(emu::REG_X0,
                              make_cf_data(Bytes(identity_.board_id.begin(), identity_.board_id.end())));
            } else {
                // Omit IOPower:/ kext-bound keys so AppleAccount emits bitmask 0x03.
                ctx.reg_write(emu::REG_X0, 0);
            }
        });
        extra_.add("_IOServiceOpen", [](const emu::HookContext& ctx) { ctx.reg_write(emu::REG_X0, 0xe00002c2ULL); });
        extra_.add("_IOConnectCallStructMethod",
                   [](const emu::HookContext& ctx) { ctx.reg_write(emu::REG_X0, 0xe00002c2ULL); });
        extra_.add("_IOObjectRelease", [this](const emu::HookContext& ctx) {
            io_objs_.erase(static_cast<std::uint32_t>(ctx.reg_read(emu::REG_X0)));
            ctx.reg_write(emu::REG_X0, 0);
        });

        extra_.add("_CFStringCreateWithCString", [this](const emu::HookContext& ctx) {
            ctx.reg_write(emu::REG_X0,
                          make_cf_string(NacExtraShims::read_cstr(ctx, ctx.reg_read(emu::REG_X0 + 1))));
        });
        extra_.add("_CFStringCreateWithCStringNoCopy", [this](const emu::HookContext& ctx) {
            ctx.reg_write(emu::REG_X0,
                          make_cf_string(NacExtraShims::read_cstr(ctx, ctx.reg_read(emu::REG_X0 + 1))));
        });
        extra_.add("_CFGetTypeID", [this](const emu::HookContext& ctx) {
            const auto it = cf_objs_.find(ctx.reg_read(emu::REG_X0));
            ctx.reg_write(emu::REG_X0, it != cf_objs_.end() ? it->second.type_id : 0);
        });
        extra_.add("_CFStringGetTypeID", [](const emu::HookContext& ctx) { ctx.reg_write(emu::REG_X0, 7); });
        extra_.add("_CFDataGetTypeID", [](const emu::HookContext& ctx) { ctx.reg_write(emu::REG_X0, 19); });
        extra_.add("_CFStringGetLength", [this](const emu::HookContext& ctx) {
            const auto it = cf_objs_.find(ctx.reg_read(emu::REG_X0));
            ctx.reg_write(emu::REG_X0, it != cf_objs_.end() ? it->second.data.size() : 0);
        });
        extra_.add("_CFStringGetMaximumSizeForEncoding", [](const emu::HookContext& ctx) {
            const std::uint64_t len = ctx.reg_read(emu::REG_X0);
            const std::uint32_t enc = static_cast<std::uint32_t>(ctx.reg_read(emu::REG_X0 + 1));
            const std::uint64_t mult = (enc == 0 || enc == 0x0600 || enc == 0x0201) ? 1 : 3;
            ctx.reg_write(emu::REG_X0, len * mult);
        });
        extra_.add("_CFStringGetCString", [this](const emu::HookContext& ctx) {
            const auto it = cf_objs_.find(ctx.reg_read(emu::REG_X0));
            const std::uint64_t dst = ctx.reg_read(emu::REG_X0 + 1);
            const std::uint64_t bufsz = ctx.reg_read(emu::REG_X0 + 2);
            if (it == cf_objs_.end() || dst == 0 || bufsz <= it->second.data.size()) {
                ctx.reg_write(emu::REG_X0, 0);
                return;
            }
            Bytes b = it->second.data;
            b.push_back(0);
            ctx.mem_write(dst, b);
            ctx.reg_write(emu::REG_X0, 1);
        });
        extra_.add("_CFDataGetLength", [this](const emu::HookContext& ctx) {
            const auto it = cf_objs_.find(ctx.reg_read(emu::REG_X0));
            ctx.reg_write(emu::REG_X0, it != cf_objs_.end() ? it->second.data.size() : 0);
        });
        extra_.add("_CFDataGetBytes", [this](const emu::HookContext& ctx) {
            const auto it = cf_objs_.find(ctx.reg_read(emu::REG_X0));
            const std::uint64_t loc = ctx.reg_read(emu::REG_X0 + 1);
            const std::uint64_t len = ctx.reg_read(emu::REG_X0 + 2);
            const std::uint64_t dst = ctx.reg_read(emu::REG_X0 + 3);
            if (it != cf_objs_.end() && dst != 0 && loc + len <= it->second.data.size() && len > 0) {
                ctx.mem_write(dst, BytesView(it->second.data.data() + loc, static_cast<std::size_t>(len)));
            }
        });
        extra_.add("_CFRelease", [this](const emu::HookContext& ctx) {
            cf_objs_.erase(ctx.reg_read(emu::REG_X0));
        });

        const std::uint64_t ccsha256_final_shim = extra_.add("_ccsha256_final", [this](const emu::HookContext& ctx) {
            const std::uint64_t c = ctx.reg_read(emu::REG_X0 + 1);
            const std::uint64_t out = ctx.reg_read(emu::REG_X0 + 2);
            const auto digest = sha256_ctxs_[c].finish();
            ctx.mem_write(out, BytesView(digest.data(), digest.size()));
            sha256_ctxs_.erase(c);
        });
        {
            std::uint8_t di[96] = {};
            store_le64(di + 0, 32);
            store_le64(di + 8, 32);
            store_le64(di + 16, 64);
            store_le64(di + 24, 11);
            store_le64(di + 56, ccsha256_final_shim);
            machine_.engine().mem_write(sha256_di_addr, BytesView(di, sizeof(di)));
        }
        extra_.add("_ccsha256_di",
                   [](const emu::HookContext& ctx) { ctx.reg_write(emu::REG_X0, sha256_di_addr); });
        extra_.add("_ccdigest_init", [this](const emu::HookContext& ctx) {
            sha256_ctxs_[ctx.reg_read(emu::REG_X0 + 1)] = crypto::Sha256();
        });
        extra_.add("_ccdigest_update", [this](const emu::HookContext& ctx) {
            const std::uint64_t c = ctx.reg_read(emu::REG_X0 + 1);
            const std::uint64_t len = ctx.reg_read(emu::REG_X0 + 2);
            const std::uint64_t data = ctx.reg_read(emu::REG_X0 + 3);
            if (len > 0) sha256_ctxs_[c].update(ctx.mem_read(data, static_cast<std::size_t>(len)));
        });
        extra_.add("_MGCopyAnswer", [this](const emu::HookContext& ctx) {
            const std::uint64_t key_cf = ctx.reg_read(emu::REG_X0);
            std::string kname;
            if (const auto it = cf_objs_.find(key_cf); it != cf_objs_.end()) {
                kname.assign(it->second.data.begin(), it->second.data.end());
            } else if (key_cf != 0) {
                try {
                    kname = NacExtraShims::read_cstr(ctx, le64(ctx.mem_read(key_cf + 16, 8).data()));
                } catch (...) {
                }
            }
            if (kname == "UniqueDeviceID") {
                ctx.reg_write(emu::REG_X0, make_cf_string(identity_.unique_device_id));
            } else if (kname == "HardwareUUID") {
                ctx.reg_write(emu::REG_X0, make_cf_string(identity_.platform_uuid));
            } else if (kname == "SerialNumber") {
                ctx.reg_write(emu::REG_X0, make_cf_string(identity_.serial_number));
            } else {
                ctx.reg_write(emu::REG_X0, 0);
            }
        });

        extra_.install(machine_.engine());

        sap::SymbolResolver resolve = [this](const std::string& name) -> std::uint64_t {
            if (const auto it = extra_.by_name.find(name); it != extra_.by_name.end()) return it->second;
            return shims_.resolve(name);
        };
        sap::EngineMemory memory(machine_.engine());

        std::vector<std::pair<std::uint64_t, std::string>> all_funcs;
        for (const auto& [addr, name] : sap::prelinked::kFunctions) all_funcs.emplace_back(addr, name);
        const std::pair<std::uint64_t, const char*> aa_funcs[] = {
            {0x18069373cULL, "_malloc_type_malloc"},
            {0x18071a0a4ULL, "___snprintf_chk"},
            {0x18071aca0ULL, "___memcpy_chk"},
            {0x180721b44ULL, "_time"},
            {0x180723148ULL, "___strcpy_chk"},
            {0x1807257e8ULL, "_sscanf"},
            {0x180727cd4ULL, "_arc4random_uniform"},
            {0x180849164ULL, "_getpid"},
            {0x18084a8fcULL, "_proc_pidpath"},
            {0x180894aa0ULL, "__platform_strnlen"},
            {0x184d6cb74ULL, "_IOServiceOpen"},
            {0x184d6ddb0ULL, "_IOConnectCallStructMethod"},
            {0x184d91264ULL, "_IOMasterPort"},
            {0x1a0103810ULL, "_CFGetTypeID"},
            {0x1a0103900ULL, "_CFRelease"},
            {0x1a0103bf0ULL, "_MGCopyAnswer"},
            {0x1a0104940ULL, "___stack_chk_fail"},
            {0x1a0104e60ULL, "_dispatch_once"},
            {0x1a0104fe0ULL, "_free"},
            {0x1a0105380ULL, "_malloc_type_malloc"},
            {0x1a0106540ULL, "_free"},
            {0x1a0108050ULL, "_CFDataGetBytes"},
            {0x1a0108060ULL, "_CFDataGetLength"},
            {0x1a0108070ULL, "_CFDataGetTypeID"},
            {0x1a010b480ULL, "_CFStringGetTypeID"},
            {0x1a010b810ULL, "_IOObjectRelease"},
            {0x1a010b850ULL, "_IORegistryEntryCreateCFProperty"},
            {0x1a010b860ULL, "_IORegistryEntryFromPath"},
            {0x1a010bed0ULL, "_CFStringGetCString"},
            {0x1a010bee0ULL, "_CFStringGetLength"},
            {0x1a010bef0ULL, "_CFStringGetMaximumSizeForEncoding"},
            {0x1a010c070ULL, "_ccdigest_init"},
            {0x1a010c080ULL, "_ccdigest_update"},
            {0x1a010c170ULL, "_ccsha256_di"},
            {0x1a0115f00ULL, "_CFStringCreateWithCStringNoCopy"},
        };
        for (const auto& [addr, name] : aa_funcs) all_funcs.emplace_back(addr, name);

        const std::pair<std::uint64_t, std::uint64_t> extra_slots[] = {
            {0x1e01b0bf0ULL, kCfAllocDefValAddr},
            {0x1e01b0c10ULL, kCfAllocNullValAddr},
            {0x1e01bee30ULL, kIoMainPortValAddr},
        };

        std::set<std::uint64_t> pages;
        for (const auto& [addr, _] : all_funcs) {
            pages.insert(addr & ~0xfffULL);
            pages.insert((addr + 15) & ~0xfffULL);
        }
        for (const auto& [addr, _] : sap::prelinked::kSlots) pages.insert(addr & ~0xfffULL);
        for (const auto& [addr, _] : extra_slots) pages.insert(addr & ~0xfffULL);
        for (const std::uint64_t p : pages) memory.map(p, 4096);
        for (const auto& [addr, name] : all_funcs) {
            std::uint8_t tramp[16];
            store_le32(tramp, 0x58000050u);      // ldr x16, #8
            store_le32(tramp + 4, 0xd61f0200u);  // br x16
            store_le64(tramp + 8, resolve(name));
            memory.write(addr, BytesView(tramp, 16));
        }
        for (const auto& [addr, name] : sap::prelinked::kSlots) {
            std::uint8_t b[8];
            store_le64(b, resolve(name));
            memory.write(addr, BytesView(b, 8));
        }
        for (const auto& [addr, val] : extra_slots) {
            std::uint8_t b[8];
            store_le64(b, val);
            memory.write(addr, BytesView(b, 8));
        }

        image.prepare_prelinked(all_funcs, resolve);
        image.load(memory);
    }

    std::int32_t init(BytesView cert, std::uint64_t& ctx_out, Bytes& req_out) {
        ctx_out = 0;
        req_out.clear();
        machine_.begin_call();
        const std::uint64_t g_cert = machine_.scratch(cert, cert.size());
        const std::uint64_t g_ctx = machine_.scratch({}, 8);
        const std::uint64_t g_req = machine_.scratch({}, 8);
        const std::uint64_t g_req_len = machine_.scratch({}, 4);
        const std::int32_t rc = static_cast<std::int32_t>(
            machine_.invoke(fn_init_, {g_cert, static_cast<std::uint64_t>(cert.size()), g_ctx, g_req, g_req_len}));
        check_shim_fault();
        cf_objs_.clear();
        io_objs_.clear();
        sha256_ctxs_.clear();
        if (rc != 0) return rc;
        const std::uint64_t c = sap::read_u64(machine_, g_ctx);
        const std::uint64_t rp = sap::read_u64(machine_, g_req);
        const std::uint32_t rl = sap::read_u32(machine_, g_req_len);
        if (c == 0 || rp == 0 || rl == 0 || rl > (1u << 20)) return -1;
        req_out = machine_.engine().mem_read(rp, rl);
        machine_.invoke(fn_free_, {rp});
        ctx_out = c;
        return 0;
    }

    std::int32_t key_establishment(std::uint64_t ctx, BytesView session_info) {
        machine_.begin_call();
        const std::uint64_t g_s = machine_.scratch(session_info, session_info.size());
        const std::int32_t rc = static_cast<std::int32_t>(
            machine_.invoke(fn_keyest_, {ctx, g_s, static_cast<std::uint64_t>(session_info.size())}));
        check_shim_fault();
        return rc;
    }

    std::int32_t sign(std::uint64_t ctx, BytesView data, Bytes& sig_out) {
        sig_out.clear();
        machine_.begin_call();
        const std::uint64_t g_in = machine_.scratch(data, std::max<std::size_t>(data.size(), 1));
        const std::uint64_t g_sig = machine_.scratch({}, 8);
        const std::uint64_t g_len = machine_.scratch({}, 4);
        const std::int32_t rc = static_cast<std::int32_t>(
            machine_.invoke(fn_sign_, {ctx, g_in, static_cast<std::uint64_t>(data.size()), g_sig, g_len}));
        check_shim_fault();
        if (rc != 0) return rc;
        const std::uint64_t sp = sap::read_u64(machine_, g_sig);
        const std::uint32_t sl = sap::read_u32(machine_, g_len);
        if (sp == 0 || sl == 0 || sl > (1u << 20)) return -1;
        sig_out = machine_.engine().mem_read(sp, sl);
        machine_.invoke(fn_free_, {sp});
        return 0;
    }

    void dispose(std::uint64_t ctx) {
        if (ctx == 0) return;
        try {
            machine_.begin_call();
            machine_.invoke(fn_dispose_, {ctx});
        } catch (...) {
        }
    }

  private:
    struct CfObj {
        std::uint64_t type_id;
        Bytes data;
    };

    std::uint64_t make_cf_string(const std::string& s) {
        const std::uint64_t h = next_cf_id_++;
        cf_objs_[h] = {7, Bytes(s.begin(), s.end())};
        return h;
    }
    std::uint64_t make_cf_data(Bytes b) {
        const std::uint64_t h = next_cf_id_++;
        cf_objs_[h] = {19, std::move(b)};
        return h;
    }
    void check_shim_fault() {
        if (const auto fault = shims_.take_fault()) bail("NAC shim fault: " + *fault);
    }

    SyntheticIdentity identity_;
    sap::GuestMachine machine_;
    sap::SapShims shims_;
    NacExtraShims extra_;
    std::map<std::uint64_t, CfObj> cf_objs_;
    std::uint64_t next_cf_id_ = 0x70000001ULL;
    std::map<std::uint32_t, std::string> io_objs_;
    std::uint32_t next_io_id_ = 0x3001u;
    std::map<std::uint64_t, crypto::Sha256> sha256_ctxs_;
    std::uint64_t fn_init_ = 0;
    std::uint64_t fn_keyest_ = 0;
    std::uint64_t fn_sign_ = 0;
    std::uint64_t fn_dispose_ = 0;
    std::uint64_t fn_free_ = 0;
};

class Arm64NacEngine final : public NacSigner {
  public:
    Arm64NacEngine(std::shared_ptr<HttpTransport> transport,
                   std::string device_id,
                   std::string hardware_hex,
                   std::filesystem::path state_dir)
        : transport_(std::move(transport)),
          device_id_(std::move(device_id)),
          hardware_hex_(std::move(hardware_hex)),
          apple_account_(std::move(state_dir) / "AppleAccount_26A434") {}

    ~Arm64NacEngine() override {
        std::lock_guard lock(mutex_);
        teardown_session_locked();
        machine_.reset();
    }

    NacResult sign(const std::vector<std::uint8_t>& input) override {
        std::lock_guard lock(mutex_);
        try {
            return sign_locked(input);
        } catch (...) {
            if (!machine_) throw;
            teardown_session_locked();
            return sign_locked(input);
        }
    }

  private:
    void teardown_session_locked() {
        if (nac_ctx_ != 0 && machine_) {
            machine_->dispose(nac_ctx_);
        }
        nac_ctx_ = 0;
        session_info_.clear();
        established_at_ = {};
    }

    Bytes ensure_apple_account_locked() {
        if (std::filesystem::is_regular_file(apple_account_)) {
            try {
                const auto cached = ipa::fs::read_file(apple_account_.c_str(), kAppleAccountExpectedSize + 1);
                if (cached.size() == kAppleAccountExpectedSize &&
                    crypto::sha256_hex(cached) == kAppleAccountSha256) {
                    return cached;
                }
            } catch (...) {
            }
            std::error_code ec;
            std::filesystem::remove(apple_account_, ec);
        }
        install_iosstore_http_client(transport_);
        auto restore = assets::detail::PinnedRestore::open();
        auto cache = assets::detail::SystemOsCache::open(restore);
        Bytes exported = assets::detail::export_image(cache, kAppleAccountImagePath);
        if (exported.size() != kAppleAccountExpectedSize ||
            crypto::sha256_hex(exported) != kAppleAccountSha256) {
            bail("AppleAccount_26A434 checksum mismatch");
        }
        std::error_code ec;
        std::filesystem::create_directories(apple_account_.parent_path(), ec);
        if (!ec) {
            ipa::fs::write_atomic(apple_account_.c_str(), exported, 0600);
        }
        return exported;
    }

    void ensure_session_locked() {
        const auto now = std::chrono::steady_clock::now();
        if (machine_ && nac_ctx_ != 0 && !session_info_.empty() && (now - established_at_) < kSessionTtl) {
            return;
        }
        if (!machine_) {
            const Bytes image_bytes = ensure_apple_account_locked();
            auto ident = SyntheticIdentity::derive(device_id_, hardware_hex_);
            machine_ = std::make_unique<Arm64NacMachine>(image_bytes, std::move(ident));
        }
        teardown_session_locked();

        if (cached_cert_.empty()) {
            const auto resp = transport_->request({"GET", kNacCertUrl, {}, {}});
            if (resp.status != 200 || resp.body.size() < 100) {
                throw std::runtime_error("qualify/cert failed HTTP " + std::to_string(resp.status));
            }
            cached_cert_ = resp.body;
        }

        std::uint64_t ctx = 0;
        Bytes req_bytes;
        const std::int32_t init_rc = machine_->init(cached_cert_, ctx, req_bytes);
        if (init_rc != 0 || ctx == 0 || req_bytes.empty()) {
            cached_cert_.clear();
            throw std::runtime_error("NACInit failed rc=" + std::to_string(init_rc));
        }

        const std::string req_b64 = base64_encode(req_bytes);
        const auto sresp = transport_->request(
            {"GET", kNacSessionUrl, {{"X-MMe-Nas-Session", req_b64}}, {}});
        if (sresp.status != 200 || sresp.body.empty()) {
            machine_->dispose(ctx);
            throw std::runtime_error("qualify/session failed HTTP " + std::to_string(sresp.status));
        }

        const std::string body_str(reinterpret_cast<const char*>(sresp.body.data()), sresp.body.size());
        const Json parsed = Json::parse(body_str);
        const auto* sess_node = parsed.get("session-info");
        const auto* sess_b64 = sess_node ? sess_node->as_string() : nullptr;
        const auto sess_decoded = sess_b64 ? base64_decode(*sess_b64) : std::nullopt;
        if (!sess_decoded || sess_decoded->empty()) {
            machine_->dispose(ctx);
            throw std::runtime_error("qualify/session missing session-info");
        }

        const std::int32_t ke_rc = machine_->key_establishment(ctx, *sess_decoded);
        if (ke_rc != 0) {
            machine_->dispose(ctx);
            cached_cert_.clear();
            throw std::runtime_error("NACKeyEstablishment failed rc=" + std::to_string(ke_rc));
        }

        nac_ctx_ = ctx;
        session_info_ = *sess_decoded;
        established_at_ = std::chrono::steady_clock::now();
    }

    NacResult sign_locked(const std::vector<std::uint8_t>& input) {
        ensure_session_locked();
        Bytes sig;
        const std::int32_t rc = machine_->sign(nac_ctx_, input, sig);
        if (rc != 0 || sig.empty()) {
            throw std::runtime_error("NACSign failed rc=" + std::to_string(rc));
        }
        return NacResult{std::move(sig), session_info_};
    }

    std::shared_ptr<HttpTransport> transport_;
    std::string device_id_;
    std::string hardware_hex_;
    std::filesystem::path apple_account_;
    std::mutex mutex_;
    std::unique_ptr<Arm64NacMachine> machine_;
    Bytes cached_cert_;
    std::uint64_t nac_ctx_ = 0;
    Bytes session_info_;
    std::chrono::steady_clock::time_point established_at_{};
};

}  // namespace

std::shared_ptr<NacSigner> make_iosstore_nac_signer(std::shared_ptr<HttpTransport> transport,
                                                    std::string device_id,
                                                    std::string hardware_hex,
                                                    std::filesystem::path state_dir) {
    return std::make_shared<Arm64NacEngine>(std::move(transport), std::move(device_id),
                                            std::move(hardware_hex), std::move(state_dir));
}

}  // namespace idroid::appleauth
#else
namespace idroid::appleauth {
std::shared_ptr<NacSigner> make_iosstore_nac_signer(std::shared_ptr<HttpTransport>,
                                                    std::string,
                                                    std::string,
                                                    std::filesystem::path) {
    return {};
}
}  // namespace idroid::appleauth
#endif
