// SPDX-License-Identifier: GPL-3.0-or-later

// Apple Account compatibility helpers. These are deliberately header-only so the process
// environment policy can be tested without the rest of ikernel.
#pragma once

#include <cstdint>
#include <cstring>

namespace idroid::apple_auth {

inline constexpr uint16_t kDefaultPort = 6969;
inline constexpr uint16_t kDefaultNacPort = 19836;
inline constexpr uint16_t kDefaultFairplayPort = 6968;
inline constexpr char kGuestDylibPath[] = "/usr/libexec/idroid-apple-auth.dylib";

inline bool should_inject(const char* gpath) {
  if (!gpath) return false;
  const char* base = strrchr(gpath, '/');
  base = base ? base + 1 : gpath;
  if (!*base) return false;

  static constexpr const char* kDeny[] = {
      "GSSCred",       "usermanagerd", "logd",          "notifyd",       "launchd",
      "idroid-daemon", "idroid-installd",
  };
  for (const char* name : kDeny)
    if (!strcmp(base, name)) return false;

  static constexpr const char* kAllow[] = {
      "akd",           "adid",             "accountsd",       "appleaccountd",
      "cdpd",          "mobileactivationd", "Preferences",     "Setup",
      "PurpleBuddy",   "cloudd",            "apsd",            "ind",
      "identityservicesd", "familycircled", "AppStore",        "appstored",
      "amsaccountsd",  "itunesstored",      "amsengagementd",  "storekitd",
      "jetpackassetd", "MobileStore",       "Weather",         "weatherd",
      "WeatherWidget", "Stocks",            "Music",           "installd",
      "AuthenticationServicesAgent", "AuthKitUIService",
      "AuthenticationServicesUI", "AuthorizationPromptService",
  };
  for (const char* name : kAllow)
    if (!strcmp(base, name)) return true;
  return false;
}

inline bool parse_port(const char* arg, uint16_t* out) {
  if (!arg || !out || !*arg) return false;
  uint32_t value = 0;
  for (const unsigned char* p = reinterpret_cast<const unsigned char*>(arg); *p; ++p) {
    if (*p < '0' || *p > '9') return false;
    value = value * 10 + (*p - '0');
    if (value > UINT16_MAX) return false;
  }
  if (value == 0) return false;
  *out = static_cast<uint16_t>(value);
  return true;
}

}  // namespace idroid::apple_auth
