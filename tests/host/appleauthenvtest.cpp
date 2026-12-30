// SPDX-License-Identifier: GPL-3.0-or-later

// Host tests for Apple Account environment injection and DYLD helper merging. Include proc.cpp
// so guest_env and copy_in_strings can be exercised without starting an ikernel process.
#include "../../kernel/proc.cpp"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cstdarg>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string_view>

static bool g_is_ios = true;
static bool g_is_mac = false;
static char g_dylib_host[idroid::path::kMax];

namespace idroid {
uint32_t g_log_mask = 0;
char g_log_only[256] = {};
char g_exe_path[1024] = {};

void logf(const char* fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  vfprintf(stderr, fmt, ap);
  va_end(ap);
  fputc('\n', stderr);
}

[[noreturn]] void fatal(const char* fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  vfprintf(stderr, fmt, ap);
  va_end(ap);
  fputc('\n', stderr);
  abort();
}

namespace identity {
bool phone() { return g_is_ios; }
bool ios() { return g_is_ios; }
bool mac() { return g_is_mac; }
}  // namespace identity

namespace path {
int resolve(const char* gpath, bool, char* host_out, char*, const char*, bool) {
  if (strcmp(gpath, apple_auth::kGuestDylibPath) == 0) {
    snprintf(host_out, kMax, "%s", g_dylib_host);
    return 0;
  }
  return ENOENT;
}
}  // namespace path

namespace trap {
bool copy_in(void* dst, uint64_t src, size_t n) {
  if (!src) return false;
  memcpy(dst, reinterpret_cast<const void*>(src), n);
  return true;
}
bool entitlement(const char*, const char*, char*, size_t) { return false; }
}  // namespace trap
}  // namespace idroid

static int failures;

static void check(const char* what, bool ok) {
  if (ok) {
    printf("ok   %s\n", what);
  } else {
    fprintf(stderr, "FAIL %s\n", what);
    ++failures;
  }
}

static bool has_env(const char* const* env, int n, std::string_view want) {
  for (int i = 0; i < n; ++i)
    if (std::string_view(env[i]) == want) return true;
  return false;
}

static bool has_prefix(const char* const* env, int n, std::string_view prefix) {
  for (int i = 0; i < n; ++i)
    if (std::string_view(env[i]).starts_with(prefix)) return true;
  return false;
}

static int count_prefix(const char* const* env, int n, std::string_view prefix) {
  int count = 0;
  for (int i = 0; i < n; ++i)
    if (std::string_view(env[i]).starts_with(prefix)) ++count;
  return count;
}

static bool has_env(char* const* env, int n, std::string_view want) {
  for (int i = 0; i < n; ++i)
    if (std::string_view(env[i]) == want) return true;
  return false;
}

static int count_prefix(char* const* env, int n, std::string_view prefix) {
  int count = 0;
  for (int i = 0; i < n; ++i)
    if (std::string_view(env[i]).starts_with(prefix)) ++count;
  return count;
}

static void reset_options() {
  idroid::proc::g_nguest_env = 0;
  idroid::proc::g_panel_env = nullptr;
  idroid::proc::g_apple_auth_enabled = false;
  idroid::proc::g_apple_auth_port = idroid::apple_auth::kDefaultPort;
  idroid::proc::g_apple_auth_nac_port = idroid::apple_auth::kDefaultNacPort;
  idroid::proc::g_apple_auth_fairplay_port = idroid::apple_auth::kDefaultFairplayPort;
  idroid::g_log_only[0] = 0;
  g_is_ios = true;
  g_is_mac = false;
}

static void free_copy(char** env) {
  if (!env) return;
  for (char** p = env; *p; ++p) free(*p);
  free(env);
}

static int merged_environment(const char* incoming, const char* extra, char*** out) {
  const char* strings[] = {incoming, "UNRELATED=value", nullptr};
  uint64_t pointers[] = {
      reinterpret_cast<uint64_t>(strings[0]), reinterpret_cast<uint64_t>(strings[1]), 0,
  };
  const char* extras[] = {extra};
  return idroid::proc::copy_in_strings(reinterpret_cast<uint64_t>(pointers), out, extras, 1);
}

int main() {
  static constexpr char kAuthDylib[] = "DYLD_INSERT_LIBRARIES=/usr/libexec/idroid-apple-auth.dylib";
  static constexpr char kCustomDylib[] = "DYLD_INSERT_LIBRARIES=/usr/local/lib/custom.dylib";
  static constexpr char kAuthPort[] = "IDROID_APPLE_AUTH_PORT=6969";
  static constexpr char kNacPort[] = "IDROID_APPLE_NAC_PORT=19836";
  static constexpr char kFairplayPort[] = "IDROID_APPLE_FAIRPLAY_PORT=6968";

  check("default port", idroid::apple_auth::kDefaultPort == 6969);
  check("default NAC port", idroid::apple_auth::kDefaultNacPort == 19836);
  check("allowlist basename extraction", idroid::apple_auth::should_inject("/usr/libexec/akd"));
  check("denylist wins", !idroid::apple_auth::should_inject("/usr/libexec/launchd"));
  uint16_t parsed = 0;
  check("parse port 1", idroid::apple_auth::parse_port("1", &parsed) && parsed == 1);
  check("parse port 65535", idroid::apple_auth::parse_port("65535", &parsed) && parsed == 65535);
  check("reject port zero", !idroid::apple_auth::parse_port("0", &parsed));
  check("reject port overflow", !idroid::apple_auth::parse_port("65536", &parsed));
  check("reject negative port", !idroid::apple_auth::parse_port("-1", &parsed));
  check("reject non-numeric port", !idroid::apple_auth::parse_port("abc", &parsed));

  const char* tmp = getenv("TMPDIR");
  if (!tmp || !*tmp) tmp = access("/data/local/tmp", W_OK) == 0 ? "/data/local/tmp" : "/tmp";
  char dir[idroid::path::kMax];
  snprintf(dir, sizeof dir, "%s/apple-auth-env-test-XXXXXX", tmp);
  if (!mkdtemp(dir)) idroid::fatal("mkdtemp failed");
  snprintf(g_dylib_host, sizeof g_dylib_host, "%s/idroid-apple-auth.dylib", dir);

  const char* env[32];
  reset_options();
  idroid::proc::g_apple_auth_enabled = true;
  // The host file is absent at first.
  int n = idroid::proc::guest_env("/usr/libexec/akd", env);
  check("missing dylib disables injection", !has_prefix(env, n, "DYLD_INSERT_LIBRARIES=") &&
                                              !has_prefix(env, n, "IDROID_APPLE_AUTH_PORT=") &&
                                              !has_prefix(env, n, "IDROID_APPLE_NAC_PORT="));

  int fd = open(g_dylib_host, O_WRONLY | O_CREAT | O_TRUNC, 0644);
  if (fd < 0) idroid::fatal("open dylib failed");
  close(fd);

  reset_options();
  n = idroid::proc::guest_env("/usr/libexec/akd", env);
  check("disabled Apple Account injection", !has_prefix(env, n, "DYLD_INSERT_LIBRARIES=") &&
                                               !has_prefix(env, n, "IDROID_APPLE_AUTH_PORT="));

  reset_options();
  idroid::proc::g_apple_auth_enabled = true;
  static constexpr const char* kAllowlisted[] = {
      "akd",           "adid",             "accountsd",       "appleaccountd",
      "cdpd",          "mobileactivationd", "Preferences",     "Setup",
      "PurpleBuddy",   "cloudd",            "apsd",            "ind",
      "identityservicesd", "familycircled", "AppStore",        "appstored",
      "amsaccountsd",  "itunesstored",      "amsengagementd",  "storekitd",
      "jetpackassetd", "MobileStore", "Weather", "weatherd", "WeatherWidget", "Stocks", "Music", "installd",
      "AuthenticationServicesAgent",
  };
  for (const char* name : kAllowlisted) {
    char path[idroid::path::kMax];
    snprintf(path, sizeof path, "/usr/libexec/%s", name);
    n = idroid::proc::guest_env(path, env);
    check(name, count_prefix(env, n, "DYLD_INSERT_LIBRARIES=") == 1 && has_env(env, n, kAuthDylib) &&
                  has_env(env, n, kAuthPort) && has_env(env, n, kNacPort) && has_env(env, n, kFairplayPort));
  }

  static constexpr const char* kNever[] = {
      "GSSCred", "usermanagerd", "logd", "notifyd", "launchd", "idroid-daemon", "idroid-installd",
      "SpringBoard", "Safari", "true",
  };
  for (const char* name : kNever) {
    char path[idroid::path::kMax];
    snprintf(path, sizeof path, "/usr/libexec/%s", name);
    n = idroid::proc::guest_env(path, env);
    check(name, !has_env(env, n, kAuthDylib) && !has_prefix(env, n, "IDROID_APPLE_AUTH_PORT=") &&
                  !has_prefix(env, n, "IDROID_APPLE_NAC_PORT="));
  }
  n = idroid::proc::guest_env("/usr/bin/true", env);
  check("unrelated /usr/bin/true is never injected", !has_env(env, n, kAuthDylib));

  g_is_ios = false;
  g_is_mac = true;
  n = idroid::proc::guest_env("/usr/libexec/akd", env);
  check("macOS identity is injected", has_env(env, n, kAuthDylib) && has_env(env, n, kAuthPort) &&
                                             has_env(env, n, kNacPort));
  g_is_mac = false;
  n = idroid::proc::guest_env("/usr/libexec/akd", env);
  check("watchOS/tvOS style identity is not injected", !has_env(env, n, kAuthDylib));
  g_is_ios = true;

  static constexpr char kCustomPort[] = "IDROID_APPLE_AUTH_PORT=12345";
  static constexpr char kCustomNacPort[] = "IDROID_APPLE_NAC_PORT=54321";
  idroid::proc::g_apple_auth_port = 12345;
  idroid::proc::g_apple_auth_nac_port = 54321;
  n = idroid::proc::guest_env("/usr/libexec/akd", env);
  check("custom ports", has_env(env, n, kCustomPort) && has_env(env, n, kCustomNacPort));

  static constexpr char kDeveloperPort[] = "IDROID_APPLE_AUTH_PORT=1111";
  static constexpr char kDeveloperNacPort[] = "IDROID_APPLE_NAC_PORT=2222";
  idroid::proc::g_guest_env[0] = kCustomDylib;
  idroid::proc::g_guest_env[1] = kDeveloperPort;
  idroid::proc::g_guest_env[2] = kDeveloperNacPort;
  idroid::proc::g_guest_env_all[0] = idroid::proc::g_guest_env_all[1] = idroid::proc::g_guest_env_all[2] = true;
  idroid::proc::g_nguest_env = 3;
  n = idroid::proc::guest_env("/usr/libexec/akd", env);
  check("developer DYLD override is preserved", has_env(env, n, kCustomDylib) &&
                                                   !has_env(env, n, kAuthDylib));
  check("developer Apple Account ports are preserved", has_env(env, n, kDeveloperPort) &&
                                                            has_env(env, n, kDeveloperNacPort));

  reset_options();
  idroid::proc::g_apple_auth_enabled = true;
  char** copied = nullptr;
  int error = merged_environment(
      "DYLD_INSERT_LIBRARIES=/usr/lib/SystemHook-idroid.dylib:/usr/libexec/idroid-airdrop.dylib:/usr/local/lib/custom.dylib",
      kAuthDylib, &copied);
  check("SystemHook list merge succeeds", error == 0 && copied != nullptr);
  if (copied) {
    check("SystemHook merge produces one list and retains the other variable",
          count_prefix(copied, 2, "DYLD_INSERT_LIBRARIES=") == 1 &&
              has_env(copied, 2, "UNRELATED=value") && copied[2] == nullptr);
    check("SystemHook list gains Apple Account helper",
          has_env(copied, 2,
                  "DYLD_INSERT_LIBRARIES=/usr/lib/SystemHook-idroid.dylib:/usr/libexec/idroid-airdrop.dylib:/usr/local/lib/custom.dylib:/usr/libexec/idroid-apple-auth.dylib"));
    free_copy(copied);
  }

  copied = nullptr;
  error = merged_environment(
      "DYLD_INSERT_LIBRARIES=/usr/lib/SystemHook-idroid.dylib:/usr/libexec/idroid-apple-auth.dylib",
      kAuthDylib, &copied);
  check("duplicate Apple Account helper is omitted",
        error == 0 && copied && count_prefix(copied, 2, "DYLD_INSERT_LIBRARIES=") == 1 &&
            has_env(copied, 2,
                    "DYLD_INSERT_LIBRARIES=/usr/lib/SystemHook-idroid.dylib:/usr/libexec/idroid-apple-auth.dylib"));
  if (copied) free_copy(copied);

  copied = nullptr;
  error = merged_environment(kCustomDylib, kAuthDylib, &copied);
  check("unrelated custom DYLD list is untouched", error == 0 && copied != nullptr &&
                                                        std::string_view(copied[0]) == kCustomDylib);
  if (copied) free_copy(copied);

  unlink(g_dylib_host);
  rmdir(dir);
  if (failures) {
    printf("%d checks failed\n", failures);
    return 1;
  }
  printf("done\n");
  return 0;
}
