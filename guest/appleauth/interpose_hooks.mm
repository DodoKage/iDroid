// SPDX-License-Identifier: GPL-3.0-or-later

/*
 * Native dyld interposes for the guest compatibility dylib.  Uses only public
 * CoreFoundation/Security headers plus C ABI prototypes for bootstrap and XPC
 * routines exported by libSystem on both iOS and macOS.
 *
 * Implements:
 *   1. Keychain akpu/SecAccessControl -> cku remap + undecryptable genp auto-heal
 *      (SecItemAdd, SecItemUpdate, SecItemCopyMatching)
 *   2. FairPlay Mach/XPC lookup short-circuit for store processes
 *      (bootstrap_look_up, bootstrap_look_up2, xpc_connection_create_mach_service)
 *
 * Adapted from tiann/iauth (GPL-3.0-or-later) for jailbreak-free DYLD_INTERPOSE.
 */

#include "auth_protocol.h"

#if defined(__APPLE__)

#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <dispatch/dispatch.h>
#include <mach/mach.h>

#if __has_include(<servers/bootstrap.h>)
#include <servers/bootstrap.h>
#else
extern "C" {
kern_return_t bootstrap_look_up(mach_port_t bp, const char *service_name, mach_port_t *sp);
}
#endif

extern "C" {
kern_return_t bootstrap_look_up2(mach_port_t bp, const char *service_name, mach_port_t *sp,
                                 pid_t target_pid, uint64_t flags);
void auth_compat_log_cstr(const char *msg);
}

#if __has_include(<xpc/xpc.h>)
#include <xpc/xpc.h>
typedef xpc_connection_t idroid_xpc_connection_t;
typedef xpc_object_t idroid_xpc_object_t;
typedef dispatch_queue_t idroid_xpc_queue_t;
#define IDROID_XPC_RETURNS_RETAINED XPC_RETURNS_RETAINED
#else
typedef void *idroid_xpc_connection_t;
typedef void *idroid_xpc_object_t;
typedef void *idroid_xpc_queue_t;
#define IDROID_XPC_RETURNS_RETAINED
extern "C" {
idroid_xpc_connection_t xpc_connection_create(const char *name, idroid_xpc_queue_t targetq);
void xpc_connection_set_event_handler(idroid_xpc_connection_t connection,
                                      void (^handler)(idroid_xpc_object_t event));
void xpc_connection_cancel(idroid_xpc_connection_t connection);
}
#endif

extern "C" {
/* The iOS SDK marks xpc_connection_create_mach_service API_UNAVAILABLE(ios) even
 * though libxpc exports it at runtime for system daemons.  Bind directly to the
 * exported symbol with matching retained-return ownership semantics. */
IDROID_XPC_RETURNS_RETAINED idroid_xpc_connection_t
idroid_real_xpc_connection_create_mach_service(const char *name,
                                               idroid_xpc_queue_t targetq,
                                               uint64_t flags)
    __asm__("_xpc_connection_create_mach_service");
extern const char *getprogname(void);
}

#include <atomic>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#ifndef BOOTSTRAP_UNKNOWN_SERVICE
#define BOOTSTRAP_UNKNOWN_SERVICE 1102
#endif

#ifndef DYLD_INTERPOSE
#define DYLD_INTERPOSE(replacement, replacee) \
    __attribute__((used)) static struct { \
        const void *replacement; \
        const void *replacee; \
    } idroid_interpose_##replacement \
        __attribute__((section("__DATA,__interpose"))) = { \
            (const void *)(uintptr_t)&replacement, \
            (const void *)(uintptr_t)&replacee \
        }
#endif

static __thread int t_in_sec_item;
static __thread int t_in_fp_xpc;
static std::atomic<uint32_t> g_kc_heal_count{0};

static bool idroid_name_in_list(const char *name, const char *const *list, size_t count) {
    if (name == NULL || *name == '\0') return false;
    for (size_t i = 0; i < count; ++i) {
        if (strcmp(name, list[i]) == 0) return true;
    }
    return false;
}

static bool idroid_proc_wants_keychain(const char *name) {
    static const char *const kKeychainProcs[] = {
        "akd", "adid", "accountsd", "appleaccountd", "cdpd", "cloudd", "apsd",
        "ind", "identityservicesd", "familycircled", "Preferences",
        "AppStore", "appstored", "amsaccountsd", "itunesstored", "amsengagementd",
        "storekitd", "jetpackassetd", "MobileStore", "Setup", "PurpleBuddy",
        "AuthenticationServicesAgent", "AuthKitUIService",
        "AuthenticationServicesUI", "AuthorizationPromptService",
    };
    return idroid_name_in_list(name, kKeychainProcs, sizeof(kKeychainProcs) / sizeof(kKeychainProcs[0]));
}

static bool idroid_proc_wants_store(const char *name) {
    static const char *const kStoreProcs[] = {
        "AppStore", "appstored", "amsaccountsd", "itunesstored", "amsengagementd",
        "storekitd", "jetpackassetd", "MobileStore", "Weather", "weatherd",
        "WeatherWidget", "Stocks", "Music", "accountsd",
    };
    return idroid_name_in_list(name, kStoreProcs, sizeof(kStoreProcs) / sizeof(kStoreProcs[0]));
}

static bool idroid_keychain_hook_enabled(void) {
    return idroid_proc_wants_keychain(getprogname());
}

static bool idroid_store_hook_enabled(void) {
    return idroid_proc_wants_store(getprogname());
}

extern "C" int idroid_interpose_hooks_count(const char *process) {
    int count = 0;
    if (idroid_proc_wants_keychain(process)) count += 3;
    if (idroid_proc_wants_store(process)) count += 3;
    return count;
}

static CFDictionaryRef idroid_remap_keychain_attributes(CFDictionaryRef attributes,
                                                        CFMutableDictionaryRef *owned_copy) {
    CFTypeRef access_control;
    CFTypeRef accessible;
    CFMutableDictionaryRef copy;
    if (owned_copy == NULL) return attributes;
    *owned_copy = NULL;
    if (attributes == NULL || CFGetTypeID(attributes) != CFDictionaryGetTypeID()) return attributes;
    access_control = CFDictionaryGetValue(attributes, kSecAttrAccessControl);
    accessible = CFDictionaryGetValue(attributes, kSecAttrAccessible);
    if (access_control == NULL &&
        (accessible == NULL || CFGetTypeID(accessible) != CFStringGetTypeID() ||
         !CFEqual(accessible, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly))) {
        return attributes;
    }
    copy = CFDictionaryCreateMutableCopy(kCFAllocatorDefault, 0, attributes);
    if (copy == NULL) return attributes;
    if (access_control != NULL) CFDictionaryRemoveValue(copy, kSecAttrAccessControl);
    CFDictionarySetValue(copy, kSecAttrAccessible,
                         kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly);
    *owned_copy = copy;
    return copy;
}

static bool idroid_is_undecryptable_kc_err(OSStatus st) {
    return st == errSecNotAvailable || st == errSecDecode;
}

static bool idroid_is_nonempty_sec_attr(CFTypeRef v) {
    if (!v) return false;
    CFTypeID tid = CFGetTypeID(v);
    if (tid == CFStringGetTypeID()) return CFStringGetLength((CFStringRef)v) > 0;
    if (tid == CFDataGetTypeID()) return CFDataGetLength((CFDataRef)v) > 0;
    return false;
}

static void idroid_merge_dict_entry(const void *key, const void *value, void *context) {
    CFDictionarySetValue((CFMutableDictionaryRef)context, key, value);
}

static CFMutableDictionaryRef idroid_make_specific_genp_delete_query(CFDictionaryRef dict) {
    if (!dict || CFGetTypeID(dict) != CFDictionaryGetTypeID()) return NULL;
    CFTypeRef cls = CFDictionaryGetValue(dict, kSecClass);
    if (!cls || CFGetTypeID(cls) != CFStringGetTypeID() ||
        !CFEqual(cls, kSecClassGenericPassword)) {
        return NULL;
    }
    CFTypeRef svc = CFDictionaryGetValue(dict, kSecAttrService);
    CFTypeRef acct = CFDictionaryGetValue(dict, kSecAttrAccount);
    if (!idroid_is_nonempty_sec_attr(svc) || !idroid_is_nonempty_sec_attr(acct)) {
        return NULL;
    }
    CFMutableDictionaryRef delQ =
        CFDictionaryCreateMutable(kCFAllocatorDefault, 0,
                                  &kCFTypeDictionaryKeyCallBacks,
                                  &kCFTypeDictionaryValueCallBacks);
    if (!delQ) return NULL;
    CFDictionarySetValue(delQ, kSecClass, cls);
    CFDictionarySetValue(delQ, kSecAttrService, svc);
    CFDictionarySetValue(delQ, kSecAttrAccount, acct);
    const CFStringRef optKeys[] = {
        kSecAttrAccessGroup,
        kSecAttrSynchronizable,
        kSecUseDataProtectionKeychain,
    };
    for (size_t i = 0; i < sizeof(optKeys) / sizeof(optKeys[0]); ++i) {
        CFTypeRef v = CFDictionaryGetValue(dict, optKeys[i]);
        if (v != NULL) CFDictionarySetValue(delQ, optKeys[i], v);
    }
    return delQ;
}

static OSStatus idroid_SecItemAdd(CFDictionaryRef attributes, CFTypeRef *result) {
    CFMutableDictionaryRef copy = NULL;
    CFDictionaryRef effective;
    OSStatus status;
    if (!idroid_keychain_hook_enabled() || t_in_sec_item) return SecItemAdd(attributes, result);
    effective = idroid_remap_keychain_attributes(attributes, &copy);
    ++t_in_sec_item;
    status = SecItemAdd(effective, result);
    --t_in_sec_item;
    if (t_in_sec_item == 0 && idroid_is_undecryptable_kc_err(status)) {
        CFMutableDictionaryRef delQ = idroid_make_specific_genp_delete_query(effective);
        if (delQ) {
            ++t_in_sec_item;
            OSStatus dst = SecItemDelete(delQ);
            --t_in_sec_item;
            CFRelease(delQ);
            if (dst == errSecSuccess) {
                ++t_in_sec_item;
                OSStatus ast = SecItemAdd(effective, result);
                --t_in_sec_item;
                uint32_t n = g_kc_heal_count.fetch_add(1, std::memory_order_relaxed) + 1;
                if (n <= 20 || (n % 50) == 0) {
                    char buf[128];
                    snprintf(buf, sizeof(buf),
                             "SecItemAdd replaced undecryptable item #%u (orig=%d) -> add=%d",
                             n, static_cast<int>(status), static_cast<int>(ast));
                    auth_compat_log_cstr(buf);
                }
                if (copy != NULL) CFRelease(copy);
                return ast;
            }
        }
    }
    if (copy != NULL) CFRelease(copy);
    return status;
}

static OSStatus idroid_SecItemUpdate(CFDictionaryRef query, CFDictionaryRef attributes) {
    CFMutableDictionaryRef query_copy = NULL;
    CFMutableDictionaryRef attributes_copy = NULL;
    CFDictionaryRef effective_query;
    CFDictionaryRef effective_attributes;
    OSStatus status;
    if (!idroid_keychain_hook_enabled() || t_in_sec_item) return SecItemUpdate(query, attributes);
    effective_query = idroid_remap_keychain_attributes(query, &query_copy);
    effective_attributes = idroid_remap_keychain_attributes(attributes, &attributes_copy);
    ++t_in_sec_item;
    status = SecItemUpdate(effective_query, effective_attributes);
    --t_in_sec_item;
    if (t_in_sec_item == 0 && idroid_is_undecryptable_kc_err(status)) {
        CFMutableDictionaryRef delQ = idroid_make_specific_genp_delete_query(effective_query);
        if (delQ) {
            ++t_in_sec_item;
            OSStatus dst = SecItemDelete(delQ);
            --t_in_sec_item;
            if (dst == errSecSuccess) {
                CFMutableDictionaryRef addDict =
                    CFDictionaryCreateMutableCopy(kCFAllocatorDefault, 0, delQ);
                if (addDict) {
                    CFDictionaryApplyFunction(effective_attributes, idroid_merge_dict_entry, addDict);
                    CFMutableDictionaryRef adjAdd = NULL;
                    CFDictionaryRef effAdd = idroid_remap_keychain_attributes(addDict, &adjAdd);
                    ++t_in_sec_item;
                    OSStatus ast = SecItemAdd(effAdd, NULL);
                    --t_in_sec_item;
                    if (adjAdd) CFRelease(adjAdd);
                    CFRelease(addDict);
                    CFRelease(delQ);
                    if (query_copy != NULL) CFRelease(query_copy);
                    if (attributes_copy != NULL) CFRelease(attributes_copy);
                    uint32_t n = g_kc_heal_count.fetch_add(1, std::memory_order_relaxed) + 1;
                    if (n <= 20 || (n % 50) == 0) {
                        char buf[128];
                        snprintf(buf, sizeof(buf),
                                 "SecItemUpdate replaced undecryptable item #%u (orig=%d) -> add=%d",
                                 n, static_cast<int>(status), static_cast<int>(ast));
                        auth_compat_log_cstr(buf);
                    }
                    return ast;
                }
            }
            CFRelease(delQ);
        }
    }
    if (query_copy != NULL) CFRelease(query_copy);
    if (attributes_copy != NULL) CFRelease(attributes_copy);
    return status;
}

static OSStatus idroid_SecItemCopyMatching(CFDictionaryRef query, CFTypeRef *result) {
    if (!idroid_keychain_hook_enabled() || t_in_sec_item) return SecItemCopyMatching(query, result);
    ++t_in_sec_item;
    OSStatus status = SecItemCopyMatching(query, result);
    --t_in_sec_item;
    if (t_in_sec_item == 0 && idroid_is_undecryptable_kc_err(status)) {
        CFMutableDictionaryRef delQ = idroid_make_specific_genp_delete_query(query);
        if (delQ) {
            ++t_in_sec_item;
            OSStatus dst = SecItemDelete(delQ);
            --t_in_sec_item;
            CFRelease(delQ);
            if (dst == errSecSuccess) {
                uint32_t n = g_kc_heal_count.fetch_add(1, std::memory_order_relaxed) + 1;
                if (n <= 20 || (n % 50) == 0) {
                    char buf[128];
                    snprintf(buf, sizeof(buf),
                             "SecItemCopyMatching purged undecryptable item #%u (orig=%d) -> errSecItemNotFound",
                             n, static_cast<int>(status));
                    auth_compat_log_cstr(buf);
                }
                if (result) *result = NULL;
                return errSecItemNotFound;
            }
        }
    }
    return status;
}

static bool idroid_is_disabled_fairplay_service(const char *service) {
    if (service == NULL) return false;
    return strncmp(service, "com.apple.fairplayd", strlen("com.apple.fairplayd")) == 0 ||
           strncmp(service, "com.apple.fpsd", strlen("com.apple.fpsd")) == 0;
}

static kern_return_t idroid_bootstrap_look_up(mach_port_t bootstrap_port,
                                               const char *service_name,
                                               mach_port_t *service_port) {
    if (idroid_store_hook_enabled() && idroid_is_disabled_fairplay_service(service_name)) {
        if (service_port != NULL) *service_port = MACH_PORT_NULL;
        return BOOTSTRAP_UNKNOWN_SERVICE;
    }
    return bootstrap_look_up(bootstrap_port, service_name, service_port);
}

static kern_return_t idroid_bootstrap_look_up2(mach_port_t bootstrap_port,
                                                const char *service_name,
                                                mach_port_t *service_port,
                                                pid_t target_pid, uint64_t flags) {
    if (idroid_store_hook_enabled() && idroid_is_disabled_fairplay_service(service_name)) {
        if (service_port != NULL) *service_port = MACH_PORT_NULL;
        return BOOTSTRAP_UNKNOWN_SERVICE;
    }
    return bootstrap_look_up2(bootstrap_port, service_name, service_port, target_pid, flags);
}

static IDROID_XPC_RETURNS_RETAINED idroid_xpc_connection_t
idroid_xpc_connection_create_mach_service(const char *name,
                                          idroid_xpc_queue_t queue,
                                          uint64_t flags) {
    idroid_xpc_connection_t connection;
    if (idroid_store_hook_enabled() && idroid_is_disabled_fairplay_service(name)) {
        connection = xpc_connection_create("com.apple.idroid.disabled-service", queue);
        if (connection != NULL) {
            xpc_connection_set_event_handler(connection, ^(idroid_xpc_object_t event) {
                (void)event;
            });
            xpc_connection_cancel(connection);
        }
        return connection;
    }
    if (t_in_fp_xpc) return idroid_real_xpc_connection_create_mach_service(name, queue, flags);
    ++t_in_fp_xpc;
    connection = idroid_real_xpc_connection_create_mach_service(name, queue, flags);
    --t_in_fp_xpc;
    return connection;
}

DYLD_INTERPOSE(idroid_SecItemAdd, SecItemAdd);
DYLD_INTERPOSE(idroid_SecItemUpdate, SecItemUpdate);
DYLD_INTERPOSE(idroid_SecItemCopyMatching, SecItemCopyMatching);
DYLD_INTERPOSE(idroid_bootstrap_look_up, bootstrap_look_up);
DYLD_INTERPOSE(idroid_bootstrap_look_up2, bootstrap_look_up2);
DYLD_INTERPOSE(idroid_xpc_connection_create_mach_service,
               idroid_real_xpc_connection_create_mach_service);

#else

extern "C" int idroid_interpose_hooks_count(const char *process) {
    (void)process;
    return 0;
}

#endif
