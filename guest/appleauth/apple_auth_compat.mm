// SPDX-License-Identifier: GPL-3.0-or-later

/*
 * Clean-room Objective-C runtime compatibility layer.  The guest frameworks'
 * private headers are intentionally unavailable, so hooks are registered by
 * exact runtime class and selector names through the public ObjC runtime API.
 */

#include "auth_protocol.h"

#if defined(__APPLE__)

#import <Foundation/Foundation.h>
#include <objc/message.h>
#include <objc/runtime.h>
#include <mach-o/dyld.h>
#include <dispatch/dispatch.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <atomic>
#include <algorithm>

#define IDROID_AUTH_ANISETEE_TIMEOUT 12000
#define IDROID_AUTH_NAC_TIMEOUT 20000
#define IDROID_AUTH_CACHE_TTL_MS 3000
#define IDROID_AUTH_RENEWAL_INTERVAL 30

typedef id (*idroid_id_noarg_fn)(id, SEL);
typedef double (*idroid_double_noarg_fn)(id, SEL);
typedef void (*idroid_void_noarg_fn)(id, SEL);
typedef void (^idroid_object_completion_t)(id, NSError *);
typedef void (^idroid_activation_completion_t)(id, id);
typedef void (^idroid_bool_error_completion_t)(BOOL, NSError *);
typedef void (^idroid_error_completion_t)(NSError *);
typedef void (^idroid_time_completion_t)(uint64_t, NSError *);
typedef void (^idroid_headers_completion_t)(NSDictionary *, NSError *);
typedef void (^idroid_aa_signature_completion_t)(NSData *, NSError *);
typedef void (^idroid_ak_signature_completion_t)(NSString *, NSError *);
typedef void (^idroid_restore_completion_t)(BOOL, NSError *);
typedef void (^idroid_cdp_state_completion_t)(BOOL, BOOL, NSError *);
typedef void (^idroid_cdp_bool_completion_t)(BOOL, NSError *);
typedef void (^idroid_renewal_completion_t)(NSNumber *, NSError *);

typedef struct idroid_hook_spec {
    const char *class_name;
    const char *selector_name;
    IMP replacement;
    BOOL class_method;
} idroid_hook_spec_t;

static pthread_mutex_t g_swizzle_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_anisette_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_nac_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_renewal_lock = PTHREAD_MUTEX_INITIALIZER;
static __thread int t_in_baa_attestation;
static idroid_auth_backoff_t g_anisette_backoff;
static idroid_auth_backoff_t g_nac_backoff;
static BOOL g_protocol_state_initialized;
static idroid_anisette_t g_latest_anisette;
static int64_t g_latest_anisette_ms;
static NSMutableDictionary *g_renewal_times;
static std::atomic_bool g_registering_images(false);
static std::atomic_bool g_installing_hooks(false);

static void idroid_install_all_hooks(void);
#if defined(__APPLE__)
extern "C" const char *getprogname(void);
#endif

static void idroid_auth_init_state(void) {
    pthread_mutex_lock(&g_anisette_lock);
    if (!g_protocol_state_initialized) {
        idroid_auth_backoff_init(&g_anisette_backoff);
        idroid_auth_backoff_init(&g_nac_backoff);
        g_protocol_state_initialized = YES;
    }
    pthread_mutex_unlock(&g_anisette_lock);
}

static NSString *idroid_string_from_c(const char *value) {
    if (value == NULL || *value == '\0') return @"";
    return [NSString stringWithUTF8String:value] ?: @"";
}

static NSError *idroid_protocol_error(NSString *description) {
    return [NSError errorWithDomain:@"idroid.appleauth" code:1
                            userInfo:@{NSLocalizedDescriptionKey: description}];
}

typedef struct idroid_installed_hook {
    Class target_cls;
    SEL selector;
    IMP replacement;
    IMP original;
} idroid_installed_hook_t;

static idroid_installed_hook_t g_installed_hooks[256];
static std::atomic<size_t> g_installed_hook_count(0);

static NSDictionary *idroid_AKBAAAttestationData_anisetteHeaders(id self, SEL selector);
static void idroid_AKBAAAttestationData_updateFromAnisetteData(id self, SEL selector, id anisette);

static BOOL idroid_add_swizzle(Class target, SEL selector, IMP replacement, BOOL class_method) {
    Class target_cls;
    Method method;
    IMP original_imp;
    const char *types;
    size_t count;
    if (target == Nil || selector == NULL || replacement == NULL) return NO;
    target_cls = class_method ? object_getClass((id)target) : target;
    if (target_cls == Nil) return NO;
    count = g_installed_hook_count.load(std::memory_order_acquire);
    for (size_t i = 0; i < count; ++i) {
        if (g_installed_hooks[i].target_cls == target_cls &&
            g_installed_hooks[i].selector == selector) {
            return NO;
        }
    }
    if (count >= sizeof(g_installed_hooks) / sizeof(g_installed_hooks[0])) return NO;
    method = class_getInstanceMethod(target_cls, selector);
    if (method == NULL) return NO;
    original_imp = method_getImplementation(method);
    if (original_imp == replacement) return NO;
    types = method_getTypeEncoding(method);
    /* Publish the (target_cls, selector, replacement) -> original_imp entry
     * before activating the replacement so concurrent callers and [super ...]
     * dispatches always resolve the exact original IMP for their own hook. */
    g_installed_hooks[count].target_cls = target_cls;
    g_installed_hooks[count].selector = selector;
    g_installed_hooks[count].replacement = replacement;
    g_installed_hooks[count].original = original_imp;
    g_installed_hook_count.store(count + 1, std::memory_order_release);
    /* Install replacement on target_cls without mutating an inherited method
     * on a superclass. */
    if (!class_addMethod(target_cls, selector, replacement, types)) {
        method_setImplementation(method, replacement);
    }
    return YES;
}

static IMP idroid_find_original_imp(Class start_cls, SEL selector, IMP replacement) {
    size_t count;
    if (start_cls == Nil || selector == NULL || replacement == NULL) return NULL;
    count = g_installed_hook_count.load(std::memory_order_acquire);
    for (Class cls = start_cls; cls != Nil; cls = class_getSuperclass(cls)) {
        for (size_t i = 0; i < count; ++i) {
            if (g_installed_hooks[i].target_cls == cls &&
                g_installed_hooks[i].selector == selector &&
                g_installed_hooks[i].replacement == replacement) {
                return g_installed_hooks[i].original;
            }
        }
    }
    return NULL;
}

static IMP idroid_original_imp_for(id self, SEL selector, IMP replacement) {
    if (self == nil) return NULL;
    return idroid_find_original_imp(object_getClass(self), selector, replacement);
}

static IMP idroid_original_class_imp_for(Class cls, SEL selector, IMP replacement) {
    if (cls == Nil) return NULL;
    return idroid_find_original_imp(object_getClass((id)cls), selector, replacement);
}

static void idroid_call_original_void_for(id self, SEL selector, IMP replacement) {
    IMP imp = idroid_original_imp_for(self, selector, replacement);
    if (imp != NULL) ((idroid_void_noarg_fn)imp)(self, selector);
}

static id idroid_call_original_id_for(id self, SEL selector, IMP replacement) {
    IMP imp = idroid_original_imp_for(self, selector, replacement);
    return imp == NULL ? nil : ((idroid_id_noarg_fn)imp)(self, selector);
}

static BOOL idroid_is_apple_request(id request) {
    NSURL *url = nil;
    NSString *host;
    if (request == nil || ![request respondsToSelector:@selector(URL)]) return NO;
    url = [request URL];
    host = [[url host] lowercaseString];
    return host.length != 0 && idroid_auth_is_apple_auth_host(host.UTF8String);
}

static NSString *idroid_anisette_string(const idroid_anisette_t *anisette, const char *key) {
    /* AuthKit's AKAnisetteData names map to the two wire headers in this
     * order.  MD-M is the machine identifier and MD is the one-time value. */
    if (strcmp(key, "machineID") == 0) return idroid_string_from_c(anisette->x_apple_i_md_m);
    if (strcmp(key, "oneTimePassword") == 0) return idroid_string_from_c(anisette->x_apple_i_md);
    if (strcmp(key, "deviceID") == 0) return idroid_string_from_c(anisette->x_mme_device_id);
    if (strcmp(key, "clientInfo") == 0) return idroid_string_from_c(anisette->x_mme_client_info);
    if (strcmp(key, "serialNumber") == 0) return idroid_string_from_c(anisette->x_apple_i_srl_no);
    return @"";
}

static uint64_t idroid_routing_info(const char *value) {
    char *end = NULL;
    unsigned long long parsed;
    if (value == NULL || *value == '\0') return 0;
    parsed = strtoull(value, &end, 0);
    if (end == value || (end != NULL && *end != '\0')) return 0;
    return (uint64_t)parsed;
}

/* AuthKit requires AKAnisetteData here.  A dictionary has a different ObjC
 * class and is rejected by the real GSA callers, so construct the runtime
 * class and populate its public KVC keys directly. */
static id idroid_make_anisette_data(const idroid_anisette_t *anisette) {
    Class anisette_class = objc_getClass("AKAnisetteData");
    id data;
    if (anisette_class == Nil || anisette == NULL) return nil;
    data = ((id (*)(id, SEL))objc_msgSend)((id)anisette_class, sel_registerName("alloc"));
    data = data == nil ? nil : ((id (*)(id, SEL))objc_msgSend)(data, sel_registerName("init"));
    if (data == nil) return nil;
    @try {
        [data setValue:idroid_anisette_string(anisette, "machineID") forKey:@"machineID"];
        [data setValue:idroid_anisette_string(anisette, "oneTimePassword") forKey:@"oneTimePassword"];
        [data setValue:@(idroid_routing_info(anisette->x_apple_i_md_rinfo)) forKey:@"routingInfo"];
        /* These keys exist on newer AuthKit releases.  Keep them optional so
         * the same dylib remains usable on a framework with fewer properties. */
        if ([data respondsToSelector:@selector(setValue:forKey:)]) {
            @try { [data setValue:idroid_anisette_string(anisette, "deviceID") forKey:@"deviceID"]; }
            @catch (NSException *ignored) { (void)ignored; }
            @try { [data setValue:idroid_anisette_string(anisette, "clientInfo") forKey:@"clientInfo"]; }
            @catch (NSException *ignored) { (void)ignored; }
            @try { [data setValue:idroid_anisette_string(anisette, "serialNumber") forKey:@"serialNumber"]; }
            @catch (NSException *ignored) { (void)ignored; }
        }
    } @catch (NSException *exception) {
        (void)exception;
        return nil;
    }
    return data;
}

static BOOL idroid_get_anisette_values(idroid_anisette_t *out, BOOL allow_cache) {
    idroid_http_response_t response;
    idroid_anisette_t anisette;
    int64_t now = idroid_auth_monotonic_milliseconds();
    int result;
    if (out == NULL) return NO;
    idroid_auth_init_state();
    pthread_mutex_lock(&g_anisette_lock);
    if (allow_cache && g_latest_anisette.x_apple_i_md[0] != '\0' &&
        g_latest_anisette_ms != 0 && (now - g_latest_anisette_ms) < IDROID_AUTH_CACHE_TTL_MS) {
        *out = g_latest_anisette;
        pthread_mutex_unlock(&g_anisette_lock);
        return YES;
    }
    if (!idroid_auth_backoff_ready(&g_anisette_backoff, now)) {
        if (allow_cache && g_latest_anisette.x_apple_i_md[0] != '\0') {
            *out = g_latest_anisette;
            pthread_mutex_unlock(&g_anisette_lock);
            return YES;
        }
        pthread_mutex_unlock(&g_anisette_lock);
        return NO;
    }
    result = idroid_auth_http_request((uint16_t)idroid_auth_port(), "GET", "/", NULL, 0,
                                      "application/json", IDROID_AUTH_ANISETEE_TIMEOUT,
                                      &response);
    if (result < 0 || response.status < 200 || response.status >= 300 || response.body == NULL ||
        idroid_auth_parse_anisette_json(response.body, response.body_len, &anisette) < 0) {
        idroid_auth_backoff_failure(&g_anisette_backoff, now);
        pthread_mutex_unlock(&g_anisette_lock);
        if (result == 0) idroid_http_response_free(&response);
        idroid_auth_log("WARN", "Anisette loopback request failed");
        return NO;
    }
    idroid_auth_backoff_success(&g_anisette_backoff);
    g_latest_anisette = anisette;
    g_latest_anisette_ms = idroid_auth_monotonic_milliseconds();
    *out = anisette;
    pthread_mutex_unlock(&g_anisette_lock);
    idroid_http_response_free(&response);
    return YES;
}

static id idroid_fetch_anisette(void) {
    idroid_anisette_t anisette;
    if (!idroid_get_anisette_values(&anisette, NO)) return nil;
    return idroid_make_anisette_data(&anisette);
}

static BOOL idroid_reprovision(void) {
    char *body = NULL;
    size_t body_length = 0;
    idroid_http_response_t response;
    static const uint8_t empty_payload[1] = {0};
    int64_t now = idroid_auth_monotonic_milliseconds();
    int result;
    idroid_auth_init_state();
    pthread_mutex_lock(&g_anisette_lock);
    if (!idroid_auth_backoff_ready(&g_anisette_backoff, now)) {
        pthread_mutex_unlock(&g_anisette_lock);
        return NO;
    }
    result = idroid_auth_build_reprovision_json(empty_payload, 0, &body, &body_length);
    if (result < 0) {
        pthread_mutex_unlock(&g_anisette_lock);
        return NO;
    }
    result = idroid_auth_http_request((uint16_t)idroid_auth_port(), "POST", "/reprovision",
                                      body, body_length, "application/json",
                                      IDROID_AUTH_ANISETEE_TIMEOUT, &response);
    free(body);
    if (result < 0) {
        idroid_auth_backoff_failure(&g_anisette_backoff, now);
        pthread_mutex_unlock(&g_anisette_lock);
        return NO;
    }
    BOOL success = response.status >= 200 && response.status < 300 &&
                   idroid_auth_parse_success(response.body, response.body_len) == 0;
    if (success) {
        idroid_auth_backoff_success(&g_anisette_backoff);
        g_latest_anisette_ms = 0;
    }
    else idroid_auth_backoff_failure(&g_anisette_backoff, now);
    pthread_mutex_unlock(&g_anisette_lock);
    idroid_http_response_free(&response);
    return success;
}

static NSString *idroid_nac_signature_for_data(NSData *data) {
    idroid_http_response_t response;
    idroid_nac_response_t nac;
    const uint8_t *bytes = data == nil ? NULL : (const uint8_t *)[data bytes];
    size_t length = data == nil ? 0 : [data length];
    char *body = NULL;
    size_t body_length = 0;
    int64_t now = idroid_auth_monotonic_milliseconds();
    int result;
    idroid_auth_init_state();
    pthread_mutex_lock(&g_nac_lock);
    if (!idroid_auth_backoff_ready(&g_nac_backoff, now)) {
        pthread_mutex_unlock(&g_nac_lock);
        return nil;
    }
    result = idroid_auth_build_absinthe_json(bytes, length, "", &body, &body_length);
    if (result == 0) {
        result = idroid_auth_http_request((uint16_t)idroid_nac_port(), "POST", "/absinthe-sign",
                                          body, body_length, "application/json",
                                          IDROID_AUTH_NAC_TIMEOUT, &response);
    }
    free(body);
    if (result < 0 || response.status < 200 || response.status >= 300 || response.body == NULL ||
        idroid_auth_parse_nac_json(response.body, response.body_len, &nac) < 0 ||
        nac.signature[0] == '\0') {
        idroid_auth_backoff_failure(&g_nac_backoff, now);
        pthread_mutex_unlock(&g_nac_lock);
        if (result == 0) idroid_http_response_free(&response);
        idroid_auth_log("WARN", "NAC loopback request failed");
        return nil;
    }
    idroid_auth_backoff_success(&g_nac_backoff);
    pthread_mutex_unlock(&g_nac_lock);
    idroid_http_response_free(&response);
    return idroid_string_from_c(nac.signature);
}

static NSDictionary *idroid_anisette_header_dict(const idroid_anisette_t *values) {
    NSMutableDictionary *headers = [[NSMutableDictionary alloc] initWithCapacity:4];
    if (values == NULL) return headers;
    if (values->x_apple_i_md[0] != '\0')
        [headers setObject:idroid_string_from_c(values->x_apple_i_md) forKey:@"X-Apple-I-MD"];
    if (values->x_apple_i_md_m[0] != '\0')
        [headers setObject:idroid_string_from_c(values->x_apple_i_md_m) forKey:@"X-Apple-I-MD-M"];
    if (values->x_apple_i_md_rinfo[0] != '\0')
        [headers setObject:idroid_string_from_c(values->x_apple_i_md_rinfo) forKey:@"X-Apple-I-MD-RINFO"];
    if (values->x_apple_i_md_lu[0] != '\0')
        [headers setObject:idroid_string_from_c(values->x_apple_i_md_lu) forKey:@"X-Apple-I-MD-LU"];
    return headers;
}

static NSDictionary *idroid_build_baa_anisette_headers(id self) {
    NSMutableDictionary *headers = [[NSMutableDictionary alloc] initWithCapacity:4];
    idroid_anisette_t values;
    BOOL have_values = idroid_get_anisette_values(&values, YES);
    SEL orig_sel = sel_registerName("anisetteHeaders");
    IMP orig_imp = self == nil ? NULL : idroid_original_imp_for(self, orig_sel, (IMP)idroid_AKBAAAttestationData_anisetteHeaders);
    if (orig_imp != NULL && t_in_baa_attestation == 0) {
        ++t_in_baa_attestation;
        id orig = ((id (*)(id, SEL))orig_imp)(self, orig_sel);
        --t_in_baa_attestation;
        if ([orig isKindOfClass:[NSDictionary class]]) {
            for (id key in (NSDictionary *)orig) {
                if (![key isKindOfClass:[NSString class]]) continue;
                NSString *lower = [(NSString *)key lowercaseString];
                if ([lower hasPrefix:@"x-apple-baa-"] ||
                    [lower isEqualToString:@"x-apple-i-device-type"]) continue;
                id val = [(NSDictionary *)orig objectForKey:key];
                if (val != nil) [headers setObject:val forKey:key];
            }
        }
    }
    if (have_values) {
        if ([headers objectForKey:@"X-Apple-I-MD"] == nil && values.x_apple_i_md[0] != '\0')
            [headers setObject:idroid_string_from_c(values.x_apple_i_md) forKey:@"X-Apple-I-MD"];
        if ([headers objectForKey:@"X-Apple-I-MD-M"] == nil && values.x_apple_i_md_m[0] != '\0')
            [headers setObject:idroid_string_from_c(values.x_apple_i_md_m) forKey:@"X-Apple-I-MD-M"];
        if ([headers objectForKey:@"X-Apple-I-MD-RINFO"] == nil && values.x_apple_i_md_rinfo[0] != '\0')
            [headers setObject:idroid_string_from_c(values.x_apple_i_md_rinfo) forKey:@"X-Apple-I-MD-RINFO"];
        if (values.x_apple_i_md_lu[0] != '\0')
            [headers setObject:idroid_string_from_c(values.x_apple_i_md_lu) forKey:@"X-Apple-I-MD-LU"];
    }
    return headers;
}

static id idroid_make_attestation_data(void) {
    Class cls = objc_getClass("AKBAAAttestationData");
    idroid_anisette_t values;
    id data;
    id anisette;
    SEL exclude_selector;
    SEL update_selector;
    IMP update_imp;
    if (cls == Nil) return nil;
    if (!idroid_get_anisette_values(&values, NO)) return nil;
    data = ((id (*)(id, SEL))objc_msgSend)((id)cls, sel_registerName("alloc"));
    data = data == nil ? nil : ((id (*)(id, SEL))objc_msgSend)(data, sel_registerName("init"));
    if (data == nil) return nil;
    exclude_selector = sel_registerName("setClientOrHostExcludesBAA:");
    if ([data respondsToSelector:exclude_selector]) {
        ((void (*)(id, SEL, BOOL))objc_msgSend)(data, exclude_selector, YES);
    }
    anisette = idroid_make_anisette_data(&values);
    update_selector = sel_registerName("updateFromAnisetteData:");
    update_imp = idroid_original_imp_for(data, update_selector, (IMP)idroid_AKBAAAttestationData_updateFromAnisetteData);
    if (anisette != nil && update_imp != NULL && t_in_baa_attestation == 0) {
        ++t_in_baa_attestation;
        ((void (*)(id, SEL, id))update_imp)(data, update_selector, anisette);
        --t_in_baa_attestation;
    }
    return data;
}

static id idroid_make_legacy_attestation_data(void) {
    Class cls = objc_getClass("AKAttestationData");
    idroid_anisette_t values;
    NSDictionary *headers;
    id data;
    SEL init_dict;
    if (cls == Nil) return nil;
    if (!idroid_get_anisette_values(&values, NO)) return nil;
    headers = idroid_anisette_header_dict(&values);
    data = ((id (*)(id, SEL))objc_msgSend)((id)cls, sel_registerName("alloc"));
    if (data == nil) return nil;
    init_dict = sel_registerName("initWithDictionary:");
    if ([data respondsToSelector:init_dict]) {
        return ((id (*)(id, SEL, id))objc_msgSend)(data, init_dict, headers);
    }
    data = ((id (*)(id, SEL))objc_msgSend)(data, sel_registerName("init"));
    if (data != nil) {
        @try { [data setValue:headers forKey:@"attestationHeaders"]; }
        @catch (NSException *ignored) { (void)ignored; }
    }
    return data;
}

static NSDictionary *idroid_activation_state(void) {
    return @{ @"ActivationState": @"Activated", @"ActivationStateString": @"Activated",
              @"Activated": @YES, @"activationState": @"Activated" };
}

static BOOL idroid_is_apple_request_object(id request) {
    return idroid_is_apple_request(request);
}

static void idroid_set_request_header_if_present(id request, NSString *field, NSString *value) {
    if (value.length != 0 && [request respondsToSelector:@selector(setValue:forHTTPHeaderField:)])
        [request setValue:value forHTTPHeaderField:field];
}

/* Exact hook implementations.  Every completion-taking hook invokes its
 * completion once, even when the loopback service is down. */
static BOOL idroid_DeviceType_should_hactivate(id self, SEL selector) {
    (void)self; (void)selector;
    return YES;
}

static void idroid_MobileActivationDaemon_getActivationState(id self, SEL selector,
                                                              idroid_activation_completion_t completion) {
    (void)self; (void)selector;
    if (completion != nil) completion(idroid_activation_state(), nil);
}

static BOOL idroid_AKDevice_isStrongDeviceIdentitySupported(id self, SEL selector) {
    (void)self; (void)selector;
    return NO;
}

static BOOL idroid_AKDevice_isVirtualMachine(id self, SEL selector) {
    (void)self; (void)selector;
    return NO;
}

static id idroid_AKDevice_uniqueDeviceIdentifier(id self, SEL selector) {
    idroid_anisette_t values;
    if (idroid_get_anisette_values(&values, YES) && values.x_mme_device_id[0] != '\0') {
        return idroid_string_from_c(values.x_mme_device_id);
    }
    return idroid_call_original_id_for(self, selector, (IMP)idroid_AKDevice_uniqueDeviceIdentifier);
}

static id idroid_AKDevice_serialNumber(id self, SEL selector) {
    idroid_anisette_t values;
    if (idroid_get_anisette_values(&values, YES) && values.x_apple_i_srl_no[0] != '\0') {
        return idroid_string_from_c(values.x_apple_i_srl_no);
    }
    return idroid_call_original_id_for(self, selector, (IMP)idroid_AKDevice_serialNumber);
}

static id idroid_AKDevice_serverFriendlyDescription(id self, SEL selector) {
    idroid_anisette_t values;
    if (idroid_get_anisette_values(&values, YES) && values.x_mme_client_info[0] != '\0') {
        return idroid_string_from_c(values.x_mme_client_info);
    }
    return idroid_call_original_id_for(self, selector, (IMP)idroid_AKDevice_serverFriendlyDescription);
}

static void idroid_AKStrongDeviceIdentitySigner_shouldExcludeBAA(id self, SEL selector,
                                                                  NSString *process_name,
                                                                  NSString *host_name,
                                                                  idroid_bool_error_completion_t completion) {
    (void)self; (void)selector; (void)process_name; (void)host_name;
    if (completion != nil) completion(YES, nil);
}

static BOOL idroid_AKNativeAnisetteService_isProcessExempted(id self, SEL selector) {
    (void)self; (void)selector;
    return YES;
}

static NSDictionary *idroid_AKBAAAttestationData_allHeaders(id self, SEL selector) {
    (void)selector;
    return idroid_build_baa_anisette_headers(self);
}

static NSDictionary *idroid_AKBAAAttestationData_anisetteHeaders(id self, SEL selector) {
    (void)selector;
    return idroid_build_baa_anisette_headers(self);
}

static NSDictionary *idroid_AKBAAAttestationData_baaAttestationHeaders(id self, SEL selector) {
    (void)self; (void)selector;
    return @{};
}

static void idroid_AKBAAAttestationData_encodeWithCoder(id self, SEL selector, id coder) {
    typedef void (*fn)(id, SEL, id);
    IMP imp = idroid_original_imp_for(self, selector, (IMP)idroid_AKBAAAttestationData_encodeWithCoder);
    if (imp != NULL && t_in_baa_attestation == 0) {
        ++t_in_baa_attestation;
        ((fn)imp)(self, selector, coder);
        --t_in_baa_attestation;
    }
}

static void idroid_AKBAAAttestationData_updateFromAnisetteData(id self, SEL selector, id data) {
    typedef void (*fn)(id, SEL, id);
    IMP imp = idroid_original_imp_for(self, selector, (IMP)idroid_AKBAAAttestationData_updateFromAnisetteData);
    if (imp != NULL && t_in_baa_attestation == 0) {
        ++t_in_baa_attestation;
        ((fn)imp)(self, selector, data);
        --t_in_baa_attestation;
    }
}

static void idroid_complete_anisette(idroid_object_completion_t completion) {
    id data = idroid_fetch_anisette();
    if (completion != nil) completion(data, data == nil ? idroid_protocol_error(@"Anisette unavailable") : nil);
}

static void idroid_complete_bool(idroid_bool_error_completion_t completion, BOOL ok) {
    if (completion != nil) completion(ok, ok ? nil : idroid_protocol_error(@"Anisette operation failed"));
}

static void idroid_AKNative_fetchProvision(id self, SEL selector, BOOL provision,
                                            idroid_object_completion_t completion) {
    (void)self; (void)selector; (void)provision;
    idroid_complete_anisette(completion);
}

static void idroid_AKNative_provision(id self, SEL selector,
                                      idroid_bool_error_completion_t completion) {
    (void)self; (void)selector;
    BOOL ok = idroid_reprovision();
    idroid_complete_bool(completion, ok);
}

static void idroid_AKNative_sync(id self, SEL selector, id sim_data,
                                 idroid_bool_error_completion_t completion) {
    (void)self; (void)selector; (void)sim_data;
    idroid_complete_bool(completion, YES);
}

static void idroid_AKNative_erase(id self, SEL selector,
                                  idroid_bool_error_completion_t completion) {
    (void)self; (void)selector;
    idroid_complete_bool(completion, idroid_reprovision());
}

static void idroid_AKNative_legacy(id self, SEL selector, NSString *dsid,
                                   idroid_object_completion_t completion) {
    (void)self; (void)selector; (void)dsid;
    idroid_complete_anisette(completion);
}

static void idroid_AKNative_attestation(id self, SEL selector, id request_data,
                                        idroid_object_completion_t completion) {
    (void)self; (void)selector; (void)request_data;
    id attestation = idroid_make_attestation_data();
    if (completion != nil) completion(attestation, attestation == nil ? idroid_protocol_error(@"BAA attestation unavailable") : nil);
}

static void idroid_AKProvision_attestationDevice(id self, SEL selector, id device,
                                                 id request_data,
                                                 idroid_object_completion_t completion) {
    (void)self; (void)selector; (void)device; (void)request_data;
    id attestation = idroid_make_legacy_attestation_data();
    if (completion != nil) completion(attestation, attestation == nil ? idroid_protocol_error(@"Attestation unavailable") : nil);
}

static id idroid_AKProvision_anisetteSync(id self, SEL selector, id device, BOOL provision) {
    (void)self; (void)selector; (void)device; (void)provision;
    return idroid_fetch_anisette();
}

static void idroid_AKProvision_fetchContext(id self, SEL selector, id context, BOOL provision,
                                             idroid_object_completion_t completion) {
    (void)self; (void)selector; (void)context; (void)provision;
    idroid_complete_anisette(completion);
}

static void idroid_AKProvision_fetchDevice(id self, SEL selector, BOOL provision, id device,
                                            idroid_object_completion_t completion) {
    (void)self; (void)selector; (void)provision; (void)device;
    idroid_complete_anisette(completion);
}

static void idroid_AKProvision_provisionContext(id self, SEL selector, id context,
                                                 idroid_bool_error_completion_t completion) {
    (void)self; (void)selector; (void)context;
    idroid_complete_bool(completion, idroid_reprovision());
}

static void idroid_AKProvision_provisionDevice(id self, SEL selector, id device,
                                                idroid_bool_error_completion_t completion) {
    (void)self; (void)selector; (void)device;
    idroid_complete_bool(completion, idroid_reprovision());
}

static void idroid_AKProvision_syncContext(id self, SEL selector, id context, id sim_data,
                                            idroid_bool_error_completion_t completion) {
    (void)self; (void)selector; (void)context; (void)sim_data;
    idroid_complete_bool(completion, YES);
}

static void idroid_AKProvision_syncDevice(id self, SEL selector, id sim_data, id device,
                                           idroid_bool_error_completion_t completion) {
    (void)self; (void)selector; (void)sim_data; (void)device;
    idroid_complete_bool(completion, YES);
}

static void idroid_AKProvision_eraseDevice(id self, SEL selector, id device,
                                            idroid_bool_error_completion_t completion) {
    (void)self; (void)selector; (void)device;
    idroid_complete_bool(completion, idroid_reprovision());
}

static void idroid_AKProvision_reset(id self, SEL selector,
                                     idroid_error_completion_t completion) {
    (void)self; (void)selector;
    BOOL ok = idroid_reprovision();
    if (completion != nil) completion(ok ? nil : idroid_protocol_error(@"Anisette reset failed"));
}

static void idroid_AKProvision_time(id self, SEL selector, id server_time,
                                    idroid_time_completion_t completion) {
    (void)self; (void)selector; (void)server_time;
    if (completion != nil) completion(1, nil);
}

static void idroid_AKProvision_refresh(id self, SEL selector,
                                       idroid_error_completion_t completion) {
    (void)self; (void)selector;
    if (completion != nil) completion(nil);
}

static void idroid_AKController_time(id self, SEL selector, id server_time,
                                     idroid_error_completion_t completion) {
    (void)self; (void)selector; (void)server_time;
    if (completion != nil) completion(nil);
}

static void idroid_AKProvision_legacy(id self, SEL selector, NSString *dsid, id device,
                                       idroid_object_completion_t completion) {
    (void)self; (void)selector; (void)dsid; (void)device;
    idroid_complete_anisette(completion);
}

static void idroid_AKProvision_legacyContext(id self, SEL selector, id context, NSString *dsid,
                                              idroid_object_completion_t completion) {
    (void)self; (void)selector; (void)context; (void)dsid;
    idroid_complete_anisette(completion);
}

static id idroid_AKController_anisetteError(id self, SEL selector, NSError **error) {
    (void)self; (void)selector;
    id data = idroid_fetch_anisette();
    if (error != NULL) *error = data == nil ? idroid_protocol_error(@"Anisette unavailable") : nil;
    return data;
}

static void idroid_AKController_anisetteCompletion(id self, SEL selector,
                                                    idroid_object_completion_t completion) {
    (void)self; (void)selector;
    idroid_complete_anisette(completion);
}

static id idroid_AKController_requestError(id self, SEL selector, id request, NSError **error) {
    (void)self; (void)selector; (void)request;
    return idroid_AKController_anisetteError(self, selector, error);
}

static void idroid_AKController_requestCompletion(id self, SEL selector, id request,
                                                   idroid_object_completion_t completion) {
    (void)self; (void)selector; (void)request;
    idroid_complete_anisette(completion);
}

static id idroid_AKController_fetchError(id self, SEL selector, BOOL provision, NSError **error) {
    (void)provision;
    return idroid_AKController_anisetteError(self, selector, error);
}

static void idroid_AKController_fetchCompletion(id self, SEL selector, BOOL provision,
                                                 idroid_object_completion_t completion) {
    (void)provision;
    idroid_AKController_anisetteCompletion(self, selector, completion);
}

static void idroid_AKController_provision(id self, SEL selector,
                                            idroid_bool_error_completion_t completion) {
    (void)self; (void)selector;
    idroid_complete_bool(completion, idroid_reprovision());
}

static void idroid_AKController_sync(id self, SEL selector, id sim_data,
                                     idroid_bool_error_completion_t completion) {
    (void)self; (void)selector; (void)sim_data;
    idroid_complete_bool(completion, YES);
}

static void idroid_AKController_erase(id self, SEL selector,
                                      idroid_bool_error_completion_t completion) {
    (void)self; (void)selector;
    idroid_complete_bool(completion, idroid_reprovision());
}

static void idroid_AKController_legacy(id self, SEL selector, NSString *dsid,
                                       idroid_object_completion_t completion) {
    (void)self; (void)selector; (void)dsid;
    idroid_complete_anisette(completion);
}

static id idroid_AKController_attestationError(id self, SEL selector, id request_data, NSError **error) {
    (void)self; (void)selector; (void)request_data;
    id attestation = idroid_make_attestation_data();
    if (error != NULL) *error = attestation == nil ? idroid_protocol_error(@"BAA attestation unavailable") : nil;
    return attestation;
}

static void idroid_AKController_attestationCompletion(id self, SEL selector, id request_data,
                                                      idroid_object_completion_t completion) {
    (void)self; (void)selector; (void)request_data;
    id attestation = idroid_make_attestation_data();
    if (completion != nil) completion(attestation, attestation == nil ? idroid_protocol_error(@"BAA attestation unavailable") : nil);
}

static void idroid_AKController_attestationForRequestCompletion(id self, SEL selector, id request,
                                                                idroid_object_completion_t completion) {
    (void)self; (void)selector; (void)request;
    id attestation = idroid_make_legacy_attestation_data();
    if (completion != nil) completion(attestation, attestation == nil ? idroid_protocol_error(@"Attestation unavailable") : nil);
}

static void idroid_dict_set_header_ci(NSMutableDictionary *dict, NSString *field, NSString *value) {
    if (dict == nil || field.length == 0 || value.length == 0) return;
    NSArray *keys = [dict allKeys];
    for (id key in keys) {
        if ([key isKindOfClass:[NSString class]] &&
            [(NSString *)key caseInsensitiveCompare:field] == NSOrderedSame &&
            ![(NSString *)key isEqualToString:field]) {
            [dict removeObjectForKey:key];
        }
    }
    [dict setObject:value forKey:field];
}

static void idroid_apply_anisette_to_dict(NSMutableDictionary *result, const idroid_anisette_t *values) {
    idroid_dict_set_header_ci(result, @"X-Apple-I-MD", idroid_string_from_c(values->x_apple_i_md));
    idroid_dict_set_header_ci(result, @"X-Apple-I-MD-M", idroid_string_from_c(values->x_apple_i_md_m));
    idroid_dict_set_header_ci(result, @"X-Apple-I-MD-RINFO", idroid_string_from_c(values->x_apple_i_md_rinfo));
    idroid_dict_set_header_ci(result, @"X-Apple-I-MD-LU", idroid_string_from_c(values->x_apple_i_md_lu));
    idroid_dict_set_header_ci(result, @"X-MMe-Client-Info", idroid_string_from_c(values->x_mme_client_info));
    idroid_dict_set_header_ci(result, @"X-Mme-Device-Id", idroid_string_from_c(values->x_mme_device_id));
    idroid_dict_set_header_ci(result, @"X-Apple-I-SRL-NO", idroid_string_from_c(values->x_apple_i_srl_no));
    idroid_dict_set_header_ci(result, @"X-Apple-I-Client-Time", idroid_string_from_c(values->x_apple_i_client_time));
    idroid_dict_set_header_ci(result, @"X-Apple-I-TimeZone", idroid_string_from_c(values->x_apple_i_timezone));
    idroid_dict_set_header_ci(result, @"X-Apple-Locale", idroid_string_from_c(values->x_apple_locale));
}

static BOOL idroid_url_is_icloud_host(NSURL *url) {
    NSString *host = [[url host] lowercaseString];
    if (host.length == 0) return NO;
    return [host isEqualToString:@"icloud.com"] ||
           [host hasSuffix:@".icloud.com"] ||
           [host isEqualToString:@"icloud.com.cn"] ||
           [host hasSuffix:@".icloud.com.cn"];
}

static BOOL idroid_url_is_aa_token_exchange(NSURL *url) {
    NSString *host = [[url host] lowercaseString];
    NSString *path = [url path];
    if (host.length == 0 || path.length == 0) return NO;
    if (![host isEqualToString:@"setup.icloud.com"] &&
        ![host isEqualToString:@"setup.icloud.com.cn"]) return NO;
    return [path hasPrefix:@"/setup/iosbuddy/loginDelegates"] ||
           [path hasPrefix:@"/setup/prefpane/loginDelegates"] ||
           [path hasPrefix:@"/setup/signin/v2/login"] ||
           [path hasPrefix:@"/setup/account/loginOrCreateAccount"];
}

static void idroid_align_headers_only(id request) {
    idroid_anisette_t values;
    NSURL *url;
    BOOL is_icloud;
    NSString *did;
    if (!idroid_is_apple_request_object(request) ||
        ![request respondsToSelector:@selector(setValue:forHTTPHeaderField:)]) return;
    if (!idroid_get_anisette_values(&values, YES)) return;
    url = [request respondsToSelector:@selector(URL)] ? [request URL] : nil;
    is_icloud = idroid_url_is_icloud_host(url);
    did = idroid_string_from_c(values.x_mme_device_id);
    idroid_set_request_header_if_present(request, @"X-Apple-I-MD",
                                         idroid_string_from_c(values.x_apple_i_md));
    idroid_set_request_header_if_present(request, @"X-Apple-I-MD-M",
                                         idroid_string_from_c(values.x_apple_i_md_m));
    idroid_set_request_header_if_present(request, @"X-Apple-I-MD-RINFO",
                                         idroid_string_from_c(values.x_apple_i_md_rinfo));
    idroid_set_request_header_if_present(request, @"X-Apple-I-MD-LU",
                                         idroid_string_from_c(values.x_apple_i_md_lu));
    idroid_set_request_header_if_present(request, @"X-MMe-Client-Info",
                                         idroid_string_from_c(values.x_mme_client_info));
    idroid_set_request_header_if_present(request, @"X-Mme-Device-Id", did);
    idroid_set_request_header_if_present(request, @"X-Apple-I-Provisioning-Device-Id", did);
    if (is_icloud) {
        idroid_set_request_header_if_present(request, @"Device-UDID", did);
        idroid_set_request_header_if_present(request, @"X-Apple-Device-Id", did);
        if ([request respondsToSelector:@selector(valueForHTTPHeaderField:)] &&
            [request valueForHTTPHeaderField:@"X-Client-UDID"] != nil) {
            idroid_set_request_header_if_present(request, @"X-Client-UDID", did);
        }
    }
    idroid_set_request_header_if_present(request, @"X-Apple-I-SRL-NO",
                                         idroid_string_from_c(values.x_apple_i_srl_no));
    idroid_set_request_header_if_present(request, @"X-Apple-I-Client-Time",
                                         idroid_string_from_c(values.x_apple_i_client_time));
    idroid_set_request_header_if_present(request, @"X-Apple-I-TimeZone",
                                         idroid_string_from_c(values.x_apple_i_timezone));
    idroid_set_request_header_if_present(request, @"X-Apple-Locale",
                                         idroid_string_from_c(values.x_apple_locale));
}

static id idroid_align_header_dictionary(id url, id headers) {
    NSURL *request_url = nil;
    NSString *host;
    idroid_anisette_t values;
    NSMutableDictionary *result;
    if (url != nil && [url respondsToSelector:@selector(host)]) request_url = url;
    host = [[request_url host] lowercaseString];
    if (host.length == 0 || !idroid_auth_is_apple_auth_host(host.UTF8String) ||
        !idroid_get_anisette_values(&values, YES)) return headers;
    result = [headers isKindOfClass:[NSDictionary class]]
        ? [headers mutableCopy] : [[NSMutableDictionary alloc] init];
    idroid_apply_anisette_to_dict(result, &values);
    return result;
}

static id idroid_AKAppleIDSession_headersForRequest(id self, SEL selector, id request) {
    typedef id (*fn)(id, SEL, id);
    IMP imp = idroid_original_imp_for(self, selector, (IMP)idroid_AKAppleIDSession_headersForRequest);
    id orig = imp == NULL ? nil : ((fn)imp)(self, selector, request);
    if (!idroid_is_apple_request_object(request)) return orig;
    NSURL *url = [request respondsToSelector:@selector(URL)] ? [request URL] : nil;
    return idroid_align_header_dictionary(url, orig);
}

static id idroid_AKAppleIDSession_generateHeadersError(id self, SEL selector, id request, NSError **error) {
    typedef id (*fn)(id, SEL, id, NSError **);
    IMP imp = idroid_original_imp_for(self, selector, (IMP)idroid_AKAppleIDSession_generateHeadersError);
    id orig = imp == NULL ? nil : ((fn)imp)(self, selector, request, error);
    if (!idroid_is_apple_request_object(request)) return orig;
    NSURL *url = [request respondsToSelector:@selector(URL)] ? [request URL] : nil;
    return idroid_align_header_dictionary(url, orig);
}

static id idroid_AIASRequest_urlRequest(id self, SEL selector) {
    id result = idroid_call_original_id_for(self, selector, (IMP)idroid_AIASRequest_urlRequest);
    idroid_align_headers_only(result);
    return result;
}

static id idroid_AIASSession_request(id self, SEL selector) {
    id result = idroid_call_original_id_for(self, selector, (IMP)idroid_AIASSession_request);
    idroid_align_headers_only(result);
    return result;
}

static NSDictionary *idroid_align_headers_unconditional(NSDictionary *headers) {
    idroid_anisette_t values;
    if (!idroid_get_anisette_values(&values, YES)) return headers;
    NSMutableDictionary *result = [headers isKindOfClass:[NSDictionary class]]
        ? [headers mutableCopy] : [[NSMutableDictionary alloc] init];
    idroid_apply_anisette_to_dict(result, &values);
    return result;
}

static void idroid_AKAppleIDSession_headersForRequestCompletion(id self, SEL selector, id request,
                                                                idroid_headers_completion_t completion) {
    typedef void (*fn)(id, SEL, id, idroid_headers_completion_t);
    IMP imp = idroid_original_imp_for(self, selector, (IMP)idroid_AKAppleIDSession_headersForRequestCompletion);
    if (imp == NULL) {
        if (completion != nil) completion(nil, idroid_protocol_error(@"Session unavailable"));
        return;
    }
    BOOL is_apple = idroid_is_apple_request_object(request);
    NSURL *url = (is_apple && [request respondsToSelector:@selector(URL)]) ? [request URL] : nil;
    idroid_headers_completion_t wrapped = ^(NSDictionary *headers, NSError *error) {
        NSDictionary *aligned = (is_apple && url != nil && error == nil)
            ? idroid_align_header_dictionary(url, headers) : headers;
        if (completion != nil) completion(aligned, error);
    };
    ((fn)imp)(self, selector, request, wrapped);
}

static void idroid_AKAppleIDSession_headersCompletion(id self, SEL selector,
                                                      idroid_headers_completion_t completion) {
    typedef void (*fn)(id, SEL, idroid_headers_completion_t);
    IMP imp = idroid_original_imp_for(self, selector, (IMP)idroid_AKAppleIDSession_headersCompletion);
    if (imp == NULL) {
        if (completion != nil) completion(nil, idroid_protocol_error(@"Session unavailable"));
        return;
    }
    idroid_headers_completion_t wrapped = ^(NSDictionary *headers, NSError *error) {
        NSDictionary *aligned = error == nil ? idroid_align_headers_unconditional(headers) : headers;
        if (completion != nil) completion(aligned, error);
    };
    ((fn)imp)(self, selector, wrapped);
}

static void idroid_AKAppleIDSession_generateForTaskCompletion(id self, SEL selector, id task,
                                                              idroid_headers_completion_t completion) {
    typedef void (*fn)(id, SEL, id, idroid_headers_completion_t);
    IMP imp = idroid_original_imp_for(self, selector, (IMP)idroid_AKAppleIDSession_generateForTaskCompletion);
    if (imp == NULL) {
        if (completion != nil) completion(nil, idroid_protocol_error(@"Session unavailable"));
        return;
    }
    id request = nil;
    if ([task respondsToSelector:@selector(currentRequest)]) request = [task currentRequest];
    if (request == nil && [task respondsToSelector:@selector(originalRequest)]) request = [task originalRequest];
    BOOL is_apple = idroid_is_apple_request_object(request);
    NSURL *url = (is_apple && [request respondsToSelector:@selector(URL)]) ? [request URL] : nil;
    idroid_headers_completion_t wrapped = ^(NSDictionary *headers, NSError *error) {
        NSDictionary *aligned = (is_apple && url != nil && error == nil)
            ? idroid_align_header_dictionary(url, headers) : headers;
        if (completion != nil) completion(aligned, error);
    };
    ((fn)imp)(self, selector, task, wrapped);
}

static void idroid_AKResourceLoadDelegate_signRequest(id self, SEL selector, id request) {
    typedef void (*fn)(id, SEL, id);
    IMP imp = idroid_original_imp_for(self, selector, (IMP)idroid_AKResourceLoadDelegate_signRequest);
    if (imp != NULL) ((fn)imp)(self, selector, request);
    idroid_align_headers_only(request);
}

static id idroid_AIASSession_requestWithURL(id self, SEL selector, id url, id data,
                                            id client_info, id proxied_client_info,
                                            id companion_client_info, id team_id,
                                            id client_id, id additional_headers) {
    typedef id (*fn)(id, SEL, id, id, id, id, id, id, id, id);
    IMP imp = idroid_original_imp_for(self, selector, (IMP)idroid_AIASSession_requestWithURL);
    id effective_headers = idroid_align_header_dictionary(url, additional_headers);
    id effective_client_info = client_info;
    idroid_anisette_t values;
    NSURL *request_url = (url != nil && [url respondsToSelector:@selector(host)]) ? url : nil;
    NSString *host = [[request_url host] lowercaseString];
    if (host.length > 0 && idroid_auth_is_apple_auth_host(host.UTF8String) &&
        idroid_get_anisette_values(&values, YES) && values.x_mme_client_info[0] != '\0') {
        effective_client_info = idroid_string_from_c(values.x_mme_client_info);
    }
    id result = imp == NULL ? nil : ((fn)imp)(self, selector, url, data, effective_client_info,
                                               proxied_client_info, companion_client_info,
                                               team_id, client_id, effective_headers);
    idroid_align_headers_only(result);
    if (result != nil && [result respondsToSelector:sel_registerName("URLRequest")]) {
        id url_req = ((id (*)(id, SEL))objc_msgSend)(result, sel_registerName("URLRequest"));
        idroid_align_headers_only(url_req);
    }
    return result;
}

static NSData *idroid_nac_signature_data(NSString *signature) {
    NSData *decoded;
    if (signature == nil || signature.length == 0) return nil;
    decoded = [[NSData alloc] initWithBase64EncodedString:signature
                                                    options:NSDataBase64DecodingIgnoreUnknownCharacters];
    if (decoded.length != 0) return decoded;
    return [signature dataUsingEncoding:NSUTF8StringEncoding];
}

static void idroid_AAAbsintheSigner_signature(id self, SEL selector, NSData *data,
                                               idroid_aa_signature_completion_t completion) {
    (void)self; (void)selector;
    NSString *signature = idroid_nac_signature_for_data(data);
    NSData *signature_data = idroid_nac_signature_data(signature);
    if (completion != nil) {
        completion(signature_data, signature_data == nil ? idroid_protocol_error(@"NAC unavailable") : nil);
    }
}

static void idroid_AAURLSessionContext_headers(id self, SEL selector, NSData *data,
                                                NSString *flow_id,
                                                idroid_headers_completion_t completion) {
    (void)self; (void)selector; (void)flow_id;
    NSString *signature = idroid_nac_signature_for_data(data);
    if (completion != nil) {
        completion(signature == nil ? @{} : @{ @"X-MMe-Nas-Qualify": signature }, nil);
    }
}

static id idroid_AKAbsintheSigner_signatureForURLRequest(id self, SEL selector, NSURLRequest *request) {
    typedef NSString *(*fn)(id, SEL, NSURLRequest *);
    IMP imp = idroid_original_imp_for(self, selector, (IMP)idroid_AKAbsintheSigner_signatureForURLRequest);
    if (!idroid_is_apple_request(request)) {
        return imp == NULL ? nil : ((fn)imp)(self, selector, request);
    }
    return idroid_nac_signature_for_data([request HTTPBody]);
}

static void idroid_AKAbsintheSigner_signatureForURLRequestCompletion(id self, SEL selector,
                                                                      NSURLRequest *request,
                                                                      idroid_ak_signature_completion_t completion) {
    typedef void (*fn)(id, SEL, NSURLRequest *, idroid_ak_signature_completion_t);
    IMP imp = idroid_original_imp_for(self, selector, (IMP)idroid_AKAbsintheSigner_signatureForURLRequestCompletion);
    if (!idroid_is_apple_request(request)) {
        if (imp != NULL) ((fn)imp)(self, selector, request, completion);
        else if (completion != nil) completion(nil, nil);
        return;
    }
    NSString *signature = idroid_nac_signature_for_data([request HTTPBody]);
    if (completion != nil) completion(signature, signature == nil ? idroid_protocol_error(@"NAC unavailable") : nil);
}

static NSDictionary *idroid_AADeviceProvisioningSession_info(id self, SEL selector) {
    Class cls = object_getClass(self);
    Ivar dsid_ivar = cls != Nil ? class_getInstanceVariable(cls, "_dsid") : NULL;
    if (dsid_ivar != NULL && ivar_getOffset(dsid_ivar) > 0 && object_getIvar(self, dsid_ivar) == nil) {
        return nil;
    }
    idroid_anisette_t values;
    if (idroid_get_anisette_values(&values, NO) &&
        values.x_apple_i_md_m[0] != '\0' && values.x_apple_i_md[0] != '\0') {
        return @{
            @"mid_data": idroid_string_from_c(values.x_apple_i_md_m),
            @"otp_data": idroid_string_from_c(values.x_apple_i_md)
        };
    }
    return idroid_call_original_id_for(self, selector, (IMP)idroid_AADeviceProvisioningSession_info);
}

static id idroid_align_aa_token_exchange_request(id req_obj) {
    if (req_obj == nil || ![req_obj isKindOfClass:[NSURLRequest class]]) return req_obj;
    NSURL *url = [(NSURLRequest *)req_obj URL];
    if (!idroid_url_is_aa_token_exchange(url)) return req_obj;
    idroid_anisette_t values;
    if (!idroid_get_anisette_values(&values, NO)) return req_obj;
    NSMutableURLRequest *mreq = [req_obj isKindOfClass:[NSMutableURLRequest class]]
        ? (NSMutableURLRequest *)req_obj : [(NSURLRequest *)req_obj mutableCopy];
    if (mreq == nil) return req_obj;
    NSString *did = idroid_string_from_c(values.x_mme_device_id);
    idroid_set_request_header_if_present(mreq, @"X-MMe-Client-Info",
                                         idroid_string_from_c(values.x_mme_client_info));
    idroid_set_request_header_if_present(mreq, @"X-Mme-Device-Id", did);
    idroid_set_request_header_if_present(mreq, @"Device-UDID", did);
    idroid_set_request_header_if_present(mreq, @"X-Apple-I-Provisioning-Device-Id", did);
    if ([mreq valueForHTTPHeaderField:@"X-Client-UDID"] != nil)
        idroid_set_request_header_if_present(mreq, @"X-Client-UDID", did);
    if ([mreq valueForHTTPHeaderField:@"X-Apple-Device-Id"] != nil)
        idroid_set_request_header_if_present(mreq, @"X-Apple-Device-Id", did);
    idroid_set_request_header_if_present(mreq, @"X-Apple-I-MD-LU",
                                         idroid_string_from_c(values.x_apple_i_md_lu));
    idroid_set_request_header_if_present(mreq, @"X-Apple-I-SRL-NO",
                                         idroid_string_from_c(values.x_apple_i_srl_no));
    idroid_set_request_header_if_present(mreq, @"X-Apple-MD",
                                         idroid_string_from_c(values.x_apple_i_md));
    idroid_set_request_header_if_present(mreq, @"X-Apple-MD-M",
                                         idroid_string_from_c(values.x_apple_i_md_m));
    if ([[url path] hasPrefix:@"/setup/prefpane/loginDelegates"] &&
        [mreq valueForHTTPHeaderField:@"X-MMe-Nas-Qualify"] == nil) {
        NSString *sig = idroid_nac_signature_for_data([mreq HTTPBody]);
        if (sig.length > 0) [mreq setValue:sig forHTTPHeaderField:@"X-MMe-Nas-Qualify"];
    }
    return mreq;
}

static id idroid_AARequest_urlRequest(id self, SEL selector) {
    id req_obj = idroid_call_original_id_for(self, selector, (IMP)idroid_AARequest_urlRequest);
    if (req_obj == nil || ![req_obj isKindOfClass:[NSURLRequest class]]) return req_obj;
    NSURL *url = [(NSURLRequest *)req_obj URL];
    if (!idroid_url_is_icloud_host(url)) return req_obj;
    NSMutableURLRequest *mreq = [req_obj isKindOfClass:[NSMutableURLRequest class]]
        ? (NSMutableURLRequest *)req_obj : [(NSURLRequest *)req_obj mutableCopy];
    if (mreq != nil) {
        idroid_align_headers_only(mreq);
        return mreq;
    }
    return req_obj;
}

static id idroid_AALoginDelegatesRequest_urlRequest(id self, SEL selector) {
    id req_obj = idroid_call_original_id_for(self, selector, (IMP)idroid_AALoginDelegatesRequest_urlRequest);
    return idroid_align_aa_token_exchange_request(req_obj);
}

static id idroid_AALoginAccountRequest_urlRequest(id self, SEL selector) {
    id req_obj = idroid_call_original_id_for(self, selector, (IMP)idroid_AALoginAccountRequest_urlRequest);
    return idroid_align_aa_token_exchange_request(req_obj);
}

static void idroid_AAURLSessionContext_appleIDHeaders(id self, SEL selector, id session,
                                                       id task, id response,
                                                       void (^completion)(BOOL, NSDictionary *)) {
    typedef void (*fn)(id, SEL, id, id, id, void (^)(BOOL, NSDictionary *));
    IMP imp = idroid_original_imp_for(self, selector, (IMP)idroid_AAURLSessionContext_appleIDHeaders);
    if (imp == NULL) {
        if (completion != nil) completion(NO, nil);
        return;
    }
    id req = nil;
    if (task != nil && [task respondsToSelector:@selector(currentRequest)]) req = [task currentRequest];
    if (req == nil && task != nil && [task respondsToSelector:@selector(originalRequest)]) req = [task originalRequest];
    NSURL *url = [req isKindOfClass:[NSURLRequest class]] ? [(NSURLRequest *)req URL] : nil;
    if (!idroid_url_is_icloud_host(url) || completion == nil) {
        ((fn)imp)(self, selector, session, task, response, completion);
        return;
    }
    BOOL has_client_udid = ([req isKindOfClass:[NSURLRequest class]] &&
                            [(NSURLRequest *)req valueForHTTPHeaderField:@"X-Client-UDID"] != nil);
    void (^cb)(BOOL, NSDictionary *) = [completion copy];
    ((fn)imp)(self, selector, session, task, response, ^(BOOL should_retry, NSDictionary *hdrs_in) {
        idroid_anisette_t values;
        if (should_retry && idroid_get_anisette_values(&values, YES)) {
            NSMutableDictionary *m = [hdrs_in isKindOfClass:[NSDictionary class]]
                ? [hdrs_in mutableCopy] : [[NSMutableDictionary alloc] initWithCapacity:10];
            NSString *did = idroid_string_from_c(values.x_mme_device_id);
            idroid_dict_set_header_ci(m, @"X-MMe-Client-Info", idroid_string_from_c(values.x_mme_client_info));
            idroid_dict_set_header_ci(m, @"X-Mme-Device-Id", did);
            idroid_dict_set_header_ci(m, @"Device-UDID", did);
            idroid_dict_set_header_ci(m, @"X-Apple-I-Provisioning-Device-Id", did);
            idroid_dict_set_header_ci(m, @"X-Apple-Device-Id", did);
            if (has_client_udid) idroid_dict_set_header_ci(m, @"X-Client-UDID", did);
            idroid_dict_set_header_ci(m, @"X-Apple-I-MD-LU", idroid_string_from_c(values.x_apple_i_md_lu));
            if (values.x_apple_i_srl_no[0] != '\0')
                idroid_dict_set_header_ci(m, @"X-Apple-I-SRL-NO", idroid_string_from_c(values.x_apple_i_srl_no));
            cb(should_retry, [m copy]);
            return;
        }
        cb(should_retry, hdrs_in);
    });
}

static id idroid_patch_prefpane_delegates_dsid(id http_response, id data) {
    if (![http_response isKindOfClass:[NSHTTPURLResponse class]] || ![data isKindOfClass:[NSData class]])
        return data;
    NSHTTPURLResponse *hr = (NSHTTPURLResponse *)http_response;
    NSData *body = (NSData *)data;
    if (hr.statusCode != 200 || ![[hr.URL path] hasPrefix:@"/setup/prefpane/loginDelegates"] ||
        body.length == 0 || body.length >= 262144) return data;
    NSPropertyListFormat fmt = NSPropertyListXMLFormat_v1_0;
    id root = [NSPropertyListSerialization propertyListWithData:body options:0 format:&fmt error:nil];
    if (![root isKindOfClass:[NSDictionary class]] || root[@"dsid"] != nil) return data;
    NSDictionary *delegates = [root[@"delegates"] isKindOfClass:[NSDictionary class]] ? root[@"delegates"] : nil;
    NSDictionary *mm = [delegates[@"com.apple.mobileme"] isKindOfClass:[NSDictionary class]] ? delegates[@"com.apple.mobileme"] : nil;
    NSDictionary *sd = [mm[@"service-data"] isKindOfClass:[NSDictionary class]] ? mm[@"service-data"] : nil;
    NSDictionary *info = [sd[@"appleAccountInfo"] isKindOfClass:[NSDictionary class]] ? sd[@"appleAccountInfo"] : nil;
    id dsid = info[@"dsid"] ?: info[@"dsPrsID"];
    if ([dsid isKindOfClass:[NSNumber class]]) dsid = [dsid stringValue];
    if (![dsid isKindOfClass:[NSString class]] || [(NSString *)dsid length] == 0) return data;
    NSMutableDictionary *patched = [root mutableCopy];
    patched[@"dsid"] = dsid;
    NSData *out = [NSPropertyListSerialization dataWithPropertyList:patched format:fmt options:0 error:nil];
    return out.length > 0 ? out : data;
}

typedef id (*idroid_aa_resp_init_fn)(__attribute__((ns_consumed)) id, SEL, id, id, id)
    __attribute__((ns_returns_retained));

__attribute__((ns_returns_retained))
static id idroid_AAResponse_initMedia(__attribute__((ns_consumed)) id self, SEL selector,
                                      id http_response, id data, id media_type) {
    IMP imp = idroid_original_imp_for(self, selector, (IMP)idroid_AAResponse_initMedia);
    if (imp == NULL) return nil;
    data = idroid_patch_prefpane_delegates_dsid(http_response, data);
    return ((idroid_aa_resp_init_fn)imp)(self, selector, http_response, data, media_type);
}

static void idroid_AKResourceLoadDelegate_signRequestCompletion(id self, SEL selector, id request,
                                                                 void (^completion)(BOOL, NSError *)) {
    typedef void (*fn)(id, SEL, id, void (^)(BOOL, NSError *));
    IMP imp = idroid_original_imp_for(self, selector, (IMP)idroid_AKResourceLoadDelegate_signRequestCompletion);
    if (imp == NULL) {
        idroid_align_headers_only(request);
        if (completion != nil) completion(YES, nil);
        return;
    }
    void (^cb)(BOOL, NSError *) = completion != nil ? [completion copy] : nil;
    ((fn)imp)(self, selector, request, ^(BOOL ok, NSError *err) {
        if (ok) idroid_align_headers_only(request);
        if (cb != nil) cb(ok, err);
    });
}

static void idroid_RUIHTTPRequest_loadRequest(id self, SEL selector, id request) {
    typedef void (*fn)(id, SEL, id);
    idroid_align_headers_only(request);
    IMP imp = idroid_original_imp_for(self, selector, (IMP)idroid_RUIHTTPRequest_loadRequest);
    if (imp != NULL) ((fn)imp)(self, selector, request);
}

static id idroid_AKPushHelper_publicAPSToken(id self, SEL selector) {
    Class cls = object_getClass(self);
    Ivar conn_ivar = cls != Nil ? class_getInstanceVariable(cls, "_apsConnection") : NULL;
    if (conn_ivar != NULL && ivar_getOffset(conn_ivar) > 0 && object_getIvar(self, conn_ivar) != nil) {
        return idroid_call_original_id_for(self, selector, (IMP)idroid_AKPushHelper_publicAPSToken);
    }
    return nil;
}

static BOOL idroid_AKPushHelper_shouldProcessPush(id self, SEL selector, id message, id account) {
    typedef BOOL (*fn)(id, SEL, id, id);
    if (message != nil && [message respondsToSelector:sel_registerName("command")]) {
        NSUInteger cmd = ((NSUInteger (*)(id, SEL))objc_msgSend)(message, sel_registerName("command"));
        if (cmd == 100) return NO;
    }
    IMP imp = idroid_original_imp_for(self, selector, (IMP)idroid_AKPushHelper_shouldProcessPush);
    return imp == NULL ? NO : ((fn)imp)(self, selector, message, account);
}

static void idroid_CDP_handle(id self, SEL selector, id context, id provider,
                              idroid_cdp_state_completion_t completion) {
    (void)self; (void)selector; (void)context; (void)provider;
    if (completion != nil) completion(YES, NO, nil);
}

static void idroid_CDP_repair(id self, SEL selector, id context, id provider,
                              idroid_cdp_bool_completion_t completion) {
    (void)self; (void)selector; (void)context; (void)provider;
    if (completion != nil) completion(YES, nil);
}

static void idroid_CDP_shouldRepair(id self, SEL selector, id context, BOOL force_fetch,
                                    idroid_cdp_bool_completion_t completion) {
    (void)self; (void)selector; (void)context; (void)force_fetch;
    if (completion != nil) completion(NO, nil);
}

static BOOL idroid_CDP_shouldAllowEnrollment(id self, SEL selector) {
    (void)self; (void)selector;
    return NO;
}

static id idroid_remap_dictionary(id value) {
    if (![value isKindOfClass:[NSDictionary class]]) return value;
    NSMutableDictionary *copy = [value mutableCopy];
    NSArray *keys = [copy allKeys];
    for (id key in keys) {
        id item = [copy objectForKey:key];
        if ([item isKindOfClass:[NSString class]] &&
            [item caseInsensitiveCompare:@"akpu"] == NSOrderedSame) {
            [copy setObject:@"cku" forKey:key];
        }
        if ([key isKindOfClass:[NSString class]] &&
            ([(NSString *)key caseInsensitiveCompare:@"kSecAttrAccessControl"] == NSOrderedSame ||
             [(NSString *)key caseInsensitiveCompare:@"accessControl"] == NSOrderedSame)) {
            [copy removeObjectForKey:key];
        }
    }
    return copy;
}

static id idroid_remap_accessibility(id accessibility) {
    if ([accessibility isKindOfClass:[NSString class]] &&
        [accessibility caseInsensitiveCompare:@"akpu"] == NSOrderedSame) {
        return @"cku";
    }
    return accessibility;
}

static void idroid_ACDKeychain_add(Class self, SEL selector, NSString *service,
                                   NSString *username, NSString *access_group, NSData *password,
                                   NSDictionary *options, NSError **error) {
    typedef void (*fn)(Class, SEL, NSString *, NSString *, NSString *, NSData *, NSDictionary *, NSError **);
    IMP imp = idroid_original_class_imp_for(self, selector, (IMP)idroid_ACDKeychain_add);
    if (imp != NULL) ((fn)imp)(self, selector, service, username, access_group, password,
                               idroid_remap_dictionary(options), error);
}

static void idroid_ACDKeychain_update(Class self, SEL selector, NSString *service,
                                      NSString *username, NSString *access_group,
                                      NSDictionary *values, NSDictionary *options, NSError **error) {
    typedef void (*fn)(Class, SEL, NSString *, NSString *, NSString *, NSDictionary *, NSDictionary *, NSError **);
    IMP imp = idroid_original_class_imp_for(self, selector, (IMP)idroid_ACDKeychain_update);
    if (imp != NULL) ((fn)imp)(self, selector, service, username, access_group,
                               idroid_remap_dictionary(values), idroid_remap_dictionary(options), error);
}

static BOOL idroid_ACDKeychainManager_add(Class self, SEL selector, id item, NSString *service,
                                          NSString *username, NSString *access_group,
                                          NSString *accessibility, BOOL syncable, BOOL requires_touch,
                                          NSError **error) {
    typedef BOOL (*fn)(Class, SEL, id, NSString *, NSString *, NSString *, NSString *, BOOL, BOOL, NSError **);
    IMP imp = idroid_original_class_imp_for(self, selector, (IMP)idroid_ACDKeychainManager_add);
    (void)requires_touch;
    return imp == NULL ? NO : ((fn)imp)(self, selector, item, service, username, access_group,
                                         idroid_remap_accessibility(accessibility),
                                         syncable, NO, error);
}

static BOOL idroid_ACDKeychainManager_set(Class self, SEL selector, id item, NSString *service,
                                          NSString *username, NSString *access_group,
                                          NSString *accessibility, BOOL syncable, BOOL requires_touch,
                                          NSDictionary *options, NSError **error) {
    typedef BOOL (*fn)(Class, SEL, id, NSString *, NSString *, NSString *, NSString *, BOOL, BOOL, NSDictionary *, NSError **);
    IMP imp = idroid_original_class_imp_for(self, selector, (IMP)idroid_ACDKeychainManager_set);
    (void)requires_touch;
    return imp == NULL ? NO : ((fn)imp)(self, selector, item, service, username, access_group,
                                         idroid_remap_accessibility(accessibility),
                                         syncable, NO, idroid_remap_dictionary(options), error);
}

static BOOL idroid_account_is_apple_account(id account) {
    SEL account_type_selector = sel_registerName("accountType");
    SEL identifier_selector = sel_registerName("identifier");
    id account_type;
    id identifier;
    if (account == nil || ![account respondsToSelector:account_type_selector]) return NO;
    account_type = ((id (*)(id, SEL))objc_msgSend)(account, account_type_selector);
    if (account_type == nil || ![account_type respondsToSelector:identifier_selector]) return NO;
    identifier = ((id (*)(id, SEL))objc_msgSend)(account_type, identifier_selector);
    return [identifier isKindOfClass:[NSString class]] && [(NSString *)identifier UTF8String] != NULL &&
           strcmp([(NSString *)identifier UTF8String], "com.apple.account.AppleAccount") == 0;
}

static BOOL idroid_ACDAccountNotifier_canRemove(id self, SEL selector, id account,
                                                 id store, NSError **error) {
    typedef BOOL (*fn)(id, SEL, id, id, NSError **);
    IMP imp = idroid_original_imp_for(self, selector, (IMP)idroid_ACDAccountNotifier_canRemove);
    if (idroid_account_is_apple_account(account)) {
        if (error != NULL) *error = nil;
        return YES;
    }
    return imp == NULL ? YES : ((fn)imp)(self, selector, account, store, error);
}

static BOOL idroid_BRAccountNotificationPlugin_willChange(id self, SEL selector, id account,
                                                           NSInteger type, id store, id old_account) {
    (void)self; (void)selector; (void)account; (void)type; (void)store; (void)old_account;
    return NO;
}

static void idroid_BRAccountNotificationPlugin_didChange(id self, SEL selector, id account,
                                                          NSInteger type, id store, id old_account) {
    (void)self; (void)selector; (void)account; (void)type; (void)store; (void)old_account;
}

static BOOL idroid_account_renewal_allowed(id account) {
    NSString *key = account == nil ? @"<nil>" : [account description];
    int64_t now = idroid_auth_monotonic_milliseconds();
    NSNumber *last;
    pthread_mutex_lock(&g_renewal_lock);
    if (g_renewal_times == nil) g_renewal_times = [[NSMutableDictionary alloc] init];
    last = [g_renewal_times objectForKey:key];
    if (last != nil && now - [last longLongValue] < IDROID_AUTH_RENEWAL_INTERVAL * 1000) {
        pthread_mutex_unlock(&g_renewal_lock);
        return NO;
    }
    [g_renewal_times setObject:@(now) forKey:key];
    pthread_mutex_unlock(&g_renewal_lock);
    return YES;
}

static BOOL idroid_renewal_is_forced(NSDictionary *options) {
    SEL bool_value_selector = sel_registerName("boolValue");
    id value = [options isKindOfClass:[NSDictionary class]]
        ? [options objectForKey:@"ShouldForce"] : nil;
    return value != nil && [value respondsToSelector:bool_value_selector] &&
           ((BOOL (*)(id, SEL))objc_msgSend)(value, bool_value_selector);
}

static void idroid_ACDAccountStore_renew(id self, SEL selector, id account, NSDictionary *options,
                                          idroid_renewal_completion_t completion) {
    typedef void (*fn)(id, SEL, id, NSDictionary *, idroid_renewal_completion_t);
    IMP imp = idroid_original_imp_for(self, selector, (IMP)idroid_ACDAccountStore_renew);
    if (!idroid_renewal_is_forced(options)) {
        if (imp != NULL) ((fn)imp)(self, selector, account, options, completion);
        else if (completion != nil) completion(nil, idroid_protocol_error(@"Account renewal unavailable"));
        return;
    }
    if (!idroid_account_renewal_allowed(account)) {
        if (completion != nil) completion(@1, nil);
        return;
    }
    if (imp == NULL) {
        if (completion != nil) completion(nil, idroid_protocol_error(@"Account renewal unavailable"));
        return;
    }
    ((fn)imp)(self, selector, account, options, completion);
}

static double idroid_IDSSignInController_signInTimeout(id self, SEL selector) {
    IMP imp = idroid_original_imp_for(self, selector, (IMP)idroid_IDSSignInController_signInTimeout);
    double original = imp == NULL ? 5.0 : ((idroid_double_noarg_fn)imp)(self, selector);
    return original <= 0.0 ? 5.0 : std::min(original, 5.0);
}

static void idroid_IDSSignInController_signInProvided(id self, SEL selector, id username,
                                                       id credential, unsigned long long service,
                                                       BOOL wait_registered,
                                                       idroid_object_completion_t completion) {
    typedef void (*fn)(id, SEL, id, id, unsigned long long, BOOL, idroid_object_completion_t);
    IMP imp = idroid_original_imp_for(self, selector, (IMP)idroid_IDSSignInController_signInProvided);
    if (imp != NULL) ((fn)imp)(self, selector, username, credential, service, NO, completion);
    else if (completion != nil) completion(nil, idroid_protocol_error(@"Sign-in unavailable"));
    (void)wait_registered;
}

static void idroid_IDSSignInController_signInService(id self, SEL selector, id username,
                                                      unsigned long long service, BOOL wait_registered,
                                                      idroid_object_completion_t completion) {
    typedef void (*fn)(id, SEL, id, unsigned long long, BOOL, idroid_object_completion_t);
    IMP imp = idroid_original_imp_for(self, selector, (IMP)idroid_IDSSignInController_signInService);
    if (imp != NULL) ((fn)imp)(self, selector, username, service, NO, completion);
    else if (completion != nil) completion(nil, idroid_protocol_error(@"Sign-in unavailable"));
    (void)wait_registered;
}

static void idroid_signout_completed(id self, SEL selector, idroid_restore_completion_t completion) {
    (void)self; (void)selector;
    if (completion != nil) completion(YES, nil);
}

static BOOL idroid_AAUIDeviceLocatorService_isStateKnown(id self, SEL selector) {
    (void)self; (void)selector;
    return YES;
}

static BOOL idroid_AAUIDeviceLocatorService_isEnabled(id self, SEL selector) {
    (void)self; (void)selector;
    return NO;
}

static BOOL idroid_AAFeatureFlags_isBetterSignOutEnabled(Class self, SEL selector) {
    (void)self; (void)selector;
    return NO;
}

static BOOL idroid_AAUIFeatureFlags_isSignOutRedesignEnabled(Class self, SEL selector) {
    (void)self; (void)selector;
    return NO;
}

static NSDictionary *idroid_AAUISignOutController_dataclassOptions(id self, SEL selector) {
    (void)self; (void)selector;
    return @{};
}

static void idroid_NSMutableURLRequest_addHeaders(id self, SEL selector) {
    idroid_call_original_void_for(self, selector, (IMP)idroid_NSMutableURLRequest_addHeaders);
    idroid_align_headers_only(self);
}

static BOOL idroid_NSBundle_load(id self, SEL selector) {
    typedef BOOL (*fn)(id, SEL);
    IMP imp = idroid_original_imp_for(self, selector, (IMP)idroid_NSBundle_load);
    BOOL result = imp == NULL ? NO : ((fn)imp)(self, selector);
    idroid_install_all_hooks();
    return result;
}

static BOOL idroid_NSBundle_loadAndReturnError(id self, SEL selector, NSError **error) {
    typedef BOOL (*fn)(id, SEL, NSError **);
    IMP imp = idroid_original_imp_for(self, selector, (IMP)idroid_NSBundle_loadAndReturnError);
    BOOL result = imp == NULL ? NO : ((fn)imp)(self, selector, error);
    idroid_install_all_hooks();
    return result;
}

static Class idroid_NSBundle_principalClass(id self, SEL selector) {
    typedef Class (*fn)(id, SEL);
    IMP imp = idroid_original_imp_for(self, selector, (IMP)idroid_NSBundle_principalClass);
    Class result = imp == NULL ? Nil : ((fn)imp)(self, selector);
    idroid_install_all_hooks();
    return result;
}

static void idroid_install_hook(const idroid_hook_spec_t *spec) {
    Class cls = objc_getClass(spec->class_name);
    SEL selector;
    if (cls == Nil) return;
    selector = sel_registerName(spec->selector_name);
    pthread_mutex_lock(&g_swizzle_lock);
    (void)idroid_add_swizzle(cls, selector, spec->replacement, spec->class_method);
    pthread_mutex_unlock(&g_swizzle_lock);
}

static const idroid_hook_spec_t kHooks[] = {
    {"DeviceType", "should_hactivate", (IMP)idroid_DeviceType_should_hactivate, NO},
    {"MobileActivationDaemon", "getActivationStateWithCompletionBlock:", (IMP)idroid_MobileActivationDaemon_getActivationState, NO},
    {"AKDevice", "isStrongDeviceIdentitySupported", (IMP)idroid_AKDevice_isStrongDeviceIdentitySupported, NO},
    {"AKDevice", "isVirtualMachine", (IMP)idroid_AKDevice_isVirtualMachine, NO},
    {"AKDevice", "uniqueDeviceIdentifier", (IMP)idroid_AKDevice_uniqueDeviceIdentifier, NO},
    {"AKDevice", "provisioningDeviceIdentifier", (IMP)idroid_AKDevice_uniqueDeviceIdentifier, NO},
    {"AKDevice", "serialNumber", (IMP)idroid_AKDevice_serialNumber, NO},
    {"AKDevice", "serverFriendlyDescription", (IMP)idroid_AKDevice_serverFriendlyDescription, NO},
    {"AKStrongDeviceIdentitySigner", "_shouldExcludeBAAForProcessName:requestHostName:completion:", (IMP)idroid_AKStrongDeviceIdentitySigner_shouldExcludeBAA, NO},
    {"AKNativeAnisetteService", "_isProcessExemptedFromVMBAA", (IMP)idroid_AKNativeAnisetteService_isProcessExempted, NO},
    {"AKBAAAttestationData", "allHeaders", (IMP)idroid_AKBAAAttestationData_allHeaders, NO},
    {"AKBAAAttestationData", "anisetteHeaders", (IMP)idroid_AKBAAAttestationData_anisetteHeaders, NO},
    {"AKBAAAttestationData", "baaAttestationHeaders", (IMP)idroid_AKBAAAttestationData_baaAttestationHeaders, NO},
    {"AKBAAAttestationData", "encodeWithCoder:", (IMP)idroid_AKBAAAttestationData_encodeWithCoder, NO},
    {"AKBAAAttestationData", "updateFromAnisetteData:", (IMP)idroid_AKBAAAttestationData_updateFromAnisetteData, NO},

    {"AKNativeAnisetteService", "fetchAnisetteDataAndProvisionIfNecessary:withCompletion:", (IMP)idroid_AKNative_fetchProvision, NO},
    {"AKNativeAnisetteService", "provisionAnisetteWithCompletion:", (IMP)idroid_AKNative_provision, NO},
    {"AKNativeAnisetteService", "syncAnisetteWithSIMData:completion:", (IMP)idroid_AKNative_sync, NO},
    {"AKNativeAnisetteService", "eraseAnisetteWithCompletion:", (IMP)idroid_AKNative_erase, NO},
    {"AKNativeAnisetteService", "legacyAnisetteDataForDSID:withCompletion:", (IMP)idroid_AKNative_legacy, NO},
    {"AKNativeAnisetteService", "fetchAttestationDataForRequestData:completion:", (IMP)idroid_AKNative_attestation, NO},

    {"AKAnisetteProvisioningService", "fetchAnisetteDataForContext:provisionIfNecessary:withCompletion:", (IMP)idroid_AKProvision_fetchContext, NO},
    {"AKAnisetteProvisioningService", "fetchAnisetteDataAndProvisionIfNecessary:device:completion:", (IMP)idroid_AKProvision_fetchDevice, NO},
    {"AKAnisetteProvisioningService", "_fetchAnisetteDataAndProvisionIfNecessary:device:completion:", (IMP)idroid_AKProvision_fetchDevice, NO},
    {"AKAnisetteProvisioningService", "anisetteDataForDevice:provisionIfNecessary:", (IMP)idroid_AKProvision_anisetteSync, NO},
    {"AKAnisetteProvisioningService", "provisionAnisetteForContext:withCompletion:", (IMP)idroid_AKProvision_provisionContext, NO},
    {"AKAnisetteProvisioningService", "provisionAnisetteForDevice:completion:", (IMP)idroid_AKProvision_provisionDevice, NO},
    {"AKAnisetteProvisioningService", "syncAnisetteForContext:withSIMData:completion:", (IMP)idroid_AKProvision_syncContext, NO},
    {"AKAnisetteProvisioningService", "syncAnisetteWithSIMData:device:completion:", (IMP)idroid_AKProvision_syncDevice, NO},
    {"AKAnisetteProvisioningService", "eraseAnisetteForDevice:completion:", (IMP)idroid_AKProvision_eraseDevice, NO},
    {"AKAnisetteProvisioningService", "resetDeviceIdentityWithCompletion:", (IMP)idroid_AKProvision_reset, NO},
    {"AKAnisetteProvisioningService", "setTimeAdjustmentWithServerTime:completion:", (IMP)idroid_AKProvision_time, NO},
    {"AKAnisetteProvisioningService", "refreshBAADeviceTokenWithCompletion:", (IMP)idroid_AKProvision_refresh, NO},
    {"AKAnisetteProvisioningService", "legacyAnisetteDataForDSID:device:completion:", (IMP)idroid_AKProvision_legacy, NO},
    {"AKAnisetteProvisioningService", "legacyAnisetteDataForContext:DSID:withCompletion:", (IMP)idroid_AKProvision_legacyContext, NO},
    {"AKAnisetteProvisioningService", "attestationDataForRequestData:completion:", (IMP)idroid_AKNative_attestation, NO},
    {"AKAnisetteProvisioningService", "_attestationDataForRequestData:completion:", (IMP)idroid_AKNative_attestation, NO},
    {"AKAnisetteProvisioningService", "attestationDataForDevice:withRequest:completion:", (IMP)idroid_AKProvision_attestationDevice, NO},

    {"AKAnisetteProvisioningController", "anisetteDataWithError:", (IMP)idroid_AKController_anisetteError, NO},
    {"AKAnisetteProvisioningController", "anisetteDataWithCompletion:", (IMP)idroid_AKController_anisetteCompletion, NO},
    {"AKAnisetteProvisioningController", "anisetteDataForURLRequest:error:", (IMP)idroid_AKController_requestError, NO},
    {"AKAnisetteProvisioningController", "anisetteDataForURLRequest:completion:", (IMP)idroid_AKController_requestCompletion, NO},
    {"AKAnisetteProvisioningController", "fetchAnisetteDataAndProvisionIfNecessary:error:", (IMP)idroid_AKController_fetchError, NO},
    {"AKAnisetteProvisioningController", "fetchAnisetteDataAndProvisionIfNecessary:withCompletion:", (IMP)idroid_AKController_fetchCompletion, NO},
    {"AKAnisetteProvisioningController", "_fetchAnisetteDataAndProvisionIfNecessary:error:", (IMP)idroid_AKController_fetchError, NO},
    {"AKAnisetteProvisioningController", "_fetchAnisetteDataAndProvisionIfNecessary:withCompletion:", (IMP)idroid_AKController_fetchCompletion, NO},
    {"AKAnisetteProvisioningController", "provisionWithCompletion:", (IMP)idroid_AKController_provision, NO},
    {"AKAnisetteProvisioningController", "syncWithSIMData:completion:", (IMP)idroid_AKController_sync, NO},
    {"AKAnisetteProvisioningController", "eraseWithCompletion:", (IMP)idroid_AKController_erase, NO},
    {"AKAnisetteProvisioningController", "resetDeviceIdentityWithCompletion:", (IMP)idroid_AKProvision_reset, NO},
    {"AKAnisetteProvisioningController", "setTimeAdjustmentWithServerTime:completion:", (IMP)idroid_AKController_time, NO},
    {"AKAnisetteProvisioningController", "refreshBAADeviceTokenWithCompletion:", (IMP)idroid_AKProvision_refresh, NO},
    {"AKAnisetteProvisioningController", "legacyAnisetteDataForDSID:withCompletion:", (IMP)idroid_AKController_legacy, NO},
    {"AKAnisetteProvisioningController", "attestationDataForRequestData:error:", (IMP)idroid_AKController_attestationError, NO},
    {"AKAnisetteProvisioningController", "_attestationDataForRequestData:error:", (IMP)idroid_AKController_attestationError, NO},
    {"AKAnisetteProvisioningController", "attestationDataForRequestData:completion:", (IMP)idroid_AKController_attestationCompletion, NO},
    {"AKAnisetteProvisioningController", "_attestationDataForRequestData:completion:", (IMP)idroid_AKController_attestationCompletion, NO},
    {"AKAnisetteProvisioningController", "attestationDataForRequest:completion:", (IMP)idroid_AKController_attestationForRequestCompletion, NO},

    {"AAAbsintheSigner", "signatureForData:completion:", (IMP)idroid_AAAbsintheSigner_signature, NO},
    {"AAURLSessionContext", "_additionalAbsintheHeadersForData:withFlowID:completion:", (IMP)idroid_AAURLSessionContext_headers, NO},
    {"AKAbsintheSigner", "signatureForURLRequest:", (IMP)idroid_AKAbsintheSigner_signatureForURLRequest, NO},
    {"AKAbsintheSigner", "signatureForURLRequest:completionHandler:", (IMP)idroid_AKAbsintheSigner_signatureForURLRequestCompletion, NO},
    {"AADeviceProvisioningSession", "deviceProvisioningInfo", (IMP)idroid_AADeviceProvisioningSession_info, NO},
    {"AARequest", "urlRequest", (IMP)idroid_AARequest_urlRequest, NO},
    {"AALoginDelegatesRequest", "urlRequest", (IMP)idroid_AALoginDelegatesRequest_urlRequest, NO},
    {"AALoginAccountRequest", "urlRequest", (IMP)idroid_AALoginAccountRequest_urlRequest, NO},
    {"AAURLSessionContext", "URLSession:task:getAppleIDHeadersForResponse:completionHandler:", (IMP)idroid_AAURLSessionContext_appleIDHeaders, NO},
    {"AAResponse", "initWithHTTPResponse:data:mediaType:", (IMP)idroid_AAResponse_initMedia, NO},
    {"AKAppleIDPushHelperService", "_publicAPSToken", (IMP)idroid_AKPushHelper_publicAPSToken, NO},
    {"AKAppleIDPushHelperService", "_shouldProcessPushMessage:withAccount:", (IMP)idroid_AKPushHelper_shouldProcessPush, NO},

    {"CDPDClientHandler", "handleCloudDataProtectionStateWithContext:uiProvider:completion:", (IMP)idroid_CDP_handle, NO},
    {"CDPDClientHandler", "repairCloudDataProtectionStateWithContext:uiProvider:completion:", (IMP)idroid_CDP_repair, NO},
    {"CDPDClientHandler", "repairPDPStateWithContext:uiProvider:completion:", (IMP)idroid_CDP_repair, NO},
    {"CDPDClientHandler", "shouldPerformRepairForContext:forceFetch:completion:", (IMP)idroid_CDP_shouldRepair, NO},
    {"CDPDClientHandler", "shouldPerformAuthenticatedRepairForContext:forceFetch:completion:", (IMP)idroid_CDP_shouldRepair, NO},
    {"CDPDClientHandler", "shouldPerformSilentEscrowRecordRepairWithContext:usingCache:completion:", (IMP)idroid_CDP_shouldRepair, NO},
    {"CDPDStateMachine", "shouldAllowCDPEnrollment", (IMP)idroid_CDP_shouldAllowEnrollment, NO},

    {"ACDKeychain", "addItemWithServiceName:username:accessGroup:passwordData:options:error:", (IMP)idroid_ACDKeychain_add, YES},
    {"ACDKeychain", "updateItemForServiceName:username:accessGroup:newValues:options:error:", (IMP)idroid_ACDKeychain_update, YES},
    {"ACDKeychainManager", "_keychainLock_addItem:forServiceName:username:accessGroup:accessibility:syncable:requiresTouchID:error:", (IMP)idroid_ACDKeychainManager_add, YES},
    {"ACDKeychainManager", "_keychainLock_setItem:forServiceName:username:accessGroup:accessibility:syncable:requiresTouchID:options:error:", (IMP)idroid_ACDKeychainManager_set, YES},
    {"ACDAccountNotifier", "canRemoveAccount:inStore:error:", (IMP)idroid_ACDAccountNotifier_canRemove, NO},
    {"BRAccountNotificationPlugin", "account:willChangeWithType:inStore:oldAccount:", (IMP)idroid_BRAccountNotificationPlugin_willChange, NO},
    {"BRAccountNotificationPlugin", "account:didChangeWithType:inStore:oldAccount:", (IMP)idroid_BRAccountNotificationPlugin_didChange, NO},
    {"ACDAccountStore", "renewCredentialsForAccount:options:completion:", (IMP)idroid_ACDAccountStore_renew, NO},

    {"IDSSignInController", "signInTimeout", (IMP)idroid_IDSSignInController_signInTimeout, NO},
    {"IDSSignInController", "signInUsername:withProvidedCredential:onService:waitUntilRegistered:completion:", (IMP)idroid_IDSSignInController_signInProvided, NO},
    {"IDSSignInController", "signInUsername:onService:waitUntilRegistered:withCompletion:", (IMP)idroid_IDSSignInController_signInService, NO},
    {"AAUISignOutFlowControllerDelegate", "_completedRestoreFromiCloud:", (IMP)idroid_signout_completed, NO},
    {"AAUIAccountConversionSignOutFlowControllerDelegate", "_completedRestoreFromiCloud:", (IMP)idroid_signout_completed, NO},
    {"AAUIDeviceLocatorService", "isStateKnown", (IMP)idroid_AAUIDeviceLocatorService_isStateKnown, NO},
    {"AAUIDeviceLocatorService", "isEnabled", (IMP)idroid_AAUIDeviceLocatorService_isEnabled, NO},
    {"AAFeatureFlags", "isBetterSignOutEnabled", (IMP)idroid_AAFeatureFlags_isBetterSignOutEnabled, YES},
    {"AAUIFeatureFlags", "isSignOutRedesignEnabled", (IMP)idroid_AAUIFeatureFlags_isSignOutRedesignEnabled, YES},
    {"AAUISignOutController", "_dataclassOptions", (IMP)idroid_AAUISignOutController_dataclassOptions, NO},

    {"NSMutableURLRequest", "ak_addAnisetteHeaders", (IMP)idroid_NSMutableURLRequest_addHeaders, NO},
    {"NSMutableURLRequest", "ak_addAttestationDataHeaders", (IMP)idroid_NSMutableURLRequest_addHeaders, NO},
    {"NSMutableURLRequest", "ak_addClientInfoHeader", (IMP)idroid_NSMutableURLRequest_addHeaders, NO},
    {"NSMutableURLRequest", "ak_addDeviceUDIDHeader", (IMP)idroid_NSMutableURLRequest_addHeaders, NO},
    {"NSMutableURLRequest", "ak_addProvisioningUDIDHeader", (IMP)idroid_NSMutableURLRequest_addHeaders, NO},
    {"NSMutableURLRequest", "ak_addDeviceSerialNumberHeader", (IMP)idroid_NSMutableURLRequest_addHeaders, NO},
    {"NSMutableURLRequest", "ak_addSerialNumberHeader", (IMP)idroid_NSMutableURLRequest_addHeaders, NO},
    {"NSMutableURLRequest", "ak_addLocalUserUUIDHashHeader", (IMP)idroid_NSMutableURLRequest_addHeaders, NO},
    {"NSMutableURLRequest", "ak_addClientTimeHeader", (IMP)idroid_NSMutableURLRequest_addHeaders, NO},
    {"NSMutableURLRequest", "ak_addTimeZoneHeaders", (IMP)idroid_NSMutableURLRequest_addHeaders, NO},
    {"NSMutableURLRequest", "ak_addLocaleHeader", (IMP)idroid_NSMutableURLRequest_addHeaders, NO},
    {"NSMutableURLRequest", "aa_addDeviceIDHeader", (IMP)idroid_NSMutableURLRequest_addHeaders, NO},
    {"NSMutableURLRequest", "aa_addClientInfoHeaders", (IMP)idroid_NSMutableURLRequest_addHeaders, NO},
    {"AKAppleIDSession", "_genericAppleIDHeadersDictionaryForRequest:", (IMP)idroid_AKAppleIDSession_headersForRequest, NO},
    {"AKAppleIDSession", "_generateAppleIDHeadersForRequest:error:", (IMP)idroid_AKAppleIDSession_generateHeadersError, NO},
    {"AKAppleIDSession", "appleIDHeadersForRequest:", (IMP)idroid_AKAppleIDSession_headersForRequest, NO},
    {"AKAppleIDSession", "appleIDHeadersForRequest:completion:", (IMP)idroid_AKAppleIDSession_headersForRequestCompletion, NO},
    {"AKAppleIDSession", "appleIDHeadersWithCompletion:", (IMP)idroid_AKAppleIDSession_headersCompletion, NO},
    {"AKAppleIDSession", "appleIDHeadersUsingAnisetteWithCompletion:", (IMP)idroid_AKAppleIDSession_headersCompletion, NO},
    {"AKAppleIDSession", "_generateAppleIDHeadersForSessionTask:withCompletion:", (IMP)idroid_AKAppleIDSession_generateForTaskCompletion, NO},
    {"AKAppleIDServerResourceLoadDelegate", "signRequest:", (IMP)idroid_AKResourceLoadDelegate_signRequest, NO},
    {"AKAppleIDServerResourceLoadDelegate", "signRequestWithBasicHeaders:", (IMP)idroid_AKResourceLoadDelegate_signRequest, NO},
    {"AKAppleIDServerResourceLoadDelegate", "signRequestWithCommonHeaders:", (IMP)idroid_AKResourceLoadDelegate_signRequest, NO},
    {"AKAppleIDServerResourceLoadDelegate", "signRequest:withCompletionHandler:", (IMP)idroid_AKResourceLoadDelegate_signRequestCompletion, NO},
    {"RUIHTTPRequest", "loadRequest:", (IMP)idroid_RUIHTTPRequest_loadRequest, NO},
    {"RUIHTTPRequest", "_loadRequestMain:", (IMP)idroid_RUIHTTPRequest_loadRequest, NO},
    {"AIASRequest", "URLRequest", (IMP)idroid_AIASRequest_urlRequest, NO},
    {"AIASSession", "URLRequest", (IMP)idroid_AIASSession_request, NO},
    {"AIASSession", "request", (IMP)idroid_AIASSession_request, NO},
    {"AIASSession", "requestWithURL:data:clientInfo:proxiedClientInfo:companionClientInfo:appleITeamId:appleIClientId:additionalHeaders:",
     (IMP)idroid_AIASSession_requestWithURL, NO}
};

static void idroid_install_all_hooks(void) {
    bool expected = false;
    if (!g_installing_hooks.compare_exchange_strong(expected, true)) return;
    for (size_t i = 0; i < sizeof(kHooks) / sizeof(kHooks[0]); ++i) idroid_install_hook(&kHooks[i]);
    const char *process_name = getprogname();
    if (process_name == NULL || strcmp(process_name, "mobileactivationd") != 0) {
        static const idroid_hook_spec_t bundle_hooks[] = {
            {"NSBundle", "load", (IMP)idroid_NSBundle_load, NO},
            {"NSBundle", "loadAndReturnError:", (IMP)idroid_NSBundle_loadAndReturnError, NO},
            {"NSBundle", "principalClass", (IMP)idroid_NSBundle_principalClass, NO}
        };
        for (size_t i = 0; i < sizeof(bundle_hooks) / sizeof(bundle_hooks[0]); ++i)
            idroid_install_hook(&bundle_hooks[i]);
    }
    g_installing_hooks.store(false);
}

static void idroid_image_added(const struct mach_header *header, intptr_t slide) {
    (void)header; (void)slide;
    if (g_registering_images.load()) return;
    idroid_install_all_hooks();
}

__attribute__((constructor)) static void idroid_apple_auth_compat_init(void) {
    if (!idroid_auth_current_process_allowed()) return;
    idroid_auth_init_state();
    g_registering_images.store(true);
    _dyld_register_func_for_add_image(idroid_image_added);
    g_registering_images.store(false);
    idroid_install_all_hooks();
    Class bundle = objc_getClass("NSBundle");
    if (bundle != Nil) {
        [[NSNotificationCenter defaultCenter] addObserverForName:NSBundleDidLoadNotification
                                                           object:nil queue:nil
                                                       usingBlock:^(NSNotification *notification) {
            (void)notification;
            idroid_install_all_hooks();
        }];
    }
}

#else

int idroid_appleauth_compat_platform_placeholder;

#endif
