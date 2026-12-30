// SPDX-License-Identifier: GPL-3.0-or-later

/*
 * Clean-room Objective-C runtime compatibility layer.  The guest frameworks'
 * private headers are intentionally unavailable, so hooks are registered by
 * exact runtime class and selector names through the public ObjC runtime API.
 */

#include "auth_protocol.h"

#if defined(__APPLE__)

#import <Foundation/Foundation.h>
#include <objc/runtime.h>
#include <atomic>
#include <mach-o/dyld.h>
#include <dispatch/dispatch.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

// Leave attestation, activation, credentials and account policy to the guest.
// This adapter is limited to fetching and reprovisioning Anisette data.
static constexpr int kTimeoutMs = 20000;
typedef void (^idroid_object_completion_t)(id, NSError *);
typedef void (^idroid_bool_error_completion_t)(BOOL, NSError *);
static pthread_mutex_t g_anisette_lock = PTHREAD_MUTEX_INITIALIZER;
static idroid_auth_backoff_t g_anisette_backoff;

static NSString *idroid_string_from_c(const char *value) {
    if (value == NULL || *value == '\0') return @"";
    return [NSString stringWithUTF8String:value] ?: @"";
}

static NSError *idroid_protocol_error(NSString *description) {
    return [NSError errorWithDomain:@"idroid.appleauth" code:1
                            userInfo:@{NSLocalizedDescriptionKey: description}];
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
    data = [[anisette_class alloc] init];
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

static id idroid_fetch_anisette(void) {
    idroid_http_response_t response;
    idroid_anisette_t anisette;
    int result;
    id data;
    pthread_mutex_lock(&g_anisette_lock);
    if (!idroid_auth_backoff_ready(&g_anisette_backoff, idroid_auth_monotonic_milliseconds())) {
        pthread_mutex_unlock(&g_anisette_lock);
        return nil;
    }
    result = idroid_auth_http_request((uint16_t)idroid_auth_port(), "GET", "/", NULL, 0,
                                      "application/json", kTimeoutMs,
                                      &response);
    if (result < 0 || response.status != 200 || response.body == NULL ||
        idroid_auth_parse_anisette_json(response.body, response.body_len, &anisette) < 0) {
        idroid_auth_backoff_failure(&g_anisette_backoff, idroid_auth_monotonic_milliseconds());
        pthread_mutex_unlock(&g_anisette_lock);
        if (result == 0) idroid_http_response_free(&response);
        idroid_auth_log("WARN", "Anisette loopback request failed");
        return nil;
    }
    idroid_auth_backoff_success(&g_anisette_backoff);
    pthread_mutex_unlock(&g_anisette_lock);
    data = idroid_make_anisette_data(&anisette);
    idroid_http_response_free(&response);
    return data;
}

static BOOL idroid_reprovision(void) {
    char *body = NULL;
    size_t body_length = 0;
    idroid_http_response_t response;
    static const uint8_t empty_payload[1] = {0};
    int result;
    pthread_mutex_lock(&g_anisette_lock);
    if (!idroid_auth_backoff_ready(&g_anisette_backoff, idroid_auth_monotonic_milliseconds())) {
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
                                      kTimeoutMs, &response);
    free(body);
    if (result < 0) {
        idroid_auth_backoff_failure(&g_anisette_backoff, idroid_auth_monotonic_milliseconds());
        pthread_mutex_unlock(&g_anisette_lock);
        return NO;
    }
    BOOL success = response.status == 200 &&
                   idroid_auth_parse_success(response.body, response.body_len) == 0;
    if (success) idroid_auth_backoff_success(&g_anisette_backoff);
    else idroid_auth_backoff_failure(&g_anisette_backoff, idroid_auth_monotonic_milliseconds());
    pthread_mutex_unlock(&g_anisette_lock);
    idroid_http_response_free(&response);
    return success;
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


struct MethodSpec {
    const char *class_name;
    const char *selector;
    IMP implementation;
};

static const MethodSpec methods[] = {
    {"AKNativeAnisetteService", "fetchAnisetteDataAndProvisionIfNecessary:withCompletion:", (IMP)idroid_AKNative_fetchProvision},
    {"AKNativeAnisetteService", "provisionAnisetteWithCompletion:", (IMP)idroid_AKNative_provision},
    {"AKAnisetteProvisioningService", "fetchAnisetteDataForContext:provisionIfNecessary:withCompletion:", (IMP)idroid_AKProvision_fetchContext},
    {"AKAnisetteProvisioningService", "fetchAnisetteDataAndProvisionIfNecessary:device:completion:", (IMP)idroid_AKProvision_fetchDevice},
    {"AKAnisetteProvisioningService", "provisionAnisetteForContext:withCompletion:", (IMP)idroid_AKProvision_provisionContext},
    {"AKAnisetteProvisioningService", "provisionAnisetteForDevice:completion:", (IMP)idroid_AKProvision_provisionDevice},
    {"AKAnisetteProvisioningController", "anisetteDataWithError:", (IMP)idroid_AKController_anisetteError},
    {"AKAnisetteProvisioningController", "anisetteDataWithCompletion:", (IMP)idroid_AKController_anisetteCompletion},
    {"AKAnisetteProvisioningController", "fetchAnisetteDataAndProvisionIfNecessary:error:", (IMP)idroid_AKController_fetchError},
    {"AKAnisetteProvisioningController", "fetchAnisetteDataAndProvisionIfNecessary:withCompletion:", (IMP)idroid_AKController_fetchCompletion},
    {"AKAnisetteProvisioningController", "_fetchAnisetteDataAndProvisionIfNecessary:error:", (IMP)idroid_AKController_fetchError},
    {"AKAnisetteProvisioningController", "_fetchAnisetteDataAndProvisionIfNecessary:withCompletion:", (IMP)idroid_AKController_fetchCompletion},
    {"AKAnisetteProvisioningController", "provisionWithCompletion:", (IMP)idroid_AKController_provision},
};

// AuthKit can arrive after the dylib. Work outside dyld's loader callback
// and only replace instance methods on the class that requested the adapter.
static void install_methods() {
    for (const auto& spec : methods) {
        Class cls = objc_lookUpClass(spec.class_name);
        if (!cls) continue;
        SEL sel = sel_registerName(spec.selector);
        Method method = class_getInstanceMethod(cls, sel);
        if (method && method_getImplementation(method) != spec.implementation) {
            class_replaceMethod(cls, sel, spec.implementation, method_getTypeEncoding(method));
        }
    }
}

static void image_added(const struct mach_header *, intptr_t) {
    static std::atomic_bool pending(false);
    if (pending.exchange(true)) return;
    dispatch_async(dispatch_get_main_queue(), ^{
        pending.store(false);
        install_methods();
    });
}

__attribute__((constructor)) static void idroid_apple_auth_compat_init(void) {
    if (!idroid_auth_current_process_allowed()) return;
    _dyld_register_func_for_add_image(image_added);
    install_methods();
}

#endif
