// SPDX-License-Identifier: GPL-3.0-or-later

/*
 * Native dyld interposes for the guest compatibility dylib.  Only public
 * Security, bootstrap, XPC and CoreFoundation declarations are used here.
 */

#include "auth_protocol.h"

#if defined(__APPLE__)

#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <dispatch/dispatch.h>
#include <mach/mach.h>
#include <servers/bootstrap.h>
#include <xpc/xpc.h>

#include <stdint.h>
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

static bool idroid_hook_enabled(void) {
    return idroid_auth_current_process_allowed() != 0;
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
        (accessible == NULL ||
         !CFEqual(accessible, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly))) {
        return attributes;
    }
    copy = CFDictionaryCreateMutableCopy(kCFAllocatorDefault, 0, attributes);
    if (copy == NULL) return attributes;
    CFDictionaryRemoveValue(copy, kSecAttrAccessControl);
    CFDictionarySetValue(copy, kSecAttrAccessible,
                         kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly);
    *owned_copy = copy;
    return copy;
}

static OSStatus idroid_SecItemAdd(CFDictionaryRef attributes, CFTypeRef *result) {
    CFMutableDictionaryRef copy = NULL;
    CFDictionaryRef effective;
    OSStatus status;
    if (!idroid_hook_enabled() || t_in_sec_item) return SecItemAdd(attributes, result);
    effective = idroid_remap_keychain_attributes(attributes, &copy);
    ++t_in_sec_item;
    status = SecItemAdd(effective, result);
    --t_in_sec_item;
    if (copy != NULL) CFRelease(copy);
    return status;
}

static OSStatus idroid_SecItemUpdate(CFDictionaryRef query, CFDictionaryRef attributes) {
    CFMutableDictionaryRef query_copy = NULL;
    CFMutableDictionaryRef attributes_copy = NULL;
    CFDictionaryRef effective_query;
    CFDictionaryRef effective_attributes;
    OSStatus status;
    if (!idroid_hook_enabled() || t_in_sec_item) return SecItemUpdate(query, attributes);
    /* SecItemUpdate matches the existing item using query attributes.  Apply
     * the same no-passcode remap to that dictionary as to new values. */
    effective_query = idroid_remap_keychain_attributes(query, &query_copy);
    effective_attributes = idroid_remap_keychain_attributes(attributes, &attributes_copy);
    ++t_in_sec_item;
    status = SecItemUpdate(effective_query, effective_attributes);
    --t_in_sec_item;
    if (query_copy != NULL) CFRelease(query_copy);
    if (attributes_copy != NULL) CFRelease(attributes_copy);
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
    if (idroid_hook_enabled() && idroid_is_disabled_fairplay_service(service_name)) {
        if (service_port != NULL) *service_port = MACH_PORT_NULL;
        return BOOTSTRAP_UNKNOWN_SERVICE;
    }
    return bootstrap_look_up(bootstrap_port, service_name, service_port);
}

static kern_return_t idroid_bootstrap_look_up2(mach_port_t bootstrap_port,
                                                const char *service_name,
                                                mach_port_t *service_port,
                                                pid_t target_pid, uint64_t flags) {
    if (idroid_hook_enabled() && idroid_is_disabled_fairplay_service(service_name)) {
        if (service_port != NULL) *service_port = MACH_PORT_NULL;
        return BOOTSTRAP_UNKNOWN_SERVICE;
    }
    return bootstrap_look_up2(bootstrap_port, service_name, service_port, target_pid, flags);
}

static xpc_connection_t idroid_xpc_connection_create_mach_service(const char *name,
                                                                   dispatch_queue_t queue,
                                                                   uint64_t flags) {
    xpc_connection_t connection;
    if (idroid_hook_enabled() && idroid_is_disabled_fairplay_service(name)) {
        connection = xpc_connection_create("com.apple.idroid.disabled-service", queue);
        if (connection != NULL) {
            xpc_connection_set_event_handler(connection, ^(xpc_object_t event) {
                (void)event;
            });
            xpc_connection_cancel(connection);
        }
        return connection;
    }
    if (t_in_fp_xpc) return xpc_connection_create_mach_service(name, queue, flags);
    ++t_in_fp_xpc;
    connection = xpc_connection_create_mach_service(name, queue, flags);
    --t_in_fp_xpc;
    return connection;
}

DYLD_INTERPOSE(idroid_SecItemAdd, SecItemAdd);
DYLD_INTERPOSE(idroid_SecItemUpdate, SecItemUpdate);
DYLD_INTERPOSE(idroid_bootstrap_look_up, bootstrap_look_up);
DYLD_INTERPOSE(idroid_bootstrap_look_up2, bootstrap_look_up2);
DYLD_INTERPOSE(idroid_xpc_connection_create_mach_service,
               xpc_connection_create_mach_service);

#else

int idroid_appleauth_interpose_hooks_platform_placeholder;

#endif
