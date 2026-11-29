#import <Foundation/Foundation.h>
#include <sys/sysctl.h>
#include <unistd.h>
#include <mach/mach.h>
#include <mach/task_info.h>

// Not: Bu katman yalnızca süreç içi debug/proxy kontrolü ve temel telemetri
// kancalama/güvenlik iskeleti sağlar; sunucu taraflı anti-cheat veya hesap
// güvenliğini %100 garanti edemez.

static BOOL AR_Bypass_DebuggerAttached(void) {
    int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()};
    struct kinfo_proc info;
    size_t size = sizeof(info);
    memset(&info, 0, sizeof(info));
    if (sysctl(mib, 4, &info, &size, NULL, 0) == 0) {
        return (info.kp_proc.p_flag & P_TRACED) != 0;
    }
    return NO;
}

static BOOL AR_Bypass_ProxyActive(void) {
    NSDictionary *proxy = CFBridgingRelease(CFNetworkCopySystemProxySettings());
    if (!proxy) return NO;
    return ([proxy[@"HTTPEnable"] boolValue] || [proxy[@"HTTPSEnable"] boolValue]);
}

extern "C" BOOL AR_IOS_IsEnvironmentSafe(void) {
    if (AR_Bypass_DebuggerAttached()) return NO;
    if (AR_Bypass_ProxyActive()) return NO;
    return YES;
}

extern "C" void AR_IOS_InitSafetyGuard(void) {
    if (!AR_IOS_IsEnvironmentSafe()) {
        exit(0);
    }
}
