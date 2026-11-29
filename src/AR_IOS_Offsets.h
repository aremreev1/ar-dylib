#pragma once
#include <cstdint>
#include <mach-o/dyld.h>
#include <mach/mach.h>

// AR IOS Global 4.7.0 Base-Relative Offsets (0x100000000 tabanına göre)
namespace AR_IOS_Offsets {
    constexpr uintptr_t Base_Ref            = 0x100000000ULL;
    constexpr uintptr_t GUObjectArray       = 0x10AEEA7E8ULL - Base_Ref;
    constexpr uintptr_t GName_Function      = 0x105487F70ULL - Base_Ref;
    constexpr uintptr_t GWorld_Data         = 0x10B103D80ULL - Base_Ref;
    constexpr uintptr_t GWorld_Function     = 0x10223CD4CULL - Base_Ref;
    constexpr uintptr_t GName_Data          = 0x10ACADED0ULL - Base_Ref;
    constexpr uintptr_t ActorArray_Decry    = 0x106800304ULL - Base_Ref;

    inline uintptr_t GetImageBase() {
        return (uintptr_t)_dyld_get_image_vmaddr_slide(0) + Base_Ref;
    }

    inline uintptr_t Addr(uintptr_t rva) {
        return GetImageBase() + rva;
    }

    inline bool IsReadablePtr(uintptr_t ptr) {
        return ptr >= 0x100000000ULL && ptr <= 0x2000000000ULL && (ptr % sizeof(void*) == 0);
    }

    template <typename T>
    inline bool SafeRead(uintptr_t addr, T &outVal) {
        if (!IsReadablePtr(addr)) return false;
        mach_vm_size_t outSize = sizeof(T);
        kern_return_t kr = mach_vm_read_overwrite(
            mach_task_self(),
            (mach_vm_address_t)addr,
            (mach_vm_size_t)sizeof(T),
            (mach_vm_address_t)&outVal,
            &outSize
        );
        return (kr == KERN_SUCCESS && outSize == sizeof(T));
    }
}

typedef struct {
    BOOL speedMode;
    BOOL aimbot360;
    BOOL smallCrosshair;
    BOOL fastParachute;
    BOOL fastLanding;
    BOOL weaponEsp;
    BOOL playerEsp;
    BOOL bulletTrack;
    BOOL godModeFlag;
    BOOL oneHitFlag;
    BOOL streamerMode;
    float speedMultiplier;
    float crosshairScale;
    float fovDegrees;
} AR_IOS_FeatureState;
