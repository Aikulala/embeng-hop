# Samakan dengan proyek Android: minSdk 26, arm64-v8a saja
# (android/app/build.gradle abiFilters).
APP_OPTIM := release
APP_PLATFORM := android-26
APP_ABI := arm64-v8a
# LWIP_ERRNO_STDINCLUDE: jalur LWIP_UNIX_ANDROID di cc.h lwip tidak
# menyetel define ini, sehingga lwip/errno.h memakai
# #include LWIP_ERRNO_INCLUDE yang kemakan makro errno bionic
# ("'(*__errno()).h' file not found"). Paksa #include <errno.h>.
APP_CFLAGS := -O2 -DLWIP_ERRNO_STDINCLUDE=1
APP_STL := none
NDK_TOOLCHAIN_VERSION := clang
