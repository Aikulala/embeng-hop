# Build libhoptun.so = bridge JNI kita + hev-socks5-tunnel 2.11.0 (statis).
# Pola sama dengan EmbengDNS-v3 (terbukti di CI + HP):
# - Android.mk bawaan hev 2.11.0 tidak dipakai: ia merujuk modul statis
#   "yaml lwip hev-task-system" padahal submodule-nya bernama
#   "libyaml liblwip libhev-task-system". Submodule dipakai apa adanya,
#   modul inti hev + bridge didefinisikan di sini.
# - src/hev-jni.c dibuang: JNI_OnLoad-nya FindClass
#   "hev/htproxy/TProxyService" yang tidak ada di APK ini.
# HEV_DIR wajib menunjuk checkout hev-socks5-tunnel 2.11.0 (recursive).
# CI yang clone + set HEV_DIR; lihat .github/workflows/build.yml.

ifndef HEV_DIR
$(error HEV_DIR belum di-set — arahkan ke checkout hev-socks5-tunnel 2.11.0)
endif

include $(HEV_DIR)/third-part/yaml/Android.mk
include $(HEV_DIR)/third-part/lwip/Android.mk
include $(HEV_DIR)/third-part/hev-task-system/Android.mk

LOCAL_PATH := $(HEV_DIR)
SRCDIR := $(LOCAL_PATH)/src

include $(CLEAR_VARS)
include $(LOCAL_PATH)/build.mk
LOCAL_MODULE := hev-socks5-tunnel
LOCAL_SRC_FILES := $(patsubst $(SRCDIR)/%,src/%,\
    $(filter-out $(SRCDIR)/hev-jni.c,$(SRCFILES)))
LOCAL_C_INCLUDES := \
	$(LOCAL_PATH)/include \
	$(LOCAL_PATH)/src/misc \
	$(LOCAL_PATH)/src/core/include \
	$(LOCAL_PATH)/third-part/yaml/include \
	$(LOCAL_PATH)/third-part/lwip/src/include \
	$(LOCAL_PATH)/third-part/lwip/src/ports/include \
	$(LOCAL_PATH)/third-part/hev-task-system/include
LOCAL_CFLAGS += -DFD_SET_DEFINED -DSOCKLEN_T_DEFINED $(VERSION_CFLAGS)
LOCAL_STATIC_LIBRARIES := libyaml liblwip libhev-task-system
include $(BUILD_STATIC_LIBRARY)

# Bridge kita. JANGAN pakai $(call my-dir): dengan APP_BUILD_SCRIPT dari
# baris perintah, my-dir bisa teresolusi ke folder build/core NDK.
# NDK_PROJECT_PATH selalu diset eksplisit dari workflow.
LOCAL_PATH := $(NDK_PROJECT_PATH)/jni

include $(CLEAR_VARS)
LOCAL_MODULE := hoptun
LOCAL_SRC_FILES := hoptun_jni.c
LOCAL_C_INCLUDES := $(HEV_DIR)/include
LOCAL_STATIC_LIBRARIES := hev-socks5-tunnel
LOCAL_LDLIBS := -llog
include $(BUILD_SHARED_LIBRARY)
