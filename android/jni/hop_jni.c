#define _POSIX_C_SOURCE 200809L
/* JNI bridge: engine C jalan di thread sendiri, protect() callback
 * ke HopNative.protectFd() tiap socket UDP client baru. */
#include <jni.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include "hop.h"

static JavaVM *g_vm;
static pthread_t g_thread;
static int g_running;
static char *g_config_path;

static int protect_cb(int fd){
    if(!g_vm) return 1;
    JNIEnv *env = NULL;
    int attached = 0;
    if((*g_vm)->GetEnv(g_vm, (void**)&env, JNI_VERSION_1_6) != JNI_OK){
        if((*g_vm)->AttachCurrentThread(g_vm, &env, NULL) != JNI_OK)
            return 0;
        attached = 1;
    }
    int ok = 1;
    jclass cls = (*env)->FindClass(env, "com/embeng/hop/HopNative");
    if(cls){
        jmethodID m = (*env)->GetStaticMethodID(env, cls, "protectFd",
                                                "(I)Z");
        if(m) ok = (*env)->CallStaticBooleanMethod(env, cls, m, fd);
    }
    if(attached) (*g_vm)->DetachCurrentThread(g_vm);
    return ok;
}

static void *run_thread(void *arg){
    (void)arg;
    hop_set_protect_cb(protect_cb);
    hop_run_config_file(g_config_path, 0);
    g_running = 0;
    return NULL;
}

JNIEXPORT void JNICALL
Java_com_embeng_hop_HopNative_start(JNIEnv *env, jclass cls, jstring path){
    (void)cls;
    if(g_running) return;
    (*env)->GetJavaVM(env, &g_vm);
    const char *p = (*env)->GetStringUTFChars(env, path, NULL);
    free(g_config_path);
    g_config_path = strdup(p);
    (*env)->ReleaseStringUTFChars(env, path, p);
    g_running = 1;
    pthread_create(&g_thread, NULL, run_thread, NULL);
    pthread_detach(g_thread);
}

JNIEXPORT void JNICALL
Java_com_embeng_hop_HopNative_stop(JNIEnv *env, jclass cls){
    (void)env; (void)cls;
    hop_request_stop();
}
