#define _POSIX_C_SOURCE 200809L
/* JNI bridge: engine C jalan di thread sendiri, protect() callback
 * ke HopNative.protectFd() tiap socket UDP client baru.
 * Lifecycle diserialisasi mutex + state machine; stop() join thread
 * engine sebelum start berikutnya boleh jalan (anti race
 * stop->start cepat, anti double-free config path). */
#include <jni.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include "hop.h"

enum hop_state { ST_STOPPED, ST_STARTING, ST_RUNNING, ST_STOPPING };
static JavaVM *g_vm;
static jclass g_native_cls;      /* GlobalRef */
static jmethodID g_protect_mid;
static jmethodID g_log_mid;
static pthread_t g_thread;
static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;
static enum hop_state g_state = ST_STOPPED;

static int protect_cb(int fd){
    if(!g_vm || !g_native_cls || !g_protect_mid) return 1;
    JNIEnv *env = NULL;
    int attached = 0;
    if((*g_vm)->GetEnv(g_vm, (void**)&env, JNI_VERSION_1_6) != JNI_OK){
        if((*g_vm)->AttachCurrentThread(g_vm, &env, NULL) != JNI_OK)
            return 0;
        attached = 1;
    }
    int ok = (*env)->CallStaticBooleanMethod(env, g_native_cls,
                                             g_protect_mid, fd);
    if((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
    if(attached) (*g_vm)->DetachCurrentThread(g_vm);
    return ok;
}

static void log_cb(const char *line){
    if(!g_vm || !g_native_cls || !g_log_mid) return;
    JNIEnv *env = NULL; int attached = 0;
    if((*g_vm)->GetEnv(g_vm, (void**)&env, JNI_VERSION_1_6) != JNI_OK){
        if((*g_vm)->AttachCurrentThread(g_vm, &env, NULL) != JNI_OK) return;
        attached = 1;
    }
    jstring s = (*env)->NewStringUTF(env, line);
    if(s){
        (*env)->CallStaticVoidMethod(env, g_native_cls, g_log_mid, s);
        (*env)->DeleteLocalRef(env, s);
    }
    if((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
    if(attached) (*g_vm)->DetachCurrentThread(g_vm);
}
static void *run_thread(void *arg){
    char *config_path = arg;   /* milik thread ini, free di sini */
    pthread_mutex_lock(&g_mu);
    if(g_state == ST_STARTING) g_state = ST_RUNNING;
    pthread_mutex_unlock(&g_mu);
    hop_set_protect_cb(protect_cb);
    hop_set_log_cb(log_cb);
    hop_run_config_file(config_path, 0);
    free(config_path);
    pthread_mutex_lock(&g_mu);
    if(g_state == ST_RUNNING || g_state == ST_STARTING)
        g_state = ST_STOPPED;
    pthread_mutex_unlock(&g_mu);
    return NULL;
}

JNIEXPORT jboolean JNICALL
Java_com_embeng_hop_HopNative_start(JNIEnv *env, jclass cls, jstring path){
    pthread_mutex_lock(&g_mu);
    if(g_state != ST_STOPPED){
        pthread_mutex_unlock(&g_mu);
        return JNI_FALSE;
    }
    (*env)->GetJavaVM(env, &g_vm);
    if(!g_native_cls){
        g_native_cls = (*env)->NewGlobalRef(env, cls);
        g_protect_mid = (*env)->GetStaticMethodID(env, cls, "protectFd",
                                                  "(I)Z");
        g_log_mid = (*env)->GetStaticMethodID(env, cls, "onNativeLog",
                                              "(Ljava/lang/String;)V");
        if(!g_native_cls || !g_protect_mid){
            pthread_mutex_unlock(&g_mu);
            return JNI_FALSE;
        }
    }
    const char *p = (*env)->GetStringUTFChars(env, path, NULL);
    if(!p){ pthread_mutex_unlock(&g_mu); return JNI_FALSE; }
    char *copy = strdup(p);
    (*env)->ReleaseStringUTFChars(env, path, p);
    if(!copy){ pthread_mutex_unlock(&g_mu); return JNI_FALSE; }
    hop_clear_stop();
    g_state = ST_STARTING;
    if(pthread_create(&g_thread, NULL, run_thread, copy) != 0){
        free(copy);
        g_state = ST_STOPPED;
        pthread_mutex_unlock(&g_mu);
        return JNI_FALSE;
    }
    pthread_mutex_unlock(&g_mu);
    return JNI_TRUE;
}

JNIEXPORT void JNICALL
Java_com_embeng_hop_HopNative_stop(JNIEnv *env, jclass cls){
    (void)env; (void)cls;
    pthread_mutex_lock(&g_mu);
    if(g_state == ST_STOPPED || g_state == ST_STOPPING){
        pthread_mutex_unlock(&g_mu);
        return;
    }
    g_state = ST_STOPPING;
    pthread_t th = g_thread;
    pthread_mutex_unlock(&g_mu);
    hop_request_stop();
    pthread_join(th, NULL);      /* tunggu engine benar-benar mati */
    pthread_mutex_lock(&g_mu);
    g_state = ST_STOPPED;
    pthread_mutex_unlock(&g_mu);
}
