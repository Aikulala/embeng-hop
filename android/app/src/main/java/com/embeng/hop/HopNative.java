package com.embeng.hop;

/** Jembatan JNI ke engine C (libhopjni.so, dibangun CI dari src/). */
public class HopNative {
    static { System.loadLibrary("hopjni"); }

    public static native boolean start(String configPath);
    public static native void stop();

    /** Dipanggil dari native tiap socket UDP client baru dibuat,
     *  supaya trafik tunnel tidak masuk TUN sendiri. */
    /** Trace engine C (tanpa PSK) ke panel log. */
    public static void onNativeLog(String line) {
        HopLog.add(line);
    }

    public static boolean protectFd(int fd) {
        return HopVpnService.protectFd(fd);
    }
}
