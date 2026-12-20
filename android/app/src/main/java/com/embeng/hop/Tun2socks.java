package com.embeng.hop;

import android.content.Context;
import android.util.Log;

import java.io.File;
import java.io.FileWriter;

/** Jembatan TUN -> SOCKS5 lokal memakai hev-socks5-tunnel 2.11.0
 *  (libhoptun.so, dibangun CI; bridge JNI di android/tun2socks/jni/).
 *  nativeStart(configPath, tunFd) menjalankan
 *  hev_socks5_tunnel_main() di thread native; nativeStop() memanggil
 *  hev_socks5_tunnel_quit() dengan pengaman crash (lihat hoptun_jni.c).
 *  Bila .so tidak ada, start() false dan service TIDAK boleh
 *  establish TUN (internet akan mati tanpa penarik paket). */
public class Tun2socks {
    private static final boolean LOADED;
    static {
        boolean ok;
        try {
            System.loadLibrary("hoptun");
            ok = true;
        } catch (Throwable t) {
            Log.e("embeng-hop", "libhoptun tidak termuat", t);
            ok = false;
        }
        LOADED = ok;
    }

    private static native int nativeStart(String configPath, int fd);
    private static native void nativeStop();

    public static boolean available() {
        return LOADED;
    }

    /** tunFd harus sudah di-detach dari ParcelFileDescriptor; kepemilikan
     *  pindah ke native (ditutup nativeStop / saat gagal start). */
    public static boolean start(Context context, int tunFd, int socksPort) {
        if (!LOADED) return false;
        try {
            File config = new File(context.getFilesDir(), "hev.yml");
            // Alamat tunnel hev WAJIB sama dengan alamat TUN di
            // HopVpnService (10.0.0.2 + fd00::2), kalau tidak paket
            // dari TUN tidak cocok dan dibuang sebelum jadi SOCKS5.
            try (FileWriter w = new FileWriter(config)) {
                w.write("tunnel:\n");
                w.write("  mtu: 1280\n");
                w.write("  ipv4: 10.0.0.2\n");
                w.write("  ipv6: 'fd00::2'\n");
                w.write("socks5:\n");
                w.write("  port: " + socksPort + "\n");
                w.write("  address: 127.0.0.1\n");
                w.write("  udp: 'udp'\n");
                w.write("misc:\n");
                w.write("  log-level: info\n");
            }
            return nativeStart(config.getAbsolutePath(), tunFd) == 0;
        } catch (Throwable t) {
            HopLog.add("hev start gagal: " + t.getMessage());
            return false;
        }
    }

    public static void stop() {
        // Selalu panggil nativeStop bila library termuat: flag Java bisa
        // tidak sinkron dengan sesi di JNI, dan nativeStop yang menutup
        // fd TUN. Aman dipanggil saat idle (no-op).
        if (LOADED) {
            try { nativeStop(); } catch (Throwable ignored) {}
        }
    }
}
