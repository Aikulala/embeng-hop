package com.embeng.hop;

import android.content.Intent;
import android.net.VpnService;
import android.util.Log;

/**
 * Scaffold VpnService. TUN belum di-establish: jembatan TUN->SOCKS5
 * (hev-socks5-tunnel) belum di-vendor, jadi establish() sekarang hanya
 * akan memutus internet. Yang sudah siap: protect() untuk socket
 * native, dipanggil lewat HopNative.protectFd().
 *
 * Langkah berikutnya: vendor hev-socks5-tunnel, establish TUN
 * 10.0.0.2/24 + route 0.0.0.0/0, jalankan hev dengan socks
 * 127.0.0.1:<port> dari config yang sama.
 */
public class HopVpnService extends VpnService {
    private static HopVpnService instance;

    public static boolean protectFd(int fd) {
        HopVpnService s = instance;
        return s == null || s.protect(fd);
    }

    @Override public int onStartCommand(Intent intent, int flags, int id) {
        instance = this;
        Log.i("embeng-hop", "VpnService start (TUN belum di-wire)");
        return START_STICKY;
    }

    @Override public void onDestroy() {
        if (instance == this) instance = null;
        HopNative.stop();
        super.onDestroy();
    }
}
