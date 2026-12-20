package com.embeng.hop;

import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.VpnService;
import android.os.ParcelFileDescriptor;
import android.util.Log;

/**
 * VpnService embeng-hop: establish TUN, tarik paketnya ke SOCKS5 lokal
 * engine C lewat hev-socks5-tunnel (Tun2socks/libhoptun.so).
 *
 * Urutan start (dari MainActivity): engine native (SOCKS5 lokal) jalan
 * dulu, baru service ini di-start dengan extra "socksPort". Socket UDP
 * tunnel engine di-protect() lewat HopNative.protectFd() supaya tidak
 * masuk TUN sendiri; aplikasi sendiri juga di-disallow dari VPN.
 *
 * Alamat TUN 10.0.0.2/32 + fd00::2/128 WAJIB sama dengan ipv4/ipv6 di
 * hev.yml (Tun2socks.start). IPv6 ditangkap juga supaya aplikasi tidak
 * bocor lewat IPv6 di luar tunnel; bila HP menolak TUN IPv6, ulangi
 * IPv4-saja.
 */
public class HopVpnService extends VpnService {
    public static final String ACTION_STOP = "com.embeng.hop.STOP";
    private static HopVpnService instance;
    private boolean running;

    public static boolean protectFd(int fd) {
        HopVpnService s = instance;
        return s == null || s.protect(fd);
    }

    @Override public int onStartCommand(Intent intent, int flags, int id) {
        instance = this;
        if (intent != null && ACTION_STOP.equals(intent.getAction())) {
            stopTunnel();
            stopSelf();
            return START_NOT_STICKY;
        }
        int socksPort = intent != null
                ? intent.getIntExtra("socksPort", 1080) : 1080;
        if (running) return START_STICKY;
        if (!Tun2socks.available()) {
            Log.e("embeng-hop", "libhoptun tidak ada, TUN tidak di-establish");
            stopSelf();
            return START_NOT_STICKY;
        }
        ParcelFileDescriptor tun = buildTun(true);
        if (tun == null) tun = buildTun(false);
        if (tun == null) {
            Log.e("embeng-hop", "establish TUN gagal");
            stopSelf();
            return START_NOT_STICKY;
        }
        // detachFd: kepemilikan fd pindah ke native hev; nativeStop
        // yang menutupnya (ikon VPN benar-benar hilang saat stop).
        Tun2socks.stop();
        if (!Tun2socks.start(this, tun.detachFd(), socksPort)) {
            Log.e("embeng-hop", "hev gagal start");
            stopSelf();
            return START_NOT_STICKY;
        }
        running = true;
        Log.i("embeng-hop", "VPN aktif, TUN -> SOCKS5 127.0.0.1:" + socksPort);
        return START_STICKY;
    }

    private ParcelFileDescriptor buildTun(boolean withIpv6) {
        try {
            Builder builder = new Builder()
                    .setSession("Embeng Hop")
                    .addAddress("10.0.0.2", 32)
                    .addRoute("0.0.0.0", 0)
                    .addDnsServer("1.1.1.1")
                    .setMtu(1500);
            if (withIpv6) {
                builder.addAddress("fd00::2", 128);
                builder.addRoute("::", 0);
                builder.addDnsServer("2606:4700:4700::1111");
            }
            try {
                builder.addDisallowedApplication(getPackageName());
            } catch (PackageManager.NameNotFoundException ignored) {}
            return builder.establish();
        } catch (Exception e) {
            Log.e("embeng-hop", "buildTun(ipv6=" + withIpv6 + ") gagal", e);
            return null;
        }
    }

    private void stopTunnel() {
        running = false;
        Tun2socks.stop();
        HopNative.stop();
    }

    @Override public void onRevoke() {
        stopTunnel();
        stopSelf();
        super.onRevoke();
    }

    @Override public void onDestroy() {
        if (instance == this) instance = null;
        stopTunnel();
        super.onDestroy();
    }
}
