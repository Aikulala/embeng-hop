package com.embeng.hop;

import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.VpnService;
import android.os.ParcelFileDescriptor;

/**
 * VpnService embeng-hop: establish TUN, tarik paketnya ke SOCKS5 lokal
 * engine C lewat hev-socks5-tunnel (Tun2socks/libhoptun.so).
 *
 * Urutan start (MainActivity): validasi config -> engine native ->
 * health check TCP ke port SOCKS lokal -> service ini establish TUN ->
 * hev start. Stop/onRevoke: hev stop (+ tutup fd TUN) -> engine stop.
 *
 * VPS murni IPv4-only, jadi:
 * - DNS TUN hanya resolver IPv4 publik 8.8.8.8 + 1.1.1.1 (lewat TUN,
 *   bukan DNS64 operator).
 * - IPv6 tetap ditangkap ::/0 ke TUN alamat dummy fd00::2 supaya tidak
 *   bocor ke luar; hev meneruskannya sebagai SOCKS5 atyp IPv6 dan
 *   engine client menolaknya seketika (host unreachable) sehingga
 *   aplikasi langsung fallback IPv4 tanpa timeout. IPv6 TIDAK
 *   diteruskan ke VPS. Bila TUN IPv6 ditolak HP, start DIBATALKAN
 *   (bukan fallback IPv4-only yang membocorkan IPv6).
 * - MTU TUN/hev 1200: datagram wire mtu 1280; paket IP 1200 -> payload
 *   UDP ~1152 + header frame/SOCKS ~17 + overhead wire (nonce 24 +
 *   header dalam + MAC 16) masih di bawah 1280, jadi raw UDP ukuran
 *   penuh tidak kepotong. TCP dipecah KCP (mtu 1100) apa pun MTU TUN.
 *
 * Routing loop: addDisallowedApplication(packageName) membuat semua
 * socket proses app (termasuk socket UDP baru tiap rebind port
 * hopping) bypass TUN; protect() per socket jadi lapis kedua.
 * Trafik 127.0.0.1 tidak masuk TUN (loopback di luar route VPN).
 */
public class HopVpnService extends VpnService {
    public static final String ACTION_STOP = "com.embeng.hop.STOP";
    public static volatile boolean running;
    private static HopVpnService instance;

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
        HopForeground.start(this, "VPN aktif (TUN -> SOCKS5 lokal)");
        if (!Tun2socks.available()) {
            HopLog.add("libhoptun tidak ada, TUN tidak di-establish");
            fail();
            return START_NOT_STICKY;
        }
        ParcelFileDescriptor tun = buildTun();
        if (tun == null) {
            HopLog.add("establish TUN gagal (IPv6 wajib tertangkap)");
            fail();
            return START_NOT_STICKY;
        }
        Tun2socks.stop();
        if (!Tun2socks.start(this, tun.detachFd(), socksPort)) {
            HopLog.add("hev gagal start");
            fail();
            return START_NOT_STICKY;
        }
        running = true;
        HopLog.add("VPN aktif: TUN mtu1200 -> SOCKS5 127.0.0.1:"
                + socksPort + ", DNS 8.8.8.8/1.1.1.1, IPv6 ditolak lokal");
        return START_STICKY;
    }

    private void fail() {
        running = false;
        HopNative.stop();
        stopForeground(true);
        stopSelf();
    }

    private ParcelFileDescriptor buildTun() {
        try {
            Builder builder = new Builder()
                    .setSession("Embeng Hop")
                    .addAddress("10.0.0.2", 30)
                    .addRoute("0.0.0.0", 0)
                    .addAddress("fd00::2", 128)
                    .addRoute("::", 0)
                    .addDnsServer("8.8.8.8")
                    .addDnsServer("1.1.1.1")
                    .setMtu(1200);
            try {
                builder.addDisallowedApplication(getPackageName());
            } catch (PackageManager.NameNotFoundException ignored) {}
            return builder.establish();
        } catch (Exception e) {
            HopLog.add("buildTun gagal: " + e.getMessage());
            return null;
        }
    }

    private void stopTunnel() {
        boolean was = running;
        running = false;
        Tun2socks.stop();
        HopNative.stop();
        stopForeground(true);
        if (was) HopLog.add("VPN berhenti");
    }

    @Override public void onRevoke() {
        HopLog.add("VPN dicabut OS (onRevoke)");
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
