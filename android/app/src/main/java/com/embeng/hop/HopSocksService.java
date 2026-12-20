package com.embeng.hop;

import android.app.Service;
import android.content.Intent;
import android.os.IBinder;

/** Foreground service mode SOCKS5-only (tanpa TUN): menjaga proses
 *  engine tetap hidup + notifikasi status. Engine native dijalankan
 *  MainActivity sebelum service ini (setelah health check SOCKS);
 *  stop di sini = stop engine juga, urutan sama seperti VPN mode. */
public class HopSocksService extends Service {
    public static final String ACTION_STOP = "com.embeng.hop.STOP_SOCKS";
    public static volatile boolean running;

    @Override public int onStartCommand(Intent intent, int flags, int id) {
        if (intent != null && ACTION_STOP.equals(intent.getAction())) {
            stopAll();
            stopSelf();
            return START_NOT_STICKY;
        }
        int socksPort = intent != null
                ? intent.getIntExtra("socksPort", 1080) : 1080;
        HopForeground.start(this,
                "SOCKS5 lokal 127.0.0.1:" + socksPort + " (tanpa VPN)");
        running = true;
        HopLog.add("mode SOCKS5-only aktif di 127.0.0.1:" + socksPort);
        return START_STICKY;
    }

    private void stopAll() {
        running = false;
        HopNative.stop();
        stopForeground(true);
        HopLog.add("mode SOCKS5-only berhenti");
    }

    @Override public void onDestroy() {
        if (running) stopAll();
        super.onDestroy();
    }

    @Override public IBinder onBind(Intent intent) { return null; }
}
