package com.embeng.hop;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.os.Build;

/** Notifikasi foreground bersama (VPN mode & SOCKS-only mode).
 *  Android 14+ (targetSdk 34): FGS wajib tipe; kita pakai specialUse
 *  (dideklarasikan di manifest + property subtype), sesuai aturan
 *  Android 13-16. POST_NOTIFICATIONS diminta runtime di MainActivity;
 *  bila ditolak user, FGS tetap jalan, notifikasi saja yang disembunyi
 *  sistem. */
final class HopForeground {
    static final int NOTIF_ID = 19443;
    private static final String CHANNEL = "embeng-hop";

    private HopForeground() {}

    static void start(Service service, String text) {
        NotificationManager nm = (NotificationManager)
                service.getSystemService(Context.NOTIFICATION_SERVICE);
        if (nm != null && Build.VERSION.SDK_INT >= 26) {
            nm.createNotificationChannel(new NotificationChannel(
                    CHANNEL, "Embeng Hop",
                    NotificationManager.IMPORTANCE_LOW));
        }
        Intent open = new Intent(service, MainActivity.class);
        PendingIntent pi = PendingIntent.getActivity(service, 0, open,
                PendingIntent.FLAG_UPDATE_CURRENT
                        | PendingIntent.FLAG_IMMUTABLE);
        Notification.Builder b = Build.VERSION.SDK_INT >= 26
                ? new Notification.Builder(service, CHANNEL)
                : new Notification.Builder(service);
        Notification n = b.setContentTitle("Embeng Hop")
                .setContentText(text)
                .setSmallIcon(android.R.drawable.stat_sys_upload_done)
                .setContentIntent(pi)
                .setOngoing(true)
                .build();
        if (Build.VERSION.SDK_INT >= 34) {
            service.startForeground(NOTIF_ID, n,
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
        } else {
            service.startForeground(NOTIF_ID, n);
        }
    }
}
