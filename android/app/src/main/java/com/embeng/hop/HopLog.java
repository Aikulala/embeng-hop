package com.embeng.hop;

import android.util.Log;

import java.text.SimpleDateFormat;
import java.util.ArrayDeque;
import java.util.Date;
import java.util.Locale;

/** Log ringkas in-app (ring buffer 200 baris) buat panel debug.
 *  ATURAN: jangan pernah masukkan PSK / config penuh ke sini. */
public final class HopLog {
    private static final int MAX = 200;
    private static final ArrayDeque<String> LINES = new ArrayDeque<>();

    private HopLog() {}

    public static synchronized void add(String msg) {
        String ts = new SimpleDateFormat("HH:mm:ss", Locale.US)
                .format(new Date());
        LINES.addLast(ts + " " + msg);
        while (LINES.size() > MAX) LINES.removeFirst();
        Log.i("embeng-hop", msg);
    }

    public static synchronized String dump() {
        StringBuilder sb = new StringBuilder();
        for (String l : LINES) sb.append(l).append('\n');
        return sb.toString();
    }
}
