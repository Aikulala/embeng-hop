package com.embeng.hop;

import android.app.Service;

/** No notification: services run without a foreground notification. */
final class HopForeground {
    private HopForeground() {}

    static void start(Service service, String text) {
        // Intentionally empty.
    }
}
