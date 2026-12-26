package com.embeng.hop;

import android.Manifest;
import android.app.Activity;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.EditText;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.RadioButton;
import android.widget.RadioGroup;
import android.widget.Switch;
import android.widget.TextView;
import android.widget.Toast;

import java.io.File;
import java.io.FileWriter;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.ArrayList;

/** One-screen English UI. Protocol and server behaviour are unchanged:
 *  the same preferences, config file, services and native engine are used.
 *  The visible log is Ping only, measured through the local SOCKS5 port. */
public class MainActivity extends Activity {
    private EditText serverInput, pskInput, socksInput, sniInput;
    private RadioGroup modeGroup;
    private RadioButton modeHop, modeStun, mode443;
    private Switch vpnSwitch;
    private Button toggle;
    private TextView status, logView;
    private SharedPreferences pref;
    private boolean starting;
    private boolean attemptFailed;
    private boolean pingTimedOut;
    private boolean pingInFlight;
    private long lastPingAt;
    private int activeSocksPort = 1080;
    private final ArrayList<String> pingLines = new ArrayList<>();
    private static final int REQ_VPN = 1;
    private static final int REQ_NOTIF = 2;
    private final Handler ui = new Handler(Looper.getMainLooper());
    private final Runnable refresh = new Runnable() {
        @Override public void run() {
            refreshState();
            ui.postDelayed(this, 1000);
        }
    };

    private int dp(int v) {
        return (int) (v * getResources().getDisplayMetrics().density + 0.5f);
    }

    private GradientDrawable box(int fill, int stroke, int radius) {
        GradientDrawable d = new GradientDrawable();
        d.setColor(fill);
        d.setCornerRadius(dp(radius));
        if (stroke != 0) d.setStroke(dp(1), stroke);
        return d;
    }

    private EditText field(String hint, String value) {
        EditText e = new EditText(this);
        e.setHint(hint);
        e.setText(value);
        e.setSingleLine(true);
        e.setTextColor(Color.WHITE);
        e.setHintTextColor(Color.rgb(120, 150, 135));
        e.setTextSize(14);
        e.setPadding(dp(12), 0, dp(12), 0);
        e.setBackground(box(Color.argb(150, 10, 32, 22), Color.rgb(35, 95, 65), 12));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(46));
        lp.topMargin = dp(6);
        e.setLayoutParams(lp);
        return e;
    }

    private RadioButton radio(String text) {
        RadioButton r = new RadioButton(this);
        r.setText(text);
        r.setTextColor(Color.rgb(190, 235, 205));
        r.setTextSize(12);
        r.setGravity(Gravity.CENTER);
        r.setPadding(dp(2), dp(4), dp(2), dp(4));
        r.setLayoutParams(new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        return r;
    }

    private String versionName() {
        try {
            return getPackageManager().getPackageInfo(getPackageName(), 0).versionName;
        } catch (Exception e) {
            return "";
        }
    }

    @Override protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        pref = getSharedPreferences("embeng", MODE_PRIVATE);
        activeSocksPort = parsePort(pref.getString("socks_port", "1080"));

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(dp(16), dp(10), dp(16), dp(10));
        GradientDrawable bg = new GradientDrawable(
                GradientDrawable.Orientation.TOP_BOTTOM,
                new int[]{Color.rgb(4, 26, 18), Color.rgb(3, 14, 10)});
        root.setBackground(bg);

        // Symmetric centred header: icon + title, balanced by an equal spacer.
        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER);
        ImageView icon = new ImageView(this);
        icon.setImageResource(R.mipmap.ic_launcher_foreground);
        icon.setLayoutParams(new LinearLayout.LayoutParams(dp(44), dp(44)));
        header.addView(icon);
        LinearLayout titleBox = new LinearLayout(this);
        titleBox.setOrientation(LinearLayout.VERTICAL);
        titleBox.setGravity(Gravity.CENTER_HORIZONTAL);
        TextView title = new TextView(this);
        title.setText("Embeng Hop");
        title.setTextColor(Color.WHITE);
        title.setTextSize(26);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        title.setGravity(Gravity.CENTER);
        titleBox.addView(title);
        TextView version = new TextView(this);
        version.setText(versionName());
        version.setTextColor(Color.rgb(140, 200, 165));
        version.setTextSize(11);
        version.setGravity(Gravity.CENTER);
        titleBox.addView(version);
        header.addView(titleBox);
        View spacer = new View(this);
        spacer.setLayoutParams(new LinearLayout.LayoutParams(dp(44), dp(44)));
        header.addView(spacer);
        root.addView(header);

        // Status sits above the image.
        status = new TextView(this);
        status.setText("Disconnected");
        status.setTextColor(Color.rgb(150, 175, 160));
        status.setTextSize(16);
        status.setTypeface(Typeface.DEFAULT_BOLD);
        status.setGravity(Gravity.CENTER);
        status.setShadowLayer(dp(5), 0, dp(2), Color.BLACK);
        LinearLayout.LayoutParams statusLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(28));
        statusLp.topMargin = dp(4);
        status.setLayoutParams(statusLp);
        root.addView(status);

        ImageView hero = new ImageView(this);
        hero.setImageResource(R.mipmap.ic_launcher_foreground);
        hero.setScaleType(ImageView.ScaleType.CENTER_INSIDE);
        LinearLayout.LayoutParams heroLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(104));
        hero.setLayoutParams(heroLp);
        root.addView(hero);

        serverInput = field("Server", pref.getString("server", "embeng.biz.id"));
        root.addView(serverInput);
        pskInput = field("PSK", pref.getString("psk", ""));
        root.addView(pskInput);

        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        socksInput = field("SOCKS Port", pref.getString("socks_port", "1080"));
        LinearLayout.LayoutParams socksLp = new LinearLayout.LayoutParams(0, dp(46), 1f);
        socksLp.topMargin = dp(6);
        socksLp.rightMargin = dp(6);
        socksInput.setLayoutParams(socksLp);
        row.addView(socksInput);
        sniInput = field("SNI (UDP 443)", pref.getString("sni", ""));
        LinearLayout.LayoutParams sniLp = new LinearLayout.LayoutParams(0, dp(46), 1.4f);
        sniLp.topMargin = dp(6);
        sniInput.setLayoutParams(sniLp);
        row.addView(sniInput);
        root.addView(row);

        // Labels mirror the engine exactly: hopping range, STUN and UDP ports.
        modeGroup = new RadioGroup(this);
        modeGroup.setOrientation(LinearLayout.HORIZONTAL);
        modeHop = radio("Hopping\n20000-31999");
        modeStun = radio("STUN\n3478");
        mode443 = radio("UDP\n443");
        modeGroup.addView(modeHop);
        modeGroup.addView(modeStun);
        modeGroup.addView(mode443);
        LinearLayout.LayoutParams modeLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        modeLp.topMargin = dp(4);
        modeGroup.setLayoutParams(modeLp);
        root.addView(modeGroup);
        int savedMode = pref.getInt("mode", 1);
        if (savedMode == 0) modeHop.setChecked(true);
        else if (savedMode == 2) mode443.setChecked(true);
        else modeStun.setChecked(true);
        modeGroup.setOnCheckedChangeListener((group, checkedId) -> applyModeUi());

        LinearLayout actionRow = new LinearLayout(this);
        actionRow.setOrientation(LinearLayout.HORIZONTAL);
        actionRow.setGravity(Gravity.CENTER_VERTICAL);
        vpnSwitch = new Switch(this);
        vpnSwitch.setText("VPN");
        vpnSwitch.setTextColor(Color.rgb(190, 235, 205));
        vpnSwitch.setTextSize(14);
        vpnSwitch.setChecked(pref.getBoolean("vpn_mode", true));
        vpnSwitch.setLayoutParams(new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        actionRow.addView(vpnSwitch);
        toggle = new Button(this);
        toggle.setText("Connect");
        toggle.setTextColor(Color.WHITE);
        toggle.setTextSize(16);
        toggle.setTypeface(Typeface.DEFAULT_BOLD);
        toggle.setBackground(box(Color.rgb(18, 130, 72), 0, 14));
        toggle.setLayoutParams(new LinearLayout.LayoutParams(0, dp(50), 1.6f));
        toggle.setOnClickListener(v -> toggle());
        actionRow.addView(toggle);
        LinearLayout.LayoutParams actionLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        actionLp.topMargin = dp(6);
        actionRow.setLayoutParams(actionLp);
        root.addView(actionRow);

        // Clean Ping-only log: transparent, no card or white block.
        logView = new TextView(this);
        logView.setText("");
        logView.setTextColor(Color.rgb(74, 222, 128));
        logView.setTextSize(13);
        logView.setTypeface(Typeface.MONOSPACE);
        logView.setGravity(Gravity.CENTER_HORIZONTAL | Gravity.BOTTOM);
        logView.setShadowLayer(dp(6), 0, dp(2), Color.BLACK);
        logView.setMaxLines(8);
        logView.setLayoutParams(new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));
        root.addView(logView);

        setContentView(root);
        applyModeUi();
        if (Build.VERSION.SDK_INT >= 33
                && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)
                != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, REQ_NOTIF);
        }
    }

    private int selectedMode() {
        if (modeHop.isChecked()) return 0;
        if (mode443.isChecked()) return 2;
        return 1;
    }

    private void applyModeUi() {
        boolean udp443 = selectedMode() == 2;
        sniInput.setEnabled(udp443 && toggle != null && "Connect".equals(toggle.getText()));
        sniInput.setAlpha(udp443 ? 1f : 0.35f);
    }

    private int parsePort(String text) {
        try {
            int p = Integer.parseInt(text.trim());
            return (p >= 1 && p <= 65535) ? p : 1080;
        } catch (Exception e) {
            return 1080;
        }
    }

    private void setSettingsEnabled(boolean enabled) {
        serverInput.setEnabled(enabled);
        pskInput.setEnabled(enabled);
        socksInput.setEnabled(enabled);
        modeHop.setEnabled(enabled);
        modeStun.setEnabled(enabled);
        mode443.setEnabled(enabled);
        vpnSwitch.setEnabled(enabled);
        sniInput.setEnabled(enabled && selectedMode() == 2);
    }

    private void setStatus(String text, int color) {
        status.setText(text);
        status.setTextColor(color);
    }

    private void addPingLine(String line) {
        pingLines.add(line);
        while (pingLines.size() > 8) pingLines.remove(0);
        StringBuilder sb = new StringBuilder();
        for (String s : pingLines) {
            if (sb.length() > 0) sb.append('\n');
            sb.append(s);
        }
        logView.setText(sb.toString());
    }

    private void clearPing() {
        pingLines.clear();
        logView.setText("");
        pingTimedOut = false;
        lastPingAt = 0;
    }

    private void refreshState() {
        boolean running = HopNative.isRunning();
        if (starting) {
            setStatus("Connecting", Color.rgb(250, 204, 21));
            toggle.setText("Disconnect");
            setSettingsEnabled(false);
        } else if (running) {
            if (pingTimedOut) setStatus("Timeout", Color.rgb(248, 113, 113));
            else setStatus("Connected", Color.rgb(74, 222, 128));
            toggle.setText("Disconnect");
            setSettingsEnabled(false);
            maybePing();
        } else if (attemptFailed) {
            setStatus("Timeout", Color.rgb(248, 113, 113));
            toggle.setText("Connect");
            setSettingsEnabled(true);
            applyModeUi();
        } else {
            setStatus("Disconnected", Color.rgb(150, 175, 160));
            toggle.setText("Connect");
            setSettingsEnabled(true);
            applyModeUi();
        }
    }

    private void maybePing() {
        long now = System.currentTimeMillis();
        if (pingInFlight || now - lastPingAt < 2500) return;
        pingInFlight = true;
        lastPingAt = now;
        final int port = activeSocksPort;
        new Thread(() -> {
            long ms = measurePing(port);
            ui.post(() -> {
                pingInFlight = false;
                if (!HopNative.isRunning() || starting) return;
                if (ms >= 0) {
                    pingTimedOut = false;
                    addPingLine("Ping: " + ms + " ms");
                } else {
                    pingTimedOut = true;
                    addPingLine("Ping: Timeout");
                }
                refreshState();
            });
        }, "ping").start();
    }

    /** SOCKS5 CONNECT to 1.1.1.1:80 through the running tunnel, then one
     *  HTTP HEAD byte. Returns elapsed ms, or -1 on timeout/failure. */
    private long measurePing(int socksPort) {
        long t0 = System.currentTimeMillis();
        try (Socket s = new Socket()) {
            s.connect(new InetSocketAddress("127.0.0.1", socksPort), 3000);
            s.setSoTimeout(3000);
            OutputStream out = s.getOutputStream();
            InputStream in = s.getInputStream();
            out.write(new byte[]{5, 1, 0});
            out.flush();
            if (in.read() != 5 || in.read() != 0) return -1;
            out.write(new byte[]{5, 1, 0, 1, 1, 1, 1, 1, 0, 80});
            out.flush();
            byte[] reply = new byte[10];
            int got = 0;
            while (got < reply.length) {
                int n = in.read(reply, got, reply.length - got);
                if (n < 0) return -1;
                got += n;
            }
            if (reply[1] != 0) return -1;
            out.write("HEAD / HTTP/1.0\r\nHost: 1.1.1.1\r\n\r\n".getBytes("US-ASCII"));
            out.flush();
            if (in.read() < 0) return -1;
            return System.currentTimeMillis() - t0;
        } catch (Exception e) {
            return -1;
        }
    }

    @Override protected void onResume() {
        super.onResume();
        ui.removeCallbacks(refresh);
        ui.post(refresh);
    }

    @Override protected void onPause() {
        super.onPause();
        ui.removeCallbacks(refresh);
    }

    private void toggle() {
        if (starting || HopNative.isRunning()) {
            starting = false;
            attemptFailed = false;
            clearPing();
            stopService(new Intent(this, HopVpnService.class));
            stopService(new Intent(this, HopSocksService.class));
            HopNative.stopClient();
            refreshState();
            return;
        }
        attemptFailed = false;
        clearPing();
        String server = serverInput.getText().toString().trim();
        String psk = pskInput.getText().toString().trim();
        String socks = socksInput.getText().toString().trim();
        String sni = sniInput.getText().toString().trim();
        int mode = selectedMode();
        boolean vpnMode = vpnSwitch.isChecked();
        if (server.isEmpty() || psk.isEmpty()) {
            Toast.makeText(this, "Server and PSK are required", Toast.LENGTH_SHORT).show();
            return;
        }
        int socksPort;
        try {
            socksPort = Integer.parseInt(socks);
            if (socksPort < 1 || socksPort > 65535) throw new NumberFormatException();
        } catch (Exception e) {
            Toast.makeText(this, "Invalid SOCKS port", Toast.LENGTH_SHORT).show();
            return;
        }
        activeSocksPort = socksPort;
        pref.edit().putString("server", server).putString("psk", psk)
                .putString("socks_port", socks).putString("sni", sni)
                .putInt("mode", mode).putBoolean("vpn_mode", vpnMode).apply();
        if (vpnMode) {
            Intent prep = VpnService.prepare(this);
            if (prep != null) {
                pendingStart = new Object[]{server, psk, socksPort, mode, sni, true};
                startActivityForResult(prep, REQ_VPN);
                return;
            }
        }
        startClient(server, psk, socksPort, mode, sni, vpnMode);
    }

    private Object[] pendingStart;

    @Override protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode != REQ_VPN || pendingStart == null) return;
        Object[] p = pendingStart;
        pendingStart = null;
        if (resultCode != RESULT_OK) {
            Toast.makeText(this, "VPN permission denied", Toast.LENGTH_SHORT).show();
            refreshState();
            return;
        }
        startClient((String) p[0], (String) p[1], (Integer) p[2],
                (Integer) p[3], (String) p[4], (Boolean) p[5]);
    }

    private void startClient(String server, String psk, int socksPort,
                             int mode, String sni, boolean vpnMode) {
        starting = true;
        attemptFailed = false;
        clearPing();
        refreshState();
        new Thread(() -> {
            try {
                File conf = new File(getFilesDir(), "hop.conf");
                StringBuilder sb = new StringBuilder();
                sb.append("server=").append(server).append('\n');
                sb.append("psk=").append(psk).append('\n');
                sb.append("socks_port=").append(socksPort).append('\n');
                sb.append("mode=").append(mode).append('\n');
                if (mode == 2) {
                    if (!sni.isEmpty()) sb.append("sni=").append(sni).append('\n');
                    sb.append("allow_insecure=1\n");
                }
                try (FileWriter w = new FileWriter(conf)) {
                    w.write(sb.toString());
                }
                HopLog.clear();
                HopNative.startClient(conf.getAbsolutePath());
                if (!waitSocksReady(socksPort, 12000)) {
                    HopNative.stopClient();
                    ui.post(() -> {
                        starting = false;
                        attemptFailed = true;
                        addPingLine("Ping: Timeout");
                        refreshState();
                    });
                    return;
                }
                Intent svc = new Intent(this,
                        vpnMode ? HopVpnService.class : HopSocksService.class);
                svc.putExtra("socks_port", socksPort);
                if (Build.VERSION.SDK_INT >= 26) startForegroundService(svc);
                else startService(svc);
                ui.post(() -> {
                    starting = false;
                    attemptFailed = false;
                    refreshState();
                });
            } catch (Exception e) {
                HopLog.add("start error: " + e.getMessage());
                ui.post(() -> {
                    starting = false;
                    attemptFailed = true;
                    addPingLine("Ping: Timeout");
                    refreshState();
                });
            }
        }, "start").start();
    }

    private boolean waitSocksReady(int socksPort, int timeoutMs) {
        long deadline = System.currentTimeMillis() + timeoutMs;
        while (System.currentTimeMillis() < deadline) {
            try (Socket s = new Socket()) {
                s.connect(new InetSocketAddress("127.0.0.1", socksPort), 500);
                return true;
            } catch (Exception e) {
                try { Thread.sleep(250); } catch (InterruptedException ie) { return false; }
            }
        }
        return false;
    }
}
