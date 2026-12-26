package com.embeng.hop;

import android.app.Activity;
import android.content.Intent;
import android.content.SharedPreferences;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.VpnService;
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

/** One-screen English UI. Same preferences, config, services and native
 *  engine as before; no notification. Visible log is Ping only, measured
 *  through the local SOCKS5 port. Modes: 0 hopping 20000-31999,
 *  1 STUN 3478, 2 UDP 443, 3 UDP 5683 (main), 4 UDP 51820 (backup). */
public class MainActivity extends Activity {
    private static final int REQ_VPN = 7;
    private EditText serverInput, pskInput, socksInput, sniInput;
    private RadioGroup modeGroup;
    private RadioButton modeHop, modeStun, mode443, mode5683, mode51820;
    private Switch vpnSwitch;
    private Button toggleBtn;
    private TextView statusView, logView;
    private boolean starting;
    private boolean attemptFailed;
    private boolean pingTimedOut;
    private boolean pingInFlight;
    private long startAt, connectedAt, lastPingAt;
    private boolean pendingVpnMode; private volatile String lastStartError;
    private final Handler ui = new Handler(Looper.getMainLooper());
    private final ArrayList<String> pingLines = new ArrayList<>();
    private final Runnable ticker = new Runnable() {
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
        r.setTextSize(11);
        r.setGravity(Gravity.CENTER);
        r.setPadding(dp(1), dp(6), dp(1), dp(6));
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
        SharedPreferences p = getSharedPreferences("hop", MODE_PRIVATE);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(dp(16), dp(10), dp(16), dp(10));
        root.setBackground(new GradientDrawable(
                GradientDrawable.Orientation.TOP_BOTTOM,
                new int[]{Color.rgb(4, 26, 18), Color.rgb(3, 14, 10)}));

        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER);
        ImageView icon = new ImageView(this);
        icon.setImageResource(R.drawable.ic_launcher_foreground);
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

        statusView = new TextView(this);
        statusView.setText("Disconnected");
        statusView.setTextColor(Color.rgb(150, 175, 160));
        statusView.setTextSize(16);
        statusView.setTypeface(Typeface.DEFAULT_BOLD);
        statusView.setGravity(Gravity.CENTER);
        statusView.setShadowLayer(dp(5), 0, dp(2), Color.BLACK);
        LinearLayout.LayoutParams statusLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(28));
        statusLp.topMargin = dp(4);
        statusView.setLayoutParams(statusLp);
        root.addView(statusView);

        ImageView hero = new ImageView(this);
        hero.setImageResource(R.drawable.ic_launcher_foreground);
        hero.setScaleType(ImageView.ScaleType.CENTER_INSIDE);
        hero.setLayoutParams(new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(104)));
        root.addView(hero);

        serverInput = field("Server", p.getString("server", "embeng.biz.id"));
        root.addView(serverInput);
        pskInput = field("PSK", p.getString("psk", ""));
        root.addView(pskInput);

        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        socksInput = field("SOCKS Port", p.getString("socks", "1080"));
        LinearLayout.LayoutParams socksLp = new LinearLayout.LayoutParams(0, dp(46), 1f);
        socksLp.topMargin = dp(6);
        socksLp.rightMargin = dp(6);
        socksInput.setLayoutParams(socksLp);
        row.addView(socksInput);
        sniInput = field("SNI (UDP 443)", p.getString("sni", ""));
        LinearLayout.LayoutParams sniLp = new LinearLayout.LayoutParams(0, dp(46), 1.4f);
        sniLp.topMargin = dp(6);
        sniInput.setLayoutParams(sniLp);
        row.addView(sniInput);
        root.addView(row);

        modeGroup = new RadioGroup(this);
        modeGroup.setOrientation(LinearLayout.HORIZONTAL);
        modeHop = radio("Hop");
        modeStun = radio("STUN 3478");
        mode443 = radio("UDP 443");
        mode5683 = radio("UDP 5683");
        mode51820 = radio("UDP 51820");
        modeGroup.addView(modeHop);
        modeGroup.addView(modeStun);
        modeGroup.addView(mode443);
        modeGroup.addView(mode5683);
        modeGroup.addView(mode51820);
        LinearLayout.LayoutParams modeLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        modeLp.topMargin = dp(4);
        modeGroup.setLayoutParams(modeLp);
        root.addView(modeGroup);
        int savedMode = p.getInt("connMode", 1);
        if (savedMode == 0) modeHop.setChecked(true);
        else if (savedMode == 2) mode443.setChecked(true);
        else if (savedMode == 3) mode5683.setChecked(true);
        else if (savedMode == 4) mode51820.setChecked(true);
        else modeStun.setChecked(true);
        modeGroup.setOnCheckedChangeListener((g, id) -> applyModeUi());

        LinearLayout actionRow = new LinearLayout(this);
        actionRow.setOrientation(LinearLayout.HORIZONTAL);
        actionRow.setGravity(Gravity.CENTER_VERTICAL);
        vpnSwitch = new Switch(this);
        vpnSwitch.setText("VPN");
        vpnSwitch.setTextColor(Color.rgb(190, 235, 205));
        vpnSwitch.setTextSize(14);
        vpnSwitch.setChecked(p.getBoolean("vpnMode", true));
        vpnSwitch.setLayoutParams(new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        actionRow.addView(vpnSwitch);
        toggleBtn = new Button(this);
        toggleBtn.setText("Connect");
        toggleBtn.setTextColor(Color.WHITE);
        toggleBtn.setTextSize(16);
        toggleBtn.setTypeface(Typeface.DEFAULT_BOLD);
        toggleBtn.setBackground(box(Color.rgb(18, 130, 72), 0, 14));
        toggleBtn.setLayoutParams(new LinearLayout.LayoutParams(0, dp(50), 1.6f));
        toggleBtn.setOnClickListener(v -> onToggle());
        actionRow.addView(toggleBtn);
        LinearLayout.LayoutParams actionLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        actionLp.topMargin = dp(6);
        actionRow.setLayoutParams(actionLp);
        root.addView(actionRow);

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
    }

    private int selectedMode() {
        if (modeHop.isChecked()) return 0;
        if (mode443.isChecked()) return 2;
        if (mode5683.isChecked()) return 3;
        if (mode51820.isChecked()) return 4;
        return 1;
    }

    private void applyModeUi() {
        boolean udp443 = selectedMode() == 2;
        boolean idle = !starting && !HopVpnService.running && !HopSocksService.running;
        sniInput.setEnabled(udp443 && idle);
        sniInput.setAlpha(udp443 ? 1f : 0.35f);
    }

    private void setSettingsEnabled(boolean enabled) {
        serverInput.setEnabled(enabled);
        pskInput.setEnabled(enabled);
        socksInput.setEnabled(enabled);
        modeHop.setEnabled(enabled);
        modeStun.setEnabled(enabled);
        mode443.setEnabled(enabled);
        mode5683.setEnabled(enabled);
        mode51820.setEnabled(enabled);
        vpnSwitch.setEnabled(enabled);
        sniInput.setEnabled(enabled && selectedMode() == 2);
    }

    private void setStatus(String text, int color) {
        statusView.setText(text);
        statusView.setTextColor(color);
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

    private int socksPort() {
        try {
            int port = Integer.parseInt(socksInput.getText().toString().trim());
            return (port >= 1 && port <= 65535) ? port : 1080;
        } catch (Exception e) {
            return 1080;
        }
    }

    private void refreshState() {
        boolean running = HopVpnService.running || HopSocksService.running;
        if (starting) {
            setStatus("Connecting", Color.rgb(250, 204, 21));
            toggleBtn.setText("Disconnect");
            setSettingsEnabled(false);
        } else if (running) {
            boolean connected = connectedAt != 0 && !pingTimedOut;
            boolean timedOut = pingTimedOut
                    || (connectedAt == 0 && startAt != 0
                    && System.currentTimeMillis() - startAt > 15000);
            if (connected) setStatus("Connected", Color.rgb(74, 222, 128));
            else if (timedOut) setStatus("Timeout", Color.rgb(248, 113, 113));
            else setStatus("Connecting", Color.rgb(250, 204, 21));
            toggleBtn.setText("Disconnect");
            setSettingsEnabled(false);
            maybePing();
        } else if (attemptFailed) {
            setStatus("Timeout", Color.rgb(248, 113, 113));
            toggleBtn.setText("Connect");
            setSettingsEnabled(true);
            applyModeUi();
        } else {
            setStatus("Disconnected", Color.rgb(150, 175, 160));
            toggleBtn.setText("Connect");
            setSettingsEnabled(true);
            applyModeUi();
        }
    }

    private void maybePing() {
        long now = System.currentTimeMillis();
        if (pingInFlight || now - lastPingAt < 2500) return;
        pingInFlight = true;
        lastPingAt = now;
        final int port = socksPort();
        new Thread(() -> {
            long ms = measurePing(port);
            ui.post(() -> {
                pingInFlight = false;
                if (!HopVpnService.running && !HopSocksService.running) return;
                if (ms >= 0) {
                    pingTimedOut = false;
                    if (connectedAt == 0) connectedAt = System.currentTimeMillis();
                    addPingLine("Ping: " + ms + " ms");
                } else {
                    pingTimedOut = true;
                    addPingLine("Ping: Timeout");
                }
                refreshState();
            });
        }, "ping").start();
    }

    private long measurePing(int port) {
        long t0 = System.currentTimeMillis();
        try (Socket s = new Socket()) {
            s.connect(new InetSocketAddress("127.0.0.1", port), 3000);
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
        ui.removeCallbacks(ticker);
        ui.post(ticker);
    }

    @Override protected void onPause() {
        super.onPause();
        ui.removeCallbacks(ticker);
    }

    private void onToggle() {
        if (starting || HopVpnService.running || HopSocksService.running) {
            stopAll();
            return;
        }
        String server = serverInput.getText().toString().trim();
        String psk = pskInput.getText().toString().trim();
        if (server.isEmpty() || psk.isEmpty()) {
            toast("Server and PSK are required");
            return;
        }
        attemptFailed = false;
        clearPing();
        boolean vpnMode = vpnSwitch.isChecked();
        getSharedPreferences("hop", MODE_PRIVATE).edit()
                .putString("server", server)
                .putString("psk", psk)
                .putString("socks", socksInput.getText().toString().trim())
                .putString("sni", sniInput.getText().toString().trim())
                .putInt("connMode", selectedMode())
                .putBoolean("vpnMode", vpnMode)
                .apply();
        if (vpnMode) {
            Intent prep = VpnService.prepare(this);
            if (prep != null) {
                pendingVpnMode = true;
                startActivityForResult(prep, REQ_VPN);
                return;
            }
        }
        startEngine(vpnMode);
    }

    @Override protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQ_VPN) {
            if (resultCode == RESULT_OK) startEngine(pendingVpnMode);
            else toast("VPN permission denied");
        }
    }

    private boolean startServiceFirst(boolean vpnMode, int socksPort) { Intent first = new Intent(this, vpnMode ? HopVpnService.class : HopSocksService.class); first.putExtra("socksPort", socksPort); ui.post(() -> startService(first)); for (int i = 0; i < 50; i++) { if (vpnMode ? HopVpnService.running : HopSocksService.running) return true; try { Thread.sleep(100); } catch (InterruptedException e) { return false; } } return vpnMode ? HopVpnService.running : HopSocksService.running; } private boolean prepareVpn() { HopVpnService.lastError = null; Intent prep = new Intent(this, HopVpnService.class); prep.setAction(HopVpnService.ACTION_PREPARE); ui.post(() -> startService(prep)); for (int i = 0; i < 30; i++) { if (HopVpnService.prepared) return true; try { Thread.sleep(100); } catch (InterruptedException e) { return false; } } return HopVpnService.prepared; } private boolean waitSocksListen(int port) { for (int i = 0; i < 50; i++) { try (Socket s = new Socket()) { s.connect(new InetSocketAddress("127.0.0.1", port), 300); return true; } catch (Exception e) { try { Thread.sleep(100); } catch (InterruptedException ie) { return false; } } } return false; } private boolean establishVpn(int port) { Intent est = new Intent(this, HopVpnService.class); est.setAction(HopVpnService.ACTION_ESTABLISH); est.putExtra("socksPort", port); ui.post(() -> startService(est)); for (int i = 0; i < 50; i++) { if (HopVpnService.running) return true; if (HopVpnService.lastError != null) return false; try { Thread.sleep(100); } catch (InterruptedException e) { return false; } } return HopVpnService.running; } private void startEngine(boolean vpnMode) {
        starting = true;
        attemptFailed = false;
        startAt = System.currentTimeMillis();
        connectedAt = 0;
        clearPing();
        refreshState();
        String server = serverInput.getText().toString().trim();
        String psk = pskInput.getText().toString().trim();
        String sni = sniInput.getText().toString().trim();
        int mode = selectedMode();
        final int socksPort = socksPort();
        new Thread(() -> {
            boolean ok = false; lastStartError = null; if (vpnMode && !prepareVpn()) { ui.post(() -> { starting = false; attemptFailed = true; addPingLine("Ping: Timeout"); toast("Failed to start service"); refreshState(); }); return; }
            try {
                File cfg = new File(getFilesDir(), "client.conf");
                StringBuilder c = new StringBuilder();
                c.append("server = ").append(server).append("\n");
                c.append("psk = ").append(psk).append("\n");
                c.append("socks = 127.0.0.1:").append(socksPort).append((char) 10); c.append("port_range = 20000-31999\n");
                if (mode == 1) {
                    c.append("fixed_port = 3478\n");
                } else if (mode == 3) {
                    c.append("fixed_port = 5683\n");
                } else if (mode == 4) {
                    c.append("fixed_port = 51820\n");
                } else if (mode == 2) {
                    c.append("fixed_port = 443\n");
                    if (!sni.isEmpty()) c.append("sni = ").append(sni).append("\n");
                    c.append("allow_insecure = true\n");
                }
                c.append("mtu = 1280\n");
                try (FileWriter w = new FileWriter(cfg)) {
                    w.write(c.toString());
                }
                ok = HopNative.start(cfg.getAbsolutePath()); if (ok && !waitSocksListen(socksPort)) { ok = false; lastStartError = "SOCKS tidak listen di port " + socksPort; } if (ok && vpnMode && !establishVpn(socksPort)) { ok = false; lastStartError = HopVpnService.lastError != null ? HopVpnService.lastError : "VPN establish gagal"; } if (ok && !vpnMode) { Intent socksSvc = new Intent(this, HopSocksService.class); socksSvc.putExtra("socksPort", socksPort); ui.post(() -> startService(socksSvc)); } if (!ok) HopNative.stop();
            } catch (Exception e) {
                HopLog.add("start error: " + e.getMessage());
            }
            final boolean started = ok;
            ui.post(() -> {
                starting = false;
                if (!started) {
                    attemptFailed = true;
                    addPingLine("Ping: Timeout");
                    addPingLine("Error: " + (lastStartError != null ? lastStartError : "engine gagal start")); toast("Failed to start engine");
                    refreshState();
                    return;
                }
                refreshState();
            });
        }).start();
    }

    private void stopAll() {
        starting = false;
        attemptFailed = false;
        startAt = 0;
        connectedAt = 0;
        clearPing();
        Intent v = new Intent(this, HopVpnService.class);
        v.setAction(HopVpnService.ACTION_STOP);
        startService(v);
        Intent s = new Intent(this, HopSocksService.class);
        s.setAction(HopSocksService.ACTION_STOP);
        startService(s);
        HopNative.stop();
        refreshState();
    }

    private void toast(String msg) {
        Toast.makeText(this, msg, Toast.LENGTH_LONG).show();
    }
}
