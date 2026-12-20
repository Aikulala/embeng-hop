package com.embeng.hop;

import android.Manifest;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.ViewGroup;
import android.view.Gravity;
import android.widget.CheckBox;
import android.widget.ImageView;
import android.widget.RadioButton;
import android.widget.RadioGroup;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import android.app.Activity;

import android.widget.Button;
import android.graphics.drawable.GradientDrawable;
import android.widget.Switch;
import android.widget.EditText;

import java.io.File;
import java.io.FileWriter;
import java.net.InetSocketAddress;
import java.net.Socket;

/** UI: server (IP/domain VPS) + PSK + port SOCKS, switch mode
 *  VPN (TUN) vs SOCKS5-only, satu tombol Connect/Disconnect yang
 *  sinkron dengan status service asli, panel log ringkas (tanpa PSK).
 *
 *  Start: validasi -> engine native -> health check TCP SOCKS lokal
 *  (bukan sleep tebakan) -> VPN mode: HopVpnService establish TUN +
 *  hev; SOCKS mode: HopSocksService (FGS saja).
 *  Server domain di-resolve engine C via getaddrinfo AF_UNSPEC, jadi
 *  aman di jaringan seluler IPv6-only/NAT64 walau VPS IPv4-only. */
public class MainActivity extends Activity {
    private EditText serverInput, pskInput, socksInput, sniInput;
    private RadioGroup modeGroup;
    private RadioButton modeHop, modeStun, mode443;
    private CheckBox insecureCheck;
    private Switch vpnSwitch;
    private Button toggle;
    private TextView status, logView;
    private SharedPreferences pref;
    private boolean starting;
    private static final int REQ_VPN = 1;
    private static final int REQ_NOTIF = 2;
    private final Handler ui = new Handler(Looper.getMainLooper());
    private final Runnable refresh = new Runnable() {
        @Override public void run() {
            refreshState();
            ui.postDelayed(this, 1000);
        }
    };

    @Override protected void onCreate(Bundle saved) {
        super.onCreate(saved);
        pref = getSharedPreferences("hop", MODE_PRIVATE);
        if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission(
                Manifest.permission.POST_NOTIFICATIONS)
                != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(
                    new String[]{Manifest.permission.POST_NOTIFICATIONS},
                    REQ_NOTIF);
        }

        int dp = (int) getResources().getDisplayMetrics().density;
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(20 * dp, 24 * dp, 20 * dp, 24 * dp);
        root.setBackgroundColor(Color.parseColor("#0F0F0F"));

        ImageView icon = new ImageView(this);
        icon.setImageResource(R.drawable.ic_launcher_foreground);
        LinearLayout.LayoutParams iconLp =
                new LinearLayout.LayoutParams(84 * dp, 84 * dp);
        iconLp.gravity = Gravity.CENTER_HORIZONTAL;
        root.addView(icon, iconLp);

        TextView title = new TextView(this);
        title.setText("Embeng Hop");
        title.setTextSize(30);
        title.setGravity(Gravity.CENTER);
        title.setTextColor(Color.parseColor("#4ADE80"));
        root.addView(title);

        TextView ver = new TextView(this);
        ver.setText("versi 0.1.0-hop12 • Hopping / STUN / 443");
        ver.setGravity(Gravity.CENTER);
        ver.setTextColor(Color.parseColor("#AAAAAA"));
        root.addView(ver);

        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        GradientDrawable cardBg = new GradientDrawable();
        cardBg.setCornerRadius(20 * dp);
        cardBg.setColor(Color.parseColor("#1A1A1A"));
        cardBg.setStroke(dp, Color.parseColor("#2A2A2A"));
        card.setBackground(cardBg);
        LinearLayout form = new LinearLayout(this);
        form.setOrientation(LinearLayout.VERTICAL);
        form.setPadding(18 * dp, 18 * dp, 18 * dp, 18 * dp);
        String savedServer = pref.getString("server", "embeng.biz.id");
        if (savedServer.isEmpty()
                || savedServer.equals("43.156.140.197"))
            savedServer = "embeng.biz.id";
        serverInput = field(form, "Server (domain VPS)", savedServer);
        pskInput = field(form, "PSK (64 hex)", pref.getString("psk", ""));
        socksInput = field(form, "Port SOCKS5 lokal",
                pref.getString("socks", "1080"));

        TextView modeLabel = new TextView(this);
        modeLabel.setText("Mode koneksi");
        modeLabel.setTextColor(Color.WHITE);
        form.addView(modeLabel);
        modeGroup = new RadioGroup(this);
        modeHop = modeRadio("1. Hopping (20000-31999)");
        modeStun = modeRadio("2. STUN (UDP 3478 tetap)");
        mode443 = modeRadio("3. UDP 443 tetap + SNI");
        modeGroup.addView(modeHop);
        modeGroup.addView(modeStun);
        modeGroup.addView(mode443);
        form.addView(modeGroup);
        sniInput = field(form, "Domain SNI (khusus mode 443)",
                pref.getString("sni", ""));
        insecureCheck = new CheckBox(this);
        insecureCheck.setText("Allow insecure (otomatis di mode 443)");
        insecureCheck.setTextColor(Color.WHITE);
        form.addView(insecureCheck);
        int savedMode = pref.getInt("connMode", 1);
        (savedMode == 0 ? modeHop : savedMode == 2 ? mode443 : modeStun)
                .setChecked(true);
        modeGroup.setOnCheckedChangeListener((g, id) -> applyModeUi());
        applyModeUi();

        vpnSwitch = new Switch(this);
        vpnSwitch.setText("VPN Mode (TUN) — mati = SOCKS5 Only");
        vpnSwitch.setTextColor(Color.WHITE);
        vpnSwitch.setChecked(pref.getBoolean("vpnMode", true));
        form.addView(vpnSwitch);
        card.addView(form);
        LinearLayout.LayoutParams cardLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT);
        cardLp.topMargin = 20 * dp;
        root.addView(card, cardLp);

        toggle = new Button(this);
        GradientDrawable toggleBg = new GradientDrawable();
        toggleBg.setCornerRadius(28 * dp);
        toggleBg.setColor(Color.parseColor("#4ADE80"));
        toggle.setBackground(toggleBg);
        toggle.setTextColor(Color.BLACK);
        toggle.setTextSize(17);
        toggle.setOnClickListener(v -> {
            if (isRunning()) stopAll();
            else if (vpnSwitch.isChecked()) requestVpnThenStart();
            else startClient();
        });
        LinearLayout.LayoutParams btnLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 56 * dp);
        btnLp.topMargin = 18 * dp;
        root.addView(toggle, btnLp);

        status = new TextView(this);
        status.setTextColor(Color.WHITE);
        status.setGravity(Gravity.CENTER);
        LinearLayout.LayoutParams stLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT);
        stLp.topMargin = 14 * dp;
        root.addView(status, stLp);

        LinearLayout logCard = new LinearLayout(this);
        logCard.setOrientation(LinearLayout.VERTICAL);
        GradientDrawable logBg = new GradientDrawable();
        logBg.setCornerRadius(16 * dp);
        logBg.setColor(Color.parseColor("#050C08"));
        logBg.setStroke(dp, Color.parseColor("#1E3A2A"));
        logCard.setBackground(logBg);
        logView = new TextView(this);
        logView.setTextColor(Color.parseColor("#4ADE80"));
        logView.setTextSize(12);
        logView.setTypeface(android.graphics.Typeface.MONOSPACE);
        logView.setPadding(14 * dp, 14 * dp, 14 * dp, 14 * dp);
        logCard.addView(logView);
        LinearLayout.LayoutParams logLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT);
        logLp.topMargin = 16 * dp;
        root.addView(logCard, logLp);

        ScrollView scroll = new ScrollView(this);
        scroll.setFillViewport(true);
        scroll.addView(root, new ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT));
        setContentView(scroll);
        refreshState();
    }

    @Override protected void onResume() {
        super.onResume();
        ui.post(refresh);
    }

    @Override protected void onPause() {
        ui.removeCallbacks(refresh);
        super.onPause();
    }

    private boolean isRunning() {
        return HopVpnService.running || HopSocksService.running;
    }

    private void refreshState() {
        boolean run = isRunning();
        toggle.setText(starting ? "MENYAMBUNG…"
                : run ? "DISCONNECT" : "CONNECT");
        toggle.setEnabled(!starting);
        vpnSwitch.setEnabled(!run && !starting);
        modeHop.setEnabled(!run && !starting);
        modeStun.setEnabled(!run && !starting);
        mode443.setEnabled(!run && !starting);
        if (!run && !starting) applyModeUi();
        else sniInput.setEnabled(false);
        if (!starting) {
            status.setText(HopVpnService.running
                    ? "VPN jalan: TUN -> SOCKS5 lokal -> server (" + modeName(connMode()) + ")"
                    : HopSocksService.running
                    ? "SOCKS5-only jalan di 127.0.0.1:"
                        + socksInput.getText().toString().trim()
                    : "Isi server + PSK, lalu CONNECT.");
        }
        logView.setText(HopLog.dump());
    }

    private RadioButton modeRadio(String text) {
        RadioButton r = new RadioButton(this);
        r.setText(text);
        r.setTextColor(Color.WHITE);
        return r;
    }
    /** 0=hopping, 1=STUN 3478, 2=443+SNI. */
    private int connMode() {
        return modeHop.isChecked() ? 0 : mode443.isChecked() ? 2 : 1;
    }
    private void applyModeUi() {
        boolean m443 = connMode() == 2;
        sniInput.setEnabled(m443);
        insecureCheck.setChecked(m443);
        insecureCheck.setEnabled(false);
    }
    private String modeName(int m) {
        return m == 0 ? "Hopping 20000-31999"
                : m == 2 ? "UDP 443 + SNI" : "STUN UDP 3478";
    }

    private EditText field(LinearLayout root, String hint,
                                    String value) {
        int dp = (int) getResources().getDisplayMetrics().density;
        EditText e = new EditText(this);
        e.setHint(hint);
        e.setHintTextColor(Color.parseColor("#8A8A93"));
        e.setText(value);
        e.setTextColor(Color.WHITE);
        e.setSingleLine(true);
        GradientDrawable bg = new GradientDrawable();
        bg.setCornerRadius(12 * dp);
        bg.setColor(Color.parseColor("#111111"));
        bg.setStroke(dp, Color.parseColor("#2A2A2A"));
        e.setBackground(bg);
        e.setPadding(12 * dp, 12 * dp, 12 * dp, 12 * dp);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.bottomMargin = 12 * dp;
        root.addView(e, lp);
        return e;
    }

    private void requestVpnThenStart() {
        Intent prepare = VpnService.prepare(this);
        if (prepare != null) startActivityForResult(prepare, REQ_VPN);
        else startClient();
    }

    @Override protected void onActivityResult(int req, int result, Intent data) {
        super.onActivityResult(req, result, data);
        if (req == REQ_VPN) {
            if (result == RESULT_OK) startClient();
            else {
                HopLog.add("izin VPN ditolak");
                refreshState();
            }
        }
    }

    private void stopAll() {
        Intent a = new Intent(this, HopVpnService.class);
        a.setAction(HopVpnService.ACTION_STOP);
        startService(a);
        Intent b = new Intent(this, HopSocksService.class);
        b.setAction(HopSocksService.ACTION_STOP);
        startService(b);
        HopLog.add("stop diminta dari UI");
        refreshState();
    }

    private void startClient() {
        final String server = serverInput.getText().toString().trim();
        final String psk = pskInput.getText().toString().trim();
        final String socks = socksInput.getText().toString().trim();
        final boolean vpnMode = vpnSwitch.isChecked();
        final int mode = connMode();
        final String sni = sniInput.getText().toString().trim();
        final int socksPort;
        try {
            socksPort = Integer.parseInt(socks);
        } catch (NumberFormatException e) {
            Toast.makeText(this, "Port SOCKS tidak valid",
                    Toast.LENGTH_LONG).show();
            return;
        }
        if (mode == 2 && !sni.matches(
                "[A-Za-z0-9.-]+\\.[A-Za-z]{2,}")) {
            Toast.makeText(this, "Mode 443: isi domain SNI yang valid",
                    Toast.LENGTH_LONG).show();
            return;
        }
        if (server.isEmpty() || !psk.matches("[0-9a-fA-F]{64}")
                || socksPort < 1 || socksPort > 65535) {
            Toast.makeText(this,
                    "Server kosong / PSK harus 64 hex / port 1-65535",
                    Toast.LENGTH_LONG).show();
            return;
        }
        pref.edit().putString("server", server).putString("psk", psk)
                .putString("socks", socks).putBoolean("vpnMode", vpnMode)
                .putInt("connMode", mode).putString("sni", sni)
                .apply();
        starting = true;
        refreshState();
        new Thread(() -> {
            try {
                File cfg = new File(getFilesDir(), "hop.conf");
                try (FileWriter w = new FileWriter(cfg)) {
                    w.write("server = " + server + "\n");
                    w.write("psk = " + psk + "\n");
                    w.write("socks = 127.0.0.1:" + socksPort + "\n");
                    if (mode == 0) {
                        w.write("port_range = 20000-31999\n");
                        w.write("rebind_local_port = true\n");
                    } else if (mode == 2) {
                        w.write("fixed_port = 443\n");
                        w.write("rebind_local_port = false\n");
                        w.write("sni = " + sni + "\n");
                        w.write("allow_insecure = true\n");
                    } else {
                        w.write("fixed_port = 3478\n");
                        w.write("rebind_local_port = false\n");
                    }
                    w.write("mtu = 700\n");
                    w.write("kcp_mtu = 600\n");
                    w.write("pad = 0-16\n");
                    w.write("pad_buckets = false\n");
                    w.write("verbose = false\n");
                }
                HopLog.add("engine start, mode "
                        + (vpnMode ? "VPN/TUN" : "SOCKS5-only")
                        + ", server " + server + ", " + modeName(mode)
                        + (mode == 2 ? " sni=" + sni : ""));
                if (!HopNative.start(cfg.getAbsolutePath())) {
                    HopLog.add("engine menolak start (state belum berhenti)");
                    ui.post(() -> { starting = false; refreshState(); });
                    return;
                }
                if (!waitSocksReady(socksPort, 5000)) {
                    HopNative.stop();
                    HopLog.add("SOCKS lokal tidak siap dalam 5 dtk, batal");
                    ui.post(() -> { starting = false; refreshState(); });
                    return;
                }
                HopLog.add("SOCKS lokal siap 127.0.0.1:" + socksPort);
                Intent svc = new Intent(this, vpnMode
                        ? HopVpnService.class : HopSocksService.class);
                svc.putExtra("socksPort", socksPort);
                if (Build.VERSION.SDK_INT >= 26) startForegroundService(svc);
                else startService(svc);
            } catch (Exception e) {
                HopLog.add("gagal start: " + e.getMessage());
                HopNative.stop();
            }
            ui.post(() -> { starting = false; refreshState(); });
        }, "hop-start").start();
    }

    /** Health check asli: connect TCP ke SOCKS lokal sampai berhasil
     *  atau deadline, bukan sleep tebakan. */
    private boolean waitSocksReady(int port, long timeoutMs) {
        long deadline = System.currentTimeMillis() + timeoutMs;
        while (System.currentTimeMillis() < deadline) {
            try (Socket s = new Socket()) {
                s.connect(new InetSocketAddress("127.0.0.1", port), 300);
                return true;
            } catch (Exception ignored) {
                try { Thread.sleep(100); }
                catch (InterruptedException e) { return false; }
            }
        }
        return false;
    }
}
