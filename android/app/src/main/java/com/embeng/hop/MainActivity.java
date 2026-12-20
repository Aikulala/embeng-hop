package com.embeng.hop;

import android.Manifest;
import android.app.Activity;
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
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Switch;
import android.widget.TextView;
import android.widget.Toast;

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
    private EditText serverInput, pskInput, socksInput;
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

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(48, 48, 48, 48);
        root.setBackgroundColor(Color.parseColor("#0F0F0F"));

        TextView title = new TextView(this);
        title.setText("Embeng Hop");
        title.setTextSize(28);
        title.setTextColor(Color.parseColor("#4ADE80"));
        root.addView(title);

        TextView ver = new TextView(this);
        ver.setText("versi 0.1.0-hop3 • tunnel UDP port-hopping");
        ver.setTextColor(Color.parseColor("#AAAAAA"));
        root.addView(ver);

        serverInput = field(root, "Server (IP/domain VPS)",
                pref.getString("server", ""));
        pskInput = field(root, "PSK (64 hex)", pref.getString("psk", ""));
        socksInput = field(root, "Port SOCKS5 lokal",
                pref.getString("socks", "1080"));

        vpnSwitch = new Switch(this);
        vpnSwitch.setText("VPN Mode (TUN) — mati = SOCKS5 Only");
        vpnSwitch.setTextColor(Color.WHITE);
        vpnSwitch.setChecked(pref.getBoolean("vpnMode", true));
        root.addView(vpnSwitch);

        toggle = new Button(this);
        toggle.setOnClickListener(v -> {
            if (isRunning()) stopAll();
            else if (vpnSwitch.isChecked()) requestVpnThenStart();
            else startClient();
        });
        root.addView(toggle);

        status = new TextView(this);
        status.setTextColor(Color.WHITE);
        root.addView(status);

        logView = new TextView(this);
        logView.setTextColor(Color.parseColor("#4ADE80"));
        logView.setTextSize(12);
        logView.setTypeface(android.graphics.Typeface.MONOSPACE);
        root.addView(logView);

        ScrollView scroll = new ScrollView(this);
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
        if (!starting) {
            status.setText(HopVpnService.running
                    ? "VPN jalan: TUN -> SOCKS5 lokal -> server (hop 20000-31999)"
                    : HopSocksService.running
                    ? "SOCKS5-only jalan di 127.0.0.1:"
                        + socksInput.getText().toString().trim()
                    : "Isi server + PSK, lalu CONNECT.");
        }
        logView.setText(HopLog.dump());
    }

    private EditText field(LinearLayout root, String hint, String value) {
        EditText e = new EditText(this);
        e.setHint(hint);
        e.setText(value);
        e.setTextColor(Color.WHITE);
        e.setHintTextColor(Color.parseColor("#777777"));
        e.setSingleLine(true);
        root.addView(e);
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
        final int socksPort;
        try {
            socksPort = Integer.parseInt(socks);
        } catch (NumberFormatException e) {
            Toast.makeText(this, "Port SOCKS tidak valid",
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
                    w.write("port_range = 20000-31999\n");
                    w.write("verbose = true\n");
                }
                HopLog.add("engine start, mode "
                        + (vpnMode ? "VPN/TUN" : "SOCKS5-only")
                        + ", server " + server);
                HopNative.start(cfg.getAbsolutePath());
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
