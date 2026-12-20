package com.embeng.hop;

import android.app.Activity;
import android.content.SharedPreferences;
import android.graphics.Color;
import android.os.Bundle;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.io.File;
import java.io.FileWriter;

/** UI sederhana: isi server + PSK, Start menjalankan client native
 *  in-process (SOCKS5 lokal). Mode VPN/TUN belum di-wire (butuh
 *  hev-socks5-tunnel) — lihat HopVpnService. */
public class MainActivity extends Activity {
    private EditText serverInput, pskInput, socksInput;
    private TextView status;

    @Override protected void onCreate(Bundle saved) {
        super.onCreate(saved);
        SharedPreferences pref = getSharedPreferences("hop", MODE_PRIVATE);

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
        ver.setText("versi 0.1.0-hop1 • tunnel UDP port-hopping");
        ver.setTextColor(Color.parseColor("#AAAAAA"));
        root.addView(ver);

        serverInput = field(root, "Server (IP/domain VPS)",
                pref.getString("server", ""));
        pskInput = field(root, "PSK (64 hex)", pref.getString("psk", ""));
        socksInput = field(root, "Port SOCKS5 lokal",
                pref.getString("socks", "1080"));

        Button start = new Button(this);
        start.setText("START");
        start.setOnClickListener(v -> startClient(pref));
        root.addView(start);

        Button stop = new Button(this);
        stop.setText("STOP");
        stop.setOnClickListener(v -> {
            HopNative.stop();
            status.setText("berhenti");
        });
        root.addView(stop);

        status = new TextView(this);
        status.setTextColor(Color.WHITE);
        status.setText("SOCKS5 lokal saja dulu; mode VPN belum aktif.");
        root.addView(status);

        ScrollView scroll = new ScrollView(this);
        scroll.addView(root, new ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT));
        setContentView(scroll);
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

    private void startClient(SharedPreferences pref) {
        String server = serverInput.getText().toString().trim();
        String psk = pskInput.getText().toString().trim();
        String socks = socksInput.getText().toString().trim();
        if (server.isEmpty() || psk.length() != 64) {
            Toast.makeText(this, "Server kosong / PSK harus 64 hex",
                    Toast.LENGTH_LONG).show();
            return;
        }
        pref.edit().putString("server", server).putString("psk", psk)
                .putString("socks", socks).apply();
        try {
            File cfg = new File(getFilesDir(), "hop.conf");
            try (FileWriter w = new FileWriter(cfg)) {
                w.write("server = " + server + "\n");
                w.write("psk = " + psk + "\n");
                w.write("socks = 127.0.0.1:" + socks + "\n");
                w.write("port_range = 20000-31999\n");
                w.write("verbose = true\n");
            }
            HopNative.start(cfg.getAbsolutePath());
            status.setText("jalan: SOCKS5 127.0.0.1:" + socks
                    + " -> " + server + " (hop 20000-31999)");
        } catch (Exception e) {
            status.setText("gagal: " + e.getMessage());
        }
    }
}
