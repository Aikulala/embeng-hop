# embeng-hop

Tunnel UDP port-hopping custom, C11 dari nol. Bukan fork Hysteria/ZIVPN,
tanpa OpenSSL/QUIC. Ringan: binary server/client ~116 KB (x86_64, -O2),
single-threaded epoll, dependency cuma dua single-file yang di-vendor.

## Cara kerja

- **Wire zero-signature**: tiap paket = `[prefix opsional][nonce acak 24B]
  [ciphertext][mac 16B]`. Header dalam (session id 64-bit, seq anti-replay,
  tipe, panjang payload/padding) terenkripsi penuh XChaCha20-Poly1305
  (Monocypher). Subkey arah client->server / server->client diturunkan
  BLAKE2b keyed dari PSK statis 32 byte. Tidak ada magic bytes / version
  byte polos. Mode `whitened` (default, ciphertext murni) atau
  `mimic_prefix` (prefix pendek configurable, ikut terikat sebagai AD).
- **Padding**: acak configurable, default kecil (`pad = 0-16`,
  `pad_buckets = false`) di client dan server supaya ACK/keepalive
  tidak membengkak di jalur seluler.
- **Anti-probing**: paket gagal AEAD / terlalu pendek = silent drop total,
  nol balasan, log counter rate-limited (1x/menit).
- **Anti-replay**: sliding window 128-bit per sesi per arah.
- **Sesi** dikenali dari session id di dalam header terenkripsi, bukan
  src ip:port. Alamat client di server hanya pindah setelah paket lolos
  AEAD + anti-replay (aman dari hijack & NAT rebinding).
- **TCP**: SOCKS5 CONNECT, multiplex stream_id 32-bit di atas KCP (ikcp,
  nodelay configurable, MTU KCP 600 di dalam datagram 700, interval 50 ms, resend 0, congestion control aktif, window 32/64 agar retransmit tidak membanjiri jalur seluler).
- **UDP**: SOCKS5 UDP ASSOCIATE, raw relay langsung di atas frame AEAD
  (tanpa KCP, tidak ada double retransmission buat game/VoIP/STUN).
- **Port hopping**: client hop port tujuan acak non-sekuensial di
  20000-31999, trigger hybrid interval acak 15-45 dtk ATAU kuota byte
  acak 2-8 MB. `rebind_local_port = true` (default) ganti socket lokal
  make-before-break (socket lama hidup 3 dtk lagi). Tiap hop kirim ping
  terenkripsi lewat port baru biar mapping sesi di server langsung pindah.
- **Keepalive** hanya saat idle, interval acak 8-21 dtk.
- Server listen 1 port internal **19443**; rentang eksternal
  20000:31999/udp di-redirect nftables tabel terpisah `ip embeng_hop`.

## Build

```sh
make            # embeng-hop-server + embeng-hop-client
make test       # unit wire + integration (SOCKS TCP/UDP, hopping,
                # probe silent-drop, multi-session, cleanup idle)
make sanitize   # sama, dengan ASan+UBSan
make android-client ANDROID_NDK_HOME=...   # client arm64 (Termux)
```

Catatan test lokal: integration test butuh redirect rentang hop ke 19443.
Di CI dipasang aturan iptables di loopback. Di VM yang memblokir UDP
loopback, test otomatis memakai `tests/udp_shim.so` (LD_PRELOAD, UDP
dipetakan ke Unix datagram + redirect ditiru) — shim hanya buat test,
tidak ikut binary rilis.

## Pakai

Server (VPS Debian bersih):

```sh
cat /etc/os-release; uname -m; ip -br a; ss -tulnp
cat /proc/sys/net/ipv4/ip_local_port_range
# pastikan firewall panel provider membuka UDP 20000-31999
sudo sh deploy/install.sh ./embeng-hop-server
systemctl status embeng-hop
ss -ulnp | grep 19443
nft list table ip embeng_hop
# rollback: /usr/local/sbin/embeng-hop-rollback.sh
```

Install script: paket runtime minimal (nftables, openssl, iproute2,
ca-certificates, curl — tanpa compiler/NDK), PSK digenerate
`openssl rand -hex 32` ke `/etc/embeng-hop/server.conf` chmod 600,
sysctl buffer UDP (+bbr kalau modul ada), nftables tabel terpisah
persist via `/etc/nftables.d/`, systemd unit `Restart=always`,
`NoNewPrivileges=true`, `LimitNOFILE=65536`. Tidak ada policy drop
global; SSH tidak disentuh.

Client:

```sh
./embeng-hop-client --server IP_VPS --psk <64hex> --socks 127.0.0.1:1080 -v
# atau: ./embeng-hop-client --config client.conf   (lihat deploy/client.conf.example)
```

Lalu arahkan aplikasi ke SOCKS5 127.0.0.1:1080 (TCP + UDP ASSOCIATE).

## APK (VPN)

`android/` = proyek Gradle (Java, tanpa AndroidX), UI isi server
(IP/domain) + PSK, switch **VPN Mode (TUN)** vs **SOCKS5 Only**,
tombol Connect/Disconnect sinkron status service, panel log ringkas
(tanpa PSK). Start: validasi -> engine C in-process via JNI
(`libhopjni.so`, SOCKS5 lokal) -> health check TCP port SOCKS ->
`HopVpnService` establish TUN -> hev-socks5-tunnel 2.11.0
(`libhoptun.so`, bridge JNI di `android/tun2socks/jni/`, hev di-clone
CI dari tag 2.11.0 — bukan di-vendor ke repo, `useLegacyPackaging`,
tidak ada eksekusi dari filesDir). Foreground service tipe
`specialUse` + `POST_NOTIFICATIONS` runtime (Android 13-16).

VPS murni **IPv4-only** (tanpa rule nftables IPv6, tanpa outbound
IPv6 server): TUN 10.0.0.2/32 route 0.0.0.0/0, DNS lewat TUN hanya
8.8.8.8 + 1.1.1.1 (bukan DNS64 operator), MTU TUN/hev **1280** (minimum IPv6; 1200 membuat Android menolak alamat fd00::2)
(datagram wire 700; TCP dipecah KCP mtu 600, raw UDP
besar difragmentasi di engine). IPv6 ditangkap
::/0 ke TUN dummy fd00::2/128 supaya tidak bocor, lalu engine client
menolak SOCKS5 tujuan IPv6 seketika (TCP host-unreachable, UDP drop
lokal) agar aplikasi langsung fallback IPv4; IPv6 tidak diteruskan
ke VPS, dan TUN IPv6 gagal = start batal (bukan bocor). Aplikasi
sendiri di-disallow dari VPN + socket tunnel di-`protect()`, jadi
socket tunnel bebas routing loop. Domain server di-resolve
`getaddrinfo` `AF_UNSPEC` (socket ikut family hasil resolve), aman di
seluler IPv6-only/NAT64. CI membangun client arm64 + JNI + libhoptun
+ APK debug. Versi tampil di UI: 0.1.0-hop12. APK belum pernah dites
di HP; CI hijau = bukti compile, bukan bukti VPN jalan.
Panel log membedakan `SESSION_NEW` (sid dibuat lokal) dari
`SESSION_OK ... balasan_valid_pertama` (paket AEAD valid pertama
dari server benar-benar diterima), plus baris `UDP_STATS` tiap
5 detik / saat rotasi sid: `udp_tx udp_tx_err udp_rx drop_len
drop_aead drop_sid drop_replay port_lokal port_tujuan`.
`udp_rx=0` = balasan hilang di jalur/socket; `udp_rx>0` dengan
`drop_*` naik = paket sampai tapi dibuang client.
Hop12: UI punya 3 pilihan mode — 1 Hopping 20000-31999,
2 STUN UDP 3478 tetap (default terpilih), 3 UDP 443 tetap dengan
field domain SNI dan allow insecure otomatis tercentang. SNI +
allow_insecure disimpan ke config client (`sni`, `allow_insecure`)
dan dicetak di log engine; wire tetap whitened UDP (bukan TLS),
jadi SNI di sini label/identitas mode, bukan handshake TLS.
Server/nft redirect ketiganya (20000-31999, 3478, 443) ke 19443;
panel firewall wajib membuka ketiganya.
Hop11: port hopping kembali jadi default — client kirim ke
`embeng.biz.id` (domain, bukan IP VPS) port acak 20000-31999 dengan
rebind socket lokal tiap hop; server tetap listen internal 19443,
nftables redirect 20000-31999 (dan 443 buat kompatibilitas) ->
19443. Panel firewall wajib membuka UDP 20000-31999. Mode tetap
hanya bila `fixed_port` diset eksplisit. `UDP_STATS` kini juga
memuat `tx_errno`/`tx_err_reason`, dan kegagalan kirim dicetak
rate-limited sebagai `UDP_TX_ERR reason=... errno=...`.

## Batasan jujur

- PSK statis: tidak ada forward secrecy; PSK bocor = semua sesi bisa
  didekripsi/dipalsukan. Rotasi PSK = ganti config dua sisi.
- Resolve domain target di server async (worker thread + eventfd,
  `AF_INET`, timeout `dns_timeout_ms`); DNS lambat tidak memblokir
  stream lain. Domain UDP memakai hasil pertama yang tidak
  terblokir; domain TCP mencoba semua alamat (fallback async).
- SOCKS CONNECT dibalas sukses optimistis sebelum target benar-benar
  terhubung; kalau target gagal, stream ditutup server.
- Packet pacing/jitter burst belum ada; yang ada jitter keepalive +
  hop. Padding bucket mati secara default di hop9.
- Satu PSK = semua client setara; belum ada akun/per-user. Batas
  sumber daya ada: `max_sessions` (64), `max_streams_per_session`
  (256), `max_udp_assocs_per_session` (64), cleanup sesi idle.
  Outbound server menolak tujuan private/loopback/link-local/
  metadata/CGNAT/multicast secara default (`allow_private_dest =
  false`; true hanya buat test loopback) dan selalu menolak IPv6.
- Restart server: seq s->c berbasis waktu + client mendeteksi
  lonjakan seq lalu reset KCP/replay (Session ID tetap); bila
  server diam total `dead_peer_ms` (default 18000), client rotasi
  ke Session ID baru. Stream lama putus saat reset/rotasi.
- Event loop tidur dinamis (`ikcp_check` + deadline hop/keepalive),
  idle sampai 1000 ms, bukan polling konstan.

## Struktur

```
src/hop_wire.c     AEAD seal/open, replay window, padding, PSK
src/hop_engine.c   epoll engine client+server, SOCKS5, KCP mux, hopping
src/hop_config.c   config file key=value + CLI
src/main.c         entry (default mode dari -DHOP_DEFAULT_SERVER)
third_party/       monocypher + ikcp (lihat third_party/README.md)
tests/             test_wire.c, integration.py, udp_shim.c (test lokal)
deploy/            install.sh, systemd unit, nftables, sysctl, rollback
android/           APK VPN + JNI + tun2socks (bridge hev)
.github/workflows/ build linux+test+sanitizer, android client+APK
```
