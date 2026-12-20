#!/usr/bin/env python3
"""Integration test embeng-hop: SOCKS5 TCP+UDP, port hopping di tengah
transfer, probe acak silent-drop, multi-session, cleanup sesi idle.

Di mesin normal butuh redirect rentang hop -> 19443 (nftables/iptables,
lihat README) ATAU set HOP_USE_SHIM=1 untuk shim UDP lokal (VM tanpa
UDP loopback). CI memasang aturan iptables lalu jalan tanpa shim.
"""
import hashlib, os, socket, struct, subprocess, sys, threading, time

SERVER_BIN, CLIENT_BIN = sys.argv[1], sys.argv[2]
PSK = "ab" * 32
SRV_PORT = 19443
HOP_LO, HOP_HI = 20000, 20019
ECHO_TCP, ECHO_UDP = 18001, 18002
SOCKS1, SOCKS2 = 11080, 11081

def udp_loopback_ok():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind(("127.0.0.1", 0)); s.settimeout(0.5)
        c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        c.sendto(b"x", s.getsockname())
        s.recvfrom(10); return True
    except OSError:
        return False

# Re-exec dengan shim kalau UDP loopback diblokir VM.
if os.environ.get("HOP_USE_SHIM") == "1" or not udp_loopback_ok():
    shim = os.path.join(os.path.dirname(os.path.abspath(__file__)), "udp_shim.so")
    if os.path.exists(shim) and os.environ.get("HOP_SHIMMED") != "1":
        env = dict(os.environ, HOP_SHIMMED="1",
                   HOP_SHIM_REDIRECT=f"{HOP_LO}-{HOP_HI}:{SRV_PORT}",
                   LD_PRELOAD=shim)
        os.execve(sys.executable, [sys.executable] + sys.argv, env)
    if os.environ.get("HOP_SHIMMED") != "1":
        print("SKIP: UDP loopback diblokir dan shim tidak ada"); sys.exit(0)

def child_env(binary):
    env = dict(os.environ)
    if os.environ.get("HOP_SHIMMED") == "1":
        preload = env.get("LD_PRELOAD", "")
        with open(binary, "rb") as f:
            if b"__asan" in f.read():  # ASan harus preload pertama
                libasan = subprocess.check_output(
                    ["cc", "-print-file-name=libasan.so"]).decode().strip()
                preload = libasan + (":" + preload if preload else "")
        env["LD_PRELOAD"] = preload
    return env

procs = []
def start(args, logname):
    log = open(logname, "wb")
    p = subprocess.Popen(args, stdout=log, stderr=subprocess.STDOUT,
                         env=child_env(args[0]))
    procs.append(p); return p

def echo_tcp():
    srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", ECHO_TCP)); srv.listen(16)
    def handle(c):
        try:
            while True:
                d = c.recv(65536)
                if not d: break
                c.sendall(d)
        except OSError: pass
        c.close()
    while True:
        c, _ = srv.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()

def echo_udp():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", ECHO_UDP))
    while True:
        d, a = s.recvfrom(65536)
        s.sendto(b"echo:" + d, a)

threading.Thread(target=echo_tcp, daemon=True).start()
threading.Thread(target=echo_udp, daemon=True).start()

def socks_connect(socks_port, host, port):
    s = socket.create_connection(("127.0.0.1", socks_port), timeout=10)
    s.sendall(b"\x05\x01\x00")
    assert s.recv(2) == b"\x05\x00", "greeting"
    if host == "127.0.0.1":
        req = b"\x05\x01\x00\x01" + socket.inet_aton(host)
    else:
        hb = host.encode()
        req = b"\x05\x01\x00\x03" + bytes([len(hb)]) + hb
    s.sendall(req + struct.pack("!H", port))
    r = s.recv(10)
    assert len(r) == 10 and r[1] == 0, f"connect reply {r!r}"
    return s

def recv_exact(s, n):
    buf = b""
    while len(buf) < n:
        d = s.recv(min(65536, n - len(buf)))
        if not d: raise ConnectionError(f"eof {len(buf)}/{n}")
        buf += d
    return buf

fails = []
def check(name, fn):
    try:
        fn(); print(f"ok {name}")
    except Exception as e:
        fails.append(name); print(f"FAIL {name}: {e}")

server_proc = None
def start_server(extra, logname="/tmp/hop-srv.log"):
    global server_proc
    server_proc = start([SERVER_BIN, "--psk", PSK, "--listen",
                         f"127.0.0.1:{SRV_PORT}",
                         "--session-timeout", "30", "-v"] + extra, logname)
    time.sleep(0.5)
    return server_proc

def restart_server(extra):
    """Kill server, start lagi dengan opsi baru, tunggu client
    rotasi sesi (dead-peer) — ini juga test restart recovery."""
    global server_proc
    before = open("/tmp/hop-cli1.log").read().count("sesi di")
    server_proc.terminate(); server_proc.wait(timeout=5)
    start_server(extra)
    deadline = time.time() + 20
    while time.time() < deadline:
        if open("/tmp/hop-cli1.log").read().count("sesi di") > before:
            time.sleep(0.5); return
        time.sleep(0.3)
    raise AssertionError("client tidak rotasi sesi sesudah restart server")

def udp_assoc(socks_port):
    ctrl = socket.create_connection(("127.0.0.1", socks_port), timeout=10)
    ctrl.sendall(b"\x05\x01\x00"); assert ctrl.recv(2) == b"\x05\x00"
    ctrl.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
    r = ctrl.recv(10); assert r[1] == 0, r
    bnd = (socket.inet_ntoa(r[4:8]), struct.unpack("!H", r[8:10])[0])
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.settimeout(3)
    return ctrl, u, bnd

def udp_send(u, bnd, host, port, data):
    payload = b"\x00\x00\x00\x01" + socket.inet_aton(host) + \
              struct.pack("!H", port) + data
    u.sendto(payload, bnd)

def main():
    # allow_private hanya buat echo loopback test; default server
    # menolak tujuan private (dites terpisah di bawah).
    start_server(["--allow-private-dest"])
    client_args = [CLIENT_BIN, "--psk", PSK, "--server", "127.0.0.1",
                   "--port-range", f"{HOP_LO}-{HOP_HI}",
                   "--hop-ms", "300-500", "--keepalive-ms", "1000-1500",
                   "--dead-peer-ms", "3000", "-v"]
    start(client_args + ["--socks", f"127.0.0.1:{SOCKS1}"], "/tmp/hop-cli1.log")
    time.sleep(0.5)

    def t_transfer_hopping():
        data = os.urandom(512 * 1024)
        s = socks_connect(SOCKS1, "127.0.0.1", ECHO_TCP)
        got = []
        def reader():
            got.append(recv_exact(s, len(data)))
        th = threading.Thread(target=reader); th.start()
        for i in range(0, len(data), 16384):   # span beberapa hop
            s.sendall(data[i:i+16384]); time.sleep(0.05)
        th.join(20)
        assert got and hashlib.sha256(got[0]).digest() == \
            hashlib.sha256(data).digest(), "checksum beda"
        s.close()
        hops = open("/tmp/hop-cli1.log").read().count("hop ->")
        assert hops >= 2, f"hop cuma {hops}"
    check("SOCKS TCP 512KB checksum + hopping di tengah transfer",
          t_transfer_hopping)

    def t_domain():
        s = socks_connect(SOCKS1, "localhost", ECHO_TCP)
        s.sendall(b"domain-ok")
        assert recv_exact(s, 9) == b"domain-ok"
        s.close()
    check("SOCKS CONNECT domain", t_domain)

    def t_half_close():
        # curl/hev bisa shutdown(WR) sesudah request: balasan wajib
        # tetap sampai, bukan EOF 0 byte.
        s = socks_connect(SOCKS1, "127.0.0.1", ECHO_TCP)
        s.settimeout(5)
        s.sendall(b"half-close-ok")
        s.shutdown(socket.SHUT_WR)
        got = b""
        while True:
            d = s.recv(4096)
            if not d: break
            got += d
        assert got == b"half-close-ok", f"half-close dapat {got!r}"
        s.close()
    check("SOCKS half-close shutdown(WR) balasan tetap sampai", t_half_close)

    def t_ipv6_reject():
        s = socket.create_connection(("127.0.0.1", SOCKS1), timeout=5)
        s.sendall(b"\x05\x01\x00"); assert s.recv(2) == b"\x05\x00"
        req = b"\x05\x01\x00\x04" + socket.inet_pton(socket.AF_INET6, "2606:4700:4700::1111") + struct.pack("!H", 443)
        s.sendall(req)
        r = s.recv(10)
        assert len(r) == 10 and r[1] == 4, f"ipv6 harus ditolak cepat rep=4, dapat {r!r}"
        s.close()
    check("SOCKS CONNECT IPv6 ditolak cepat (VPS IPv4-only)", t_ipv6_reject)

    def t_udp_assoc():
        ctrl = socket.create_connection(("127.0.0.1", SOCKS1), timeout=10)
        ctrl.sendall(b"\x05\x01\x00"); assert ctrl.recv(2) == b"\x05\x00"
        ctrl.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
        r = ctrl.recv(10); assert r[1] == 0, r
        bnd = (socket.inet_ntoa(r[4:8]), struct.unpack("!H", r[8:10])[0])
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.settimeout(5)
        payload = b"\x00\x00\x00\x01" + socket.inet_aton("127.0.0.1") + \
                  struct.pack("!H", ECHO_UDP) + b"ping-udp"
        u.sendto(payload, bnd)
        d, _ = u.recvfrom(65536)
        assert d[10:] == b"echo:ping-udp", d
        big = bytes(range(256)) * 6  # 1536B: dulu gagal seal, kini fragmen
        u.sendto(payload[:10] + big, bnd)
        d, _ = u.recvfrom(65536)
        assert d[10:] == b"echo:" + big, len(d)
        ctrl.close(); u.close()
    check("SOCKS UDP ASSOCIATE echo", t_udp_assoc)

    def t_probe_silent():
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.settimeout(0.7)
        for size in (10, 64, 300, 1200):
            u.sendto(os.urandom(size), ("127.0.0.1", SRV_PORT))
        try:
            d, _ = u.recvfrom(65536)
            raise AssertionError(f"probe dibalas {len(d)} byte")
        except socket.timeout:
            pass
        # server masih hidup & tunnel masih jalan
        s = socks_connect(SOCKS1, "127.0.0.1", ECHO_TCP)
        s.sendall(b"alive"); assert recv_exact(s, 5) == b"alive"; s.close()
    check("probe acak silent drop, server tetap hidup", t_probe_silent)

    def t_multi_and_cleanup():
        c2 = start(client_args + ["--socks", f"127.0.0.1:{SOCKS2}"],
                   "/tmp/hop-cli2.log")
        time.sleep(0.5)
        s = socks_connect(SOCKS2, "127.0.0.1", ECHO_TCP)
        s.sendall(b"sesi-dua"); assert recv_exact(s, 8) == b"sesi-dua"
        s.close()
        c2.terminate(); c2.wait(timeout=5)
        s = socks_connect(SOCKS1, "127.0.0.1", ECHO_TCP)
        s.sendall(b"tetap"); assert recv_exact(s, 5) == b"tetap"; s.close()
    check("multi-session", t_multi_and_cleanup)

    def t_assoc_stress():
        # buat+tutup cepat banyak UDP assoc: regresi UAF batch epoll
        for i in range(40):
            ctrl, u, bnd = udp_assoc(SOCKS1)
            udp_send(u, bnd, "127.0.0.1", ECHO_UDP, b"stress")
            try:
                d, _ = u.recvfrom(65536)
                assert d[10:] == b"echo:stress"
            except socket.timeout:
                pass
            ctrl.close(); u.close()
        s = socks_connect(SOCKS1, "127.0.0.1", ECHO_TCP)
        s.sendall(b"hidup"); assert recv_exact(s, 5) == b"hidup"; s.close()
    check("stress UDP assoc buat/tutup cepat (UAF regresi)", t_assoc_stress)

    def t_limits():
        restart_server(["--allow-private-dest", "--max-sessions", "1",
                        "--max-streams", "2", "--max-udp-assocs", "2"])
        # stream cap: 2 jalan, ke-3 ditutup server
        held = []
        for _ in range(2):
            s = socks_connect(SOCKS1, "127.0.0.1", ECHO_TCP)
            s.sendall(b"x"); assert recv_exact(s, 1) == b"x"; held.append(s)
        s3 = socks_connect(SOCKS1, "127.0.0.1", ECHO_TCP)
        s3.settimeout(3); s3.sendall(b"y")
        try:
            d = s3.recv(1)
            assert d == b"", f"stream ke-3 harus ditolak, dapat {d!r}"
        except (socket.timeout, ConnectionResetError):
            pass
        s3.close()
        for s in held: s.close()
        time.sleep(0.5)
        # assoc cap: 2 jalan, ke-3 tidak dibalas
        ctrls = []
        for i in range(3):
            ctrl, u, bnd = udp_assoc(SOCKS1)
            ctrls.append((ctrl, u))
            udp_send(u, bnd, "127.0.0.1", ECHO_UDP, b"cap")
            u.settimeout(2)
            if i < 2:
                d, _ = u.recvfrom(65536); assert d[10:] == b"echo:cap"
            else:
                try:
                    d, _ = u.recvfrom(65536)
                    raise AssertionError(f"assoc ke-3 harus ditolak {d!r}")
                except socket.timeout:
                    pass
        for ctrl, u in ctrls: ctrl.close(); u.close()
        # session cap: client kedua tidak dilayani
        c2 = start(client_args + ["--socks", f"127.0.0.1:{SOCKS2}"],
                   "/tmp/hop-cli2.log")
        time.sleep(1)
        try:
            s = socks_connect(SOCKS2, "127.0.0.1", ECHO_TCP)
            s.settimeout(3); s.sendall(b"z")
            try:
                d = s.recv(1)
                assert d == b"", f"sesi ke-2 harus ditolak, dapat {d!r}"
            except (socket.timeout, ConnectionResetError):
                pass
            s.close()
        finally:
            c2.terminate(); c2.wait(timeout=5)
    check("batas max_sessions/streams/udp_assocs", t_limits)

    def t_private_blocked():
        restart_server([])  # allow_private_dest=false (default)
        for host in ("127.0.0.1", "169.254.169.254", "10.0.0.1",
                     "192.168.1.1", "172.16.0.1", "100.64.0.1"):
            s = socks_connect(SOCKS1, host, ECHO_TCP)
            s.settimeout(3); s.sendall(b"nope")
            try:
                d = s.recv(4)
                assert d == b"", f"{host} harus ditolak, dapat {d!r}"
            except (socket.timeout, ConnectionResetError):
                pass
            s.close()
        ctrl, u, bnd = udp_assoc(SOCKS1)
        udp_send(u, bnd, "127.0.0.1", ECHO_UDP, b"nope")
        u.settimeout(2)
        try:
            d, _ = u.recvfrom(65536)
            raise AssertionError(f"UDP private harus ditolak {d!r}")
        except socket.timeout:
            pass
        ctrl.close(); u.close()
    check("tujuan private/metadata ditolak (default)", t_private_blocked)

    def t_restart_and_slow_dns():
        restart_server(["--allow-private-dest", "--dns-delay-ms", "3000",
                        "--dns-timeout-ms", "10000"])
        # sesudah restart+rotasi, data lewat lagi tanpa restart client
        s = socks_connect(SOCKS1, "127.0.0.1", ECHO_TCP)
        s.sendall(b"balik"); assert recv_exact(s, 5) == b"balik"; s.close()
        # DNS lambat 3 dtk tidak memblokir stream IP lain
        result = {}
        def domain_conn():
            try:
                t0 = time.time()
                s = socks_connect(SOCKS1, "localhost", ECHO_TCP)
                s.sendall(b"domain-lambat")
                result["data"] = recv_exact(s, 13)
                result["dt"] = time.time() - t0
                s.close()
            except Exception as e:
                result["err"] = e
        th = threading.Thread(target=domain_conn); th.start()
        time.sleep(0.3)
        t0 = time.time()
        s = socks_connect(SOCKS1, "127.0.0.1", ECHO_TCP)
        s.sendall(b"cepat"); assert recv_exact(s, 5) == b"cepat"; s.close()
        dt = time.time() - t0
        assert dt < 2, f"stream IP ikut freeze {dt:.1f}s"
        th.join(15)
        assert result.get("data") == b"domain-lambat", result
    check("restart server recovery + DNS lambat tidak freeze",
          t_restart_and_slow_dns)

    def t_fixed_port_no_hop():
        # hop10: fixed_port (default 443; di test diarahkan ke port
        # server lokal) = tanpa hop, tanpa rebind, port tujuan tetap
        # walau hop_ms sangat kecil dan transfer jalan.
        c3 = start([CLIENT_BIN, "--psk", PSK, "--server", "127.0.0.1",
                    "--fixed-port", str(SRV_PORT),
                    "--hop-ms", "100-200", "--keepalive-ms", "1000-1500",
                    "--socks", "127.0.0.1:11082", "-v"],
                   "/tmp/hop-cli3.log")
        time.sleep(0.5)
        s = socks_connect(11082, "127.0.0.1", ECHO_TCP)
        data = os.urandom(128 * 1024)
        s.sendall(data)
        assert recv_exact(s, len(data)) == data, "fixed transfer beda"
        s.close(); time.sleep(1.2)  # > beberapa interval hop lama
        log = open("/tmp/hop-cli3.log", errors="ignore").read()
        assert f"fixed udp {SRV_PORT}" in log, log[-500:]
        assert "hop ->" not in log, "fixed_port masih hopping"
        ports = set()
        for line in log.splitlines():
            if "port_tujuan=" in line:
                ports.add(line.rsplit("port_tujuan=", 1)[1].split()[0])
        assert ports <= {str(SRV_PORT)}, f"port tujuan berubah {ports}"
        c3.terminate(); c3.wait(timeout=5)
    check("fixed_port tanpa hop/rebind, transfer ok", t_fixed_port_no_hop)

    for p in procs:
        if p.poll() is None: p.terminate()
    for p in procs:
        try: p.wait(timeout=5)
        except subprocess.TimeoutExpired: p.kill()
    # log diagnostik hop8: SESSION_NEW (lokal) beda dari SESSION_OK
    # (balasan valid pertama), UDP_STATS periodik/rotasi ada.
    cli = open("/tmp/hop-cli1.log", errors="ignore").read()
    assert "SESSION_NEW" in cli, "SESSION_NEW tidak ada di log client"
    assert "SESSION_OK" in cli and "balasan_valid_pertama" in cli, \
        "SESSION_OK balasan pertama tidak ada di log client"
    assert cli.index("SESSION_NEW") < cli.index("SESSION_OK"), \
        "SESSION_OK muncul sebelum SESSION_NEW"
    assert "UDP_STATS udp_tx=" in cli and "udp_rx=" in cli and \
        "drop_aead=" in cli and "port_lokal=" in cli and \
        "port_tujuan=" in cli and "tx_errno=" in cli and \
        "tx_err_reason=" in cli, "UDP_STATS tidak lengkap di log client"
    # sanitizer error = gagal
    for log in ("/tmp/hop-srv.log", "/tmp/hop-cli1.log", "/tmp/hop-cli2.log"):
        txt = open(log, errors="ignore").read()
        assert "AddressSanitizer" not in txt and "runtime error" not in txt, log
    if fails:
        # dump log biar kegagalan CI bisa didiagnosis tanpa rerun buta
        for log in ("/tmp/hop-srv.log", "/tmp/hop-cli1.log",
                    "/tmp/hop-cli2.log"):
            try:
                print(f"--- {log} (tail) ---")
                print("\n".join(open(log, errors="ignore")
                                .read().splitlines()[-30:]))
            except OSError:
                pass
        print("GAGAL:", fails); sys.exit(1)
    print("integration: semua ok")

if __name__ == "__main__":
    main()
