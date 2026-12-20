#define _POSIX_C_SOURCE 200809L
#include "hop.h"
#include "hop_config.h"
#include <stdio.h>
#include <string.h>

#ifndef HOP_DEFAULT_SERVER
#define HOP_DEFAULT_SERVER 0
#endif

static void usage(const char *argv0){
    fprintf(stderr,
"embeng-hop 0.1.0 — tunnel UDP port-hopping (C11, XChaCha20-Poly1305 + KCP)\n"
"pakai: %s [server|client] [--config file] [opsi]\n"
"  --psk <64hex>          PSK 32 byte\n"
"  --listen host:port     server: UDP bind (default 0.0.0.0:19443)\n"
"  --socks host:port      client: SOCKS5 bind (default 127.0.0.1:1080)\n"
"  --server host          client: host/IP server\n"
"  --fixed-port N         port UDP tujuan tetap, tanpa hop/rebind (default 0=hop 20000-31999)\n"
"  --port-range lo-hi     rentang hop eksplisit (mematikan fixed_port)\n"
"  --mtu N                MTU datagram (default 700)\n"
"  --pad lo-hi            padding acak (default 0-16)\n"
"  --mimic-prefix-hex hex prefix mimic (default: whitened, tanpa prefix)\n"
"  --hop-ms lo-hi         interval hop (default 15000-45000)\n"
"  --hop-bytes lo-hi      kuota byte hop (default 2097152-8388608)\n"
"  --no-rebind            jangan ganti port lokal saat hop\n"
"  --keepalive-ms lo-hi   keepalive idle (default 8000-21000)\n"
"  --session-timeout N    server: cleanup sesi idle detik (default 180)\n"
"  --max-sessions N       server: batas sesi (default 64)\n"
"  --max-streams N        batas stream per sesi (default 256)\n"
"  --max-udp-assocs N     batas UDP assoc per sesi (default 64)\n"
"  --allow-private-dest   server: izinkan tujuan private/loopback (test saja)\n"
"  --dead-peer-ms N       client: rotasi sesi bila server diam (default 18000)\n"
"  --dns-timeout-ms N     server: timeout resolver (default 5000)\n"
"  -v                     verbose\n", argv0);
}

int main(int argc, char **argv){
    int is_server = HOP_DEFAULT_SERVER;
    int i = 1;
    if(i < argc && !strcmp(argv[i], "server")){ is_server = 1; i++; }
    else if(i < argc && !strcmp(argv[i], "client")){ is_server = 0; i++; }
    hop_config cfg;
    hop_config_defaults(&cfg, is_server);
    for(; i < argc; i++){
        const char *a = argv[i];
        const char *v = i + 1 < argc ? argv[i+1] : NULL;
        struct { const char *flag; const char *key; } map[] = {
            {"--psk","psk"}, {"--listen","listen"}, {"--socks","socks"},
            {"--server","server"}, {"--port-range","port_range"},
            {"--fixed-port","fixed_port"},
            {"--mtu","mtu"}, {"--pad","pad"},
            {"--mimic-prefix-hex","mimic_prefix_hex"},
            {"--hop-ms","hop_ms"}, {"--hop-bytes","hop_bytes"},
            {"--keepalive-ms","keepalive_ms"},
            {"--session-timeout","session_timeout"},
            {"--max-sessions","max_sessions"},
            {"--max-streams","max_streams_per_session"},
            {"--max-udp-assocs","max_udp_assocs_per_session"},
            {"--dead-peer-ms","dead_peer_ms"},
            {"--dns-timeout-ms","dns_timeout_ms"},
            {"--dns-delay-ms","dns_delay_ms"},
            {"--kcp-mtu","kcp_mtu"},
        };
        int handled = 0;
        for(size_t m = 0; m < sizeof map / sizeof map[0]; m++){
            if(!strcmp(a, map[m].flag)){
                if(!v){ fprintf(stderr, "%s butuh nilai\n", a); return 2; }
                if(hop_config_apply(&cfg, map[m].key, v) != 0){
                    fprintf(stderr, "nilai buruk untuk %s: %s\n", a,
                            !strcmp(a, "--psk") ? "<redacted>" : v);
                    return 2;
                }
                i++; handled = 1; break;
            }
        }
        if(handled) continue;
        if(!strcmp(a, "--config")){
            if(!v) return 2;
            if(hop_config_load_file(&cfg, v) != 0){
                fprintf(stderr, "config gagal: %s\n", v); return 2;
            }
            i++;
        }
        else if(!strcmp(a, "--no-rebind")) cfg.rebind_local = 0;
        else if(!strcmp(a, "--allow-private-dest"))
            cfg.allow_private_dest = 1;
        else if(!strcmp(a, "-v") || !strcmp(a, "--verbose")) cfg.verbose = 1;
        else if(!strcmp(a, "-h") || !strcmp(a, "--help")){ usage(argv[0]); return 0; }
        else { fprintf(stderr, "opsi tak dikenal: %s\n", a); usage(argv[0]); return 2; }
    }
    return hop_run(&cfg);
}
