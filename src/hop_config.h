#ifndef HOP_CONFIG_H
#define HOP_CONFIG_H
#include "hop.h"

struct hop_config {
    int  is_server;
    char listen_host[64];   /* server: bind host; client: socks bind host */
    int  listen_port;       /* server: UDP port (19443); client: socks port */
    char server_host[256];  /* client only */
    int  port_lo, port_hi;  /* client hop range; server: informational */
    int  fixed_port;        /* >0: port tujuan tetap tanpa hop; 0 = hopping (default) */
    uint8_t psk[HOP_PSK_LEN];
    int  have_psk;
    hop_wire_cfg wire;
    int  kcp_mtu;           /* KCP segment MTU (payload of one wire packet) */
    int  kcp_nodelay, kcp_interval, kcp_resend, kcp_nc;
    int  kcp_sndwnd, kcp_rcvwnd;
    int  hop_ms_min, hop_ms_max;       /* client hop interval */
    long hop_bytes_min, hop_bytes_max; /* client hop byte quota */
    int  rebind_local;                 /* client make-before-break rebind */
    int  keepalive_ms_min, keepalive_ms_max;
    int  session_timeout_s;            /* server idle session cleanup */
    int  max_sessions;                 /* server cap (RAM bound) */
    int  max_streams_per_session;
    int  max_udp_assocs_per_session;
    int  allow_private_dest;           /* server outbound; default 0 */
    int  dead_peer_ms;                 /* client rotasi sesi bila server diam */
    int  dns_timeout_ms;               /* server resolver worker */
    int  dns_delay_ms;                 /* diagnostik/test: tunda resolver */
    int  verbose;
    char sni[256];            /* client mode 443: domain SNI (label saja) */
    int  allow_insecure;      /* client mode 443: otomatis true dari UI */
};

void hop_config_defaults(hop_config *c, int is_server);
int  hop_config_load_file(hop_config *c, const char *path);
int  hop_config_apply(hop_config *c, const char *key, const char *value);

#endif
