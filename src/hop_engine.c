#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE
#include "hop.h"
#include "hop_config.h"
#include "ikcp.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define FRAME_OPEN 1
#define FRAME_DATA 2
#define FRAME_CLOSE 3
#define FRAME_UDP_CLOSE 4
#define MAX_STREAM_OUT (4u*1024*1024)
#define KCP_PAUSE_WAITSND 512

enum ev_kind { EV_LISTENER, EV_UDP, EV_STREAM, EV_ASSOC, EV_DNS };
/* ev menempel di objeknya. Objek yang ditutup di tengah batch
 * epoll_wait TIDAK langsung di-free (deferred free): dead=1 +
 * generation naik, memori baru dibebaskan di akhir batch, jadi
 * event sisa di batch yang sama aman dilewati tanpa UAF. */
typedef struct { int kind; void *obj; int dead; uint64_t gen; } ev_t;
typedef struct { uint8_t *p; size_t len, cap, off; } buf_t;

typedef struct engine engine_t;
typedef struct session session_t;
typedef struct stream stream_t;
typedef struct assoc assoc_t;

struct stream {
    ev_t ev; int fd; uint32_t id; session_t *sess;
    uint64_t gen;           /* token untuk hasil DNS async */
    int dns_pending;
    int state;          /* client: 0 greet 1 request 2 established 3 udp-ctrl */
    int connecting;     /* server target connect in progress */
    int read_eof, want_close, paused;
    int peer_eof, close_sent, write_shutdown;
    unsigned long long bytes_local_rx, bytes_local_tx, bytes_frame_rx;
    const char *close_reason;
    int events;         /* currently registered epoll events */
    buf_t hs;           /* socks handshake bytes */
    struct addrinfo *addrs, *addr_cur; /* server domain fallback */
    buf_t out;          /* to TCP peer */
    assoc_t *assoc;     /* client udp-associate control */
    stream_t *next;
};
struct assoc {
    ev_t ev; int fd; uint32_t id; session_t *sess;
    uint64_t last_seen_ms;
    struct sockaddr_storage app; socklen_t app_len; int have_app;
    stream_t *ctrl;
    assoc_t *next;
};
struct session {
    ev_t ev;
    uint64_t sid; ikcpcb *kcp; hop_replay replay; uint64_t seq_out;
    struct sockaddr_storage peer; socklen_t peer_len; int have_peer;
    int seen_reply; /* paket AEAD valid pertama sudah diterima */
    buf_t kcp_in;
    stream_t *streams; assoc_t *assocs;
    uint32_t frag_id; uint8_t frag_count, frag_got; uint16_t frag_mask;
    uint8_t frag_buf[HOP_MAX_DATAGRAM + 64]; size_t frag_len[16]; uint64_t frag_ms;
    uint32_t next_frag_id;
    uint64_t last_seen_ms;
    int pace_gap_ms; uint64_t pace_next_ms; int pace_ack_streak; unsigned long long pace_tx_err_seen; engine_t *eng;
    session_t *next;
};
typedef struct udpsock {
    ev_t ev; int fd; uint64_t expiry_ms; /* 0 = current */
    struct udpsock *next;
} udpsock_t;
typedef struct dns_req {
    int kind;               /* 1=tcp open, 2=udp datagram */
    uint64_t sid; uint32_t id; uint64_t stream_gen;
    char host[256]; uint16_t port;
    uint8_t *data; size_t data_len;   /* udp payload copy */
    uint64_t deadline_ms;
    struct addrinfo *res; int err;
    struct dns_req *next;
} dns_req_t;
enum { PACE_RATE_BPS = 500000, PACE_BURST_BYTES = 1400, PACE_QUEUE_MAX = 1024, PACE_QUEUE_PER_SESSION = 256 }; typedef struct pace_pkt { uint8_t pkt[HOP_MAX_DATAGRAM]; int len; uint8_t type; uint64_t sid; uint32_t kcp_sn; uint8_t kcp_cmd; struct sockaddr_storage dst; socklen_t dl; struct pace_pkt *next; } pace_pkt_t; struct engine {
    const hop_config *cfg;
    hop_wire_cfg wire;
    int ep;
    ev_t listener_ev; int listener_fd;
    udpsock_t *socks; udpsock_t *cur_sock;
    session_t *sessions; session_t *client_sess; uint64_t next_hello_ms; int hello_tries;
    struct sockaddr_storage server_addr; socklen_t server_len;
    int dest_port;
    uint64_t next_hop_ms; long hop_quota; long bytes_since_hop;
    uint64_t last_tx_ms, next_keepalive_ms;
    uint32_t next_stream_id, next_assoc_id;
    uint64_t next_gen;
    unsigned long auth_fail; uint64_t auth_fail_log_ms;
    unsigned long replay_drop; uint64_t replay_log_ms;
    /* statistik UDP tunnel (diagnostik panel APK, tanpa PSK) */
    unsigned long long udp_tx, udp_tx_err, udp_rx;
    int last_tx_errno; char last_tx_err_reason[24]; uint64_t tx_err_log_ms;
    unsigned long long drop_len, drop_aead, drop_sid;
    uint64_t next_stats_ms;
    uint64_t last_rx_ms;    /* client: paket AEAD valid terakhir */
    /* deferred free: objek mati di batch ini, free di akhir batch */
    void *graveyard[512]; int grave_n;
    pace_pkt_t *pace_head, *pace_tail;     int pace_len;     double pace_tokens;     uint64_t pace_last_ms;     /* resolver worker (server): getaddrinfo di luar thread epoll */
    pthread_t dns_threads[4]; int dns_started;
    pthread_mutex_t dns_mu; pthread_cond_t dns_cond;
    dns_req_t *dns_queue, *dns_q_tail; int dns_q_len;
    dns_req_t *dns_results, *dns_r_tail;
    int dns_shutdown; int dns_event_fd; ev_t dns_ev;
};

static session_t *find_session(engine_t *e, uint64_t sid);
static void close_stream_notify(engine_t *e, session_t *s, stream_t *st);
static void reset_client_session(engine_t *e);
static void send_frame(session_t *s, uint8_t ftype, uint32_t id,
                       const uint8_t *payload, size_t len);
static volatile sig_atomic_t g_stop;
static int (*g_protect_cb)(int fd);
static void (*g_log_cb)(const char *line);
void hop_set_log_cb(void (*cb)(const char *line)){ g_log_cb = cb; }
void hop_request_stop(void){ g_stop = 1; }
void hop_clear_stop(void){ g_stop = 0; }
void hop_set_protect_cb(int (*cb)(int fd)){ g_protect_cb = cb; }
static void on_signal(int s){ (void)s; g_stop = 1; }

static uint64_t now_ms(void){
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}
static void emit_log(const char *fmt, va_list ap){
    char line[512];
    vsnprintf(line, sizeof line, fmt, ap);
    fprintf(stderr, "[hop] %s\n", line);
    fflush(stderr);
    if(g_log_cb) g_log_cb(line);
}
static void logf_(engine_t *e, const char *fmt, ...){
    if(!e->cfg->verbose) return;
    va_list ap; va_start(ap, fmt); emit_log(fmt, ap); va_end(ap);
}
static void log_always(const char *fmt, ...){
    va_list ap; va_start(ap, fmt); emit_log(fmt, ap); va_end(ap);
}
static int sock_port(int fd){
    struct sockaddr_storage sa; socklen_t sl = sizeof sa;
    if(fd < 0 || getsockname(fd, (void*)&sa, &sl) != 0) return 0;
    if(sa.ss_family == AF_INET)
        return ntohs(((struct sockaddr_in*)&sa)->sin_port);
    if(sa.ss_family == AF_INET6)
        return ntohs(((struct sockaddr_in6*)&sa)->sin6_port);
    return 0;
}
/* Satu baris penentu: udp_rx=0 = balasan hilang di jalur/socket,
 * udp_rx>0 + drop_* naik = paket sampai tapi dibuang client. */
static void log_udp_stats(engine_t *e){
    log_always("UDP_STATS udp_tx=%llu udp_tx_err=%llu tx_errno=%d "
               "tx_err_reason=%s udp_rx=%llu "
               "drop_len=%llu drop_aead=%llu drop_sid=%llu "
               "drop_replay=%lu port_lokal=%d port_tujuan=%d",
               e->udp_tx, e->udp_tx_err, e->last_tx_errno,
               e->last_tx_err_reason[0] ? e->last_tx_err_reason : "-",
               e->udp_rx,
               e->drop_len, e->drop_aead, e->drop_sid, e->replay_drop,
               e->cur_sock ? sock_port(e->cur_sock->fd) : 0,
               e->cfg->is_server ? e->cfg->listen_port : e->dest_port);
}
static int buf_append(buf_t *b, const void *data, size_t len){
    if(b->off && b->off == b->len){ b->off = b->len = 0; }
    if(b->len + len > b->cap){
        size_t cap = b->cap ? b->cap : 4096;
        while(cap < b->len + len) cap *= 2;
        uint8_t *p = realloc(b->p, cap);
        if(!p) return -1;
        b->p = p; b->cap = cap;
    }
    memcpy(b->p + b->len, data, len); b->len += len;
    return 0;
}
static void buf_consume(buf_t *b, size_t len){
    b->off += len;
    if(b->off >= b->len){ b->off = b->len = 0; }
    else if(b->off > 65536){
        memmove(b->p, b->p + b->off, b->len - b->off);
        b->len -= b->off; b->off = 0;
    }
}
static size_t buf_avail(const buf_t *b){ return b->len - b->off; }
static int set_nonblock(int fd){
    int fl = fcntl(fd, F_GETFL, 0);
    return fl < 0 ? -1 : fcntl(fd, F_SETFL, fl | O_NONBLOCK);
}
static void ep_add(engine_t *e, int fd, ev_t *ev, int events){
    struct epoll_event ee = { .events = (uint32_t)events, .data.ptr = ev };
    epoll_ctl(e->ep, EPOLL_CTL_ADD, fd, &ee);
}
static void put32(uint8_t *p, uint32_t v){ p[0]=v>>24; p[1]=v>>16; p[2]=v>>8; p[3]=v; }
static uint32_t get32(const uint8_t *p){ return ((uint32_t)p[0]<<24)|((uint32_t)p[1]<<16)|((uint32_t)p[2]<<8)|p[3]; }
static void put16b(uint8_t *p, uint16_t v){ p[0]=v>>8; p[1]=v; }
static uint16_t get16b(const uint8_t *p){ return (uint16_t)((p[0]<<8)|p[1]); }


/* CSPRNG range dengan fallback non-prediktif untuk timing/port:
 * kalau random gagal, pakai nilai lama/minimum (bukan rand()). */
static uint32_t rand_range_or(uint32_t lo, uint32_t hi, uint32_t fallback){
    uint32_t v;
    return hop_random_range(lo, hi, &v) == 0 ? v : fallback;
}
static void defer_free(engine_t *e, void *obj){
    if(e->grave_n < (int)(sizeof e->graveyard / sizeof e->graveyard[0]))
        e->graveyard[e->grave_n++] = obj;
    else free(obj); /* batch raksasa: tetap benar, cuma tidak deferred */
}
static void flush_graveyard(engine_t *e){
    for(int i = 0; i < e->grave_n; i++) free(e->graveyard[i]);
    e->grave_n = 0;
}
static int count_sessions(engine_t *e){
    int n = 0; for(session_t *x = e->sessions; x; x = x->next) n++;
    return n;
}
static int count_streams(session_t *s){
    int n = 0; for(stream_t *x = s->streams; x; x = x->next) n++;
    return n;
}
static int count_assocs(session_t *s){
    int n = 0; for(assoc_t *x = s->assocs; x; x = x->next) n++;
    return n;
}
/* Tujuan outbound server yang terlarang secara default: pemegang PSK
 * tidak boleh mencapai loopback/LAN/metadata VPS. IPv6 selalu ditolak
 * di server (VPS IPv4-only, tanpa outbound IPv6). */
static int dest_blocked(engine_t *e, const struct sockaddr *sa){
    if(sa->sa_family == AF_INET6) return 1;
    if(sa->sa_family != AF_INET) return 1;
    if(e->cfg->allow_private_dest) return 0;
    uint32_t ip = ntohl(((const struct sockaddr_in*)sa)->sin_addr.s_addr);
    uint32_t a = ip >> 24, b = (ip >> 16) & 0xff;
    if(a == 0 || a == 127 || a == 10) return 1;                 /* /8 */
    if(a == 172 && b >= 16 && b <= 31) return 1;                /* RFC1918 */
    if(a == 192 && b == 168) return 1;
    if(a == 169 && b == 254) return 1;                          /* link-local/metadata */
    if(a == 100 && b >= 64 && b <= 127) return 1;               /* CGNAT */
    if(a == 192 && b == 0) return 1;                            /* 192.0.0.0/24 */
    if(a == 198 && (b == 18 || b == 19)) return 1;              /* benchmarking */
    if(a >= 224) return 1;                                      /* multicast+reserved */
    return 0;
}

/* ---- address encode/decode: atyp(1) addr port(2), SOCKS style ---- */
static int addr_encode_sockaddr(const struct sockaddr *sa, uint8_t *out, size_t cap){
    if(sa->sa_family == AF_INET){
        if(cap < 7) return -1;
        const struct sockaddr_in *in = (const void*)sa;
        out[0] = 1; memcpy(out+1, &in->sin_addr, 4);
        memcpy(out+5, &in->sin_port, 2);
        return 7;
    }
    if(sa->sa_family == AF_INET6){
        if(cap < 19) return -1;
        const struct sockaddr_in6 *in = (const void*)sa;
        out[0] = 4; memcpy(out+1, &in->sin6_addr, 16);
        memcpy(out+17, &in->sin6_port, 2);
        return 19;
    }
    return -1;
}
/* Parse alamat SOCKS tanpa DNS (getaddrinfo tidak boleh di thread
 * epoll). Return consumed bytes, -1 incomplete, -2 bad.
 * atyp 1/4: sa terisi. atyp 3: host/port terisi, sa tidak. */
static int addr_parse(const uint8_t *p, size_t len,
                      struct sockaddr_storage *sa, socklen_t *sa_len,
                      char *host, size_t host_cap, uint16_t *port){
    if(len < 1) return -1;
    if(p[0] == 1){
        if(len < 7) return -1;
        if(sa){
            struct sockaddr_in *in = (void*)sa;
            memset(sa, 0, sizeof *sa);
            in->sin_family = AF_INET;
            memcpy(&in->sin_addr, p+1, 4); memcpy(&in->sin_port, p+5, 2);
            *sa_len = sizeof *in;
        }
        if(port) *port = get16b(p+5);
        return 7;
    }
    if(p[0] == 4){
        if(len < 19) return -1;
        if(sa){
            struct sockaddr_in6 *in = (void*)sa;
            memset(sa, 0, sizeof *sa);
            in->sin6_family = AF_INET6;
            memcpy(&in->sin6_addr, p+1, 16); memcpy(&in->sin6_port, p+17, 2);
            *sa_len = sizeof *in;
        }
        if(port) *port = get16b(p+17);
        return 19;
    }
    if(p[0] == 3){
        if(len < 2) return -1;
        size_t dl = p[1];
        if(dl == 0) return -2;
        if(len < 2 + dl + 2) return -1;
        if(host){
            if(dl + 1 > host_cap) return -2;
            memcpy(host, p+2, dl); host[dl] = 0;
        }
        if(port) *port = get16b(p+2+dl);
        return (int)(2 + dl + 2);
    }
    return -2;
}

static int resolve_host(const char *host, int port, int socktype, int passive,
                        struct sockaddr_storage *sa, socklen_t *sa_len){
    char ps[8]; snprintf(ps, sizeof ps, "%d", port);
    struct addrinfo hints = { .ai_family = AF_UNSPEC, .ai_socktype = socktype,
                              .ai_flags = passive ? AI_PASSIVE : 0 };
    struct addrinfo *res = NULL;
    if(getaddrinfo(host && host[0] ? host : NULL, ps, &hints, &res) != 0 || !res)
        return -1;
    memcpy(sa, res->ai_addr, res->ai_addrlen);
    *sa_len = (socklen_t)res->ai_addrlen;
    freeaddrinfo(res);
    return 0;
}
static void set_port(struct sockaddr_storage *sa, int port){
    if(sa->ss_family == AF_INET)
        ((struct sockaddr_in*)sa)->sin_port = htons((uint16_t)port);
    else if(sa->ss_family == AF_INET6)
        ((struct sockaddr_in6*)sa)->sin6_port = htons((uint16_t)port);
}


static ssize_t udp_recv(int fd, uint8_t *buf, size_t len,
                        struct sockaddr_storage *src, socklen_t *sl){
    struct iovec iov = { buf, len };
    struct msghdr msg; memset(&msg, 0, sizeof msg);
    msg.msg_name = src; msg.msg_namelen = sizeof *src;
    msg.msg_iov = &iov; msg.msg_iovlen = 1;
    ssize_t n = recvmsg(fd, &msg, 0);
    if(n >= 0) *sl = msg.msg_namelen;
    return n;
}

/* ---- wire send ---- */
/* udp_tx_err wajib kelihatan penyebabnya: errno sendto ditangkap
 * persis sesudah gagal (bukan errno basi), disimpan buat UDP_STATS,
 * dan dicetak rate-limited 1 dtk supaya panel APK tidak banjir. */
static void note_tx_err(engine_t *e, const char *reason, int err,
                        int type, size_t len){
    e->udp_tx_err++;
    int changed = err != e->last_tx_errno ||
                  strcmp(reason, e->last_tx_err_reason) != 0;
    e->last_tx_errno = err;
    snprintf(e->last_tx_err_reason, sizeof e->last_tx_err_reason,
             "%s", reason);
    uint64_t now = now_ms();
    if(changed || now - e->tx_err_log_ms >= 1000){
        e->tx_err_log_ms = now;
        log_always("UDP_TX_ERR reason=%s errno=%d (%s) type=%d len=%zu "
                   "udp_tx_err=%llu port_lokal=%d port_tujuan=%d",
                   reason, err, err ? strerror(err) : "-",
                   type, len, e->udp_tx_err,
                   e->cur_sock ? sock_port(e->cur_sock->fd) : 0,
                   e->cfg->is_server ? e->cfg->listen_port : e->dest_port);
    }
}
static void pace_refill(engine_t *e) {     uint64_t t = now_ms();     if (!e->pace_last_ms) { e->pace_tokens = PACE_BURST_BYTES; e->pace_last_ms = t; return; }     if (t > e->pace_last_ms) {         e->pace_tokens += (double)(t - e->pace_last_ms) * PACE_RATE_BPS / 1000.0;         if (e->pace_tokens > PACE_BURST_BYTES) e->pace_tokens = PACE_BURST_BYTES;         e->pace_last_ms = t;     } } static void pace_send_one(engine_t *e, const uint8_t *pkt, int n, uint8_t type,                           const struct sockaddr_storage *dst, socklen_t dl) {     ssize_t r = sendto(e->cur_sock->fd, pkt, (size_t)n, 0, (const struct sockaddr *)dst, dl);     if (r != n) { note_tx_err(e, "sendto", errno, type, (size_t)n); return; }     e->last_tx_ms = now_ms();     e->bytes_since_hop += (uint64_t)n;     e->udp_tx++;     (void)type; } static void pace_fix_tail(engine_t *e){ e->pace_tail = NULL; for(pace_pkt_t *q = e->pace_head; q; q = q->next) e->pace_tail = q; } static void pace_purge_session(engine_t *e, uint64_t sid){ pace_pkt_t **pp = &e->pace_head; while(*pp){ if((*pp)->sid == sid){ pace_pkt_t *dead = *pp; *pp = dead->next; e->pace_len--; free(dead); } else pp = &(*pp)->next; } pace_fix_tail(e); } static void pace_drain(engine_t *e){ pace_refill(e); for(;;){ pace_pkt_t **pp = &e->pace_head; pace_pkt_t *p = NULL; session_t *ps = NULL; while(*pp){ session_t *cand = find_session(e, (*pp)->sid); if(!cand){ pace_pkt_t *dead = *pp; *pp = dead->next; e->pace_len--; free(dead); continue; } int blocked = 0; for(pace_pkt_t *q = e->pace_head; q && q != *pp; q = q->next) if(q->sid == (*pp)->sid){ blocked = 1; break; } if(!blocked && e->pace_tokens >= (double)(*pp)->len && now_ms() >= cand->pace_next_ms){ p = *pp; ps = cand; break; } pp = &(*pp)->next; } if(!p){ pace_fix_tail(e); break; } *pp = p->next; if(!e->pace_head) e->pace_tail = NULL; else { pace_pkt_t *tail = e->pace_head; while(tail->next) tail = tail->next; e->pace_tail = tail; } e->pace_len--; e->pace_tokens -= (double)p->len; pace_send_one(e, p->pkt, p->len, p->type, &p->dst, p->dl); ps->pace_next_ms = now_ms() + (uint64_t)ps->pace_gap_ms; free(p); } } static void send_wire(engine_t *e, session_t *s, uint8_t type,
                      const uint8_t *payload, size_t len){
    uint8_t pkt[HOP_MAX_DATAGRAM];
    errno = 0;
    int n = hop_seal(&e->wire, !e->cfg->is_server, s->sid, ++s->seq_out,
                     type, payload, len, pkt, sizeof pkt);
    if(n < 0){ note_tx_err(e, "seal", errno, type, len); return; }
    const struct sockaddr *dst; socklen_t dl;
    if(e->cfg->is_server){
        if(!s->have_peer){ note_tx_err(e, "no_peer", 0, type, len); return; }
        dst = (void*)&s->peer; dl = s->peer_len;
    } else {
        dst = (void*)&e->server_addr; dl = e->server_len;
    }
    if(!e->cur_sock){ note_tx_err(e, "no_socket", 0, type, len); return; }
    pace_refill(e); if(!e->pace_head && e->pace_tokens >= (double)n && now_ms() >= s->pace_next_ms){ e->pace_tokens -= (double)n; pace_send_one(e, pkt, n, type, (const struct sockaddr_storage*)dst, dl); s->pace_next_ms = now_ms() + (uint64_t)s->pace_gap_ms; return; } uint32_t kcp_sn = 0; uint8_t kcp_cmd = 0; if(type == HOP_PKT_KCP && len >= 24){ kcp_cmd = payload[4]; kcp_sn = (uint32_t)payload[12] | ((uint32_t)payload[13] << 8) | ((uint32_t)payload[14] << 16) | ((uint32_t)payload[15] << 24); } int sess_q = 0; for(pace_pkt_t *q = e->pace_head; q; q = q->next) if(q->sid == s->sid){ sess_q++; if(kcp_cmd == 81 && q->kcp_cmd == 81 && q->kcp_sn == kcp_sn) return; } if(sess_q >= PACE_QUEUE_PER_SESSION){ note_tx_err(e,"pace_session_queue_full",ENOBUFS,type,(size_t)n); return; } if(e->pace_len >= PACE_QUEUE_MAX){ note_tx_err(e,"pace_queue_full",ENOBUFS,type,(size_t)n); return; } pace_pkt_t *pp = malloc(sizeof(*pp)); if(!pp){ note_tx_err(e,"pace_oom",ENOMEM,type,(size_t)n); return; } memcpy(pp->pkt, pkt, (size_t)n); pp->len = n; pp->type = type; pp->sid = s->sid; pp->kcp_sn = kcp_sn; pp->kcp_cmd = kcp_cmd; memset(&pp->dst, 0, sizeof pp->dst); memcpy(&pp->dst, dst, dl); pp->dl = dl; pp->next = NULL; if(e->pace_tail) e->pace_tail->next = pp; else e->pace_head = pp; e->pace_tail = pp; e->pace_len++; return;
}
static int kcp_output(const char *buf, int len, ikcpcb *kcp, void *user){
    (void)kcp;
    session_t *s = user;
    send_wire(s->eng, s, HOP_PKT_KCP, (const uint8_t*)buf, (size_t)len);
    return 0;
}
static void reset_client_session(engine_t *e);
static void send_frame(session_t *s, uint8_t ftype, uint32_t id,
                       const uint8_t *payload, size_t len){
    uint8_t hdr[7];
    hdr[0] = ftype; put32(hdr+1, id); put16b(hdr+5, (uint16_t)len);
    /* ikcp_send copies; header+payload as one message via temp buffer */
    uint8_t *tmp = malloc(7 + len);
    if(!tmp) return;
    memcpy(tmp, hdr, 7);
    if(len) memcpy(tmp+7, payload, len);
    if(ikcp_send(s->kcp, (const char*)tmp, (int)(7 + len)) < 0)
        logf_(s->eng, "ikcp_send gagal (antrean penuh?) frame=%u id=%u",
              ftype, id);
    free(tmp);
    ikcp_flush(s->kcp);
}

/* ---- streams / assocs ---- */
static stream_t *find_stream(session_t *s, uint32_t id){
    for(stream_t *st = s->streams; st; st = st->next)
        if(st->id == id) return st;
    return NULL;
}
static assoc_t *find_assoc(session_t *s, uint32_t id){
    for(assoc_t *a = s->assocs; a; a = a->next)
        if(a->id == id) return a;
    return NULL;
}
static void refresh_stream_events(engine_t *e, stream_t *st){
    if(st->fd < 0 || st->ev.dead) return; /* DNS pending / sudah ditutup */
    int ev = st->read_eof ? 0 : EPOLLRDHUP;
    if(!st->read_eof && !st->connecting && !st->paused) ev |= EPOLLIN;
    if(st->connecting || buf_avail(&st->out)) ev |= EPOLLOUT;
    if(ev != st->events){
        struct epoll_event ee = { .events = (uint32_t)ev, .data.ptr = &st->ev };
        epoll_ctl(e->ep, EPOLL_CTL_MOD, st->fd, &ee);
        st->events = ev;
    }
}
/* Tutup = lepas dari list + tutup fd sekarang, free memori ditunda
 * ke akhir batch epoll (deferred free) supaya event sisa di batch
 * yang sama tidak menyentuh memori bebas. */
static void free_assoc(engine_t *e, session_t *s, assoc_t *a){
    if(a->ev.dead) return;
    a->ev.dead = 1; a->ev.gen++;
    assoc_t **pp = &s->assocs;
    while(*pp && *pp != a) pp = &(*pp)->next;
    if(*pp) *pp = a->next;
    if(a->ctrl) a->ctrl->assoc = NULL;
    if(a->fd >= 0){
        epoll_ctl(e->ep, EPOLL_CTL_DEL, a->fd, NULL);
        close(a->fd); a->fd = -1;
    }
    defer_free(e, a);
}
static void free_stream(engine_t *e, session_t *s, stream_t *st){
    if(st->ev.dead) return;
    if(st->state == 2 && st->id)
        log_always("CLOSE stream %u reason=%s local_rx=%llu local_tx=%llu frame_rx=%llu",
                   st->id, st->close_reason ? st->close_reason : "free",
                   st->bytes_local_rx, st->bytes_local_tx,
                   st->bytes_frame_rx);
    st->ev.dead = 1; st->ev.gen++;
    stream_t **pp = &s->streams;
    while(*pp && *pp != st) pp = &(*pp)->next;
    if(*pp) *pp = st->next;
    if(st->assoc){ assoc_t *a = st->assoc; st->assoc = NULL; a->ctrl = NULL;
                    if(!e->cfg->is_server && s->kcp)
                        send_frame(s, FRAME_UDP_CLOSE, a->id, NULL, 0);
                    free_assoc(e, s, a); }
    if(st->fd >= 0){
        epoll_ctl(e->ep, EPOLL_CTL_DEL, st->fd, NULL);
        close(st->fd); st->fd = -1;
    }
    if(st->addrs) freeaddrinfo(st->addrs);
    free(st->hs.p); free(st->out.p);
    defer_free(e, st);
}
/* Half-close benar: FRAME_CLOSE = peer tidak kirim DATA lagi,
 * BUKAN perintah bunuh stream. Stream baru bebas kalau dua arah
 * EOF dan buffer keluar habis; sebelumnya shutdown(WR) dari
 * curl/hev membunuh jalur balasan -> Empty reply 0 byte. */
static void maybe_close_stream(engine_t *e, session_t *s, stream_t *st){
    if(st->ev.dead) return;
    if(st->peer_eof && !buf_avail(&st->out) && st->fd >= 0 &&
       !st->connecting && !st->write_shutdown){
        shutdown(st->fd, SHUT_WR);
        st->write_shutdown = 1;
    }
    if((st->want_close || (st->read_eof && st->peer_eof)) &&
       !buf_avail(&st->out)){
        if(!st->close_reason)
            st->close_reason = st->want_close ? "want_close_drained"
                                              : "both_eof";
        free_stream(e, s, st);
        return;
    }
    refresh_stream_events(e, st);
}
static stream_t *new_stream(engine_t *e, session_t *s, int fd, uint32_t id){
    stream_t *st = calloc(1, sizeof *st);
    if(!st) return NULL;
    st->ev.kind = EV_STREAM; st->ev.obj = st;
    st->fd = fd; st->id = id; st->sess = s; st->state = 2;
    st->gen = ++e->next_gen;
    if(fd >= 0){
        set_nonblock(fd);
        int one = 1;
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
        st->events = EPOLLIN | EPOLLRDHUP;
        ep_add(e, fd, &st->ev, st->events);
    }
    st->next = s->streams; s->streams = st;
    return st;
}
static assoc_t *new_assoc(engine_t *e, session_t *s, int fd, uint32_t id){
    assoc_t *a = calloc(1, sizeof *a);
    if(!a) return NULL;
    a->ev.kind = EV_ASSOC; a->ev.obj = a;
    a->fd = fd; a->id = id; a->sess = s; a->last_seen_ms = now_ms();
    set_nonblock(fd);
    a->next = s->assocs; s->assocs = a;
    ep_add(e, fd, &a->ev, EPOLLIN);
    return a;
}
static void close_stream_notify(engine_t *e, session_t *s, stream_t *st){
    if(!st->close_reason) st->close_reason = "notify_peer";
    if(!st->close_sent){ send_frame(s, FRAME_CLOSE, st->id, NULL, 0);
                          st->close_sent = 1; }
    free_stream(e, s, st);
}


/* ---- resolver async (server): getaddrinfo di worker thread ----
 * Thread epoll tidak pernah memblokir DNS. Hasil balik lewat
 * eventfd; request yang sesi/stream-nya sudah tutup dibuang.
 * Server IPv4-only: hints AF_INET. Client tetap AF_UNSPEC untuk
 * resolve host server (resolve_host). */
#define DNS_QUEUE_MAX 64
static void dns_req_free(dns_req_t *r){
    if(r->res) freeaddrinfo(r->res);
    free(r->data); free(r);
}
static void *dns_worker(void *arg){
    engine_t *e = arg;
    for(;;){
        pthread_mutex_lock(&e->dns_mu);
        while(!e->dns_queue && !e->dns_shutdown)
            pthread_cond_wait(&e->dns_cond, &e->dns_mu);
        if(e->dns_shutdown && !e->dns_queue){
            pthread_mutex_unlock(&e->dns_mu);
            return NULL;
        }
        dns_req_t *r = e->dns_queue;
        e->dns_queue = r->next;
        if(!e->dns_queue) e->dns_q_tail = NULL;
        e->dns_q_len--;
        r->next = NULL;
        pthread_mutex_unlock(&e->dns_mu);

        if(e->cfg->dns_delay_ms > 0){
            struct timespec ts = { e->cfg->dns_delay_ms / 1000,
                (long)(e->cfg->dns_delay_ms % 1000) * 1000000L };
            nanosleep(&ts, NULL);
        }
        char port[8]; snprintf(port, sizeof port, "%u", r->port);
        struct addrinfo hints = { .ai_family = AF_INET,
            .ai_socktype = r->kind == 1 ? SOCK_STREAM : SOCK_DGRAM };
        r->err = getaddrinfo(r->host, port, &hints, &r->res);
        if(r->err == 0 && !r->res) r->err = EAI_NONAME;

        pthread_mutex_lock(&e->dns_mu);
        r->next = NULL;
        if(e->dns_r_tail) e->dns_r_tail->next = r;
        else e->dns_results = r;
        e->dns_r_tail = r;
        pthread_mutex_unlock(&e->dns_mu);
        uint64_t one = 1;
        ssize_t w = write(e->dns_event_fd, &one, sizeof one);
        (void)w;
    }
}
static int dns_start(engine_t *e){
    pthread_mutex_init(&e->dns_mu, NULL);
    pthread_cond_init(&e->dns_cond, NULL);
    e->dns_event_fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if(e->dns_event_fd < 0) return -1;
    e->dns_ev.kind = EV_DNS; e->dns_ev.obj = e;
    ep_add(e, e->dns_event_fd, &e->dns_ev, EPOLLIN);
    for(int i = 0; i < 4; i++){
        if(pthread_create(&e->dns_threads[i], NULL, dns_worker, e) != 0)
            return -1;
        e->dns_started++;
    }
    return 0;
}
static void dns_stop(engine_t *e){
    if(!e->dns_started && e->dns_event_fd <= 0) return;
    pthread_mutex_lock(&e->dns_mu);
    e->dns_shutdown = 1;
    pthread_cond_broadcast(&e->dns_cond);
    pthread_mutex_unlock(&e->dns_mu);
    for(int i = 0; i < e->dns_started; i++)
        pthread_join(e->dns_threads[i], NULL);
    e->dns_started = 0;
    while(e->dns_queue){ dns_req_t *n = e->dns_queue->next;
                         dns_req_free(e->dns_queue); e->dns_queue = n; }
    while(e->dns_results){ dns_req_t *n = e->dns_results->next;
                           dns_req_free(e->dns_results);
                           e->dns_results = n; }
    if(e->dns_event_fd > 0) close(e->dns_event_fd);
    e->dns_event_fd = -1;
    pthread_mutex_destroy(&e->dns_mu);
    pthread_cond_destroy(&e->dns_cond);
}
static int dns_submit(engine_t *e, dns_req_t *r){
    r->deadline_ms = now_ms() + (uint64_t)e->cfg->dns_timeout_ms;
    pthread_mutex_lock(&e->dns_mu);
    if(e->dns_shutdown || e->dns_q_len >= DNS_QUEUE_MAX){
        pthread_mutex_unlock(&e->dns_mu);
        return -1;
    }
    r->next = NULL;
    if(e->dns_q_tail) e->dns_q_tail->next = r;
    else e->dns_queue = r;
    e->dns_q_tail = r;
    e->dns_q_len++;
    pthread_cond_signal(&e->dns_cond);
    pthread_mutex_unlock(&e->dns_mu);
    return 0;
}
static stream_t *find_stream_gen(session_t *s, uint32_t id, uint64_t gen){
    stream_t *st = find_stream(s, id);
    return st && st->gen == gen && !st->ev.dead ? st : NULL;
}
/* Connect stream server ke alamat pertama yang tidak terblokir;
 * sisanya disimpan untuk fallback async. Return 1 ok. */
static int stream_connect_addrs(engine_t *e, session_t *s, stream_t *st,
                                struct addrinfo *res){
    for(struct addrinfo *ai = res; ai; ai = ai->ai_next){
        if(dest_blocked(e, ai->ai_addr)) continue;
        int fd = socket(ai->ai_family, SOCK_STREAM, 0);
        if(fd < 0) continue;
        set_nonblock(fd);
        int rc = connect(fd, ai->ai_addr, ai->ai_addrlen);
        if(rc == 0 || errno == EINPROGRESS){
            st->fd = fd;
            st->addrs = res; st->addr_cur = ai;
            st->connecting = (rc != 0);
            st->events = EPOLLRDHUP | EPOLLOUT;
            int one = 1;
            setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
            ep_add(e, fd, &st->ev, st->events);
            refresh_stream_events(e, st);
            log_always("CONNECT_START stream %u connecting=%d out_pending=%zu",
                       st->id, st->connecting, buf_avail(&st->out));
            return 1;
        }
        close(fd);
    }
    (void)s;
    return 0;
}
static void on_dns_results(engine_t *e){
    uint64_t v;
    while(read(e->dns_event_fd, &v, sizeof v) > 0) { }
    for(;;){
        pthread_mutex_lock(&e->dns_mu);
        dns_req_t *r = e->dns_results;
        if(r){
            e->dns_results = r->next;
            if(!e->dns_results) e->dns_r_tail = NULL;
            r->next = NULL;
        }
        pthread_mutex_unlock(&e->dns_mu);
        if(!r) return;
        session_t *sess = find_session(e, r->sid);
        /* Hasil DNS valid yang lewat deadline tetap dipakai: membuangnya
         * menutup stream (EOF 0 byte) padahal alamatnya sudah ketemu. */
        if(!sess || r->err != 0 || !r->res){
            if(sess && r->kind == 1)
                log_always("stream %u dns gagal host=%s err=%d",
                           r->id, r->host, r->err);
            if(r->kind == 1 && sess){
                stream_t *st = find_stream_gen(sess, r->id, r->stream_gen);
                if(st) close_stream_notify(e, sess, st);
            }
            dns_req_free(r);
            continue;
        }
        if(r->kind == 1){
            stream_t *st = find_stream_gen(sess, r->id, r->stream_gen);
            if(!st){ dns_req_free(r); continue; }
            st->dns_pending = 0;
            log_always("DNS_OK stream %u host=%s", st->id, r->host);
            struct addrinfo *res = r->res; r->res = NULL;
            if(!stream_connect_addrs(e, sess, st, res)){
                log_always("stream %u connect gagal semua alamat host=%s",
                           st->id, r->host);
                freeaddrinfo(res);
                close_stream_notify(e, sess, st);
            }
        } else {
            /* UDP: kirim datagram yang ditahan ke hasil pertama
             * yang tidak terblokir */
            assoc_t *a = find_assoc(sess, r->id);
            struct addrinfo *ai = r->res;
            while(ai && dest_blocked(e, ai->ai_addr)) ai = ai->ai_next;
            if(ai && !a && count_assocs(sess) <
               e->cfg->max_udp_assocs_per_session){
                int fd = socket(ai->ai_family, SOCK_DGRAM, 0);
                if(fd >= 0){
                    a = new_assoc(e, sess, fd, r->id);
                    if(!a) close(fd);
                }
            }
            if(a && ai)
                sendto(a->fd, r->data, r->data_len, 0,
                       ai->ai_addr, ai->ai_addrlen);
        }
        dns_req_free(r);
    }
}

/* server: OPEN frame -> connect target (DNS async, cap, blokir
 * alamat internal). */
static void handle_open(engine_t *e, session_t *s, uint32_t id,
                        const uint8_t *payload, size_t len){
    if(find_stream(s, id)) return;
    if(count_streams(s) >= e->cfg->max_streams_per_session){
        log_always("stream cap tercapai (%d) count=%d", e->cfg->max_streams_per_session, count_streams(s));
        send_frame(s, FRAME_CLOSE, id, NULL, 0); return;
    }
    struct sockaddr_storage sa; memset(&sa, 0, sizeof sa); socklen_t sl = 0;
    char host[256]; uint16_t port = 0;
    int used = addr_parse(payload, len, &sa, &sl, host, sizeof host, &port);
    if(used < 0 || (size_t)used != len){
        log_always("OPEN stream %u addr buruk used=%d len=%zu atyp=%u", id, used, len, len ? payload[0] : 0);
        send_frame(s, FRAME_CLOSE, id, NULL, 0); return;
    }
    if(payload[0] == 3){
        log_always("STREAM_OPEN stream %u host=%s port=%u", id, host, port);
        stream_t *st = new_stream(e, s, -1, id); /* placeholder DNS */
        if(!st){ send_frame(s, FRAME_CLOSE, id, NULL, 0); return; }
        st->dns_pending = 1;
        dns_req_t *r = calloc(1, sizeof *r);
        if(!r){ close_stream_notify(e, s, st); return; }
        r->kind = 1; r->sid = s->sid; r->id = id; r->stream_gen = st->gen;
        snprintf(r->host, sizeof r->host, "%s", host);
        r->port = port;
        if(dns_submit(e, r) != 0){
            dns_req_free(r);
            close_stream_notify(e, s, st);
        }
        return;
    }
    if(dest_blocked(e, (void*)&sa)){
        log_always("stream %u tujuan internal ditolak", id);
        send_frame(s, FRAME_CLOSE, id, NULL, 0); return;
    }
    int fd = socket(AF_INET, SOCK_STREAM, 0); /* server IPv4-only */
    if(fd < 0){ log_always("OPEN stream %u socket gagal errno=%d family=%d type=%d", id, errno, sa.ss_family, SOCK_STREAM); send_frame(s, FRAME_CLOSE, id, NULL, 0); return; }
    set_nonblock(fd);
    int rc = connect(fd, (void*)&sa, sl);
    stream_t *st = new_stream(e, s, fd, id);
    if(!st){ log_always("OPEN stream %u new_stream gagal", id); close(fd); send_frame(s, FRAME_CLOSE, id, NULL, 0); return; }
    if(rc != 0 && errno == EINPROGRESS) st->connecting = 1;
    else if(rc != 0){
        log_always("stream %u connect gagal errno=%d", id, errno);
        close_stream_notify(e, s, st); return;
    }
    refresh_stream_events(e, st);
    log_always("STREAM_OPEN stream %u atyp=%u port=%u connecting=%d",
               id, payload[0], port, st->connecting);
}
static void handle_frame(engine_t *e, session_t *s, uint8_t ftype, uint32_t id,
                         const uint8_t *payload, size_t len){
    if(ftype == FRAME_OPEN){
        if(e->cfg->is_server) handle_open(e, s, id, payload, len);
    } else if(ftype == FRAME_DATA){
        stream_t *st = find_stream(s, id);
        if(!st){ log_always("DATA stream %u tidak dikenal len=%zu", id, len); return; }
        st->bytes_frame_rx += len;
        if(buf_avail(&st->out) + len > MAX_STREAM_OUT){
            st->close_reason = "out_overflow";
            close_stream_notify(e, s, st); return;
        }
        buf_append(&st->out, payload, len);
        refresh_stream_events(e, st);
    } else if(ftype == FRAME_UDP_CLOSE){
        assoc_t *a = find_assoc(s, id);
        if(a) free_assoc(e, s, a);
    } else if(ftype == FRAME_CLOSE){
        stream_t *st = find_stream(s, id);
        if(!st) return;
        log_always("PEER_CLOSE stream %u frame_rx=%llu out_pending=%zu",
                   id, st->bytes_frame_rx, buf_avail(&st->out));
        st->peer_eof = 1;
        maybe_close_stream(e, s, st);
    }
}
static void drain_kcp(engine_t *e, session_t *s){
    uint8_t tmp[65536];
    int n;
    while((n = ikcp_recv(s->kcp, (char*)tmp, sizeof tmp)) > 0)
        buf_append(&s->kcp_in, tmp, (size_t)n);
    for(;;){
        size_t avail = buf_avail(&s->kcp_in);
        if(avail < 7) break;
        const uint8_t *p = s->kcp_in.p + s->kcp_in.off;
        size_t flen = get16b(p + 5);
        if(avail < 7 + flen) break;
        uint8_t ftype = p[0]; uint32_t id = get32(p + 1);
        /* copy payload: handle_frame may free streams, not kcp_in */
        uint8_t *copy = malloc(flen ? flen : 1);
        if(!copy) break;
        memcpy(copy, p + 7, flen);
        buf_consume(&s->kcp_in, 7 + flen);
        handle_frame(e, s, ftype, id, copy, flen);
        free(copy);
    }
}

/* ---- UDP relay frames: assoc_id4 + addr + data ---- */

/* Kirim frame UDP relay; frame besar dipecah jadi fragmen <= mtu
 * (dulu langsung seal -> gagal/drop untuk datagram >~623B). */
static void send_udp_frame(engine_t *e, session_t *s,
                           const uint8_t *frame, size_t len){
    size_t cap = (size_t)e->wire.mtu - HOP_OVERHEAD -
                 (size_t)(e->wire.pad_max > 0 ? e->wire.pad_max : 0) -
                 e->wire.prefix_len;
    if(len <= cap){ send_wire(e, s, HOP_PKT_UDP, frame, len); return; }
    size_t chunk = cap - 6;
    size_t count = (len + chunk - 1) / chunk;
    if(count > 16) return; /* datagram kelewat besar: drop bersih */
    uint32_t fid = ++s->next_frag_id;
    for(size_t i = 0; i < count; i++){
        uint8_t pkt[HOP_MAX_DATAGRAM];
        put32(pkt, fid); pkt[4] = (uint8_t)i; pkt[5] = (uint8_t)count;
        size_t off = i * chunk, n = len - off > chunk ? chunk : len - off;
        memcpy(pkt + 6, frame + off, n);
        send_wire(e, s, HOP_PKT_UDP_FRAG, pkt, 6 + n);
    }
}
static void handle_udp_frag(engine_t *e, session_t *s,
                            const uint8_t *p, size_t len);
static void handle_udp_frame(engine_t *e, session_t *s,
                             const uint8_t *p, size_t len){
    if(len < 4) return;
    uint32_t id = get32(p);
    if(e->cfg->is_server){
        struct sockaddr_storage sa; memset(&sa, 0, sizeof sa); socklen_t sl = 0;
        char host[256]; uint16_t port = 0;
        int used = addr_parse(p + 4, len - 4, &sa, &sl,
                              host, sizeof host, &port);
        if(used < 0 || 4 + (size_t)used > len) return;
        if(p[4] == 3){
            /* domain UDP: resolve async, datagram ditahan di request */
            dns_req_t *r = calloc(1, sizeof *r);
            if(!r) return;
            r->kind = 2; r->sid = s->sid; r->id = id;
            snprintf(r->host, sizeof r->host, "%s", host);
            r->port = port;
            r->data_len = len - 4 - (size_t)used;
            r->data = malloc(r->data_len ? r->data_len : 1);
            if(!r->data){ free(r); return; }
            memcpy(r->data, p + 4 + used, r->data_len);
            if(dns_submit(e, r) != 0) dns_req_free(r);
            return;
        }
        if(dest_blocked(e, (void*)&sa)) return;
        assoc_t *a = find_assoc(s, id);
        if(a) a->last_seen_ms = now_ms();
        if(!a){
            if(count_assocs(s) >= e->cfg->max_udp_assocs_per_session)
                return;
            int fd = socket(AF_INET, SOCK_DGRAM, 0);
            if(fd < 0) return;
            a = new_assoc(e, s, fd, id);
            if(!a){ close(fd); return; }
        }
        sendto(a->fd, p + 4 + used, len - 4 - (size_t)used, 0, (void*)&sa, sl);
    } else {
        assoc_t *a = find_assoc(s, id);
        if(!a || !a->have_app) return;
        int used = addr_parse(p + 4, len - 4, NULL, NULL, NULL, 0, NULL);
        if(used < 0 || 4 + (size_t)used > len) return;
        uint8_t out[HOP_MAX_DATAGRAM + 64];
        out[0] = out[1] = out[2] = 0; /* RSV + FRAG */
        memcpy(out + 3, p + 4, (size_t)used);
        size_t dlen = len - 4 - (size_t)used;
        if(3 + (size_t)used + dlen > sizeof out) return;
        memcpy(out + 3 + used, p + 4 + used, dlen);
        sendto(a->fd, out, 3 + (size_t)used + dlen, 0,
               (void*)&a->app, a->app_len);
    }
}

static void handle_udp_frag(engine_t *e, session_t *s,
                            const uint8_t *p, size_t len){
    if(len < 7) return;
    uint32_t fid = get32(p); int idx = p[4], count = p[5];
    if(count < 2 || count > 16 || idx >= count) return;
    uint64_t now = now_ms();
    if(s->frag_id != fid || s->frag_count != count || now - s->frag_ms > 3000){
        s->frag_id = fid; s->frag_count = (uint8_t)count;
        s->frag_got = 0; s->frag_mask = 0; s->frag_ms = now;
        memset(s->frag_len, 0, sizeof s->frag_len);
    }
    if(s->frag_mask & (1u << idx)) return;
    /* chunk ukuran seragam kecuali terakhir: simpan per slot */
    size_t cap = (size_t)e->wire.mtu - HOP_OVERHEAD -
                 (size_t)(e->wire.pad_max > 0 ? e->wire.pad_max : 0) -
                 e->wire.prefix_len - 6;
    if(len - 6 > cap) return;
    size_t off = (size_t)idx * cap;
    if(off + len - 6 > sizeof s->frag_buf) return;
    memcpy(s->frag_buf + off, p + 6, len - 6);
    s->frag_len[idx] = len - 6;
    s->frag_mask |= (uint16_t)(1u << idx); s->frag_got++;
    if(s->frag_got == count){
        size_t total = (size_t)(count - 1) * cap + s->frag_len[count - 1];
        s->frag_count = 0; s->frag_got = 0; s->frag_mask = 0;
        handle_udp_frame(e, s, s->frag_buf, total);
    }
}
static void on_assoc_readable(engine_t *e, assoc_t *a){
    for(int iter = 0; iter < 64 && !a->ev.dead; iter++){
        uint8_t buf[HOP_MAX_DATAGRAM];
        struct sockaddr_storage src; socklen_t sl = sizeof src;
        ssize_t n = udp_recv(a->fd, buf, sizeof buf, &src, &sl);
        if(n < 0) return; /* EAGAIN: selesai drain */
        session_t *s = a->sess;
        a->last_seen_ms = now_ms();
        if(e->cfg->is_server){
            if(dest_blocked(e, (void*)&src)) continue;
            uint8_t frame[HOP_MAX_DATAGRAM + 32];
            put32(frame, a->id);
            int alen = addr_encode_sockaddr((void*)&src, frame + 4, 32);
            if(alen < 0) continue;
            if(4 + (size_t)alen + (size_t)n > sizeof frame) continue;
            memcpy(frame + 4 + alen, buf, (size_t)n);
            send_udp_frame(e, s, frame, 4 + (size_t)alen + (size_t)n);
        } else {
            if(n < 4 || buf[2] != 0) continue; /* FRAG unsupported */
            if(buf[3] == 4) continue; /* UDP IPv6: drop lokal */
            int used = addr_parse(buf + 3, (size_t)n - 3,
                                  NULL, NULL, NULL, 0, NULL);
            if(used < 0 || 3 + (size_t)used > (size_t)n) continue;
            memcpy(&a->app, &src, sl); a->app_len = sl; a->have_app = 1;
            uint8_t frame[HOP_MAX_DATAGRAM + 32];
            put32(frame, a->id);
            memcpy(frame + 4, buf + 3, (size_t)n - 3);
            send_udp_frame(e, s, frame, 4 + (size_t)n - 3);
        }
    }
}

/* ---- sessions ---- */
static session_t *new_session(engine_t *e, uint64_t sid){
    session_t *s = calloc(1, sizeof *s);
    if(!s) return NULL;
    s->sid = sid; s->eng = e; s->last_seen_ms = now_ms(); s->pace_gap_ms = 150;
    s->ev.kind = EV_UDP; s->ev.obj = s;
    if(e->cfg->is_server){
        /* seq s->c mulai dari waktu: sesudah restart server counter
         * selalu di atas replay window client lama (tanpa byte
         * tambahan di wire). send_wire pre-increment. */
        struct timespec ts; clock_gettime(CLOCK_REALTIME, &ts);
        uint64_t unix_ms = (uint64_t)ts.tv_sec * 1000 +
                           (uint64_t)ts.tv_nsec / 1000000;
        s->seq_out = unix_ms << 16;
    }
    uint32_t conv = (uint32_t)(sid ^ (sid >> 32));
    s->kcp = ikcp_create(conv, s);
    if(!s->kcp){ free(s); return NULL; }
    s->kcp->output = kcp_output;
    if(ikcp_setmtu(s->kcp, e->cfg->kcp_mtu) != 0 ||
       ikcp_wndsize(s->kcp, e->cfg->kcp_sndwnd, e->cfg->kcp_rcvwnd) != 0 ||
       ikcp_nodelay(s->kcp, e->cfg->kcp_nodelay, e->cfg->kcp_interval,
                    e->cfg->kcp_resend, e->cfg->kcp_nc) != 0){
        ikcp_release(s->kcp); free(s); return NULL;
    }
    s->next = e->sessions; e->sessions = s;
    /* SESSION_NEW = sid dibuat lokal (client: belum tentu server
     * membalas). SESSION_OK baru dicetak saat paket AEAD valid
     * pertama untuk sid ini benar-benar diterima. */
    log_always("SESSION_NEW sid=%016llx %s", (unsigned long long)sid,
               e->cfg->is_server ? "server" : "client");
    return s;
}
static void free_session(engine_t *e, session_t *s){ pace_purge_session(e, s->sid);
    if(s->ev.dead) return;
    s->ev.dead = 1; s->ev.gen++;
    session_t **pp = &e->sessions;
    while(*pp && *pp != s) pp = &(*pp)->next;
    if(*pp) *pp = s->next;
    if(e->client_sess == s) e->client_sess = NULL;
    while(s->streams) free_stream(e, s, s->streams);
    while(s->assocs) free_assoc(e, s, s->assocs);
    ikcp_release(s->kcp); s->kcp = NULL;
    free(s->kcp_in.p);
    defer_free(e, s);
}
static session_t *find_session(engine_t *e, uint64_t sid){
    for(session_t *s = e->sessions; s; s = s->next)
        if(s->sid == sid) return s;
    return NULL;
}

static int on_udp_packet(engine_t *e, udpsock_t *us){
    uint8_t pkt[HOP_MAX_DATAGRAM], plain[HOP_MAX_DATAGRAM];
    struct sockaddr_storage src; socklen_t sl = sizeof src;
    ssize_t n = udp_recv(us->fd, pkt, sizeof pkt, &src, &sl);
    if(n < 0) return 0; /* EAGAIN: drain selesai */
    e->udp_rx++;
    uint64_t sid, seq; uint8_t type;
    const uint8_t *payload; size_t plen;
    int open_rc = hop_open_ex(&e->wire, !e->cfg->is_server, pkt, (size_t)n,
                &sid, &seq, &type, &payload, &plen,
                plain, sizeof plain);
    if(open_rc != HOP_OPEN_OK){
        if(open_rc == HOP_OPEN_DROP_LEN) e->drop_len++;
        else e->drop_aead++;
        /* anti-probing: silent drop, rate-limited log */
        e->auth_fail++;
        uint64_t t = now_ms();
        if(t - e->auth_fail_log_ms > 60000){
            e->auth_fail_log_ms = t;
            log_always("AUTH_FAIL total=%lu (silent drop)", e->auth_fail);
        }
        return 1;
    }
    if(type < HOP_PKT_KCP || type > HOP_PKT_UDP_FRAG){ e->drop_len++; return 1; }
    session_t *s;
    if(e->cfg->is_server){
        s = find_session(e, sid);
        if(!s){
            if(count_sessions(e) >= e->cfg->max_sessions){
                e->drop_sid++;
                logf_(e, "session cap tercapai (%d)",
                      e->cfg->max_sessions);
                return 1;
            }
            s = new_session(e, sid);
        }
        if(!s) return 1;
    } else {
        s = e->client_sess;
        if(!s || sid != s->sid){ e->drop_sid++; return 1; }
    }
    if(!e->cfg->is_server && s->replay.started &&
       seq > s->replay.highest + 1000000)
        reset_client_session(e);
    if(!hop_replay_check(&s->replay, seq)){
        e->replay_drop++;
        uint64_t t = now_ms();
        if(t - e->replay_log_ms > 60000){
            e->replay_log_ms = t;
            logf_(e, "replay drop total=%lu", e->replay_drop);
        }
        return 1;
    }
    e->last_rx_ms = now_ms();
    if(!s->seen_reply){
        s->seen_reply = 1;
        log_always("SESSION_OK sid=%016llx %s balasan_valid_pertama",
                   (unsigned long long)s->sid,
                   e->cfg->is_server ? "server" : "client");
    }
    /* only now may the peer address move (hop / NAT rebinding) */
    if(e->cfg->is_server){
        memcpy(&s->peer, &src, sl); s->peer_len = sl; s->have_peer = 1;
    }
    s->last_seen_ms = now_ms();
    switch(type){
    case HOP_PKT_KCP:
        for(size_t off = 0; off + 24 <= plen;){ uint8_t cmd = payload[off + 4]; uint32_t seglen = (uint32_t)payload[off + 20] | ((uint32_t)payload[off + 21] << 8) | ((uint32_t)payload[off + 22] << 16) | ((uint32_t)payload[off + 23] << 24); if(cmd == 82){ if(e->udp_tx_err != s->pace_tx_err_seen){ s->pace_tx_err_seen = e->udp_tx_err; s->pace_ack_streak = 0; s->pace_gap_ms = 150; } else if(s->pace_gap_ms > 0 && ++s->pace_ack_streak >= 2){ s->pace_gap_ms /= 2; if(s->pace_gap_ms < 5) s->pace_gap_ms = 0; s->pace_ack_streak = 0; } } if(seglen > plen) break; off += 24 + seglen; } ikcp_input(s->kcp, (const char*)payload, (long)plen);
        drain_kcp(e, s);
        break;
    case HOP_PKT_UDP:
        handle_udp_frame(e, s, payload, plen);
        break;
    case HOP_PKT_UDP_FRAG:
        handle_udp_frag(e, s, payload, plen);
        break;
    case HOP_PKT_PING:
        send_wire(e, s, HOP_PKT_PONG, payload, plen);
        break;
    case HOP_PKT_PONG:
        logf_(e, "pong %zu bytes", plen);
        break;
    default:
        break;
    }
    return 1;
}
static void on_udp_readable(engine_t *e, udpsock_t *us){
    for(int i = 0; i < 64 && !us->ev.dead; i++)
        if(!on_udp_packet(e, us)) break;
}

/* ---- client SOCKS5 ---- */
static void socks_reply(stream_t *st, uint8_t rep, const struct sockaddr *bnd){
    uint8_t r[32]; size_t n;
    r[0] = 5; r[1] = rep; r[2] = 0;
    if(bnd){
        int alen = addr_encode_sockaddr(bnd, r + 3, sizeof r - 3);
        if(alen < 0){ r[3] = 1; memset(r+4, 0, 6); n = 10; }
        else n = 3 + (size_t)alen;
    } else { r[3] = 1; memset(r+4, 0, 6); n = 10; }
    buf_append(&st->out, r, n);
}
static void socks_process(engine_t *e, stream_t *st){
    session_t *s = st->sess;
    for(;;){
        size_t avail = buf_avail(&st->hs);
        const uint8_t *p = st->hs.p ? st->hs.p + st->hs.off : NULL;
        if(st->state == 0){
            if(avail < 2) return;
            if(p[0] != 5){ free_stream(e, s, st); return; }
            if(avail < 2u + p[1]) return;
            buf_consume(&st->hs, 2u + p[1]);
            uint8_t r[2] = {5, 0};
            buf_append(&st->out, r, 2);
            st->state = 1;
            refresh_stream_events(e, st);
        } else if(st->state == 1){
            if(avail < 4) return;
            if(p[0] != 5){ free_stream(e, s, st); return; }
            uint8_t cmd = p[1];
            int used = addr_parse(p + 3, avail - 3, NULL, NULL,
                                  NULL, 0, NULL);
            if(used == -1) return;               /* incomplete */
            if(used < 0){ socks_reply(st, 8, NULL); st->want_close = 1;
                          st->read_eof = 1; refresh_stream_events(e, st); return; }
            uint8_t addr[300];
            memcpy(addr, p + 3, (size_t)used);
            buf_consume(&st->hs, 3 + (size_t)used);
            if(cmd == 1 && addr[0] == 4){        /* CONNECT IPv6: VPS
                IPv4-only, tolak cepat (host unreachable) supaya aplikasi
                langsung fallback IPv4, jangan diteruskan ke server. */
                socks_reply(st, 4, NULL);
                st->want_close = 1; st->read_eof = 1;
                logf_(e, "socks connect ipv6 ditolak (fallback ipv4)");
            } else if(cmd == 1 &&
                      count_streams(s) > e->cfg->max_streams_per_session){
                socks_reply(st, 1, NULL);
                st->want_close = 1; st->read_eof = 1;
            } else if(cmd == 1){                 /* CONNECT */
                st->id = ++e->next_stream_id;
                send_frame(s, FRAME_OPEN, st->id, addr, (size_t)used);
                socks_reply(st, 0, NULL);
                st->state = 2;
                logf_(e, "socks connect stream %u", st->id);
            } else if(cmd == 3 &&
                      count_assocs(s) >= e->cfg->max_udp_assocs_per_session){
                socks_reply(st, 1, NULL);
                st->want_close = 1; st->read_eof = 1;
            } else if(cmd == 3){                 /* UDP ASSOCIATE */
                struct sockaddr_storage ba; socklen_t bl = 0;
                if(resolve_host(e->cfg->listen_host, 0, SOCK_DGRAM, 1,
                                &ba, &bl) != 0){
                    socks_reply(st, 1, NULL); st->want_close = 1;
                    st->read_eof = 1; refresh_stream_events(e, st); return;
                }
                int fd = socket(ba.ss_family, SOCK_DGRAM, 0);
                if(fd < 0 || bind(fd, (void*)&ba, bl) != 0){
                    if(fd >= 0) close(fd);
                    socks_reply(st, 1, NULL); st->want_close = 1;
                    st->read_eof = 1; refresh_stream_events(e, st); return;
                }
                struct sockaddr_storage bound; socklen_t bdl = sizeof bound;
                getsockname(fd, (void*)&bound, &bdl);
                assoc_t *a = new_assoc(e, s, fd, ++e->next_assoc_id);
                if(!a){ close(fd); free_stream(e, s, st); return; }
                a->ctrl = st; st->assoc = a;
                socks_reply(st, 0, (void*)&bound);
                st->state = 3;
                logf_(e, "socks udp assoc %u", a->id);
            } else {
                socks_reply(st, 7, NULL);
                st->want_close = 1; st->read_eof = 1;
            }
            refresh_stream_events(e, st);
            /* leftover handshake bytes are stream data */
            if(st->state == 2 && buf_avail(&st->hs)){
                send_frame(s, FRAME_DATA, st->id,
                           st->hs.p + st->hs.off, buf_avail(&st->hs));
                buf_consume(&st->hs, buf_avail(&st->hs));
            }
            return;
        } else return;
    }
}
static void on_stream_writable(engine_t *e, stream_t *st);
static void on_stream_readable(engine_t *e, stream_t *st, uint32_t re){
    if(st->connecting){ on_stream_writable(e, st); return; }
    /* backpressure sebelum recv: jangan tarik data dari socket kalau
     * antrean KCP sudah dalam; epoll level-trigger + tick akan
     * membuka lagi saat waitsnd turun. */
    if(st->state == 2 && ikcp_waitsnd(st->sess->kcp) > KCP_PAUSE_WAITSND){
        if(!st->paused){ st->paused = 1; refresh_stream_events(e, st); }
        return;
    }
    uint8_t buf[32768];
    ssize_t n = recv(st->fd, buf, sizeof buf, 0);
    session_t *s = st->sess;
    if(n < 0){
        if(errno == EAGAIN || errno == EWOULDBLOCK) return;
        n = 0;
    }
    if(n == 0){
        if(st->state == 2 && (re & (EPOLLHUP | EPOLLERR))){
            /* Tutup penuh (bukan half-close): peer lokal hilang. */
            st->close_reason = "local_hup";
            log_always("LOCAL_HUP stream %u local_rx=%llu frame_rx=%llu",
                       st->id, st->bytes_local_rx, st->bytes_frame_rx);
            close_stream_notify(e, s, st);
            return;
        }
        st->read_eof = 1;
        if(st->state == 2){
            /* Half-close: beri tahu peer, tapi jalur balasan tetap
             * hidup sampai PEER_CLOSE. Dulu di sini free_stream()
             * langsung -> balasan hilang, curl Empty reply. */
            log_always("LOCAL_EOF stream %u local_rx=%llu frame_rx=%llu",
                       st->id, st->bytes_local_rx, st->bytes_frame_rx);
            if(!st->close_sent){
                send_frame(s, FRAME_CLOSE, st->id, NULL, 0);
                st->close_sent = 1;
            }
            maybe_close_stream(e, s, st);
        } else if(buf_avail(&st->out) && st->state != 3){
            st->want_close = 1; refresh_stream_events(e, st);
        } else free_stream(e, s, st);
        return;
    }
    st->bytes_local_rx += (unsigned long long)n;
    if(!e->cfg->is_server && st->state < 2){
        if(buf_avail(&st->hs) + (size_t)n > 1024){
            free_stream(e, s, st); return; /* greeting tak selesai */
        }
        buf_append(&st->hs, buf, (size_t)n);
        socks_process(e, st);
        return;
    }
    if(st->state == 3) return; /* udp control: discard */
    size_t off = 0;
    while(off < (size_t)n){
        size_t chunk = (size_t)n - off;
        if(chunk > 16384) chunk = 16384;
        send_frame(s, FRAME_DATA, st->id, buf + off, chunk);
        off += chunk;
    }
}
static void on_stream_writable(engine_t *e, stream_t *st){
    session_t *s = st->sess;
    if(st->connecting){
        int err = 0; socklen_t el = sizeof err;
        getsockopt(st->fd, SOL_SOCKET, SO_ERROR, &err, &el);
        st->connecting = 0;
        if(err != 0){
            /* coba alamat berikutnya (mis. ::1 gagal -> 127.0.0.1) */
            struct addrinfo *ai = st->addr_cur ? st->addr_cur->ai_next : NULL;
            int ok = 0;
            while(ai){
                int fd = socket(ai->ai_family, SOCK_STREAM, 0);
                if(fd < 0){ ai = ai->ai_next; continue; }
                set_nonblock(fd);
                int rc = connect(fd, ai->ai_addr, ai->ai_addrlen);
                if(rc == 0 || errno == EINPROGRESS){
                    epoll_ctl(e->ep, EPOLL_CTL_DEL, st->fd, NULL);
                    close(st->fd); st->fd = fd; st->addr_cur = ai;
                    st->connecting = (rc != 0);
                    st->events = EPOLLRDHUP | EPOLLOUT;
                    ep_add(e, fd, &st->ev, st->events);
                    ok = 1; break;
                }
                close(fd); ai = ai->ai_next;
            }
            if(!ok){
                log_always("stream %u connect gagal errno=%d", st->id, err);
                close_stream_notify(e, s, st);
            }
            else refresh_stream_events(e, st);
            return;
        }
        log_always("CONNECT_OK stream %u out_pending=%zu",
                   st->id, buf_avail(&st->out));
        maybe_close_stream(e, s, st);
        return;
    }
    while(buf_avail(&st->out)){
        ssize_t n = send(st->fd, st->out.p + st->out.off,
                         buf_avail(&st->out), MSG_NOSIGNAL);
        if(n < 0){
            if(errno == EAGAIN || errno == EWOULDBLOCK) break;
            st->close_reason = "write_err";
            log_always("WRITE_ERR stream %u errno=%d", st->id, errno);
            close_stream_notify(e, s, st); return;
        }
        st->bytes_local_tx += (unsigned long long)n;
        buf_consume(&st->out, (size_t)n);
    }
    maybe_close_stream(e, s, st);
}
static void on_listener(engine_t *e){
    for(;;){
        int fd = accept(e->listener_fd, NULL, NULL);
        if(fd < 0) return;
        if(!e->client_sess ||
           count_streams(e->client_sess) >
               e->cfg->max_streams_per_session){
            close(fd); continue;
        }
        stream_t *st = new_stream(e, e->client_sess, fd, 0);
        if(!st){ close(fd); continue; }
        st->state = 0;
    }
}

/* ---- port hopping / keepalive / tick ---- */
static udpsock_t *new_udp_sock(engine_t *e, int family){
    int fd = socket(family, SOCK_DGRAM, 0);
    if(fd < 0) return NULL;
    if(g_protect_cb && !e->cfg->is_server && !g_protect_cb(fd)){ close(fd); return NULL; }
    int bufsz = 4 * 1024 * 1024;
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &bufsz, sizeof bufsz);
    setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &bufsz, sizeof bufsz);
    set_nonblock(fd);
    udpsock_t *us = calloc(1, sizeof *us);
    if(!us){ close(fd); return NULL; }
    us->ev.kind = EV_UDP; us->ev.obj = us; us->fd = fd;
    us->next = e->socks; e->socks = us;
    ep_add(e, fd, &us->ev, EPOLLIN);
    return us;
}
static void schedule_hop(engine_t *e){
    if(e->cfg->fixed_port > 0){
        e->next_hop_ms = UINT64_MAX; e->hop_quota = 1L<<30;
        e->bytes_since_hop = 0; return;
    }
    e->next_hop_ms = now_ms() + rand_range_or(
        (uint32_t)e->cfg->hop_ms_min, (uint32_t)e->cfg->hop_ms_max,
        (uint32_t)e->cfg->hop_ms_min);
    e->hop_quota = (long)rand_range_or(
        (uint32_t)e->cfg->hop_bytes_min, (uint32_t)e->cfg->hop_bytes_max,
        (uint32_t)e->cfg->hop_bytes_min);
    e->bytes_since_hop = 0;
}
static void do_hop(engine_t *e){
    if(e->cfg->fixed_port > 0) return; /* tanpa hop, tanpa rebind */
    int port = e->dest_port;
    for(int i = 0; i < 16 && port == e->dest_port; i++)
        port = (int)rand_range_or((uint32_t)e->cfg->port_lo,
                                  (uint32_t)e->cfg->port_hi,
                                  (uint32_t)e->dest_port);
    e->dest_port = port;
    set_port(&e->server_addr, port);
    if(e->cfg->rebind_local){
        udpsock_t *ns = new_udp_sock(e, e->server_addr.ss_family);
        if(ns){
            e->cur_sock->expiry_ms = now_ms() + 3000; /* make-before-break */
            e->cur_sock = ns;
        }
    }
    schedule_hop(e);
    /* probe on the new port so the server moves the session mapping now */
    uint8_t ts[8]; uint64_t t = now_ms();
    for(int i = 7; i >= 0; i--){ ts[i] = (uint8_t)t; t >>= 8; }
    send_wire(e, e->client_sess, HOP_PKT_PING, ts, sizeof ts);
    logf_(e, "hop -> port %d", port);
}
/* Dead-peer recovery (client): server restart / sesi server hilang
 * membuat KCP lama tidak bisa lanjut (conv + sn state beda). Rotasi
 * ke Session ID baru dari CSPRNG, reset replay + KCP, tutup stream
 * lama (aplikasi reconnect), listener SOCKS tetap hidup. */
/* Server restart terdeteksi dari lonjakan seq s->c (basis waktu):
 * reset KCP+replay lokal, Session ID tetap (tidak makan slot sesi
 * baru di server), stream lama ditutup. */
static void reset_client_session(engine_t *e){
    session_t *s = e->client_sess;
    if(!s) return;
    while(s->streams) free_stream(e, s, s->streams);
    while(s->assocs) free_assoc(e, s, s->assocs);
    ikcp_release(s->kcp);
    uint32_t conv = (uint32_t)(s->sid ^ (s->sid >> 32));
    s->kcp = ikcp_create(conv, s);
    if(s->kcp){
        s->kcp->output = kcp_output;
        ikcp_setmtu(s->kcp, e->cfg->kcp_mtu);
        ikcp_wndsize(s->kcp, e->cfg->kcp_sndwnd, e->cfg->kcp_rcvwnd);
        ikcp_nodelay(s->kcp, e->cfg->kcp_nodelay, e->cfg->kcp_interval,
                     e->cfg->kcp_resend, e->cfg->kcp_nc);
    }
    s->kcp_in.off = s->kcp_in.len = 0;
    s->seen_reply = 0; s->pace_gap_ms = 150; s->pace_next_ms = 0; s->pace_ack_streak = 0; pace_purge_session(e, s->sid);
    memset(&s->replay, 0, sizeof s->replay);
    logf_(e, "sesi direset (server restart terdeteksi)");
}
static void rotate_client_session(engine_t *e){
    log_udp_stats(e); /* bukti sebelum sid lama dibuang */
    uint64_t sid = 0;
    if(hop_random_u64(&sid) != 0 || !sid){
        logf_(e, "rotasi sesi gagal: CSPRNG");
        e->last_rx_ms = now_ms(); /* coba lagi periode berikutnya */
        return;
    }
    session_t *old = e->client_sess;
    uint64_t seq_out = old ? old->seq_out : 0;
    if(old) free_session(e, old);
    e->client_sess = new_session(e, sid);
    if(!e->client_sess){ e->last_rx_ms = now_ms(); return; }
    e->client_sess->seq_out = seq_out; e->hello_tries = 1; e->next_hello_ms = now_ms() + (uint64_t)rand_range_or(300, 500, 400);
    e->last_rx_ms = now_ms();
    uint8_t ts[8] = {0};
    send_wire(e, e->client_sess, HOP_PKT_PING, ts, sizeof ts);
    logf_(e, "sesi dirotasi (dead peer) sid=%016llx",
          (unsigned long long)sid);
}
/* Timeout epoll dinamis: deadline terdekat dari KCP aktif
 * (ikcp_check hanya bila ada antrean/ack), hop, keepalive,
 * dead-peer, expiry socket lama, cleanup sesi. Idle total bisa
 * tidur sampai 1000 ms, bukan polling 5 ms. */
static int epoll_timeout_ms(engine_t *e){
    uint64_t t = now_ms();
    uint64_t best = t + 1000; if (e->pace_head && t + 1 < best) best = t + 1;
    for(session_t *s = e->sessions; s; s = s->next){
        if(s->kcp && (ikcp_waitsnd(s->kcp) > 0 || s->kcp->ackcount > 0)){
            IUINT32 next = ikcp_check(s->kcp, (IUINT32)t);
            int32_t delta = (int32_t)(next - (IUINT32)t);
            uint64_t when = delta <= 0 ? t : t + (uint64_t)delta;
            if(when < best) best = when;
        }
        if(e->cfg->is_server && e->cfg->session_timeout_s > 0){
            uint64_t when = s->last_seen_ms +
                (uint64_t)e->cfg->session_timeout_s * 1000;
            if(when < best) best = when;
        }
    }
    if(!e->cfg->is_server){
        if(e->next_stats_ms && e->next_stats_ms < best)
            best = e->next_stats_ms;
        if(e->cfg->fixed_port <= 0 && e->next_hop_ms < best) best = e->next_hop_ms;
        if(e->next_keepalive_ms < best){ best = e->next_keepalive_ms; } if(e->client_sess && !e->client_sess->seen_reply && e->hello_tries < 30 && e->next_hello_ms && e->next_hello_ms < best){ best = e->next_hello_ms; }
        uint64_t dead = e->last_rx_ms + (uint64_t)e->cfg->dead_peer_ms;
        if(dead < best) best = dead;
        for(udpsock_t *us = e->socks; us; us = us->next)
            if(us->expiry_ms && us->expiry_ms < best) best = us->expiry_ms;
    }
    if(best <= t) return 0;
    uint64_t d = best - t;
    return d > 1000 ? 1000 : (int)d;
}
static void hello_retry(engine_t *e){ if(!e->client_sess || e->client_sess->seen_reply || e->hello_tries >= 30) return; uint64_t t = now_ms(); if(e->next_hello_ms == 0){ e->next_hello_ms = t + (uint64_t)rand_range_or(300, 500, 400); return; } if(t < e->next_hello_ms) return; uint8_t ts[8]; uint64_t tt = t; for(int i = 7; i >= 0; i--){ ts[i] = (uint8_t)tt; tt = tt / 256; }send_wire(e, e->client_sess, HOP_PKT_PING, ts, sizeof ts); e->hello_tries++; e->next_hello_ms = t + (uint64_t)rand_range_or(300, 500, 400); } static void tick(engine_t *e){
    uint64_t t = now_ms();
    pace_drain(e); /* KCP update + drain + flow-control pause */
    for(session_t *s = e->sessions; s; s = s->next){
        ikcp_update(s->kcp, (IUINT32)t);
        drain_kcp(e, s);
    }
    for(session_t *s = e->sessions; s; s = s->next){
        int pause = ikcp_waitsnd(s->kcp) > KCP_PAUSE_WAITSND;
        for(stream_t *st = s->streams; st; st = st->next){
            if(st->state == 2 && st->paused != pause){
                st->paused = pause;
                refresh_stream_events(e, st);
            }
        }
    }
    for(session_t *s = e->sessions; s; s = s->next){
        assoc_t *a = s->assocs;
        while(a){
            assoc_t *next = a->next;
            if(t - a->last_seen_ms > 120000 && !a->ctrl)
                free_assoc(e, s, a);
            a = next;
        }
    }
    if(!e->cfg->is_server){
        if(e->next_stats_ms && t >= e->next_stats_ms){
            log_udp_stats(e);
            e->next_stats_ms = t + 5000;
        }
        if(e->client_sess && t - e->last_rx_ms >=
               (uint64_t)e->cfg->dead_peer_ms &&
           e->last_tx_ms > e->last_rx_ms)
            rotate_client_session(e);
        if(e->cfg->fixed_port <= 0 &&
           (t >= e->next_hop_ms || e->bytes_since_hop >= e->hop_quota))
            do_hop(e);
        if(t >= e->next_keepalive_ms){
            if(t - e->last_tx_ms >= (uint64_t)e->cfg->keepalive_ms_min){
                uint8_t ts[8]; uint64_t v = t;
                for(int i = 7; i >= 0; i--){ ts[i] = (uint8_t)v; v >>= 8; }
                send_wire(e, e->client_sess, HOP_PKT_PING, ts, sizeof ts);
            }
            e->next_keepalive_ms = t + rand_range_or(
                (uint32_t)e->cfg->keepalive_ms_min,
                (uint32_t)e->cfg->keepalive_ms_max,
                (uint32_t)e->cfg->keepalive_ms_min);
        }
        /* expire old local sockets */
        udpsock_t **pp = &e->socks;
        while(*pp){
            udpsock_t *us = *pp;
            if(us->expiry_ms && t >= us->expiry_ms && us != e->cur_sock){
                *pp = us->next;
                us->ev.dead = 1; us->ev.gen++;
                epoll_ctl(e->ep, EPOLL_CTL_DEL, us->fd, NULL);
                close(us->fd); us->fd = -1;
                defer_free(e, us);
            } else pp = &us->next;
        }
    } else {
        /* idle session cleanup */
        uint64_t limit = (uint64_t)e->cfg->session_timeout_s * 1000;
        session_t *s = e->sessions;
        while(s){
            session_t *next = s->next;
            if(limit && t - s->last_seen_ms > limit){
                logf_(e, "session %016llx idle cleanup",
                      (unsigned long long)s->sid);
                free_session(e, s);
            }
            s = next;
        }
    }
}

/* ---- run ---- */
int hop_run(const hop_config *cfg){
    if(!cfg->have_psk){ fprintf(stderr, "psk belum diset (64 hex)\n"); return 2; }
    if(cfg->wire.mtu < 256 || cfg->wire.mtu > 1280){
        fprintf(stderr, "mtu harus 256..1280\n"); return 2;
    }
    if(cfg->kcp_mtu < 128 || cfg->max_sessions < 1 ||
       cfg->max_streams_per_session < 1 ||
       cfg->max_udp_assocs_per_session < 1){
        fprintf(stderr, "config batas tidak valid\n"); return 2;
    }
    if(cfg->kcp_mtu + (int)HOP_OVERHEAD + (int)cfg->wire.prefix_len > cfg->wire.mtu){
        fprintf(stderr, "kcp_mtu + overhead > mtu\n"); return 2;
    }
    engine_t e; memset(&e, 0, sizeof e);
    e.cfg = cfg; e.wire = cfg->wire;
    hop_wire_init(&e.wire, cfg->psk);
    e.ep = epoll_create1(0);
    if(e.ep < 0){ perror("epoll_create1"); return 1; }
    e.dns_event_fd = -1; e.listener_fd = -1;
    e.last_rx_ms = now_ms();
    /* g_stop TIDAK direset di sini: stop yang diminta sebelum
     * thread masuk hop_run harus tetap berlaku. JNI memanggil
     * hop_clear_stop() sebelum membuat thread. */
    signal(SIGINT, on_signal); signal(SIGTERM, on_signal);
    signal(SIGPIPE, SIG_IGN);

    if(cfg->is_server){
        struct sockaddr_storage sa; memset(&sa, 0, sizeof sa); socklen_t sl = 0;
        if(resolve_host(cfg->listen_host, cfg->listen_port, SOCK_DGRAM, 1,
                        &sa, &sl) != 0){
            fprintf(stderr, "listen addr gagal\n"); return 1;
        }
        udpsock_t *us = new_udp_sock(&e, sa.ss_family);
        if(!us){ perror("socket"); return 1; }
        int one = 1;
        setsockopt(us->fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
        if(bind(us->fd, (void*)&sa, sl) != 0){ perror("bind udp"); return 1; }
        e.cur_sock = us;
        if(dns_start(&e) != 0){
            fprintf(stderr, "resolver worker gagal start\n");
            close(us->fd); free(us); close(e.ep); return 1;
        }
        fprintf(stderr, "[hop] server udp %s:%d fixed %d hop-range %d-%d mtu %d\n",
                cfg->listen_host, cfg->listen_port, cfg->fixed_port,
                cfg->port_lo, cfg->port_hi, cfg->wire.mtu);
    } else {
        if(!cfg->server_host[0]){ fprintf(stderr, "server belum diset\n"); return 2; }
        e.dest_port = cfg->fixed_port > 0 ? cfg->fixed_port :
            (int)rand_range_or((uint32_t)cfg->port_lo,
                                         (uint32_t)cfg->port_hi,
                                         (uint32_t)cfg->port_lo);
        if(resolve_host(cfg->server_host, e.dest_port, SOCK_DGRAM, 0,
                        &e.server_addr, &e.server_len) != 0){
            fprintf(stderr, "resolve server gagal: %s\n", cfg->server_host);
            return 1;
        }
        udpsock_t *us = new_udp_sock(&e, e.server_addr.ss_family);
        if(!us){ perror("socket"); return 1; }
        e.cur_sock = us;
        uint64_t sid = 0;
        if(hop_random_u64(&sid) != 0 || !sid){
            fprintf(stderr, "CSPRNG gagal buat session id\n");
            close(us->fd); free(us); close(e.ep); return 1;
        }
        e.client_sess = new_session(&e, sid);
        if(!e.client_sess) return 1;
        /* SOCKS5 listener */
        struct sockaddr_storage sa; memset(&sa, 0, sizeof sa); socklen_t sl = 0;
        if(resolve_host(cfg->listen_host, cfg->listen_port, SOCK_STREAM, 1,
                        &sa, &sl) != 0){
            fprintf(stderr, "socks addr gagal\n"); return 1;
        }
        e.listener_fd = socket(sa.ss_family, SOCK_STREAM, 0);
        int one = 1;
        setsockopt(e.listener_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
        if(bind(e.listener_fd, (void*)&sa, sl) != 0 ||
           listen(e.listener_fd, 128) != 0){ perror("socks bind"); return 1; }
        set_nonblock(e.listener_fd);
        e.listener_ev.kind = EV_LISTENER; e.listener_ev.obj = &e;
        ep_add(&e, e.listener_fd, &e.listener_ev, EPOLLIN);
        schedule_hop(&e);
        e.last_tx_ms = now_ms();
        e.next_keepalive_ms = e.last_tx_ms + rand_range_or(
            (uint32_t)cfg->keepalive_ms_min, (uint32_t)cfg->keepalive_ms_max,
            (uint32_t)cfg->keepalive_ms_min);
        e.next_stats_ms = now_ms() + 5000; e.hello_tries = 1; e.next_hello_ms = now_ms() + (uint64_t)rand_range_or(300, 500, 400);
        /* hello ping so server learns the session immediately */
        uint8_t ts[8] = {0};
        send_wire(&e, e.client_sess, HOP_PKT_PING, ts, sizeof ts);
        if(cfg->fixed_port > 0)
            fprintf(stderr, "[hop] client socks %s:%d -> %s fixed udp %d (tanpa hop/rebind) sni=%s allow_insecure=%d\n",
                    cfg->listen_host, cfg->listen_port, cfg->server_host,
                    e.dest_port, cfg->sni[0] ? cfg->sni : "-",
                    cfg->allow_insecure);
        else
            fprintf(stderr, "[hop] client socks %s:%d -> %s hop %d-%d (awal %d)\n",
                    cfg->listen_host, cfg->listen_port, cfg->server_host,
                    cfg->port_lo, cfg->port_hi, e.dest_port);
    }

    struct epoll_event events[128];
    while(!g_stop){
        int n = epoll_wait(e.ep, events, 128, epoll_timeout_ms(&e));
        for(int i = 0; i < n; i++){
            ev_t *ev = events[i].data.ptr;
            uint32_t re = events[i].events;
            if(ev->dead) continue; /* ditutup di batch ini: lewati */
            switch(ev->kind){
            case EV_LISTENER: on_listener(&e); break;
            case EV_DNS: on_dns_results(&e); break;
            case EV_UDP: on_udp_readable(&e, ev->obj); break;
            case EV_ASSOC: on_assoc_readable(&e, ev->obj); break;
            case EV_STREAM: {
                stream_t *st = ev->obj;
                if(re & (EPOLLIN | EPOLLRDHUP | EPOLLHUP | EPOLLERR))
                    on_stream_readable(&e, st, re);
                if(!st->ev.dead && (re & EPOLLOUT))
                    on_stream_writable(&e, st);
                break;
            }
            }
        }
        flush_graveyard(&e);
        tick(&e); hello_retry(&e);
        flush_graveyard(&e);
    }
    fprintf(stderr, "[hop] stop auth_fail=%lu\n", e.auth_fail);
    dns_stop(&e);
    while(e.pace_head){ pace_pkt_t *pp = e.pace_head; e.pace_head = pp->next; free(pp); } while(e.sessions) free_session(&e, e.sessions);
    flush_graveyard(&e);
    while(e.socks){
        udpsock_t *us = e.socks; e.socks = us->next;
        if(us->fd >= 0) close(us->fd);
        free(us);
    }
    if(e.listener_fd > 0) close(e.listener_fd);
    close(e.ep);
    return 0;
}

int hop_run_config_file(const char *path, int is_server){
    hop_config cfg;
    hop_config_defaults(&cfg, is_server);
    if(hop_config_load_file(&cfg, path) != 0){
        fprintf(stderr, "config gagal dibaca: %s\n", path);
        return 2;
    }
    return hop_run(&cfg);
}
