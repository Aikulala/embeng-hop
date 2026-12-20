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
#include <sys/epoll.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define FRAME_OPEN 1
#define FRAME_DATA 2
#define FRAME_CLOSE 3
#define MAX_STREAM_OUT (4u*1024*1024)
#define KCP_PAUSE_WAITSND 512

enum ev_kind { EV_LISTENER, EV_UDP, EV_STREAM, EV_ASSOC };
typedef struct { int kind; void *obj; } ev_t;
typedef struct { uint8_t *p; size_t len, cap, off; } buf_t;

typedef struct engine engine_t;
typedef struct session session_t;
typedef struct stream stream_t;
typedef struct assoc assoc_t;

struct stream {
    ev_t ev; int fd; uint32_t id; session_t *sess;
    int state;          /* client: 0 greet 1 request 2 established 3 udp-ctrl */
    int connecting;     /* server target connect in progress */
    int read_eof, want_close, paused;
    int events;         /* currently registered epoll events */
    buf_t hs;           /* socks handshake bytes */
    struct addrinfo *addrs, *addr_cur; /* server domain fallback */
    buf_t out;          /* to TCP peer */
    assoc_t *assoc;     /* client udp-associate control */
    stream_t *next;
};
struct assoc {
    ev_t ev; int fd; uint32_t id; session_t *sess;
    struct sockaddr_storage app; socklen_t app_len; int have_app;
    stream_t *ctrl;
    assoc_t *next;
};
struct session {
    uint64_t sid; ikcpcb *kcp; hop_replay replay; uint64_t seq_out;
    struct sockaddr_storage peer; socklen_t peer_len; int have_peer;
    buf_t kcp_in;
    stream_t *streams; assoc_t *assocs;
    uint64_t last_seen_ms;
    engine_t *eng;
    session_t *next;
};
typedef struct udpsock {
    ev_t ev; int fd; uint64_t expiry_ms; /* 0 = current */
    struct udpsock *next;
} udpsock_t;
struct engine {
    const hop_config *cfg;
    hop_wire_cfg wire;
    int ep;
    ev_t listener_ev; int listener_fd;
    udpsock_t *socks; udpsock_t *cur_sock;
    session_t *sessions; session_t *client_sess;
    struct sockaddr_storage server_addr; socklen_t server_len;
    int dest_port;
    uint64_t next_hop_ms; long hop_quota; long bytes_since_hop;
    uint64_t last_tx_ms, next_keepalive_ms;
    uint32_t next_stream_id, next_assoc_id;
    unsigned long auth_fail; uint64_t auth_fail_log_ms;
};

static volatile sig_atomic_t g_stop;
static int (*g_protect_cb)(int fd);
void hop_request_stop(void){ g_stop = 1; }
void hop_set_protect_cb(int (*cb)(int fd)){ g_protect_cb = cb; }
static void on_signal(int s){ (void)s; g_stop = 1; }

static uint64_t now_ms(void){
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}
static void logf_(engine_t *e, const char *fmt, ...){
    if(!e->cfg->verbose) return;
    va_list ap; va_start(ap, fmt);
    fprintf(stderr, "[hop] "); vfprintf(stderr, fmt, ap); fputc('\n', stderr);
    va_end(ap);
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
/* Returns consumed bytes or -1 (incomplete/bad). Fills sa if non-NULL
 * (domain names resolved synchronously; brief block, noted in README). */
static int addr_decode(const uint8_t *p, size_t len, int socktype,
                       struct sockaddr_storage *sa, socklen_t *sa_len){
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
        return 19;
    }
    if(p[0] == 3){
        if(len < 2) return -1;
        size_t dl = p[1];
        if(len < 2 + dl + 2) return -1;
        if(sa){
            char host[256], port[8];
            memcpy(host, p+2, dl); host[dl] = 0;
            snprintf(port, sizeof port, "%u", get16b(p+2+dl));
            struct addrinfo hints = { .ai_family = AF_UNSPEC, .ai_socktype = socktype };
            struct addrinfo *res = NULL;
            if(getaddrinfo(host, port, &hints, &res) != 0 || !res) return -2;
            memcpy(sa, res->ai_addr, res->ai_addrlen);
            *sa_len = (socklen_t)res->ai_addrlen;
            freeaddrinfo(res);
        }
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
static void send_wire(engine_t *e, session_t *s, uint8_t type,
                      const uint8_t *payload, size_t len){
    uint8_t pkt[HOP_MAX_DATAGRAM];
    int n = hop_seal(&e->wire, !e->cfg->is_server, s->sid, ++s->seq_out,
                     type, payload, len, pkt, sizeof pkt);
    if(n < 0){ logf_(e, "seal failed len=%zu", len); return; }
    const struct sockaddr *dst; socklen_t dl;
    if(e->cfg->is_server){
        if(!s->have_peer) return;
        dst = (void*)&s->peer; dl = s->peer_len;
    } else {
        dst = (void*)&e->server_addr; dl = e->server_len;
    }
    ssize_t sent = sendto(e->cur_sock->fd, pkt, (size_t)n, 0, dst, dl);
    if(sent > 0){
        e->last_tx_ms = now_ms();
        e->bytes_since_hop += sent;
    }
}
static int kcp_output(const char *buf, int len, ikcpcb *kcp, void *user){
    (void)kcp;
    session_t *s = user;
    send_wire(s->eng, s, HOP_PKT_KCP, (const uint8_t*)buf, (size_t)len);
    return 0;
}
static void send_frame(session_t *s, uint8_t ftype, uint32_t id,
                       const uint8_t *payload, size_t len){
    uint8_t hdr[7];
    hdr[0] = ftype; put32(hdr+1, id); put16b(hdr+5, (uint16_t)len);
    /* ikcp_send copies; header+payload as one message via temp buffer */
    uint8_t *tmp = malloc(7 + len);
    if(!tmp) return;
    memcpy(tmp, hdr, 7);
    if(len) memcpy(tmp+7, payload, len);
    ikcp_send(s->kcp, (const char*)tmp, (int)(7 + len));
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
    int ev = EPOLLRDHUP;
    if(!st->read_eof && !st->connecting && !st->paused) ev |= EPOLLIN;
    if(st->connecting || buf_avail(&st->out)) ev |= EPOLLOUT;
    if(ev != st->events){
        struct epoll_event ee = { .events = (uint32_t)ev, .data.ptr = &st->ev };
        epoll_ctl(e->ep, EPOLL_CTL_MOD, st->fd, &ee);
        st->events = ev;
    }
}
static void free_assoc(engine_t *e, session_t *s, assoc_t *a){
    assoc_t **pp = &s->assocs;
    while(*pp && *pp != a) pp = &(*pp)->next;
    if(*pp) *pp = a->next;
    if(a->ctrl) a->ctrl->assoc = NULL;
    epoll_ctl(e->ep, EPOLL_CTL_DEL, a->fd, NULL);
    close(a->fd); free(a);
}
static void free_stream(engine_t *e, session_t *s, stream_t *st){
    stream_t **pp = &s->streams;
    while(*pp && *pp != st) pp = &(*pp)->next;
    if(*pp) *pp = st->next;
    if(st->assoc){ assoc_t *a = st->assoc; st->assoc = NULL; a->ctrl = NULL;
                    free_assoc(e, s, a); }
    epoll_ctl(e->ep, EPOLL_CTL_DEL, st->fd, NULL);
    close(st->fd);
    if(st->addrs) freeaddrinfo(st->addrs);
    free(st->hs.p); free(st->out.p); free(st);
}
static stream_t *new_stream(engine_t *e, session_t *s, int fd, uint32_t id){
    stream_t *st = calloc(1, sizeof *st);
    if(!st) return NULL;
    st->ev.kind = EV_STREAM; st->ev.obj = st;
    st->fd = fd; st->id = id; st->sess = s; st->state = 2;
    set_nonblock(fd);
    int one = 1; setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    st->next = s->streams; s->streams = st;
    st->events = EPOLLIN | EPOLLRDHUP;
    ep_add(e, fd, &st->ev, st->events);
    return st;
}
static assoc_t *new_assoc(engine_t *e, session_t *s, int fd, uint32_t id){
    assoc_t *a = calloc(1, sizeof *a);
    if(!a) return NULL;
    a->ev.kind = EV_ASSOC; a->ev.obj = a;
    a->fd = fd; a->id = id; a->sess = s;
    set_nonblock(fd);
    a->next = s->assocs; s->assocs = a;
    ep_add(e, fd, &a->ev, EPOLLIN);
    return a;
}
static void close_stream_notify(engine_t *e, session_t *s, stream_t *st){
    send_frame(s, FRAME_CLOSE, st->id, NULL, 0);
    free_stream(e, s, st);
}

/* server: OPEN frame -> connect target */
static void handle_open(engine_t *e, session_t *s, uint32_t id,
                        const uint8_t *payload, size_t len){
    if(find_stream(s, id)) return;
    struct sockaddr_storage sa; socklen_t sl = 0;
    int used = addr_decode(payload, len, SOCK_STREAM, &sa, &sl);
    if(used < 0 || (size_t)used != len){
        send_frame(s, FRAME_CLOSE, id, NULL, 0); return;
    }
    int fd = -1, rc = -1;
    struct addrinfo *pending_addrs = NULL, *pending_cur = NULL;
    if(payload[0] == 3){
        /* domain: coba semua hasil resolve (localhost bisa ::1 duluan) */
        char host[256], port[8];
        size_t dl = payload[1];
        memcpy(host, payload + 2, dl); host[dl] = 0;
        snprintf(port, sizeof port, "%u", get16b(payload + 2 + dl));
        struct addrinfo hints = { .ai_family = AF_UNSPEC,
                                  .ai_socktype = SOCK_STREAM };
        struct addrinfo *res = NULL;
        if(getaddrinfo(host, port, &hints, &res) == 0){
            for(struct addrinfo *ai = res; ai; ai = ai->ai_next){
                fd = socket(ai->ai_family, SOCK_STREAM, 0);
                if(fd < 0) continue;
                set_nonblock(fd);
                rc = connect(fd, ai->ai_addr, ai->ai_addrlen);
                if(rc == 0 || errno == EINPROGRESS){
                    /* tandai posisi untuk fallback async */
                    pending_addrs = res; pending_cur = ai;
                    break;
                }
                close(fd); fd = -1; rc = -1;
            }
        }
        if(fd < 0){ if(res) freeaddrinfo(res);
                    send_frame(s, FRAME_CLOSE, id, NULL, 0); return; }
        pending_addrs = res;
    } else {
        fd = socket(sa.ss_family, SOCK_STREAM, 0);
        if(fd < 0){ send_frame(s, FRAME_CLOSE, id, NULL, 0); return; }
        set_nonblock(fd);
        rc = connect(fd, (void*)&sa, sl);
    }
    stream_t *st = new_stream(e, s, fd, id);
    if(!st){ close(fd); if(pending_addrs) freeaddrinfo(pending_addrs);
             send_frame(s, FRAME_CLOSE, id, NULL, 0); return; }
    st->addrs = pending_addrs;
    st->addr_cur = pending_cur;
    if(rc != 0 && errno == EINPROGRESS) st->connecting = 1;
    else if(rc != 0){ close_stream_notify(e, s, st); return; }
    refresh_stream_events(e, st);
    logf_(e, "stream %u open", id);
}
static void handle_frame(engine_t *e, session_t *s, uint8_t ftype, uint32_t id,
                         const uint8_t *payload, size_t len){
    if(ftype == FRAME_OPEN){
        if(e->cfg->is_server) handle_open(e, s, id, payload, len);
    } else if(ftype == FRAME_DATA){
        stream_t *st = find_stream(s, id);
        if(!st) return;
        if(buf_avail(&st->out) + len > MAX_STREAM_OUT){
            close_stream_notify(e, s, st); return;
        }
        buf_append(&st->out, payload, len);
        refresh_stream_events(e, st);
    } else if(ftype == FRAME_CLOSE){
        stream_t *st = find_stream(s, id);
        if(!st) return;
        if(buf_avail(&st->out)){ st->want_close = 1; st->read_eof = 1;
                                 refresh_stream_events(e, st); }
        else free_stream(e, s, st);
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
static void handle_udp_frame(engine_t *e, session_t *s,
                             const uint8_t *p, size_t len){
    if(len < 4) return;
    uint32_t id = get32(p);
    if(e->cfg->is_server){
        struct sockaddr_storage sa; socklen_t sl = 0;
        int used = addr_decode(p + 4, len - 4, SOCK_DGRAM, &sa, &sl);
        if(used < 0 || 4 + (size_t)used > len) return;
        assoc_t *a = find_assoc(s, id);
        if(!a){
            int fd = socket(sa.ss_family, SOCK_DGRAM, 0);
            if(fd < 0) return;
            a = new_assoc(e, s, fd, id);
            if(!a){ close(fd); return; }
        }
        sendto(a->fd, p + 4 + used, len - 4 - (size_t)used, 0, (void*)&sa, sl);
    } else {
        assoc_t *a = find_assoc(s, id);
        if(!a || !a->have_app) return;
        int used = addr_decode(p + 4, len - 4, SOCK_DGRAM, NULL, NULL);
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
static void on_assoc_readable(engine_t *e, assoc_t *a){
    uint8_t buf[HOP_MAX_DATAGRAM];
    struct sockaddr_storage src; socklen_t sl = sizeof src;
    ssize_t n = udp_recv(a->fd, buf, sizeof buf, &src, &sl);
    if(n < 0) return;
    session_t *s = a->sess;
    if(e->cfg->is_server){
        uint8_t frame[HOP_MAX_DATAGRAM + 32];
        put32(frame, a->id);
        int alen = addr_encode_sockaddr((void*)&src, frame + 4, 32);
        if(alen < 0) return;
        memcpy(frame + 4 + alen, buf, (size_t)n);
        send_wire(e, s, HOP_PKT_UDP, frame, 4 + (size_t)alen + (size_t)n);
    } else {
        if(n < 4 || buf[2] != 0) return; /* FRAG unsupported */
        if(buf[3] == 4) return; /* UDP IPv6: drop lokal, VPS IPv4-only */
        int used = addr_decode(buf + 3, (size_t)n - 3, SOCK_DGRAM, NULL, NULL);
        if(used < 0 || 3 + (size_t)used > (size_t)n) return;
        memcpy(&a->app, &src, sl); a->app_len = sl; a->have_app = 1;
        uint8_t frame[HOP_MAX_DATAGRAM + 32];
        put32(frame, a->id);
        memcpy(frame + 4, buf + 3, (size_t)n - 3);
        send_wire(e, s, HOP_PKT_UDP, frame, 4 + (size_t)n - 3);
    }
}

/* ---- sessions ---- */
static session_t *new_session(engine_t *e, uint64_t sid){
    session_t *s = calloc(1, sizeof *s);
    if(!s) return NULL;
    s->sid = sid; s->eng = e; s->last_seen_ms = now_ms();
    uint32_t conv = (uint32_t)(sid ^ (sid >> 32));
    s->kcp = ikcp_create(conv, s);
    if(!s->kcp){ free(s); return NULL; }
    s->kcp->output = kcp_output;
    ikcp_setmtu(s->kcp, e->cfg->kcp_mtu);
    ikcp_wndsize(s->kcp, e->cfg->kcp_sndwnd, e->cfg->kcp_rcvwnd);
    ikcp_nodelay(s->kcp, e->cfg->kcp_nodelay, e->cfg->kcp_interval,
                 e->cfg->kcp_resend, e->cfg->kcp_nc);
    s->next = e->sessions; e->sessions = s;
    logf_(e, "session %016llx new", (unsigned long long)sid);
    return s;
}
static void free_session(engine_t *e, session_t *s){
    session_t **pp = &e->sessions;
    while(*pp && *pp != s) pp = &(*pp)->next;
    if(*pp) *pp = s->next;
    while(s->streams) free_stream(e, s, s->streams);
    while(s->assocs) free_assoc(e, s, s->assocs);
    ikcp_release(s->kcp);
    free(s->kcp_in.p); free(s);
}
static session_t *find_session(engine_t *e, uint64_t sid){
    for(session_t *s = e->sessions; s; s = s->next)
        if(s->sid == sid) return s;
    return NULL;
}

static void on_udp_readable(engine_t *e, udpsock_t *us){
    uint8_t pkt[HOP_MAX_DATAGRAM], plain[HOP_MAX_DATAGRAM];
    struct sockaddr_storage src; socklen_t sl = sizeof src;
    ssize_t n = udp_recv(us->fd, pkt, sizeof pkt, &src, &sl);
    if(n < 0) return;
    uint64_t sid, seq; uint8_t type;
    const uint8_t *payload; size_t plen;
    if(hop_open(&e->wire, !e->cfg->is_server, pkt, (size_t)n,
                &sid, &seq, &type, &payload, &plen,
                plain, sizeof plain) != 0){
        /* anti-probing: silent drop, rate-limited log */
        e->auth_fail++;
        uint64_t t = now_ms();
        if(t - e->auth_fail_log_ms > 60000){
            e->auth_fail_log_ms = t;
            logf_(e, "auth fail total=%lu (silent drop)", e->auth_fail);
        }
        return;
    }
    session_t *s;
    if(e->cfg->is_server){
        s = find_session(e, sid);
        if(!s) s = new_session(e, sid);
        if(!s) return;
    } else {
        s = e->client_sess;
        if(sid != s->sid) return;
    }
    if(!hop_replay_check(&s->replay, seq)){
        logf_(e, "replay drop seq=%llu", (unsigned long long)seq);
        return;
    }
    /* only now may the peer address move (hop / NAT rebinding) */
    if(e->cfg->is_server){
        memcpy(&s->peer, &src, sl); s->peer_len = sl; s->have_peer = 1;
    }
    s->last_seen_ms = now_ms();
    switch(type){
    case HOP_PKT_KCP:
        ikcp_input(s->kcp, (const char*)payload, (long)plen);
        drain_kcp(e, s);
        break;
    case HOP_PKT_UDP:
        handle_udp_frame(e, s, payload, plen);
        break;
    case HOP_PKT_PING:
        send_wire(e, s, HOP_PKT_PONG, payload, plen);
        break;
    case HOP_PKT_PONG:
        logf_(e, "pong %zu bytes", plen);
        break;
    default:
        break; /* unknown type: drop */
    }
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
            int used = addr_decode(p + 3, avail - 3, SOCK_STREAM, NULL, NULL);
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
            } else if(cmd == 1){                 /* CONNECT */
                st->id = ++e->next_stream_id;
                send_frame(s, FRAME_OPEN, st->id, addr, (size_t)used);
                socks_reply(st, 0, NULL);
                st->state = 2;
                logf_(e, "socks connect stream %u", st->id);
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
static void on_stream_readable(engine_t *e, stream_t *st){
    if(st->connecting){ on_stream_writable(e, st); return; }
    uint8_t buf[32768];
    ssize_t n = recv(st->fd, buf, sizeof buf, 0);
    session_t *s = st->sess;
    if(n < 0){
        if(errno == EAGAIN || errno == EWOULDBLOCK) return;
        n = 0;
    }
    if(n == 0){
        st->read_eof = 1;
        if(st->state == 2) send_frame(s, FRAME_CLOSE, st->id, NULL, 0);
        if(buf_avail(&st->out) && st->state != 3){
            st->want_close = 1; refresh_stream_events(e, st);
        } else free_stream(e, s, st);
        return;
    }
    if(!e->cfg->is_server && st->state < 2){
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
            if(!ok) close_stream_notify(e, s, st);
            else refresh_stream_events(e, st);
            return;
        }
        refresh_stream_events(e, st);
        return;
    }
    while(buf_avail(&st->out)){
        ssize_t n = send(st->fd, st->out.p + st->out.off,
                         buf_avail(&st->out), MSG_NOSIGNAL);
        if(n < 0){
            if(errno == EAGAIN || errno == EWOULDBLOCK) break;
            free_stream(e, s, st); return;
        }
        buf_consume(&st->out, (size_t)n);
    }
    if(!buf_avail(&st->out) && st->want_close){ free_stream(e, s, st); return; }
    refresh_stream_events(e, st);
}
static void on_listener(engine_t *e){
    for(;;){
        int fd = accept(e->listener_fd, NULL, NULL);
        if(fd < 0) return;
        stream_t *st = new_stream(e, e->client_sess, fd, 0);
        if(!st){ close(fd); continue; }
        st->state = 0;
    }
}

/* ---- port hopping / keepalive / tick ---- */
static udpsock_t *new_udp_sock(engine_t *e, int family){
    int fd = socket(family, SOCK_DGRAM, 0);
    if(fd < 0) return NULL;
    if(g_protect_cb && !e->cfg->is_server) g_protect_cb(fd);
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
    e->next_hop_ms = now_ms() + hop_random_range(
        (uint32_t)e->cfg->hop_ms_min, (uint32_t)e->cfg->hop_ms_max);
    e->hop_quota = (long)hop_random_range(
        (uint32_t)e->cfg->hop_bytes_min, (uint32_t)e->cfg->hop_bytes_max);
    e->bytes_since_hop = 0;
}
static void do_hop(engine_t *e){
    int port = e->dest_port;
    for(int i = 0; i < 16 && port == e->dest_port; i++)
        port = (int)hop_random_range((uint32_t)e->cfg->port_lo,
                                     (uint32_t)e->cfg->port_hi);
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
static void tick(engine_t *e){
    uint64_t t = now_ms();
    /* KCP update + drain + flow-control pause */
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
    if(!e->cfg->is_server){
        if(t >= e->next_hop_ms || e->bytes_since_hop >= e->hop_quota)
            do_hop(e);
        if(t >= e->next_keepalive_ms){
            if(t - e->last_tx_ms >= (uint64_t)e->cfg->keepalive_ms_min){
                uint8_t ts[8]; uint64_t v = t;
                for(int i = 7; i >= 0; i--){ ts[i] = (uint8_t)v; v >>= 8; }
                send_wire(e, e->client_sess, HOP_PKT_PING, ts, sizeof ts);
            }
            e->next_keepalive_ms = t + hop_random_range(
                (uint32_t)e->cfg->keepalive_ms_min,
                (uint32_t)e->cfg->keepalive_ms_max);
        }
        /* expire old local sockets */
        udpsock_t **pp = &e->socks;
        while(*pp){
            udpsock_t *us = *pp;
            if(us->expiry_ms && t >= us->expiry_ms && us != e->cur_sock){
                *pp = us->next;
                epoll_ctl(e->ep, EPOLL_CTL_DEL, us->fd, NULL);
                close(us->fd); free(us);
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
    if(cfg->wire.mtu < 256 || cfg->wire.mtu > HOP_MAX_DATAGRAM){
        fprintf(stderr, "mtu harus 256..%d\n", HOP_MAX_DATAGRAM); return 2;
    }
    if(cfg->kcp_mtu + (int)HOP_OVERHEAD + (int)cfg->wire.prefix_len > cfg->wire.mtu){
        fprintf(stderr, "kcp_mtu + overhead > mtu\n"); return 2;
    }
    engine_t e; memset(&e, 0, sizeof e);
    e.cfg = cfg; e.wire = cfg->wire;
    hop_wire_init(&e.wire, cfg->psk);
    e.ep = epoll_create1(0);
    if(e.ep < 0){ perror("epoll_create1"); return 1; }
    g_stop = 0;
    signal(SIGINT, on_signal); signal(SIGTERM, on_signal);
    signal(SIGPIPE, SIG_IGN);

    if(cfg->is_server){
        struct sockaddr_storage sa; socklen_t sl = 0;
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
        fprintf(stderr, "[hop] server udp %s:%d hop-range %d-%d mtu %d\n",
                cfg->listen_host, cfg->listen_port,
                cfg->port_lo, cfg->port_hi, cfg->wire.mtu);
    } else {
        if(!cfg->server_host[0]){ fprintf(stderr, "server belum diset\n"); return 2; }
        e.dest_port = (int)hop_random_range((uint32_t)cfg->port_lo,
                                            (uint32_t)cfg->port_hi);
        if(resolve_host(cfg->server_host, e.dest_port, SOCK_DGRAM, 0,
                        &e.server_addr, &e.server_len) != 0){
            fprintf(stderr, "resolve server gagal: %s\n", cfg->server_host);
            return 1;
        }
        udpsock_t *us = new_udp_sock(&e, e.server_addr.ss_family);
        if(!us){ perror("socket"); return 1; }
        e.cur_sock = us;
        uint64_t sid = hop_random_u64();
        if(!sid) sid = 1;
        e.client_sess = new_session(&e, sid);
        if(!e.client_sess) return 1;
        /* SOCKS5 listener */
        struct sockaddr_storage sa; socklen_t sl = 0;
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
        e.next_keepalive_ms = e.last_tx_ms + hop_random_range(
            (uint32_t)cfg->keepalive_ms_min, (uint32_t)cfg->keepalive_ms_max);
        /* hello ping so server learns the session immediately */
        uint8_t ts[8] = {0};
        send_wire(&e, e.client_sess, HOP_PKT_PING, ts, sizeof ts);
        fprintf(stderr, "[hop] client socks %s:%d -> %s hop %d-%d (awal %d)\n",
                cfg->listen_host, cfg->listen_port, cfg->server_host,
                cfg->port_lo, cfg->port_hi, e.dest_port);
    }

    struct epoll_event events[128];
    while(!g_stop){
        int n = epoll_wait(e.ep, events, 128, 5);
        for(int i = 0; i < n; i++){
            ev_t *ev = events[i].data.ptr;
            uint32_t re = events[i].events;
            switch(ev->kind){
            case EV_LISTENER: on_listener(&e); break;
            case EV_UDP: on_udp_readable(&e, ev->obj); break;
            case EV_ASSOC: on_assoc_readable(&e, ev->obj); break;
            case EV_STREAM: {
                stream_t *st = ev->obj;
                if(re & (EPOLLIN | EPOLLRDHUP | EPOLLHUP | EPOLLERR))
                    on_stream_readable(&e, st);
                /* st may be freed; writable handled next loop via level
                 * trigger if it survived -- check membership cheaply */
                if(re & EPOLLOUT){
                    int alive = 0;
                    for(session_t *s = e.sessions; s && !alive; s = s->next)
                        for(stream_t *x = s->streams; x; x = x->next)
                            if(x == st){ alive = 1; break; }
                    if(alive) on_stream_writable(&e, st);
                }
                break;
            }
            }
        }
        tick(&e);
    }
    fprintf(stderr, "[hop] stop auth_fail=%lu\n", e.auth_fail);
    while(e.sessions) free_session(&e, e.sessions);
    while(e.socks){
        udpsock_t *us = e.socks; e.socks = us->next;
        close(us->fd); free(us);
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
