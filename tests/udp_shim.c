/* LD_PRELOAD shim KHUSUS TEST LOKAL: memetakan UDP 127.0.0.1:port ke
 * Unix datagram socket abstract "\0hop<port>", buat VM yang memblokir
 * UDP loopback. Di CI / mesin normal shim ini tidak dipakai.
 * Hanya fd SOCK_DGRAM yang disentuh; TCP lewat apa adanya. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dlfcn.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#define MAXFD 1024
static int is_udp[MAXFD];
static int bound_port[MAXFD];
static int next_auto = 41000;

static int (*real_socket)(int,int,int);
static int (*real_bind)(int,const struct sockaddr*,socklen_t);
static ssize_t (*real_sendto)(int,const void*,size_t,int,
                              const struct sockaddr*,socklen_t);
static ssize_t (*real_recvfrom)(int,void*,size_t,int,
                                struct sockaddr*,socklen_t*);
static int (*real_getsockname)(int,struct sockaddr*,socklen_t*);
static ssize_t (*real_recvmsg)(int,struct msghdr*,int);
static int (*real_close)(int);

static void init(void){
    if(real_socket) return;
    real_socket = dlsym(RTLD_NEXT, "socket");
    real_bind = dlsym(RTLD_NEXT, "bind");
    real_sendto = dlsym(RTLD_NEXT, "sendto");
    real_recvfrom = dlsym(RTLD_NEXT, "recvfrom");
    real_getsockname = dlsym(RTLD_NEXT, "getsockname");
    real_recvmsg = dlsym(RTLD_NEXT, "recvmsg");
    real_close = dlsym(RTLD_NEXT, "close");
}
static socklen_t unix_addr(struct sockaddr_un *un, int port){
    memset(un, 0, sizeof *un);
    un->sun_family = AF_UNIX;
    int n = snprintf(un->sun_path + 1, sizeof un->sun_path - 1, "hop%d", port);
    return (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 + n);
}
static int do_bind_port(int fd, int port){
    if(getenv("HOP_SHIM_DEBUG")) fprintf(stderr,"[shim] bind fd=%d port=%d\n",fd,port);
    struct sockaddr_un un;
    socklen_t len = unix_addr(&un, port);
    int rc = real_bind(fd, (struct sockaddr*)&un, len);
    if(rc == 0) bound_port[fd] = port;
    return rc;
}
static int ensure_bound(int fd){
    if(bound_port[fd]) return 0;
    for(int i = 0; i < 200; i++){
        int p = next_auto++;
        if(next_auto > 60000) next_auto = 41000;
        if(do_bind_port(fd, p) == 0) return 0;
    }
    return -1;
}
static int port_of(const struct sockaddr *sa){
    if(!sa) return 0;
    if(sa->sa_family == AF_INET)
        return ntohs(((const struct sockaddr_in*)sa)->sin_port);
    if(sa->sa_family == AF_INET6)
        return ntohs(((const struct sockaddr_in6*)sa)->sin6_port);
    return 0;
}

int socket(int domain, int type, int protocol){
    init();
    if((domain == AF_INET || domain == AF_INET6) &&
       (type & SOCK_DGRAM)){
        int fd = real_socket(AF_UNIX, SOCK_DGRAM | (type & SOCK_NONBLOCK), 0);
        if(fd >= 0 && fd < MAXFD){ is_udp[fd] = 1; bound_port[fd] = 0; }
        return fd;
    }
    return real_socket(domain, type, protocol);
}
int bind(int fd, const struct sockaddr *addr, socklen_t len){
    init();
    if(fd < MAXFD && is_udp[fd]){
        int p = port_of(addr);
        if(p == 0) return ensure_bound(fd);
        return do_bind_port(fd, p);
    }
    return real_bind(fd, addr, len);
}
ssize_t sendto(int fd, const void *buf, size_t len, int flags,
               const struct sockaddr *dst, socklen_t dlen){
    init();
    if(fd < MAXFD && is_udp[fd] && dst){
        if(ensure_bound(fd) != 0) return -1;
        int dp = port_of(dst);
        /* HOP_SHIM_REDIRECT=20000-20019:19443 meniru nftables redirect */
        const char *red = getenv("HOP_SHIM_REDIRECT");
        if(red){
            int lo, hi, to;
            if(sscanf(red, "%d-%d:%d", &lo, &hi, &to) == 3 &&
               dp >= lo && dp <= hi) dp = to;
        }
        struct sockaddr_un un;
        socklen_t ul = unix_addr(&un, dp);
        if(getenv("HOP_SHIM_DEBUG")) fprintf(stderr,"[shim] sendto fd=%d bound=%d dest=%d\n",fd,bound_port[fd],dp);
        return real_sendto(fd, buf, len, flags, (struct sockaddr*)&un, ul);
    }
    return real_sendto(fd, buf, len, flags, dst, dlen);
}
ssize_t recvfrom(int fd, void *buf, size_t len, int flags,
                 struct sockaddr *src, socklen_t *slen){
    init();
    if(fd < MAXFD && is_udp[fd]){
        struct sockaddr_un un; socklen_t ul = sizeof un;
        ssize_t n = real_recvfrom(fd, buf, len, flags,
                                  (struct sockaddr*)&un, &ul);
        if(n >= 0 && src && slen){
            int p = 0;
            if(ul > offsetof(struct sockaddr_un, sun_path) + 4)
                p = atoi(un.sun_path + 4); /* "\0hop<port>" */
            struct sockaddr_in *in = (struct sockaddr_in*)src;
            memset(in, 0, sizeof *in);
            in->sin_family = AF_INET;
            in->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            in->sin_port = htons((uint16_t)p);
            *slen = sizeof *in;
            if(getenv("HOP_SHIM_DEBUG")) fprintf(stderr,"[shim] recvfrom fd=%d ul=%d p=%d path=%02x %02x %02x %02x %02x\n",fd,(int)ul,p,(unsigned char)un.sun_path[0],(unsigned char)un.sun_path[1],(unsigned char)un.sun_path[2],(unsigned char)un.sun_path[3],(unsigned char)un.sun_path[4]);
        }
        return n;
    }
    return real_recvfrom(fd, buf, len, flags, src, slen);
}
int getsockname(int fd, struct sockaddr *addr, socklen_t *len){
    init();
    if(fd < MAXFD && is_udp[fd]){
        ensure_bound(fd);
        struct sockaddr_in *in = (struct sockaddr_in*)addr;
        memset(in, 0, sizeof *in);
        in->sin_family = AF_INET;
        in->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        in->sin_port = htons((uint16_t)bound_port[fd]);
        *len = sizeof *in;
        return 0;
    }
    return real_getsockname(fd, addr, len);
}
int close(int fd){
    init();
    if(fd >= 0 && fd < MAXFD){ is_udp[fd] = 0; bound_port[fd] = 0; }
    return real_close(fd);
}

ssize_t recvmsg(int fd, struct msghdr *msg, int flags){
    init();
    if(fd < MAXFD && is_udp[fd] && msg->msg_name){
        struct sockaddr_un un; socklen_t ul = sizeof un;
        void *save_name = msg->msg_name;
        socklen_t save_len = msg->msg_namelen;
        msg->msg_name = &un; msg->msg_namelen = ul;
        ssize_t n = real_recvmsg(fd, msg, flags);
        ul = msg->msg_namelen;
        msg->msg_name = save_name; msg->msg_namelen = save_len;
        if(n >= 0){
            int p = 0;
            if(ul > offsetof(struct sockaddr_un, sun_path) + 4)
                p = atoi(un.sun_path + 4);
            struct sockaddr_in *in = (struct sockaddr_in*)save_name;
            memset(in, 0, sizeof *in);
            in->sin_family = AF_INET;
            in->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            in->sin_port = htons((uint16_t)p);
            msg->msg_namelen = sizeof *in;
        }
        return n;
    }
    return real_recvmsg(fd, msg, flags);
}
