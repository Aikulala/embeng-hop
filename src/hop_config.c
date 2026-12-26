#define _POSIX_C_SOURCE 200809L
#include "hop_config.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

void hop_config_defaults(hop_config *c, int is_server){
    memset(c, 0, sizeof *c);
    c->is_server = is_server;
    strcpy(c->listen_host, is_server ? "0.0.0.0" : "127.0.0.1");
    c->listen_port = is_server ? 19443 : 1080;
    c->port_lo = 20000; c->port_hi = 31999;
    c->fixed_port = 3478;   /* hop12: UDP 3478 tetap (STUN) via embeng.biz.id */
    c->wire.mtu = 700;
    c->wire.pad_min = 0; c->wire.pad_max = 16; c->wire.pad_buckets = 0;
    c->kcp_mtu = 600;
    c->kcp_nodelay = 1; c->kcp_interval = 50; c->kcp_resend = 2; c->kcp_nc = 1;
    c->kcp_sndwnd = 128; c->kcp_rcvwnd = 128;
    c->hop_ms_min = 15000; c->hop_ms_max = 45000;
    c->hop_bytes_min = 2L*1024*1024; c->hop_bytes_max = 8L*1024*1024;
    c->rebind_local = 0;    /* hop12: socket lokal tetap, mapping NAT stabil */
    c->keepalive_ms_min = 8000; c->keepalive_ms_max = 21000;
    c->session_timeout_s = 180;
    c->max_sessions = 64;
    c->max_streams_per_session = 256;
    c->max_udp_assocs_per_session = 64;
    c->allow_private_dest = 0;
    c->dead_peer_ms = 18000;
    c->dns_timeout_ms = 5000;
    c->dns_delay_ms = 0;
}

static int parse_range(const char *v, long *lo, long *hi){
    char *end;
    long a = strtol(v, &end, 10);
    if(end == v) return -1;
    if(*end == '-' || *end == ':'){
        long b = strtol(end + 1, &end, 10);
        if(*end) return -1;
        *lo = a; *hi = b;
    } else if(*end == 0){ *lo = *hi = a; }
    else return -1;
    return 0;
}
static int parse_bool(const char *v){
    return !strcmp(v,"1") || !strcmp(v,"true") || !strcmp(v,"yes") || !strcmp(v,"on");
}

static int parse_int_range(const char *v, long lo, long hi, int *out){
    char *end; long n = strtol(v, &end, 10);
    if(end == v || *end || n < lo || n > hi) return -1;
    *out = (int)n; return 0;
}
static int range_ok(long lo, long hi, long min, long max){
    return lo >= min && hi >= lo && hi <= max;
}

int hop_config_apply(hop_config *c, const char *key, const char *v){
    long lo, hi;
    if(!strcmp(key,"psk")){
        if(hop_parse_psk_hex(v, c->psk) != 0) return -1;
        c->have_psk = 1;
    }
    else if(!strcmp(key,"listen") || !strcmp(key,"socks")){
        const char *colon = strrchr(v, ':');
        if(!colon) return -1;
        size_t hl = (size_t)(colon - v);
        if(hl >= sizeof c->listen_host) return -1;
        memcpy(c->listen_host, v, hl); c->listen_host[hl] = 0;
        if(parse_int_range(colon + 1, 1, 65535, &c->listen_port)) return -1;
    }
    else if(!strcmp(key,"server")){ snprintf(c->server_host, sizeof c->server_host, "%s", v); }
    else if(!strcmp(key,"port_range")){
        if(parse_range(v,&lo,&hi) || !range_ok(lo,hi,1,65535)) return -1;
        c->port_lo = (int)lo; c->port_hi = (int)hi;
        c->fixed_port = 0; c->rebind_local = 1; /* port_range = mode hop lama */
    }
    else if(!strcmp(key,"fixed_port")){
        if(parse_int_range(v, 0, 65535, &c->fixed_port)) return -1;
    }
    else if(!strcmp(key,"mtu")){
        if(parse_int_range(v, 256, 1280, &c->wire.mtu)) return -1;
    }
    else if(!strcmp(key,"kcp_mtu")){
        if(parse_int_range(v, 128, 1200, &c->kcp_mtu)) return -1;
    }
    else if(!strcmp(key,"pad")){
        if(parse_range(v,&lo,&hi) || !range_ok(lo,hi,0,1024)) return -1;
        c->wire.pad_min = (int)lo; c->wire.pad_max = (int)hi;
    }
    else if(!strcmp(key,"pad_buckets")) c->wire.pad_buckets = parse_bool(v);
    else if(!strcmp(key,"mode")){
        if(!strcmp(v,"whitened")) c->wire.prefix_len = 0;
        else if(strcmp(v,"mimic_prefix")) return -1;
        /* mimic_prefix: prefix itself set via mimic_prefix_hex */
    }
    else if(!strcmp(key,"mimic_prefix_hex")){
        if(hop_parse_hex(v, c->wire.prefix, HOP_MAX_PREFIX, &c->wire.prefix_len))
            return -1;
    }
    else if(!strcmp(key,"hop_ms")){
        if(parse_range(v,&lo,&hi) || !range_ok(lo,hi,50,3600000)) return -1;
        c->hop_ms_min = (int)lo; c->hop_ms_max = (int)hi;
    }
    else if(!strcmp(key,"hop_bytes")){
        if(parse_range(v,&lo,&hi) || !range_ok(lo,hi,1024,1L<<30)) return -1;
        c->hop_bytes_min = lo; c->hop_bytes_max = hi;
    }
    else if(!strcmp(key,"rebind_local_port")) c->rebind_local = parse_bool(v);
    else if(!strcmp(key,"keepalive_ms")){
        if(parse_range(v,&lo,&hi) || !range_ok(lo,hi,100,3600000)) return -1;
        c->keepalive_ms_min = (int)lo; c->keepalive_ms_max = (int)hi;
    }
    else if(!strcmp(key,"session_timeout")){
        if(parse_int_range(v, 1, 86400, &c->session_timeout_s)) return -1;
    }
    else if(!strcmp(key,"max_sessions")){
        if(parse_int_range(v, 1, 4096, &c->max_sessions)) return -1;
    }
    else if(!strcmp(key,"max_streams_per_session")){
        if(parse_int_range(v, 1, 8192, &c->max_streams_per_session)) return -1;
    }
    else if(!strcmp(key,"max_udp_assocs_per_session")){
        if(parse_int_range(v, 1, 4096, &c->max_udp_assocs_per_session)) return -1;
    }
    else if(!strcmp(key,"allow_private_dest"))
        c->allow_private_dest = parse_bool(v);
    else if(!strcmp(key,"dead_peer_ms")){
        if(parse_int_range(v, 1000, 3600000, &c->dead_peer_ms)) return -1;
    }
    else if(!strcmp(key,"dns_timeout_ms")){
        if(parse_int_range(v, 100, 60000, &c->dns_timeout_ms)) return -1;
    }
    else if(!strcmp(key,"dns_delay_ms")){
        if(parse_int_range(v, 0, 60000, &c->dns_delay_ms)) return -1;
    }
    else if(!strcmp(key,"kcp_nodelay")){
        if(parse_int_range(v, 0, 1, &c->kcp_nodelay)) return -1;
    }
    else if(!strcmp(key,"kcp_interval")){
        if(parse_int_range(v, 1, 1000, &c->kcp_interval)) return -1;
    }
    else if(!strcmp(key,"kcp_resend")){
        if(parse_int_range(v, 0, 10, &c->kcp_resend)) return -1;
    }
    else if(!strcmp(key,"kcp_nc")){
        if(parse_int_range(v, 0, 1, &c->kcp_nc)) return -1;
    }
    else if(!strcmp(key,"sni")){ snprintf(c->sni, sizeof c->sni, "%s", v); }
    else if(!strcmp(key,"allow_insecure")) c->allow_insecure = parse_bool(v);
    else if(!strcmp(key,"verbose")) c->verbose = parse_bool(v);
    else return -1;
    return 0;
}

int hop_config_load_file(hop_config *c, const char *path){
    FILE *f = fopen(path, "r");
    if(!f) return -1;
    char line[1024];
    int rc = 0;
    while(fgets(line, sizeof line, f)){
        char *s = line;
        while(isspace((unsigned char)*s)) s++;
        if(!*s || *s == '#' || *s == ';') continue;
        char *eq = strchr(s, '=');
        if(!eq){ rc = -1; break; }
        *eq = 0;
        char *key = s, *val = eq + 1;
        /* trim trailing space of key, both ends of val */
        size_t kl = strlen(key);
        while(kl && isspace((unsigned char)key[kl-1])) key[--kl] = 0;
        while(isspace((unsigned char)*val)) val++;
        size_t vl = strlen(val);
        while(vl && isspace((unsigned char)val[vl-1])) val[--vl] = 0;
        if(vl >= 2 && val[0] == '"' && val[vl-1] == '"'){
            val[vl-1] = 0; val++;
        }
        if(hop_config_apply(c, key, val) != 0){
            /* jangan pernah cetak value psk ke log */
            fprintf(stderr, "config: bad key/value: %s=%s\n", key,
                    !strcmp(key, "psk") ? "<redacted>" : val);
            rc = -1; break;
        }
    }
    fclose(f);
    return rc;
}
