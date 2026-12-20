#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE 1
#include "hop.h"
#include "monocypher.h"
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#if defined(__linux__) || defined(__ANDROID__)
#include <sys/syscall.h>
#endif

static void put64(uint8_t *p, uint64_t v){ for(int i=7;i>=0;i--){p[i]=(uint8_t)v; v>>=8;} }
static uint64_t get64(const uint8_t *p){ uint64_t v=0; for(int i=0;i<8;i++) v=(v<<8)|p[i]; return v; }
static void put16(uint8_t *p, uint16_t v){ p[0]=(uint8_t)(v>>8); p[1]=(uint8_t)v; }
static uint16_t get16(const uint8_t *p){ return (uint16_t)((p[0]<<8)|p[1]); }

/* getrandom(2) lewat syscall langsung: wrapper libc-nya di bionic baru
 * ada sejak Android API 28 (header sys/random.h pun begitu), sedangkan
 * minSdk kita 26 — memanggil getrandom() bikin compile android26 gagal
 * implicit-function-declaration. Syscall-nya sendiri ada sejak kernel
 * 3.17, jauh sebelum API 26. Fallback /dev/urandom kalau syscall tidak
 * tersedia (ENOSYS di kernel sangat tua / seccomp). */
int hop_random(void *buf, size_t len){
    uint8_t *p = buf;
#if defined(SYS_getrandom)
    while(len){
        ssize_t n = (ssize_t)syscall(SYS_getrandom, p, len, 0u);
        if(n < 0){
            if(errno == EINTR) continue;
            if(errno == ENOSYS) break;   /* lanjut ke /dev/urandom */
            return -1;
        }
        if(n == 0) break;
        p += n; len -= (size_t)n;
    }
    if(!len) return 0;
#endif
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if(fd < 0) return -1;
    while(len){
        ssize_t n = read(fd, p, len);
        if(n < 0){ if(errno == EINTR) continue; close(fd); return -1; }
        if(n == 0){ close(fd); return -1; }
        p += n; len -= (size_t)n;
    }
    close(fd);
    return 0;
}
int hop_random_u64(uint64_t *out){
    if(!out) return -1;
    return hop_random(out, sizeof *out);
}
int hop_random_range(uint32_t lo, uint32_t hi, uint32_t *out){
    if(!out) return -1;
    if(hi <= lo){ *out = lo; return 0; }
    uint64_t span = (uint64_t)hi - lo + 1;
    uint64_t limit = UINT64_MAX - (UINT64_MAX % span);
    uint64_t v;
    do { if(hop_random_u64(&v) != 0) return -1; } while(v >= limit);
    *out = lo + (uint32_t)(v % span);
    return 0;
}

void hop_wire_init(hop_wire_cfg *w, const uint8_t psk[HOP_PSK_LEN]){
    static const char c2s[] = "embeng-hop v1 client->server";
    static const char s2c[] = "embeng-hop v1 server->client";
    crypto_blake2b_keyed(w->key_c2s, 32, psk, HOP_PSK_LEN,
                         (const uint8_t*)c2s, sizeof c2s - 1);
    crypto_blake2b_keyed(w->key_s2c, 32, psk, HOP_PSK_LEN,
                         (const uint8_t*)s2c, sizeof s2c - 1);
}

/* -1 = CSPRNG gagal: seal wajib batal (fail-closed), bukan pad 0. */
static int choose_pad(const hop_wire_cfg *w, size_t payload_len, size_t room,
                      size_t *out){
    uint32_t r;
    size_t pad;
    if(w->pad_buckets && payload_len < 200){
        static const size_t buckets[] = {192, 256, 384, 512, 640};
        if(hop_random_range(0, 4, &r) != 0) return -1;
        size_t target = buckets[r];
        /* kontinu di dalam bucket (+0..63) supaya distribusi ukuran
         * tidak jatuh ke 5 nilai diskret; prefix ikut dihitung. */
        if(hop_random_range(0, 63, &r) != 0) return -1;
        target += r;
        size_t base = w->prefix_len + HOP_OVERHEAD + payload_len;
        pad = target > base ? target - base : 0;
    } else {
        int lo = w->pad_min < 0 ? 0 : w->pad_min;
        int hi = w->pad_max < lo ? lo : w->pad_max;
        if(hop_random_range((uint32_t)lo, (uint32_t)hi, &r) != 0) return -1;
        pad = r;
    }
    if(pad > room) pad = room;
    *out = pad;
    return 0;
}

int hop_seal(const hop_wire_cfg *w, int is_client, uint64_t sid, uint64_t seq,
             uint8_t type, const uint8_t *payload, size_t payload_len,
             uint8_t *out, size_t out_cap){
    if(w->mtu <= 0 || payload_len > HOP_MAX_DATAGRAM) return -1;
    size_t base = w->prefix_len + HOP_OVERHEAD + payload_len;
    if(base > (size_t)w->mtu || base > out_cap) return -1;
    size_t room = (size_t)w->mtu - base;
    if(room > out_cap - base) room = out_cap - base;
    size_t pad;
    if(choose_pad(w, payload_len, room, &pad) != 0) return -1;
    size_t plain_len = HOP_HDR_LEN + payload_len + pad;

    uint8_t plain[HOP_MAX_DATAGRAM];
    if(plain_len > sizeof plain) return -1;
    put64(plain, sid);
    put64(plain + 8, seq);
    plain[16] = type;
    put16(plain + 17, (uint16_t)payload_len);
    put16(plain + 19, (uint16_t)pad);
    if(payload_len) memcpy(plain + HOP_HDR_LEN, payload, payload_len);
    if(pad && hop_random(plain + HOP_HDR_LEN + payload_len, pad) != 0){
        crypto_wipe(plain, plain_len); return -1;
    }
    uint8_t *nonce = out + w->prefix_len;
    if(w->prefix_len) memcpy(out, w->prefix, w->prefix_len);
    if(hop_random(nonce, HOP_NONCE_LEN) != 0){
        crypto_wipe(plain, plain_len); return -1;
    }
    const uint8_t *key = is_client ? w->key_c2s : w->key_s2c;
    /* AD binds prefix + nonce so neither can be swapped by a middlebox. */
    crypto_aead_lock(nonce + HOP_NONCE_LEN, nonce + HOP_NONCE_LEN + plain_len,
                     key, nonce, out, w->prefix_len + HOP_NONCE_LEN,
                     plain, plain_len);
    crypto_wipe(plain, plain_len);
    return (int)(w->prefix_len + HOP_NONCE_LEN + plain_len + HOP_MAC_LEN);
}

int hop_open_ex(const hop_wire_cfg *w, int is_client,
             const uint8_t *pkt, size_t pkt_len,
             uint64_t *sid, uint64_t *seq, uint8_t *type,
             const uint8_t **payload_out, size_t *payload_len,
             uint8_t *plain_buf, size_t plain_cap){
    size_t min_len = w->prefix_len + HOP_NONCE_LEN + HOP_HDR_LEN + HOP_MAC_LEN;
    if(pkt_len < min_len || pkt_len > HOP_MAX_DATAGRAM) return HOP_OPEN_DROP_LEN;
    if(w->prefix_len && memcmp(pkt, w->prefix, w->prefix_len) != 0) return HOP_OPEN_DROP_LEN;
    size_t plain_len = pkt_len - w->prefix_len - HOP_NONCE_LEN - HOP_MAC_LEN;
    if(plain_len > plain_cap) return HOP_OPEN_DROP_LEN;
    const uint8_t *nonce = pkt + w->prefix_len;
    const uint8_t *key = is_client ? w->key_s2c : w->key_c2s;
    int rc = crypto_aead_unlock(plain_buf, nonce + HOP_NONCE_LEN + plain_len,
                                key, nonce, pkt, w->prefix_len + HOP_NONCE_LEN,
                                nonce + HOP_NONCE_LEN, plain_len);
    if(rc != 0) return HOP_OPEN_DROP_AEAD;
    size_t plen = get16(plain_buf + 17);
    size_t pad  = get16(plain_buf + 19);
    if(HOP_HDR_LEN + plen + pad != plain_len) return HOP_OPEN_DROP_LEN;
    *sid = get64(plain_buf);
    *seq = get64(plain_buf + 8);
    *type = plain_buf[16];
    *payload_out = plain_buf + HOP_HDR_LEN;
    *payload_len = plen;
    return HOP_OPEN_OK;
}
int hop_open(const hop_wire_cfg *w, int is_client,
             const uint8_t *pkt, size_t pkt_len,
             uint64_t *sid, uint64_t *seq, uint8_t *type,
             const uint8_t **payload_out, size_t *payload_len,
             uint8_t *plain_buf, size_t plain_cap){
    return hop_open_ex(w, is_client, pkt, pkt_len, sid, seq, type,
                       payload_out, payload_len, plain_buf, plain_cap)
           == HOP_OPEN_OK ? 0 : -1;
}

int hop_replay_check(hop_replay *r, uint64_t seq){
    if(!r->started){
        r->started = 1; r->highest = seq;
        r->bits[0] = 1; r->bits[1] = 0;
        return 1;
    }
    if(seq > r->highest){
        uint64_t shift = seq - r->highest;
        if(shift >= 128){ r->bits[0] = 0; r->bits[1] = 0; }
        else if(shift >= 64){
            r->bits[1] = r->bits[0] << (shift - 64);
            r->bits[0] = 0;
        } else {
            r->bits[1] = (r->bits[1] << shift) | (r->bits[0] >> (64 - shift));
            r->bits[0] <<= shift;
        }
        r->highest = seq;
        r->bits[0] |= 1;
        return 1;
    }
    uint64_t back = r->highest - seq;
    if(back >= 128) return 0;
    uint64_t mask = 1ULL << (back % 64);
    if(r->bits[back / 64] & mask) return 0;
    r->bits[back / 64] |= mask;
    return 1;
}

static int hexval(char c){
    if(c>='0'&&c<='9') return c-'0';
    if(c>='a'&&c<='f') return c-'a'+10;
    if(c>='A'&&c<='F') return c-'A'+10;
    return -1;
}
int hop_parse_hex(const char *hex, uint8_t *out, size_t cap, size_t *len){
    size_t n = strlen(hex);
    if(n % 2 || n / 2 > cap) return -1;
    for(size_t i = 0; i < n / 2; i++){
        int a = hexval(hex[2*i]), b = hexval(hex[2*i+1]);
        if(a < 0 || b < 0) return -1;
        out[i] = (uint8_t)((a << 4) | b);
    }
    *len = n / 2;
    return 0;
}
int hop_parse_psk_hex(const char *hex, uint8_t psk[HOP_PSK_LEN]){
    size_t len = 0;
    if(hop_parse_hex(hex, psk, HOP_PSK_LEN, &len) != 0 || len != HOP_PSK_LEN)
        return -1;
    return 0;
}
