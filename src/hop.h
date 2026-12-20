#ifndef HOP_H
#define HOP_H
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#define HOP_PSK_LEN 32
#define HOP_NONCE_LEN 24
#define HOP_MAC_LEN 16
/* plaintext header: sid8 seq8 type1 payload_len2 pad_len2 */
#define HOP_HDR_LEN 21
#define HOP_OVERHEAD (HOP_NONCE_LEN + HOP_MAC_LEN + HOP_HDR_LEN)
#define HOP_MAX_DATAGRAM 2048
#define HOP_MAX_PREFIX 16

enum hop_pkt_type {
    HOP_PKT_KCP  = 1, /* payload = one KCP packet (TCP streams muxed inside) */
    HOP_PKT_UDP  = 2, /* payload = raw UDP relay frame */
    HOP_PKT_PING = 3, /* keepalive / hop probe */
    HOP_PKT_PONG = 4,
    HOP_PKT_UDP_FRAG = 5 /* fragmen frame UDP besar: id4 idx1 count1 + chunk */
};

typedef struct {
    uint8_t key_c2s[32];
    uint8_t key_s2c[32];
    uint8_t prefix[HOP_MAX_PREFIX];
    size_t  prefix_len;          /* 0 = whitened, >0 = mimic_prefix */
    int     pad_min, pad_max;    /* random padding range, bytes */
    int     pad_buckets;         /* bucketize small packets */
    int     mtu;                 /* max UDP datagram size on the wire */
} hop_wire_cfg;

/* Derive directional subkeys from the static PSK (BLAKE2b keyed). */
void hop_wire_init(hop_wire_cfg *w, const uint8_t psk[HOP_PSK_LEN]);

/* Seal one packet. is_client!=0 uses c2s key, else s2c.
 * Returns wire length, or -1 on error (payload too big for mtu). */
int hop_seal(const hop_wire_cfg *w, int is_client, uint64_t sid, uint64_t seq,
             uint8_t type, const uint8_t *payload, size_t payload_len,
             uint8_t *out, size_t out_cap);

/* Alasan drop hop_open_ex, buat statistik diagnostik client. */
enum hop_open_result {
    HOP_OPEN_OK = 0,
    HOP_OPEN_DROP_LEN = 1,       /* kependekan / prefix / header rusak */
    HOP_OPEN_DROP_AEAD = 2       /* AEAD gagal (PSK salah / paket rusak) */
};
int hop_open_ex(const hop_wire_cfg *w, int is_client,
             const uint8_t *pkt, size_t pkt_len,
             uint64_t *sid, uint64_t *seq, uint8_t *type,
             const uint8_t **payload_out, size_t *payload_len,
             uint8_t *plain_buf, size_t plain_cap);
/* Open one packet. Returns 0 ok, -1 = silent drop (auth fail / malformed).
 * payload_out points into plain_buf (caller-provided, >= HOP_MAX_DATAGRAM). */
int hop_open(const hop_wire_cfg *w, int is_client,
             const uint8_t *pkt, size_t pkt_len,
             uint64_t *sid, uint64_t *seq, uint8_t *type,
             const uint8_t **payload_out, size_t *payload_len,
             uint8_t *plain_buf, size_t plain_cap);

/* 128-bit sliding anti-replay window. */
typedef struct {
    uint64_t highest;
    uint64_t bits[2]; /* bit i set = seq (highest - i) seen, i in 0..127 */
    int      started;
} hop_replay;

/* Returns 1 if seq is fresh (and marks it), 0 if duplicate/too old. */
int hop_replay_check(hop_replay *r, uint64_t seq);

int  hop_random(void *buf, size_t len);          /* getrandom(2), fail-closed */
int  hop_random_u64(uint64_t *out);
int  hop_random_range(uint32_t lo, uint32_t hi, uint32_t *out); /* inclusive */
int  hop_parse_psk_hex(const char *hex, uint8_t psk[HOP_PSK_LEN]);
int  hop_parse_hex(const char *hex, uint8_t *out, size_t cap, size_t *len);

/* Engine entry points (hop_engine.c). Return process exit code. */
typedef struct hop_config hop_config;
int hop_run(const hop_config *cfg);
int hop_run_config_file(const char *path, int is_server);
void hop_request_stop(void);
void hop_clear_stop(void); /* sebelum start engine baru (JNI) */
/* Android VpnService.protect() hook, called on each new client UDP socket. */
void hop_set_protect_cb(int (*cb)(int fd));
/* Trace log hook (Android panel); tanpa PSK. */
void hop_set_log_cb(void (*cb)(const char *line));

#endif
