#include "hop.h"
#include <stdio.h>
#include <string.h>
#include <assert.h>

static int failures;
#define CHECK(cond, msg) do{ if(!(cond)){ \
    fprintf(stderr, "FAIL %s:%d %s\n", __FILE__, __LINE__, msg); failures++; } \
    else fprintf(stderr, "ok %s\n", msg); }while(0)

int main(void){
    uint8_t psk[32];
    CHECK(hop_parse_psk_hex(
        "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
        psk) == 0, "psk parse");
    CHECK(hop_parse_psk_hex("abcd", psk) != 0, "psk pendek ditolak");
    hop_parse_psk_hex(
        "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff", psk);

    hop_wire_cfg w; memset(&w, 0, sizeof w);
    w.mtu = 1280; w.pad_min = 0; w.pad_max = 64; w.pad_buckets = 1;
    hop_wire_init(&w, psk);
    CHECK(memcmp(w.key_c2s, w.key_s2c, 32) != 0, "subkey arah beda");

    uint8_t pkt[HOP_MAX_DATAGRAM], plain[HOP_MAX_DATAGRAM];
    const char *msg = "halo embeng-hop";
    int n = hop_seal(&w, 1, 0x1122334455667788ULL, 42, HOP_PKT_KCP,
                     (const uint8_t*)msg, strlen(msg), pkt, sizeof pkt);
    CHECK(n > 0 && n <= 1280, "seal ukuran wajar");
    uint64_t sid, seq; uint8_t type; const uint8_t *pl; size_t plen;
    CHECK(hop_open(&w, 0, pkt, (size_t)n, &sid, &seq, &type, &pl, &plen,
                   plain, sizeof plain) == 0, "open di server");
    CHECK(sid == 0x1122334455667788ULL && seq == 42 && type == HOP_PKT_KCP,
          "header utuh");
    CHECK(plen == strlen(msg) && !memcmp(pl, msg, plen), "payload utuh");

    /* arah salah (client membuka paket client) harus gagal */
    CHECK(hop_open(&w, 1, pkt, (size_t)n, &sid, &seq, &type, &pl, &plen,
                   plain, sizeof plain) != 0, "arah salah ditolak");

    /* dua paket identik -> ciphertext beda total (nonce acak) */
    uint8_t pkt2[HOP_MAX_DATAGRAM];
    int n2 = hop_seal(&w, 1, 0x1122334455667788ULL, 42, HOP_PKT_KCP,
                      (const uint8_t*)msg, strlen(msg), pkt2, sizeof pkt2);
    CHECK(n2 > 0 && memcmp(pkt, pkt2, 24) != 0, "nonce acak per paket");

    /* korupsi 1 byte di mana pun -> auth fail */
    for(int pos = 0; pos < n; pos += 17){
        uint8_t bad[HOP_MAX_DATAGRAM];
        memcpy(bad, pkt, (size_t)n); bad[pos] ^= 0x40;
        if(hop_open(&w, 0, bad, (size_t)n, &sid, &seq, &type, &pl, &plen,
                    plain, sizeof plain) == 0){
            CHECK(0, "korupsi lolos");
            break;
        }
    }
    CHECK(1, "korupsi ditolak");
    CHECK(hop_open(&w, 0, pkt, 20, &sid, &seq, &type, &pl, &plen,
                   plain, sizeof plain) != 0, "paket pendek ditolak");
    uint8_t rnd[300]; hop_random(rnd, sizeof rnd);
    CHECK(hop_open(&w, 0, rnd, sizeof rnd, &sid, &seq, &type, &pl, &plen,
                   plain, sizeof plain) != 0, "probe acak ditolak");

    /* payload besar pas MTU */
    static uint8_t big[1100];
    memset(big, 0x5a, sizeof big);
    n = hop_seal(&w, 0, 7, 1, HOP_PKT_KCP, big, sizeof big, pkt, sizeof pkt);
    CHECK(n > 0 && n <= 1280, "payload 1100 muat MTU 1280");
    CHECK(hop_open(&w, 1, pkt, (size_t)n, &sid, &seq, &type, &pl, &plen,
                   plain, sizeof plain) == 0 && plen == sizeof big,
          "payload besar utuh");
    static uint8_t toobig[1300];
    CHECK(hop_seal(&w, 0, 7, 2, HOP_PKT_KCP, toobig, sizeof toobig,
                   pkt, sizeof pkt) < 0, "payload kegedean ditolak");

    /* mimic prefix */
    hop_wire_cfg wm = w;
    wm.prefix[0] = 0xc0; wm.prefix[1] = 0x00; wm.prefix_len = 2;
    n = hop_seal(&wm, 1, 9, 1, HOP_PKT_PING, NULL, 0, pkt, sizeof pkt);
    CHECK(n > 2 && pkt[0] == 0xc0 && pkt[1] == 0x00, "mimic prefix nempel");
    CHECK(hop_open(&wm, 0, pkt, (size_t)n, &sid, &seq, &type, &pl, &plen,
                   plain, sizeof plain) == 0, "mimic open ok");
    CHECK(hop_open(&w, 0, pkt, (size_t)n, &sid, &seq, &type, &pl, &plen,
                   plain, sizeof plain) != 0, "whitened menolak prefix asing");

    /* replay window */
    hop_replay r; memset(&r, 0, sizeof r);
    CHECK(hop_replay_check(&r, 100) == 1, "replay: pertama ok");
    CHECK(hop_replay_check(&r, 100) == 0, "replay: duplikat drop");
    CHECK(hop_replay_check(&r, 101) == 1, "replay: maju ok");
    CHECK(hop_replay_check(&r, 99) == 1, "replay: out-of-order dalam window ok");
    CHECK(hop_replay_check(&r, 99) == 0, "replay: out-of-order duplikat drop");
    CHECK(hop_replay_check(&r, 101 + 200) == 1, "replay: lompat jauh ok");
    CHECK(hop_replay_check(&r, 101) == 0, "replay: terlalu lama drop");
    CHECK(hop_replay_check(&r, 301 - 127) == 1, "replay: tepi window ok");
    CHECK(hop_replay_check(&r, 301 - 128) == 0, "replay: di luar window drop");
    /* geser tepat 64 */
    hop_replay r2; memset(&r2, 0, sizeof r2);
    hop_replay_check(&r2, 1000);
    CHECK(hop_replay_check(&r2, 1064) == 1, "replay: geser 64 ok");
    CHECK(hop_replay_check(&r2, 1000) == 0, "replay: geser 64 duplikat drop");
    CHECK(hop_replay_check(&r2, 1001) == 1, "replay: geser 64 tetangga ok");

    /* PSK salah: silent drop di level wire */
    {
        uint8_t psk2[32]; memset(psk2, 0x99, sizeof psk2);
        hop_wire_cfg w2; memset(&w2, 0, sizeof w2);
        w2.mtu = 1280; hop_wire_init(&w2, psk2);
        n = hop_seal(&w, 1, 5, 1, HOP_PKT_PING, NULL, 0, pkt, sizeof pkt);
        CHECK(n > 0 && hop_open(&w2, 0, pkt, (size_t)n, &sid, &seq, &type,
                                &pl, &plen, plain, sizeof plain) != 0,
              "psk salah ditolak");
    }
    /* whitened: byte awal terdistribusi, ukuran paket kecil kontinu
     * (bukan cuma 5 bucket diskret) */
    {
        int sizes[2048] = {0}; int distinct = 0; int first_byte[256] = {0};
        for(int i = 0; i < 300; i++){
            n = hop_seal(&w, 1, 5, (uint64_t)i + 1, HOP_PKT_PING,
                         NULL, 0, pkt, sizeof pkt);
            if(n <= 0 || n > 1280){ CHECK(0, "seal kecil gagal"); break; }
            if(!sizes[n]){ sizes[n] = 1; distinct++; }
            first_byte[pkt[0]] = 1;
        }
        int fb = 0; for(int i = 0; i < 256; i++) fb += first_byte[i];
        CHECK(distinct > 20, "ukuran paket kecil kontinu, bukan 5 bucket");
        CHECK(fb > 100, "byte awal whitened terdistribusi acak");
    }
    /* CSPRNG API fail-closed shape */
    {
        uint64_t v = 0; uint32_t r = 0;
        CHECK(hop_random_u64(&v) == 0 && v != 0, "random u64 ok");
        CHECK(hop_random_range(10, 20, &r) == 0 && r >= 10 && r <= 20,
              "random range ok");
        CHECK(hop_random_u64(NULL) != 0, "random null ditolak");
    }
    if(failures){ fprintf(stderr, "%d FAIL\n", failures); return 1; }
    fprintf(stderr, "test_wire: semua ok\n");
    return 0;
}
