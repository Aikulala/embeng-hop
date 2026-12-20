# Vendored dependencies (single-file, tanpa library berat)

- `monocypher/` — Monocypher (XChaCha20-Poly1305 AEAD + BLAKE2b),
  dari github.com/LoupVaillant/Monocypher commit
  cb85237e5c149221c2c527ac22d4b6ca523b80d6. Lisensi dual BSD-2/CC0
  (lihat LICENCE.md). Hanya `src/monocypher.{c,h}` yang diambil.
- `ikcp/` — KCP reliable transport, dari github.com/skywind3000/kcp
  commit b1a7a2101dcbb96017681a500d6b82bbe5a88766. Lisensi MIT
  (lihat LICENSE). Hanya `ikcp.{c,h}` yang diambil.

Vendored apa adanya, tidak dimodifikasi. Kompilasi vendored memakai
-Wno-unused-parameter (upstream ikcp punya unused parameter);
kode embeng-hop sendiri tetap -Wall -Wextra -Werror.
