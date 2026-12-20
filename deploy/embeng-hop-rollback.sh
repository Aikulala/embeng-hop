#!/bin/sh
# Rollback total embeng-hop: hapus tabel nft + stop/disable service.
set -eu
nft delete table ip embeng_hop 2>/dev/null || true
nft delete table ip6 embeng_hop6 2>/dev/null || true
systemctl disable --now embeng-hop.service 2>/dev/null || true
echo "rollback selesai (binary & config dibiarkan di tempat)"
