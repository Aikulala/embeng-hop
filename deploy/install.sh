#!/bin/sh
# Install embeng-hop-server di Debian bersih. Jalankan sebagai root:
#   sh install.sh ./embeng-hop-server
# TIDAK memasang policy drop global; SSH tidak disentuh.
set -eu
BIN="${1:?pakai: install.sh <path-binary-server>}"

echo "== cek sistem =="
cat /etc/os-release | head -2
uname -m
ip -br a
ss -tulnp | head -20
echo "ephemeral range: $(cat /proc/sys/net/ipv4/ip_local_port_range)"
SSH_PORT="$(ss -tlnp | awk '/sshd/ {print $4}' | head -1)"
echo "SSH listen: ${SSH_PORT:-tidak terdeteksi} (tidak akan disentuh)"

echo "== paket runtime minimal =="
apt-get update
apt-get install -y nftables openssl iproute2 ca-certificates curl

echo "== binary + config =="
install -m 0755 "$BIN" /usr/local/bin/embeng-hop-server
mkdir -p /etc/embeng-hop
if [ ! -f /etc/embeng-hop/server.conf ]; then
    PSK="$(openssl rand -hex 32)"
    # umask 077 + install -m 600: tidak ada jendela izin longgar,
    # PSK tidak dicetak ke stdout/log.
    ( umask 077; cat > /etc/embeng-hop/server.conf.tmp <<EOF
psk = $PSK
listen = 0.0.0.0:19443
port_range = 20000-31999
mtu = 1100
kcp_mtu = 1000
pad = 0-64
pad_buckets = true
mode = whitened
session_timeout = 180
max_sessions = 64
max_streams_per_session = 256
max_udp_assocs_per_session = 64
allow_private_dest = false
verbose = false
EOF
    )
    install -m 600 /etc/embeng-hop/server.conf.tmp /etc/embeng-hop/server.conf
    rm -f /etc/embeng-hop/server.conf.tmp
    unset PSK
    echo "PSK baru dibuat di /etc/embeng-hop/server.conf (600)."
    echo "Ambil buat client dengan: grep '^psk' /etc/embeng-hop/server.conf"
else
    chmod 600 /etc/embeng-hop/server.conf
    echo "server.conf sudah ada, tidak ditimpa (izin dipastikan 600)"
fi

echo "== sysctl buffer UDP =="
cp "$(dirname "$0")/99-embeng-hop.conf" /etc/sysctl.d/99-embeng-hop.conf
if sysctl -n net.ipv4.tcp_available_congestion_control | grep -qw bbr; then
    echo "net.ipv4.tcp_congestion_control = bbr" >> /etc/sysctl.d/99-embeng-hop.conf
    echo "net.core.default_qdisc = fq" >> /etc/sysctl.d/99-embeng-hop.conf
    echo "bbr tersedia, diaktifkan"
fi
sysctl --system >/dev/null

echo "== nftables (tabel terpisah, persist) =="
mkdir -p /etc/nftables.d
cp "$(dirname "$0")/embeng-hop.nft" /etc/nftables.d/embeng-hop.nft
touch /etc/nftables.conf
if ! grep -q 'nftables.d/embeng-hop' /etc/nftables.conf; then
    echo 'include "/etc/nftables.d/embeng-hop.nft"' >> /etc/nftables.conf
fi
nft -c -f /etc/nftables.d/embeng-hop.nft
systemctl enable nftables.service
nft -f /etc/nftables.d/embeng-hop.nft

echo "== systemd service =="
cp "$(dirname "$0")/embeng-hop.service" /etc/systemd/system/embeng-hop.service
cp "$(dirname "$0")/embeng-hop-rollback.sh" /usr/local/sbin/embeng-hop-rollback.sh
chmod +x /usr/local/sbin/embeng-hop-rollback.sh
systemctl daemon-reload
systemctl enable --now embeng-hop.service

echo "== verifikasi =="
systemctl status embeng-hop --no-pager | head -8
ss -ulnp | grep 19443
nft list table ip embeng_hop
echo "selesai. rollback: /usr/local/sbin/embeng-hop-rollback.sh"
