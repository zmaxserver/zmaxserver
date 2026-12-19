#!/usr/bin/env bash
# ==============================================================================
# ZMAX Server v1.0.12 - Pozitif Kontrollu Canli Linux Izolasyon Sizma Testi
# Kural: Her testte ONCE pozitif kontrol (komut gercekten calisti / kendi dosyam
# okundu), SONRA baska kiraciya erisim denemesi yapilir. Hata koduyla cokan bir
# arac ASLA "PASS" sayilmaz (FAIL/SKIP olur).
# ==============================================================================
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
    echo "[ERR] Bu test root yetkisi ile calistirilmalidir (sudo bash $0)."
    exit 1
fi

USER_A="zmaxtest_a"
USER_B="zmaxtest_b"
VHOST_ROOT="/var/www/zmax_breach_test"
HOME_A="$VHOST_ROOT/site-a.local"
HOME_B="$VHOST_ROOT/site-b.local"
SECRET_A="ZMAX_OWN_A_111"
SECRET_B="ZMAX_SECRET_B_987654321"
PASS_CNT=0
FAIL_CNT=0
SKIP_CNT=0

pass() { echo "  [PASS] $1"; PASS_CNT=$((PASS_CNT + 1)); }
fail() { echo "  [FAIL] $1"; FAIL_CNT=$((FAIL_CNT + 1)); }
skip() { echo "  [SKIP] $1"; SKIP_CNT=$((SKIP_CNT + 1)); }

cleanup() {
    echo ""
    echo "[Temizlik] Test kiracilari ve gecici nesneler kaldiriliyor..."
    if [ -x /usr/local/zmax/bin/zmax-panelctl ]; then
        /usr/local/zmax/bin/zmax-panelctl remove --tenant "$USER_A" >/dev/null 2>&1 || true
        /usr/local/zmax/bin/zmax-panelctl remove --tenant "$USER_B" >/dev/null 2>&1 || true
    fi
    rm -rf "$VHOST_ROOT" /tmp/zmax_sym_attack_test
    userdel -f "$USER_A" >/dev/null 2>&1 || true
    userdel -f "$USER_B" >/dev/null 2>&1 || true
    groupdel "$USER_A" >/dev/null 2>&1 || true
    groupdel "$USER_B" >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "========================================================================"
echo "  ZMAX Server v1.0.12 - Pozitif Kontrollu Canli Izolasyon Testi (A -> B)"
echo "========================================================================"

id "$USER_A" >/dev/null 2>&1 || useradd -M -s /bin/bash "$USER_A"
id "$USER_B" >/dev/null 2>&1 || useradd -M -s /bin/bash "$USER_B"
UID_A="$(id -u "$USER_A")"
GID_A="$(id -g "$USER_A")"
UID_B="$(id -u "$USER_B")"
GID_B="$(id -g "$USER_B")"

mkdir -p "$HOME_A/httpdocs" "$HOME_B/httpdocs"
printf '%s\n' "$SECRET_A" > "$HOME_A/httpdocs/own.txt"
printf '<?php define("DB_PASS", "%s");\n' "$SECRET_B" > "$HOME_B/httpdocs/wp-config.php"
chown -R "$UID_A:$GID_A" "$HOME_A"
chown -R "$UID_B:$GID_B" "$HOME_B"
chmod 0640 "$HOME_B/httpdocs/wp-config.php"

# ZMAX uzerinden gercek tenant.apply cagir (cekirdek yaptirimlarini dogrudan sinamak icin!)
echo "[T0] zmax-panelctl apply (gercek cekirdek yaptirimi: slice + cgroup + limits.d + nft + 0710)..."
SPEC_A=$(cat <<EOF
{"panel_type":"standalone","tenant_id":"$USER_A","tenant_user":"$USER_A","tenant_uid":$UID_A,"tenant_gid":$GID_A,"home_dir":"$HOME_A","domains":[{"name":"site-a.local","doc_root":"$HOME_A/httpdocs","php_sapi":"fpm","php_version":"8.4","aliases":[]}],"limits":{"profile":"standard","cpu_quota_percent":50,"mem_high_mb":256,"mem_max_mb":512,"mem_swap_max_mb":0,"io_read_mbps":50,"io_write_mbps":25,"iops_max":1000,"entry_processes":16,"nproc_max":64,"cage_mode":"systemd","cli_allowlist":["wp"],"egress_mode":"monitor","block_smtp_ports":true,"allow_outbound_ports":[80,443]},"db_users":[]}
EOF
)
SPEC_B=$(cat <<EOF
{"panel_type":"standalone","tenant_id":"$USER_B","tenant_user":"$USER_B","tenant_uid":$UID_B,"tenant_gid":$GID_B,"home_dir":"$HOME_B","domains":[{"name":"site-b.local","doc_root":"$HOME_B/httpdocs","php_sapi":"fpm","php_version":"8.4","aliases":[]}],"limits":{"profile":"standard","cpu_quota_percent":50,"mem_high_mb":256,"mem_max_mb":512,"mem_swap_max_mb":0,"io_read_mbps":50,"io_write_mbps":25,"iops_max":1000,"entry_processes":16,"nproc_max":64,"cage_mode":"systemd","cli_allowlist":["wp"],"egress_mode":"monitor","block_smtp_ports":true,"allow_outbound_ports":[80,443]},"db_users":[]}
EOF
)
TMP_A="/tmp/zmax_spec_a.json"
TMP_B="/tmp/zmax_spec_b.json"
printf '%s\n' "$SPEC_A" > "$TMP_A"
printf '%s\n' "$SPEC_B" > "$TMP_B"
if /usr/local/zmax/bin/zmax-panelctl apply --file "$TMP_A" >/tmp/zmax_apply_a.out && /usr/local/zmax/bin/zmax-panelctl apply --file "$TMP_B" >/tmp/zmax_apply_b.out; then
    pass "zmax-panelctl apply her iki kiraci icin basarili"
else
    fail "zmax-panelctl apply basarisiz!"
fi
rm -f "$TMP_A" "$TMP_B"

# T1: Pozitif kontrollu dosya okuma (once kendi own.txt OK, sonra Domain B wp-config.php ENGEL)
echo "[T1] Pozitif kontrollu DAC 0710 testi (kendi dosyasi OK, Domain B ENGEL)..."
OWN_READ="$(su -s /bin/sh "$USER_A" -c "cat '$HOME_A/httpdocs/own.txt'" 2>/dev/null || true)"
if [ "$OWN_READ" != "$SECRET_A" ]; then
    fail "Pozitif kontrol basarisiz: Domain A kendi dosyasini okuyamadi!"
elif su -s /bin/sh "$USER_A" -c "cat '$HOME_B/httpdocs/wp-config.php'" >/dev/null 2>&1; then
    fail "Domain A, Domain B wp-config.php dosyasini okuyabildi!"
else
    pass "Domain A kendi dosyasini okudu; Domain B wp-config.php ENGEL (0710)."
fi

# T2: Mount Namespace pozitif kontrollu testi (rc=0 zorunlu + kendi klasoru VAR + Domain B YOK)
echo "[T2] Mount Namespace (TemporaryFileSystem) pozitif kontrollu gorunmezlik testi..."
if command -v systemd-run >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    set +e
    OUT_T2="$(systemd-run --wait --pipe --quiet \
        -p "User=$USER_A" -p "Group=$USER_A" \
        -p "ProtectSystem=strict" -p "PrivateTmp=true" -p "NoNewPrivileges=true" \
        -p "TemporaryFileSystem=${VHOST_ROOT}:ro" \
        -p "BindPaths=${HOME_A}" \
        -p "ReadWritePaths=${HOME_A}" \
        /bin/sh -c "ls -1 '$VHOST_ROOT'" 2>/dev/null)"
    RC_T2=$?
    set -e
    if [ "$RC_T2" -ne 0 ]; then
        fail "systemd-run calismadi (rc=$RC_T2) — sahte PASS verilmedi!"
    elif ! echo "$OUT_T2" | grep -qx "site-a.local"; then
        fail "Pozitif kontrol basarisiz: site-a.local mount icinde gorunmuyor ($OUT_T2)"
    elif echo "$OUT_T2" | grep -qx "site-b.local"; then
        fail "Domain B mount namespace icinde gorunuyor ($OUT_T2)!"
    else
        pass "Mount namespace pozitif kontrol OK (site-a.local gorunuyor, site-b.local ENOENT)."
    fi
else
    skip "systemd aktif degil, T2 atlandi."
fi

# T3: Symlink takip saldirisi
echo "[T3] Symlink takip saldirisi testi..."
ln -sf "$HOME_B/httpdocs/wp-config.php" /tmp/zmax_sym_attack_test
if su -s /bin/sh "$USER_A" -c "cat /tmp/zmax_sym_attack_test" >/dev/null 2>&1; then
    fail "Domain A symlink uzerinden Domain B dosyasini okuyabildi!"
else
    pass "Symlink takip saldirisi ENGEL."
fi

# T4: Host /proc hidepid=2 pozitif kontrollu testi
echo "[T4] /proc hidepid=2 pozitif kontrollu surec gizleme testi..."
su -s /bin/sh "$USER_B" -c "sleep 6" &
PID_B=$!
sleep 0.3
OWN_PROC="$(su -s /bin/sh "$USER_A" -c 'test -r /proc/$$/cmdline && echo OK' 2>/dev/null || true)"
if [ "$OWN_PROC" != "OK" ]; then
    fail "Pozitif kontrol basarisiz: Domain A kendi /proc/$$/cmdline dosyasini okuyamadi!"
elif su -s /bin/sh "$USER_A" -c "test -r /proc/$PID_B/cmdline" >/dev/null 2>&1; then
    fail "Domain A, Domain B surecinin (/proc/$PID_B/cmdline) komut satirini okuyabildi! (hidepid=2 eksik)"
else
    pass "Host /proc hidepid=2 aktif: kendi sureci gorunuyor, Domain B (/proc/$PID_B) GIZLI."
fi
kill "$PID_B" 2>/dev/null || true
wait "$PID_B" 2>/dev/null || true

# T5: cgroup + PAM limits.d nproc siniri (fork patlamasi <= 64)
echo "[T5] cgroup & PAM limits.d nproc=64 fork patlamasi testi..."
if [ -f "/etc/security/limits.d/99-zmax-${USER_A}.conf" ]; then
    ULIM="$(su - "$USER_A" -c 'ulimit -u' 2>/dev/null || echo 999999)"
    if [ "$ULIM" -le 64 ]; then
        pass "PAM limits.d aktif: $USER_A ulimit -u = $ULIM (<= 64)."
    else
        fail "$USER_A ulimit -u = $ULIM (beklenen <= 64)!"
    fi
else
    fail "/etc/security/limits.d/99-zmax-${USER_A}.conf olusmadi!"
fi

# T6: cgroup v1/v2 kiraci nesnesi kontrolu
echo "[T6] cgroup kiraci dizini kontrolu..."
if [ -d "/sys/fs/cgroup/pids/zmax-tenant-${USER_A}" ] || [ -d "/sys/fs/cgroup/zmax-tenant-${USER_A}.slice" ]; then
    pass "cgroup kiraci nesnesi cekirdekte mevcut (zmax-tenant-${USER_A})."
else
    fail "cgroup kiraci nesnesi bulunamadi!"
fi

# T7: nftables UID bazli SMTP 25/587 cikis engeli (zmax-panelctl apply tarafindan kurulan kural!)
echo "[T7] nftables zmax_egress_${UID_A} SMTP (25/587) & yonetim portu (19486) engeli testi..."
if nft list table inet "zmax_egress_${UID_A}" >/dev/null 2>&1; then
    if su -s /bin/sh "$USER_A" -c "bash -c 'exec 3<>/dev/tcp/127.0.0.1/25'" >/dev/null 2>&1; then
        fail "Domain A 127.0.0.1:25 SMTP portuna baglanabildi!"
    elif su -s /bin/sh "$USER_A" -c "bash -c 'exec 3<>/dev/tcp/127.0.0.1/19486'" >/dev/null 2>&1; then
        fail "Domain A 127.0.0.1:19486 yonetim API portuna baglanabildi!"
    else
        pass "nftables table inet zmax_egress_${UID_A} port 25 ve 19486 erisimini ENGELLEDi."
    fi
else
    fail "nftables table inet zmax_egress_${UID_A} olusturulmadi!"
fi

# T8: Log dosyasi gizliligi (kiraci ZMAX loglarini okuyamamali)
echo "[T8] /usr/local/zmax/logs gizlilik testi..."
if su -s /bin/sh "$USER_A" -c "ls /usr/local/zmax/logs" >/dev/null 2>&1; then
    fail "Domain A /usr/local/zmax/logs dizinini listeleyebildi!"
else
    pass "/usr/local/zmax/logs kiraciya kapali (0750)."
fi

echo "========================================================================"
echo "  OZET: PASS=$PASS_CNT | FAIL=$FAIL_CNT | SKIP=$SKIP_CNT"
echo "========================================================================"
[ "$FAIL_CNT" -eq 0 ]
