#!/usr/bin/env bash
# ZMAX Server — DirectAdmin Sabit / Allowlisted IPC Köprüsü
# Kullanıcı girdisi doğrudan shell'e geçirilmez; katı regex doğrulaması sonrası
# yalnızca zmax-panelctl sabit alt komutları çağrılır.

set -euo pipefail

PANELCTL_BIN="${ZMAX_PANELCTL_BIN:-/usr/local/bin/zmax-panelctl}"
SOCKET_PATH="${ZMAX_ISOLATOR_SOCKET:-/run/zmax/isolator.sock}"

validate_identifier() {
    local val="$1"
    if [[ ! "$val" =~ ^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,63}$ ]] || [[ "$val" == *".."* ]]; then
        echo '{"ok":false,"error":"Geçersiz kimlik biçimi"}' >&2
        exit 2
    fi
    case "${val,,}" in
        root|daemon|bin|sys|sync|shutdown|halt|nobody)
            echo '{"ok":false,"error":"Yasaklı sistem kullanıcısı"}' >&2
            exit 2
            ;;
    esac
}

validate_abs_json_file() {
    local file_path="$1"
    if [[ "$file_path" != /* ]] || [[ "$file_path" == *".."* ]] || [[ ! -f "$file_path" ]]; then
        echo '{"ok":false,"error":"Geçersiz TenantSpec JSON dosya yolu"}' >&2
        exit 2
    fi
}

if [[ $# -lt 1 ]]; then
    echo '{"ok":false,"error":"Kullanım: rpc_bridge.sh <detect|apply|remove|stats|repair> [arg]"}' >&2
    exit 1
fi

ACTION="$1"
case "$ACTION" in
    detect)
        "$PANELCTL_BIN" --socket "$SOCKET_PATH" detect
        ;;
    apply)
        if [[ $# -ne 2 ]]; then
            echo '{"ok":false,"error":"apply için JSON dosya yolu gerekir"}' >&2
            exit 1
        fi
        validate_abs_json_file "$2"
        "$PANELCTL_BIN" --socket "$SOCKET_PATH" apply --file "$2"
        ;;
    remove)
        if [[ $# -ne 2 ]]; then
            echo '{"ok":false,"error":"remove için kiracı kimliği gerekir"}' >&2
            exit 1
        fi
        validate_identifier "$2"
        "$PANELCTL_BIN" --socket "$SOCKET_PATH" remove --tenant "$2"
        ;;
    stats)
        if [[ $# -eq 2 ]]; then
            validate_identifier "$2"
            "$PANELCTL_BIN" --socket "$SOCKET_PATH" stats --tenant "$2" --window 15dk
        else
            "$PANELCTL_BIN" --socket "$SOCKET_PATH" stats --window 15dk
        fi
        ;;
    repair)
        "$PANELCTL_BIN" --socket "$SOCKET_PATH" repair --apply
        ;;
    *)
        echo '{"ok":false,"error":"Desteklenmeyen allowlisted komut"}' >&2
        exit 2
        ;;
esac
