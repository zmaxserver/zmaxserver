# -*- coding: utf-8 -*-
"""
ZMAX Server - aaPanel / btPanel İnce Adaptörü

Doğrudan /run/zmax/isolator.sock (AF_UNIX) üzerinden JSON-RPC 2.0 konuşur.
Hiçbir kullanıcı girdisiyle os.system / subprocess(shell=True) çağrısı yapmaz.
"""

import json
import os
import re
import socket
import uuid
from typing import Any, Dict, List, Optional

ISOLATOR_SOCKET = "/run/zmax/isolator.sock"
FORBIDDEN_USERS = {"root", "daemon", "bin", "sys", "sync", "shutdown", "halt", "nobody"}
USER_RE = re.compile(r"^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,63}$")
DOMAIN_RE = re.compile(r"^[a-zA-Z0-9.-]{1,253}$")
METHOD_RE = re.compile(r"^[a-z0-9_]+\.[a-z0-9_]+$")


def validate_tenant_user(user: str) -> bool:
    if not user or ".." in user or user.lower() in FORBIDDEN_USERS:
        return False
    return bool(USER_RE.match(user))


def validate_safe_path(path: str) -> bool:
    if not path or not path.startswith("/") or "\x00" in path:
        return False
    return not bool(re.search(r"(^|/)\.\.(/|$)", path))


def validate_domain_name(domain: str) -> bool:
    if not domain or ".." in domain:
        return False
    return bool(DOMAIN_RE.match(domain))


class zmax_isolation_main:
    """aaPanel eklenti ana sınıfı."""

    def __init__(self, socket_path: str = ISOLATOR_SOCKET, timeout_sec: float = 5.0) -> None:
        self.socket_path = socket_path
        self.timeout_sec = timeout_sec

    def call_rpc(self, method: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        method = (method or "").strip()
        if not METHOD_RE.match(method):
            return {"ok": False, "error": {"code": -32600, "message": "Geçersiz JSON-RPC metot adı."}}

        if not os.path.exists(self.socket_path):
            return {
                "ok": False,
                "unavailable": True,
                "error": {"code": -32001, "message": f"İzolasyon soketi bulunamadı: {self.socket_path}"},
            }

        req = {
            "jsonrpc": "2.0",
            "id": f"aa_{uuid.uuid4().hex[:12]}",
            "method": method,
            "params": params if params is not None else {},
        }
        payload = (json.dumps(req, ensure_ascii=False) + "\n").encode("utf-8")

        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                sock.settimeout(self.timeout_sec)
                sock.connect(self.socket_path)
                sock.sendall(payload)
                chunks: List[bytes] = []
                while True:
                    chunk = sock.recv(65536)
                    if not chunk:
                        break
                    chunks.append(chunk)
                    if b"\n" in chunk:
                        break
            raw = b"".join(chunks).decode("utf-8", errors="replace").strip()
            if not raw:
                return {"ok": False, "error": {"code": -32004, "message": "Soketten boş yanıt alındı."}}
            resp = json.loads(raw.splitlines()[0])
            if "error" in resp and resp["error"] is not None:
                return {"ok": False, "error": resp["error"]}
            return {"ok": True, "result": resp.get("result", {})}
        except OSError as exc:
            return {"ok": False, "unavailable": True, "error": {"code": -32002, "message": f"Soket hatası: {exc}"}}
        except ValueError as exc:
            return {"ok": False, "error": {"code": -32700, "message": f"JSON çözümleme hatası: {exc}"}}

    def build_tenant_spec(self, args: Dict[str, Any]) -> Dict[str, Any]:
        user = str(args.get("tenant_user") or "www").strip()
        if not validate_tenant_user(user):
            raise ValueError("Geçersiz veya yasaklı tenant_user.")

        domain = str(args.get("domain") or "").strip()
        if not validate_domain_name(domain):
            raise ValueError("Geçersiz alan adı.")

        doc_root = str(args.get("doc_root") or f"/www/wwwroot/{domain}").strip()
        if not validate_safe_path(doc_root):
            raise ValueError("Geçersiz doc_root yolu.")

        profile = str(args.get("profile") or "standard").strip()
        if profile not in {"starter", "standard", "business", "vip", "custom"}:
            profile = "standard"

        uid = max(1, int(args.get("uid") or 1000))
        gid = max(1, int(args.get("gid") or uid))

        return {
            "panel_type": "aapanel",
            "tenant_id": f"aa_{domain}",
            "tenant_user": user,
            "tenant_uid": uid,
            "tenant_gid": gid,
            "home_dir": f"/www/wwwroot/{domain}",
            "domains": [
                {
                    "name": domain,
                    "doc_root": doc_root,
                    "aliases": [f"www.{domain}"],
                    "php_sapi": str(args.get("php_sapi") or "fpm"),
                    "php_version": str(args.get("php_version") or "8.3"),
                    "ssl_enabled": bool(args.get("ssl_enabled", True)),
                }
            ],
            "limits": {
                "enabled": True,
                "profile": profile,
                "cpu_quota_percent": int(args.get("cpu_quota_percent") or 100),
                "mem_high_mb": int(args.get("mem_high_mb") or 768),
                "mem_max_mb": int(args.get("mem_max_mb") or 1024),
                "entry_processes": int(args.get("entry_processes") or 20),
                "ep_status_code": 508,
                "cage_mode": "systemd_landlock",
                "egress_mode": "restricted",
                "block_smtp_ports": True,
            },
            "db_users": [],
        }

    def get_status(self, get: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        del get
        return {
            "clamav": self.call_rpc("clamav.status"),
            "lvetop": self.call_rpc("lvetop.sample", {"limit": 25}),
            "events": self.call_rpc("events.tail", {"limit": 20}),
        }

    def apply_tenant(self, get: Dict[str, Any]) -> Dict[str, Any]:
        try:
            spec = self.build_tenant_spec(get)
        except (ValueError, TypeError) as exc:
            return {"ok": False, "error": {"code": -32602, "message": str(exc)}}
        return self.call_rpc("tenant.apply", spec)

    def scan_clamav(self, get: Dict[str, Any]) -> Dict[str, Any]:
        path = str(get.get("path") or "").strip()
        if not validate_safe_path(path):
            return {"ok": False, "error": {"code": -32602, "message": "Geçersiz tarama yolu."}}
        return self.call_rpc(
            "clamav.scan",
            {"path": path, "recursive": True, "auto_quarantine": True},
        )
