import asyncio
import base64
import ctypes
from ctypes import wintypes
from dataclasses import dataclass
import hashlib
import hmac
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import math
import os
from pathlib import Path
import re
import secrets
import socket
import sys
import threading
import time
from typing import Any, Callable, Optional

import websockets
from websockets.exceptions import ConnectionClosed

try:
    from zeroconf import IPVersion, ServiceInfo, Zeroconf
except ImportError:
    IPVersion = None  # type: ignore[assignment]
    ServiceInfo = None  # type: ignore[assignment]
    Zeroconf = None  # type: ignore[assignment]

from win_input import (
    MEDIA_VK_MAP,
    SHORTCUT_COMBOS,
    VK_MAP,
    dispatch_event,
    release_all_inputs,
)

HTTP_PORT = 8765
WS_PORT = 8766
MDNS_HOSTNAME = "eco"

MAX_FAILED_ATTEMPTS = 5
LOCKOUT_SECONDS = 60.0
GUEST_SESSION_TTL_SECONDS = 7200.0  # 2 horas para invitados temporales

MAX_MSG_BYTES = 2048
MAX_TEXT_LEN = 500
MAX_DELTA = 150.0
MAX_PROFILES = 12

PROFILE_NAME_RE = re.compile(r"^[a-zA-Z0-9áéíóúÁÉÍÓÚñÑ _-]{2,20}$")
HEX_64_RE = re.compile(r"^[0-9a-f]{64}$")
HEX_32_RE = re.compile(r"^[0-9a-f]{32}$")

ALLOWED_CLICKS = {"left", "right", "middle"}
ALLOWED_CLICK_ACTIONS = {"click", "down", "up"}
ALLOWED_KEYS = set(VK_MAP.keys())
ALLOWED_SHORTCUTS = set(SHORTCUT_COMBOS.keys())
ALLOWED_MEDIA = set(MEDIA_VK_MAP.keys())
ALLOWED_MODIFIERS = {"Shift", "Ctrl", "Alt", "AltGr", "Win"}
ALLOWED_MODES = {"mouse", "nav", "keyboard", "cinema"}
FAST_SYNC_TYPES = {"move", "scroll", "click"}

CONTROL_CHARS_FORBIDDEN = {
    chr(c) for c in range(0x00, 0x20) if chr(c) not in {"\n", "\r", "\t"}
} | {"\x7f"}

STATIC_ROUTES: dict[str, tuple[str, str]] = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/styles.css": ("styles.css", "text/css; charset=utf-8"),
    "/app.js": ("app.js", "application/javascript; charset=utf-8"),
    "/manifest.json": ("manifest.json", "application/manifest+json; charset=utf-8"),
}

APP_ICON_SVG = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128">
  <rect width="128" height="128" rx="28" fill="#0D1117"/>
  <rect x="12" y="12" width="104" height="104" rx="22" fill="#131922" stroke="#283446" stroke-width="4"/>
  <circle cx="64" cy="64" r="10" fill="#60A5FA"/>
  <circle cx="64" cy="64" r="24" fill="none" stroke="#38BDF8" stroke-width="6" opacity="0.9"/>
  <path d="M36 36 A40 40 0 0 0 36 92" fill="none" stroke="#3B82F6" stroke-width="6" stroke-linecap="round" opacity="0.65"/>
  <path d="M92 36 A40 40 0 0 1 92 92" fill="none" stroke="#3B82F6" stroke-width="6" stroke-linecap="round" opacity="0.65"/>
</svg>""".encode("utf-8")

WEB_MANIFEST_FALLBACK = json.dumps(
    {
        "name": "ECO — Control Táctil LAN",
        "short_name": "ECO",
        "start_url": "/",
        "display": "standalone",
        "background_color": "#0D1117",
        "theme_color": "#0D1117",
        "icons": [{"src": "/icon.svg", "sizes": "any", "type": "image/svg+xml"}],
    },
    ensure_ascii=False,
).encode("utf-8")


# --- CIFRADO EN REPOSO (WINDOWS DPAPI) ---
class _DATA_BLOB(ctypes.Structure):
    _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_byte))]


def _protect_secret(plaintext: str) -> str:
    raw = plaintext.encode("utf-8")
    if os.name != "nt":
        return "plain:" + base64.b64encode(raw).decode("ascii")

    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    buf = ctypes.create_string_buffer(raw, len(raw))
    blob_in = _DATA_BLOB(len(raw), ctypes.cast(buf, ctypes.POINTER(ctypes.c_byte)))
    blob_out = _DATA_BLOB()

    if not crypt32.CryptProtectData(
        ctypes.byref(blob_in),
        "ECO",
        None,
        None,
        None,
        0x01,  # CRYPTPROTECT_UI_FORBIDDEN
        ctypes.byref(blob_out),
    ):
        raise OSError("CryptProtectData falló al cifrar secreto de perfil.")

    try:
        encrypted = ctypes.string_at(blob_out.pbData, blob_out.cbData)
        return "dpapi:" + base64.b64encode(encrypted).decode("ascii")
    finally:
        kernel32.LocalFree(blob_out.pbData)


def _unprotect_secret(stored: str) -> Optional[str]:
    if not isinstance(stored, str) or ":" not in stored:
        return None
    scheme, b64_data = stored.split(":", 1)
    try:
        raw = base64.b64decode(b64_data)
    except Exception:
        return None

    if scheme == "plain":
        return raw.decode("utf-8", errors="ignore")

    if scheme != "dpapi" or os.name != "nt":
        return None

    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    buf = ctypes.create_string_buffer(raw, len(raw))
    blob_in = _DATA_BLOB(len(raw), ctypes.cast(buf, ctypes.POINTER(ctypes.c_byte)))
    blob_out = _DATA_BLOB()

    if not crypt32.CryptUnprotectData(
        ctypes.byref(blob_in),
        None,
        None,
        None,
        None,
        0x01,
        ctypes.byref(blob_out),
    ):
        return None

    try:
        decrypted = ctypes.string_at(blob_out.pbData, blob_out.cbData)
        return decrypted.decode("utf-8")
    finally:
        kernel32.LocalFree(blob_out.pbData)


def _hmac_hex(secret_str: str, nonce: str) -> str:
    return hmac.new(
        secret_str.encode("utf-8"),
        nonce.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def _xor_hex_secret(secret_hex_or_str: str, key_material: str) -> str:
    raw = secret_hex_or_str.encode("utf-8")
    stream = bytearray()
    counter = 0
    while len(stream) < len(raw):
        block = hashlib.sha256(f"{key_material}:{counter}".encode("utf-8")).digest()
        stream.extend(block)
        counter += 1
    masked = bytes(a ^ b for a, b in zip(raw, stream[: len(raw)]))
    return base64.urlsafe_b64encode(masked).decode("ascii")


def _resolve_web_dir() -> Path:
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        base = Path(getattr(sys, "_MEIPASS"))
    else:
        base = Path(__file__).resolve().parent
    return base / "web"


def _resolve_profiles_path() -> Path:
    local_app_data = os.environ.get("LOCALAPPDATA")
    if local_app_data:
        root = Path(local_app_data) / "ECO"
    else:
        root = Path.home() / ".ECO"

    root.mkdir(parents=True, exist_ok=True)
    target = root / "profiles.json"


    return target


WEB_DIR = _resolve_web_dir()


class ProfileStore:
    """Almacenamiento local cifrado (DPAPI) para perfiles familiares vinculados."""

    def __init__(self, file_path: Optional[Path] = None) -> None:
        self._path = file_path or _resolve_profiles_path()
        self._lock = threading.Lock()
        self._server_pepper = secrets.token_hex(32)

    def _read_all(self) -> list[dict[str, Any]]:
        if not self._path.exists():
            return []
        try:
            raw = self._path.read_text(encoding="utf-8")
            data = json.loads(raw)
            return data if isinstance(data, list) else []
        except (OSError, json.JSONDecodeError):
            return []

    def _write_all(self, records: list[dict[str, Any]]) -> None:
        tmp = self._path.with_suffix(".tmp")
        tmp.write_text(json.dumps(records, ensure_ascii=False, indent=2), encoding="utf-8")
        tmp.replace(self._path)

    def list_public_profiles(self) -> list[dict[str, Any]]:
        with self._lock:
            records = self._read_all()
        return [
            {
                "id": r.get("id", ""),
                "name": r.get("name", ""),
                "auth_mode": r.get("auth_mode", "device_token"),
                "created_at": r.get("created_at", 0),
            }
            for r in records
        ]

    def delete_profile(self, profile_id: str) -> bool:
        with self._lock:
            records = self._read_all()
            filtered = [r for r in records if r.get("id") != profile_id]
            if len(filtered) == len(records):
                return False
            self._write_all(filtered)
            return True

    def get_profile_salt(self, profile_id: str) -> Optional[str]:
        """Devuelve el salt real del perfil o uno sintético determinista para evitar enumeración."""
        with self._lock:
            records = self._read_all()
            target = next((r for r in records if r.get("id") == profile_id), None)

        if target and target.get("auth_mode") == "personal_pin" and isinstance(target.get("salt_hex"), str):
            return target["salt_hex"]
        return hmac.new(
            self._server_pepper.encode("utf-8"),
            profile_id.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()[:32]

    def enroll_profile(
        self,
        name: str,
        auth_mode: str,
        salt_hex: Optional[str] = None,
        pin_verifier: Optional[str] = None,
    ) -> tuple[bool, str, Optional[dict[str, Any]], Optional[str]]:
        clean_name = name.strip()
        if not clean_name:
            return False, "Primero escribe un nombre para tu perfil.", None, None
        if not PROFILE_NAME_RE.match(clean_name):
            return False, "El nombre debe tener entre 2 y 20 letras o números.", None, None
        if auth_mode not in {"device_token", "personal_pin"}:
            return False, "Modo de autenticación de perfil no válido.", None, None

        with self._lock:
            records = self._read_all()
            if len(records) >= MAX_PROFILES:
                return False, f"Límite de {MAX_PROFILES} perfiles alcanzado en este PC.", None, None

            profile_id = secrets.token_hex(12)
            record: dict[str, Any] = {
                "id": profile_id,
                "name": clean_name,
                "auth_mode": auth_mode,
                "created_at": int(time.time()),
            }
            client_payload: dict[str, Any] = {
                "id": profile_id,
                "name": clean_name,
                "authMode": auth_mode,
            }
            raw_device_token: Optional[str] = None

            if auth_mode == "device_token":
                raw_device_token = secrets.token_urlsafe(32)
                record["secret_enc"] = _protect_secret(raw_device_token)
            else:
                if (
                    not isinstance(salt_hex, str)
                    or not HEX_32_RE.match(salt_hex)
                    or not isinstance(pin_verifier, str)
                    or not HEX_64_RE.match(pin_verifier)
                ):
                    return False, "Verificador criptográfico de PIN inválido.", None, None
                record["salt_hex"] = salt_hex
                record["secret_enc"] = _protect_secret(pin_verifier)

            records.append(record)
            self._write_all(records)

        return True, "Perfil registrado.", client_payload, raw_device_token

    def verify_profile_hmac(
        self,
        profile_id: str,
        proof_hex: str,
        nonce: str,
    ) -> tuple[bool, str, Optional[str]]:
        if not isinstance(profile_id, str) or not profile_id or not HEX_64_RE.match(proof_hex):
            return False, "Credenciales de perfil malformadas.", None

        with self._lock:
            records = self._read_all()
            target = next((r for r in records if r.get("id") == profile_id), None)

        if target is None:
            return False, "El perfil no existe o fue revocado en el PC.", None

        prof_name = str(target.get("name") or "Perfil")
        secret_val = _unprotect_secret(target.get("secret_enc", ""))
        if not secret_val:
            return False, "No se pudo descifrar el perfil en Windows.", None

        expected = _hmac_hex(secret_val, nonce)
        if secrets.compare_digest(proof_hex, expected):
            return True, "ok", prof_name

        if target.get("auth_mode") == "personal_pin":
            return False, "PIN personal incorrecto.", None
        return False, "Token de dispositivo inválido o revocado.", None


@dataclass
class SessionSnapshot:
    has_active_session: bool
    client_ip: Optional[str]
    is_persistent: bool
    user_name: str
    active_mode: str
    remaining_seconds: Optional[int]
    profile_id: Optional[str] = None


class SecurityGate:
    def __init__(
        self,
        pin: str,
        profile_store: ProfileStore,
        on_change: Optional[Callable[[], None]] = None,
    ) -> None:
        self._pin = pin
        self._profiles = profile_store
        self._on_change = on_change
        self._failed_attempts: dict[str, int] = {}
        self._locked_until: dict[str, float] = {}

        self._active_session_id: Optional[str] = None
        self._active_client_ip: Optional[str] = None
        self._active_user_name: str = "Invitado"
        self._active_profile_id: Optional[str] = None
        self._active_mode: str = "mouse"
        self._is_persistent: bool = False
        self._expires_at: Optional[float] = None
        self._guest_resume_token: Optional[str] = None
        self._generation: int = 0
        self._lock = threading.Lock()

    def _notify(self) -> None:
        if self._on_change is not None:
            try:
                self._on_change()
            except Exception:
                pass

    def _expire_if_needed_locked(self, now: float) -> bool:
        if (
            self._active_session_id is not None
            and not self._is_persistent
            and self._expires_at is not None
            and now >= self._expires_at
        ):
            self._clear_session_locked()
            return True
        return False

    def _clear_session_locked(self) -> None:
        self._active_session_id = None
        self._active_client_ip = None
        self._active_user_name = "Invitado"
        self._active_profile_id = None
        self._active_mode = "mouse"
        self._is_persistent = False
        self._expires_at = None
        self._guest_resume_token = None
        self._generation += 1

    def get_snapshot(self) -> SessionSnapshot:
        now = time.monotonic()
        with self._lock:
            expired = self._expire_if_needed_locked(now)
            has_session = self._active_session_id is not None or (
                not self._is_persistent
                and self._guest_resume_token is not None
                and self._expires_at is not None
                and now < self._expires_at
            )
            rem: Optional[int] = None
            if has_session and not self._is_persistent and self._expires_at is not None:
                rem = max(0, int(self._expires_at - now))
            snap = SessionSnapshot(
                has_active_session=has_session,
                client_ip=self._active_client_ip,
                is_persistent=self._is_persistent,
                user_name=self._active_user_name,
                active_mode=self._active_mode,
                remaining_seconds=rem,
                profile_id=self._active_profile_id,
            )
        if expired:
            self._notify()
        return snap

    def get_generation(self) -> int:
        with self._lock:
            return self._generation

    def is_session_valid(self, session_id: str, expected_gen: int) -> bool:
        now = time.monotonic()
        with self._lock:
            expired = self._expire_if_needed_locked(now)
            valid = (
                self._generation == expected_gen
                and self._active_session_id == session_id
            )
        if expired:
            self._notify()
        return valid

    def is_locked(self, client_ip: str) -> tuple[bool, float]:
        now = time.monotonic()
        with self._lock:
            until = self._locked_until.get(client_ip, 0.0)
            if until > now:
                return True, round(until - now, 1)
            self._locked_until.pop(client_ip, None)
            return False, 0.0

    def register_failure(self, client_ip: str) -> tuple[bool, float]:
        with self._lock:
            attempts = self._failed_attempts.get(client_ip, 0) + 1
            self._failed_attempts[client_ip] = attempts
            if attempts >= MAX_FAILED_ATTEMPTS:
                self._failed_attempts[client_ip] = 0
                until = time.monotonic() + LOCKOUT_SECONDS
                self._locked_until[client_ip] = until
                return True, LOCKOUT_SECONDS
            return False, 0.0

    def reset_failures(self, client_ip: str) -> None:
        with self._lock:
            self._failed_attempts.pop(client_ip, None)
            self._locked_until.pop(client_ip, None)

    def verify_guest_pin_hmac(self, proof_hex: str, nonce: str) -> bool:
        if not HEX_64_RE.match(proof_hex):
            return False
        expected = _hmac_hex(self._pin, nonce)
        return secrets.compare_digest(proof_hex, expected)

    def start_guest_session(self, session_id: str, client_ip: str) -> tuple[str, int, int]:
        """Inicia sesión temporal de invitado y revoca cualquier sesión anterior."""
        now = time.monotonic()
        with self._lock:
            self._generation += 1
            self._active_session_id = session_id
            self._active_client_ip = client_ip
            self._active_user_name = "Invitado"
            self._active_profile_id = None
            self._active_mode = "mouse"
            self._is_persistent = False
            self._guest_resume_token = secrets.token_urlsafe(24)
            self._expires_at = now + GUEST_SESSION_TTL_SECONDS
            tok = self._guest_resume_token
            gen = self._generation
        self._notify()
        return tok, int(GUEST_SESSION_TTL_SECONDS), gen

    def resume_guest_session_hmac(
        self, proof_hex: str, nonce: str, session_id: str, client_ip: str
    ) -> tuple[bool, int, int]:
        if not HEX_64_RE.match(proof_hex):
            return False, 0, 0
        now = time.monotonic()
        with self._lock:
            if (
                self._is_persistent
                or not self._guest_resume_token
                or self._expires_at is None
                or now >= self._expires_at
            ):
                return False, 0, 0
            if self._active_client_ip is not None and self._active_client_ip != client_ip:
                return False, 0, 0
            expected = _hmac_hex(self._guest_resume_token, nonce)
            if not secrets.compare_digest(proof_hex, expected):
                return False, 0, 0

            self._generation += 1
            self._active_session_id = session_id
            self._active_client_ip = client_ip
            rem = max(30, int(self._expires_at - now))
            gen = self._generation
        self._notify()
        return True, rem, gen

    def start_profile_session(
        self,
        session_id: str,
        client_ip: str,
        profile_name: str,
        profile_id: Optional[str] = None,
    ) -> int:
        """Inicia sesión persistente para perfil familiar vinculado y revoca anteriores."""
        with self._lock:
            self._generation += 1
            self._active_session_id = session_id
            self._active_client_ip = client_ip
            self._active_user_name = profile_name
            self._active_profile_id = profile_id
            self._active_mode = "mouse"
            self._is_persistent = True
            self._expires_at = None
            self._guest_resume_token = None
            gen = self._generation
        self._notify()
        return gen

    def promote_to_profile_session(
        self, profile_name: str, profile_id: Optional[str] = None
    ) -> None:
        with self._lock:
            self._active_user_name = profile_name
            self._active_profile_id = profile_id
            self._is_persistent = True
            self._expires_at = None
            self._guest_resume_token = None
        self._notify()

    def update_active_mode(self, mode: str) -> None:
        with self._lock:
            if mode in ALLOWED_MODES:
                self._active_mode = mode
        self._notify()

    def disconnect_socket(self, session_id: str) -> bool:
        changed = False
        with self._lock:
            if self._active_session_id == session_id:
                self._active_session_id = None
                changed = True
        if changed:
            self._notify()
        return changed

    def logout_session(self, session_id: Optional[str] = None) -> None:
        changed = False
        with self._lock:
            if session_id is None or self._active_session_id == session_id:
                self._clear_session_locked()
                changed = True
        if changed:
            self._notify()


def _is_finite_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def _clamp_delta(value: Any) -> Optional[float]:
    if not _is_finite_number(value):
        return None
    num = float(value)
    if num < -MAX_DELTA or num > MAX_DELTA:
        return None
    return num


def _sanitize_spanish_text(raw: Any) -> Optional[str]:
    if not isinstance(raw, str):
        return None
    if len(raw) == 0 or len(raw) > MAX_TEXT_LEN:
        return None
    cleaned = "".join(ch for ch in raw if ch not in CONTROL_CHARS_FORBIDDEN)
    return cleaned if cleaned else None


def validate_payload(
    raw_data: str | bytes, authenticated: bool
) -> tuple[bool, str, Optional[dict[str, Any]]]:
    if isinstance(raw_data, bytes):
        if len(raw_data) > MAX_MSG_BYTES:
            return False, "Payload excede tamaño máximo.", None
        try:
            raw_data = raw_data.decode("utf-8")
        except UnicodeDecodeError:
            return False, "Codificación UTF-8 inválida.", None
    elif isinstance(raw_data, str):
        if len(raw_data.encode("utf-8")) > MAX_MSG_BYTES:
            return False, "Payload excede tamaño máximo.", None
    else:
        return False, "Tipo de frame no soportado.", None

    try:
        data = json.loads(raw_data)
    except json.JSONDecodeError:
        return False, "JSON malformado.", None

    if not isinstance(data, dict):
        return False, "El mensaje debe ser un objeto JSON.", None

    msg_type = data.get("type")
    if not isinstance(msg_type, str):
        return False, "Campo 'type' obligatorio.", None

    if not authenticated:
        if msg_type == "auth":
            proof = data.get("proof")
            if isinstance(proof, str) and HEX_64_RE.match(proof):
                return True, "ok", {"type": "auth", "proof": proof}
            return False, "Prueba HMAC de PIN requerida.", None

        if msg_type == "auth_resume":
            proof = data.get("proof")
            if isinstance(proof, str) and HEX_64_RE.match(proof):
                return True, "ok", {"type": "auth_resume", "proof": proof}
            return False, "Prueba HMAC de sesión requerida.", None

        if msg_type == "get_profile_challenge":
            profile_id = data.get("profile_id")
            if isinstance(profile_id, str) and 1 <= len(profile_id) <= 64:
                return True, "ok", {"type": "get_profile_challenge", "profile_id": profile_id}
            return False, "Identificador de perfil inválido.", None

        if msg_type == "auth_profile":
            profile_id = data.get("profile_id")
            proof = data.get("proof")
            if (
                isinstance(profile_id, str)
                and 1 <= len(profile_id) <= 64
                and isinstance(proof, str)
                and HEX_64_RE.match(proof)
            ):
                return True, "ok", {
                    "type": "auth_profile",
                    "profile_id": profile_id,
                    "proof": proof,
                }
            return False, "Credenciales HMAC de perfil inválidas.", None

        return False, "Autenticación requerida antes de enviar comandos.", None

    if msg_type == "logout":
        return True, "ok", {"type": "logout"}

    if msg_type == "release_all":
        return True, "ok", {"type": "release_all"}

    if msg_type == "set_mode":
        mode = data.get("mode")
        if mode not in ALLOWED_MODES:
            return False, "Modo no permitido.", None
        return True, "ok", {"type": "set_mode", "mode": mode}

    if msg_type == "enroll_profile":
        name = data.get("name")
        auth_mode = data.get("auth_mode")
        salt_hex = data.get("salt_hex")
        pin_verifier = data.get("pin_verifier")
        if not isinstance(name, str) or auth_mode not in {"device_token", "personal_pin"}:
            return False, "Datos de perfil inválidos.", None
        if auth_mode == "personal_pin":
            if (
                not isinstance(salt_hex, str)
                or not HEX_32_RE.match(salt_hex)
                or not isinstance(pin_verifier, str)
                or not HEX_64_RE.match(pin_verifier)
            ):
                return False, "Parámetros criptográficos de PIN inválidos.", None
        return True, "ok", {
            "type": "enroll_profile",
            "name": name,
            "auth_mode": auth_mode,
            "salt_hex": salt_hex,
            "pin_verifier": pin_verifier,
        }

    if msg_type == "move":
        dx = _clamp_delta(data.get("dx"))
        dy = _clamp_delta(data.get("dy"))
        if dx is None or dy is None:
            return False, "Coordenadas 'dx'/'dy' fuera de rango o inválidas.", None
        return True, "ok", {"type": "move", "dx": dx, "dy": dy}

    if msg_type == "click":
        button = data.get("button")
        action = data.get("action")
        if button not in ALLOWED_CLICKS or action not in ALLOWED_CLICK_ACTIONS:
            return False, "Parámetros 'button' o 'action' no permitidos.", None
        return True, "ok", {"type": "click", "button": button, "action": action}

    if msg_type == "scroll":
        dx = _clamp_delta(data.get("dx"))
        dy = _clamp_delta(data.get("dy"))
        if dx is None or dy is None:
            return False, "Valores de 'scroll' fuera de rango o inválidos.", None
        return True, "ok", {"type": "scroll", "dx": dx, "dy": dy}

    if msg_type == "text":
        sanitized = _sanitize_spanish_text(data.get("content"))
        if sanitized is None:
            return False, "Texto vacío, demasiado largo o con caracteres de control.", None
        submit = bool(data.get("submit", False))
        return True, "ok", {"type": "text", "content": sanitized, "submit": submit}

    if msg_type == "key":
        code = data.get("code")
        if code not in ALLOWED_KEYS:
            return False, "Código de tecla no permitido.", None
        return True, "ok", {"type": "key", "code": code}

    if msg_type == "key_tap":
        code = data.get("code")
        key_label = data.get("key")
        char_out = data.get("char")
        raw_mods = data.get("modifiers") or []
        if not isinstance(raw_mods, list) or len(raw_mods) > 4:
            return False, "Lista de modificadores inválida.", None
        if any(m not in ALLOWED_MODIFIERS for m in raw_mods):
            return False, "Modificador no permitido.", None
        if code is not None and code not in ALLOWED_KEYS:
            return False, "Código de tecla no permitido.", None
        if key_label is not None and (not isinstance(key_label, str) or len(key_label) != 1):
            return False, "Etiqueta de tecla inválida.", None
        if char_out is not None:
            char_out = _sanitize_spanish_text(char_out)
            if char_out is None or len(char_out) > 2:
                return False, "Carácter inválido.", None
        if code is None and key_label is None:
            return False, "key_tap requiere 'code' o 'key'.", None
        return True, "ok", {
            "type": "key_tap",
            "code": code,
            "key": key_label,
            "char": char_out,
            "modifiers": raw_mods,
        }

    if msg_type == "shortcut":
        name = data.get("name")
        if name not in ALLOWED_SHORTCUTS:
            return False, "Atajo no permitido.", None
        return True, "ok", {"type": "shortcut", "name": name}

    if msg_type == "media":
        code = data.get("code")
        if code not in ALLOWED_MEDIA:
            return False, "Tecla multimedia no permitida.", None
        return True, "ok", {"type": "media", "code": code}

    return False, f"Tipo de mensaje '{msg_type}' no reconocido.", None


class StaticHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        clean_path = self.path.split("?", 1)[0]

        if clean_path == "/icon.svg":
            self._send_bytes(APP_ICON_SVG, "image/svg+xml; charset=utf-8")
            return

        route = STATIC_ROUTES.get(clean_path)
        if route is None:
            self.send_response(HTTPStatus.NOT_FOUND)
            self.end_headers()
            return

        filename, content_type = route
        target_file = (WEB_DIR / filename).resolve()
        try:
            target_file.relative_to(WEB_DIR.resolve())
            payload = target_file.read_bytes()
        except (ValueError, OSError):
            if clean_path == "/manifest.json":
                self._send_bytes(WEB_MANIFEST_FALLBACK, content_type)
                return
            self.send_response(HTTPStatus.NOT_FOUND)
            self.end_headers()
            return

        self._send_bytes(payload, content_type)

    def _send_bytes(self, payload: bytes, content_type: str) -> None:
        try:
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Cache-Control", "no-store, no-cache, must-revalidate")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(payload)
        except (BrokenPipeError, ConnectionResetError, OSError):
            return

    def log_message(self, format: str, *args: Any) -> None:
        return


def detect_local_ipv4() -> str:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(0.5)
            sock.connect(("192.0.2.1", 80))
            ip = sock.getsockname()[0]
            if ip and not ip.startswith("127."):
                return ip
    except OSError:
        pass
    return "127.0.0.1"


def generate_session_pin() -> str:
    env_pin = os.environ.get("REMOTE_PIN", "").strip()
    if len(env_pin) == 6 and env_pin.isdigit():
        return env_pin
    return f"{secrets.randbelow(1_000_000):06d}"


class MdnsAdvertiser:
    """Anuncia http://eco.local:8765 estrictamente en la interfaz IPv4 LAN activa."""

    def __init__(self) -> None:
        self._zc: Any = None
        self._info: Any = None
        self._active = False

    @property
    def is_active(self) -> bool:
        return self._active

    def start(self, lan_ip: str) -> bool:
        self.stop()
        if Zeroconf is None or ServiceInfo is None or lan_ip.startswith("127."):
            return False
        try:
            zc = Zeroconf(ip_version=IPVersion.V4Only, interfaces=[lan_ip])
            info = ServiceInfo(
                "_http._tcp.local.",
                "ECO._http._tcp.local.",
                addresses=[socket.inet_aton(lan_ip)],
                port=HTTP_PORT,
                properties={"path": "/"},
                server=f"{MDNS_HOSTNAME}.local.",
            )
            zc.register_service(info)
            self._zc = zc
            self._info = info
            self._active = True
            return True
        except Exception:
            self.stop()
            return False

    def stop(self) -> None:
        zc, info = self._zc, self._info
        self._zc = None
        self._info = None
        self._active = False
        if zc is not None:
            try:
                if info is not None:
                    zc.unregister_service(info)
                zc.close()
            except Exception:
                pass


class ExclusiveThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = False

    def server_bind(self) -> None:
        if os.name == "nt" and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(
                socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1
            )
        super().server_bind()


def _format_bind_error(exc: BaseException, failed_port: Optional[int]) -> str:
    winerr = getattr(exc, "winerror", None)
    err_code = getattr(exc, "errno", None)
    port_txt = f"el puerto {failed_port}" if failed_port else "un puerto requerido"
    if winerr == 10048 or err_code == 10048:
        return (
            f"No se pudo abrir {port_txt} porque ya está en uso (WinError 10048).\n"
            "Cierra cualquier otra instancia de python.exe / ECO y reintenta."
        )
    if winerr == 10013 or err_code == 10013:
        return (
            f"Windows bloqueó el acceso a {port_txt} (WinError 10013).\n"
            "Revisa el firewall o si Hyper-V/WinNAT reservó ese rango de puertos."
        )
    return f"Error al iniciar el servidor en {port_txt}: {exc}"


class RemoteControllerService:
    def __init__(self, on_state_change: Optional[Callable[[], None]] = None) -> None:
        self._on_state_change = on_state_change
        self._lock = threading.Lock()
        self._running = False
        self._pin: Optional[str] = None
        self._last_error: Optional[str] = None
        self._lan_ip: str = detect_local_ipv4()
        self._profile_store = ProfileStore()
        self._mdns = MdnsAdvertiser()
        self._gate: Optional[SecurityGate] = None
        self._http_server: Optional[ExclusiveThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._stop_event: Optional[asyncio.Event] = None
        self._active_sockets: set[Any] = set()
        self._bg_tasks: set[asyncio.Task[Any]] = set()

    # --- PROPIEDADES Y CONSULTAS DE ESTADO ---
    @property
    def is_running(self) -> bool:
        with self._lock:
            return self._running

    @property
    def pin(self) -> Optional[str]:
        with self._lock:
            return self._pin

    @property
    def lan_ip(self) -> str:
        with self._lock:
            return self._lan_ip

    @property
    def mdns_active(self) -> bool:
        return self._mdns.is_active

    @property
    def primary_url(self) -> str:
        with self._lock:
            ip = self._lan_ip
        if self._mdns.is_active:
            return f"http://{MDNS_HOSTNAME}.local:{HTTP_PORT}"
        return f"http://{ip}:{HTTP_PORT}"

    @property
    def last_error(self) -> Optional[str]:
        with self._lock:
            return self._last_error

    def _notify_ui(self) -> None:
        if self._on_state_change is not None:
            try:
                self._on_state_change()
            except Exception:
                pass

    def _allowed_origins(self) -> set[str]:
        ip = self.lan_ip
        return {
            f"http://{ip}:{HTTP_PORT}".lower(),
            f"http://{MDNS_HOSTNAME}.local:{HTTP_PORT}".lower(),
            f"http://localhost:{HTTP_PORT}",
            f"http://127.0.0.1:{HTTP_PORT}",
        }

    def get_session_snapshot(self) -> SessionSnapshot:
        with self._lock:
            gate = self._gate
        if gate is None:
            return SessionSnapshot(
                has_active_session=False,
                client_ip=None,
                is_persistent=False,
                user_name="Invitado",
                active_mode="mouse",
                remaining_seconds=None,
                profile_id=None,
            )
        return gate.get_snapshot()

    def list_profiles(self) -> list[dict[str, Any]]:
        return self._profile_store.list_public_profiles()

    def delete_profile(self, profile_id: str) -> bool:
        return self._profile_store.delete_profile(profile_id)

    # --- CIERRE PROACTIVO DE SOCKETS ---
    async def _send_and_close_socket(
        self, websocket: Any, payload: dict[str, Any], close_reason: str
    ) -> None:
        try:
            await asyncio.wait_for(websocket.send(json.dumps(payload)), timeout=1.0)
        except Exception:
            pass
        try:
            await asyncio.wait_for(
                websocket.close(code=1000, reason=close_reason), timeout=1.5
            )
        except Exception:
            pass

    async def _close_active_sockets_in_loop(
        self, payload: dict[str, Any], close_reason: str
    ) -> None:
        with self._lock:
            targets = list(self._active_sockets)
        if not targets:
            return
        await asyncio.gather(
            *(self._send_and_close_socket(ws, payload, close_reason) for ws in targets),
            return_exceptions=True,
        )

    def _close_other_sockets_async(self, keep_websocket: Any) -> None:
        """Expulsa inmediatamente cualquier otro socket abierto cuando otra sesión toma el control."""
        with self._lock:
            targets = [ws for ws in self._active_sockets if ws is not keep_websocket]
        if not targets:
            return
        payload = {"status": "expired", "message": "Otra sesión tomó el control del PC."}
        for ws in targets:
            task = asyncio.create_task(
                self._send_and_close_socket(ws, payload, "Replaced by new session")
            )
            self._bg_tasks.add(task)
            task.add_done_callback(self._bg_tasks.discard)

    def force_logout_session(self) -> None:
        """Invalida la sesión y cierra proactivamente los WebSockets activos desde el hilo de GUI."""
        release_all_inputs()
        with self._lock:
            gate = self._gate
            loop = self._loop
            targets = list(self._active_sockets)

        if gate is not None:
            gate.logout_session(None)

        if loop is not None and not loop.is_closed() and targets:
            payload = {"status": "logged_out", "message": "Sesión cerrada desde el PC."}
            coro = self._close_active_sockets_in_loop(payload, "Logged out by host")
            try:
                asyncio.run_coroutine_threadsafe(coro, loop)
            except RuntimeError:
                coro.close()

    # --- CICLO DE VIDA ---
    def start(self) -> tuple[bool, Optional[str]]:
        with self._lock:
            if self._running:
                return True, None
            self._last_error = None
            self._lan_ip = detect_local_ipv4()
            self._pin = generate_session_pin()
            self._gate = SecurityGate(
                self._pin,
                profile_store=self._profile_store,
                on_change=self._notify_ui,
            )
            self._running = True
            started_evt = threading.Event()
            start_result: dict[str, Any] = {"ok": False, "error": None}
            thread = threading.Thread(
                target=self._run_worker,
                args=(started_evt, start_result),
                daemon=True,
            )
            self._thread = thread
            thread.start()

        signaled = started_evt.wait(timeout=5.0)
        if not signaled or not start_result["ok"]:
            err_msg = (
                str(start_result["error"])
                if start_result.get("error")
                else "Tiempo de espera agotado al abrir los puertos HTTP/WS."
            )
            self._rollback_failed_start(err_msg)
            return False, err_msg

        with self._lock:
            still_running = self._running
            lan_ip = self._lan_ip
        if still_running:
            self._mdns.start(lan_ip)
            self._notify_ui()
        return True, None

    def _rollback_failed_start(self, error_msg: str) -> None:
        release_all_inputs()
        self._mdns.stop()
        with self._lock:
            loop = self._loop
            stop_evt = self._stop_event
            thread = self._thread
        if loop is not None and stop_evt is not None and not loop.is_closed():
            try:
                loop.call_soon_threadsafe(stop_evt.set)
            except RuntimeError:
                pass
        if thread is not None and thread.is_alive():
            thread.join(timeout=2.0)
        with self._lock:
            self._running = False
            self._http_server = None
            self._loop = None
            self._stop_event = None
            self._thread = None
            self._gate = None
            self._pin = None
            self._active_sockets.clear()
            self._bg_tasks.clear()
            self._last_error = error_msg
        self._notify_ui()

    def stop(self) -> None:
        release_all_inputs()
        self._mdns.stop()
        with self._lock:
            self._last_error = None
            if not self._running:
                return
            self._running = False
            loop = self._loop
            stop_evt = self._stop_event
            thread = self._thread

        if loop is not None and stop_evt is not None and not loop.is_closed():
            try:
                loop.call_soon_threadsafe(stop_evt.set)
            except RuntimeError:
                pass

        if thread is not None and thread.is_alive():
            thread.join(timeout=4.0)

        # Fallback solo si el worker no cerró HTTP dentro del timeout
        if thread is not None and thread.is_alive():
            with self._lock:
                http_srv = self._http_server
            if http_srv is not None:
                try:
                    http_srv.shutdown()
                    http_srv.server_close()
                except Exception:
                    pass

        with self._lock:
            self._http_server = None
            self._loop = None
            self._stop_event = None
            self._thread = None
            self._gate = None
            self._pin = None
            self._active_sockets.clear()
            self._bg_tasks.clear()

        self._notify_ui()

    def _run_worker(self, started_evt: threading.Event, start_result: dict[str, Any]) -> None:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        with self._lock:
            self._loop = loop
            self._stop_event = asyncio.Event()
        try:
            loop.run_until_complete(self._serve_async(started_evt, start_result))
        except Exception as exc:
            if not start_result["ok"] and start_result["error"] is None:
                start_result["error"] = f"Error inesperado en el servidor: {exc}"
        finally:
            started_evt.set()
            try:
                loop.run_until_complete(loop.shutdown_asyncgens())
            except Exception:
                pass
            loop.close()

    async def _serve_async(
        self, started_evt: threading.Event, start_result: dict[str, Any]
    ) -> None:
        with self._lock:
            bind_ip = self._lan_ip
        assert self._gate is not None
        assert self._stop_event is not None
        gate = self._gate
        stop_event = self._stop_event

        http_server: Optional[ExclusiveThreadingHTTPServer] = None
        http_thread: Optional[threading.Thread] = None
        binding_port: Optional[int] = None

        async def handle_client(websocket: Any) -> None:
            with self._lock:
                self._active_sockets.add(websocket)
            try:
                await self._ws_handler(websocket, gate)
            finally:
                with self._lock:
                    self._active_sockets.discard(websocket)

        try:
            binding_port = HTTP_PORT
            http_server = ExclusiveThreadingHTTPServer((bind_ip, HTTP_PORT), StaticHandler)

            binding_port = WS_PORT
            async with websockets.serve(
                handle_client,
                bind_ip,
                WS_PORT,
                max_size=MAX_MSG_BYTES,
                ping_interval=10,
                ping_timeout=10,
            ):
                binding_port = None
                http_thread = threading.Thread(target=http_server.serve_forever, daemon=True)
                http_thread.start()
                with self._lock:
                    self._http_server = http_server
                start_result["ok"] = True
                started_evt.set()
                await stop_event.wait()
                await self._close_active_sockets_in_loop(
                    {"status": "logged_out", "message": "Servidor detenido."},
                    "Server stopping",
                )
        except Exception as exc:
            start_result["error"] = _format_bind_error(exc, binding_port)
        finally:
            release_all_inputs()
            pending = list(self._bg_tasks)
            if pending:
                try:
                    await asyncio.wait_for(
                        asyncio.gather(*pending, return_exceptions=True),
                        timeout=1.5,
                    )
                except Exception:
                    pass
                self._bg_tasks.clear()
            if http_server is not None:
                try:
                    if http_thread is not None and http_thread.is_alive():
                        http_server.shutdown()
                        http_thread.join(timeout=2.0)
                    http_server.server_close()
                except Exception:
                    pass
            started_evt.set()

    @staticmethod
    def _extract_origin(websocket: Any) -> Optional[str]:
        req = getattr(websocket, "request", None)
        if req is not None and hasattr(req, "headers"):
            return req.headers.get("Origin")
        headers = getattr(websocket, "request_headers", None)
        if headers is not None:
            return headers.get("Origin")
        return None

    async def _ws_handler(self, websocket: Any, gate: SecurityGate) -> None:
        origin = self._extract_origin(websocket)
        if not origin or origin.rstrip("/").lower() not in self._allowed_origins():
            await websocket.close(code=1008, reason="Origin not allowed")
            return

        session_id = secrets.token_hex(16)
        nonce = secrets.token_hex(32)
        remote_ip = websocket.remote_address[0] if websocket.remote_address else "unknown"
        authenticated = False
        session_gen = -1
        current_auth_secret = ""

        locked, remaining = gate.is_locked(remote_ip)
        if locked:
            await websocket.send(
                json.dumps({"status": "locked", "message": f"Bloqueado. Reintenta en {remaining}s."})
            )
            await websocket.close(code=1008, reason="Too many failed attempts")
            return

        # Enviar desafío criptográfico inicial
        await websocket.send(json.dumps({"status": "challenge", "nonce": nonce}))

        try:
            while True:
                raw_message = await websocket.recv()

                if authenticated and not gate.is_session_valid(session_id, session_gen):
                    await websocket.send(
                        json.dumps({"status": "expired", "message": "Sesión revocada o expirada."})
                    )
                    await websocket.close(code=1000, reason="Session ended")
                    return

                ok, reason, parsed = validate_payload(raw_message, authenticated)
                if not ok or parsed is None:
                    await websocket.send(json.dumps({"status": "error", "message": reason}))
                    if not authenticated:
                        is_now_locked, lock_sec = gate.register_failure(remote_ip)
                        if is_now_locked:
                            await websocket.send(
                                json.dumps({"status": "locked", "message": f"Bloqueado {lock_sec}s."})
                            )
                            await websocket.close(code=1008, reason="Rate limited")
                            return
                    continue

                if parsed["type"] == "get_profile_challenge":
                    salt_hex = self._profile_store.get_profile_salt(parsed["profile_id"])
                    await websocket.send(
                        json.dumps(
                            {
                                "status": "profile_challenge",
                                "profile_id": parsed["profile_id"],
                                "nonce": nonce,
                                "salt": salt_hex,
                            }
                        )
                    )
                    continue

                if parsed["type"] == "auth":
                    if gate.verify_guest_pin_hmac(parsed["proof"], nonce):
                        release_all_inputs()
                        token, ttl, session_gen = gate.start_guest_session(session_id, remote_ip)
                        gate.reset_failures(remote_ip)
                        authenticated = True
                        current_auth_secret = self.pin or ""
                        self._close_other_sockets_async(websocket)
                        await websocket.send(
                            json.dumps(
                                {
                                    "status": "ok",
                                    "token": token,
                                    "user": "Invitado",
                                    "persistent": False,
                                    "ttl": ttl,
                                    "message": "Autenticado como Invitado.",
                                }
                            )
                        )
                    else:
                        is_now_locked, lock_sec = gate.register_failure(remote_ip)
                        msg = (
                            f"PIN incorrecto. Bloqueado {lock_sec}s."
                            if is_now_locked
                            else "PIN incorrecto."
                        )
                        await websocket.send(json.dumps({"status": "error", "message": msg}))
                        if is_now_locked:
                            await websocket.close(code=1008, reason="Too many failed attempts")
                            return
                    continue

                if parsed["type"] == "auth_resume":
                    resumed, rem_ttl, session_gen = gate.resume_guest_session_hmac(
                        parsed["proof"], nonce, session_id, remote_ip
                    )
                    if resumed:
                        release_all_inputs()
                        gate.reset_failures(remote_ip)
                        authenticated = True
                        current_auth_secret = self.pin or ""
                        self._close_other_sockets_async(websocket)
                        await websocket.send(
                            json.dumps(
                                {
                                    "status": "ok",
                                    "user": "Invitado",
                                    "persistent": False,
                                    "ttl": rem_ttl,
                                    "message": "Sesión de invitado reanudada.",
                                }
                            )
                        )
                    else:
                        await websocket.send(
                            json.dumps(
                                {
                                    "status": "error",
                                    "message": "Sesión expirada. Ingresa el PIN del PC.",
                                }
                            )
                        )
                    continue

                if parsed["type"] == "auth_profile":
                    prof_ok, prof_msg, prof_name = self._profile_store.verify_profile_hmac(
                        profile_id=parsed["profile_id"],
                        proof_hex=parsed["proof"],
                        nonce=nonce,
                    )
                    if prof_ok and prof_name:
                        release_all_inputs()
                        session_gen = gate.start_profile_session(
                            session_id,
                            remote_ip,
                            prof_name,
                            profile_id=parsed["profile_id"],
                        )
                        gate.reset_failures(remote_ip)
                        authenticated = True
                        current_auth_secret = parsed["proof"]
                        self._close_other_sockets_async(websocket)
                        await websocket.send(
                            json.dumps(
                                {
                                    "status": "ok",
                                    "user": prof_name,
                                    "persistent": True,
                                    "message": f"Bienvenido, {prof_name}.",
                                }
                            )
                        )
                    else:
                        is_now_locked, lock_sec = gate.register_failure(remote_ip)
                        msg = (
                            f"{prof_msg} Bloqueado {lock_sec}s."
                            if is_now_locked
                            else prof_msg
                        )
                        await websocket.send(json.dumps({"status": "error", "message": msg}))
                        if is_now_locked:
                            await websocket.close(code=1008, reason="Too many failed attempts")
                            return
                    continue

                if parsed["type"] == "enroll_profile":
                    enr_ok, enr_msg, enrolled, raw_tok = self._profile_store.enroll_profile(
                        name=parsed["name"],
                        auth_mode=parsed["auth_mode"],
                        salt_hex=parsed.get("salt_hex"),
                        pin_verifier=parsed.get("pin_verifier"),
                    )
                    if enr_ok and enrolled:
                        if raw_tok and current_auth_secret:
                            enrolled["maskedDeviceToken"] = _xor_hex_secret(
                                raw_tok, f"{current_auth_secret}:{nonce}"
                            )
                        gate.promote_to_profile_session(
                            enrolled["name"], profile_id=enrolled["id"]
                        )
                        await websocket.send(
                            json.dumps(
                                {
                                    "status": "ok",
                                    "user": enrolled["name"],
                                    "persistent": True,
                                    "enrolled_profile": enrolled,
                                    "message": enr_msg,
                                }
                            )
                        )
                    else:
                        await websocket.send(json.dumps({"status": "error", "message": enr_msg}))
                    continue

                if parsed["type"] == "set_mode":
                    gate.update_active_mode(parsed["mode"])
                    continue

                if parsed["type"] == "logout":
                    release_all_inputs()
                    gate.logout_session(session_id)
                    authenticated = False
                    await websocket.send(
                        json.dumps({"status": "logged_out", "message": "Sesión cerrada."})
                    )
                    await websocket.close(code=1000, reason="Logged out")
                    return

                try:
                    # Ruta directa sin thread pool para move/scroll/click (menor jitter a 60Hz)
                    if parsed["type"] in FAST_SYNC_TYPES:
                        dispatch_event(parsed)
                    else:
                        await asyncio.to_thread(dispatch_event, parsed)
                except (OSError, ValueError) as exc:
                    await websocket.send(
                        json.dumps(
                            {
                                "status": "error",
                                "message": f"Fallo al inyectar entrada: {exc}",
                            }
                        )
                    )
        except (ConnectionClosed, TimeoutError, OSError):
            pass
        finally:
            if gate.disconnect_socket(session_id):
                release_all_inputs()