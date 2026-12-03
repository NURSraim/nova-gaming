"""
Nova Gaming — Защищённый REST-клиент Cloud Firestore для серверного слоя (bot/main.py, notifier.py)
Поддерживает:
- Полную конвертацию вложенных dict/list (floorMap, barItems, packages, adminIds).
- Опциональную авторизацию Google Service Account (FIREBASE_SERVICE_ACCOUNT_JSON в Render Env),
  чтобы закрыть Cloud Firestore на запись с клиента (`allow write: if false;`),
  оставив запись только нашему проверенному серверу с Telegram HMAC-SHA256!
"""
from __future__ import annotations

import json
import logging
import os
import re
import time
from typing import Any

from aiohttp import ClientSession, ClientTimeout

logger = logging.getLogger("nova.firestore")

FIREBASE_PROJECT_ID = "nova-gaming-6c610"
FIRESTORE_BASE = (
    f"https://firestore.googleapis.com/v1/projects/{FIREBASE_PROJECT_ID}"
    f"/databases/(default)/documents"
)
SAFE_ID_RE = re.compile(r"^[A-Za-z0-9_\-]{1,80}$")
SAFE_RASTER_DATA_URI_RE = re.compile(
    r"^data:image/(?:png|webp|jpeg|jpg);base64,[A-Za-z0-9+/=]+$",
    re.I,
)
HTTP_TIMEOUT = ClientTimeout(total=10)


def is_safe_raster_data_uri(val: Any, max_len: int = 360000) -> bool:
    """Проверяет, что строка является безопасным base64-изображением PNG/JPEG/WebP (без SVG/JS/XSS)."""
    return isinstance(val, str) and len(val) < max_len and bool(SAFE_RASTER_DATA_URI_RE.match(val))

# Кэш OAuth2-токена Service Account (если задан FIREBASE_SERVICE_ACCOUNT_JSON)
_SA_CREDS: Any = None
_SA_INIT_TRIED = False
_CLUB_CACHE: dict[str, tuple[float, dict[str, Any] | None]] = {}


def get_firestore_auth_headers() -> dict[str, str]:
    """
    Возвращает заголовок Authorization: Bearer <token>, если в окружении задан
    FIREBASE_SERVICE_ACCOUNT_JSON (и установлен google-auth).
    Если ключ ещё не задан — возвращает {}, позволяя мягко работать на этапе пилота.
    """
    global _SA_CREDS, _SA_INIT_TRIED
    raw_sa = os.environ.get("FIREBASE_SERVICE_ACCOUNT_JSON", "").strip()
    if not raw_sa:
        return {}
    try:
        from google.auth.transport.requests import Request as GoogleAuthRequest
        from google.oauth2 import service_account
    except ImportError:
        if not _SA_INIT_TRIED:
            _SA_INIT_TRIED = True
            logger.warning("google-auth не установлен — Service Account Bearer отключён")
        return {}

    try:
        if _SA_CREDS is None:
            info = json.loads(raw_sa)
            _SA_CREDS = service_account.Credentials.from_service_account_info(
                info,
                scopes=["https://www.googleapis.com/auth/datastore"],
            )
        if not _SA_CREDS.valid or not _SA_CREDS.token:
            _SA_CREDS.refresh(GoogleAuthRequest())
        if _SA_CREDS.token:
            return {"Authorization": f"Bearer {_SA_CREDS.token}"}
    except Exception as exc:
        logger.error("Ошибка получения OAuth2 токена Firebase Service Account: %s", exc)
    return {}


def to_fs_value(v: Any) -> dict[str, Any]:
    if v is None:
        return {"nullValue": None}
    if isinstance(v, bool):
        return {"booleanValue": v}
    if isinstance(v, int):
        return {"integerValue": str(v)}
    if isinstance(v, float):
        return {"doubleValue": v}
    if isinstance(v, str):
        return {"stringValue": v}
    if isinstance(v, list):
        return {"arrayValue": {"values": [to_fs_value(item) for item in v]}}
    if isinstance(v, dict):
        fields: dict[str, Any] = {}
        for kk, vv in v.items():
            if vv is not None or kk in ("lat", "lng"):
                fields[str(kk)] = to_fs_value(vv)
        return {"mapValue": {"fields": fields}}
    return {"stringValue": str(v)}


def to_fs_fields(data: dict[str, Any]) -> dict[str, Any]:
    fields: dict[str, Any] = {}
    for k, v in (data or {}).items():
        fields[str(k)] = to_fs_value(v)
    return {"fields": fields}


def from_fs_value(v: dict[str, Any]) -> Any:
    if not isinstance(v, dict):
        return None
    if "integerValue" in v:
        return int(v["integerValue"])
    if "doubleValue" in v:
        return float(v["doubleValue"])
    if "booleanValue" in v:
        return bool(v["booleanValue"])
    if "stringValue" in v:
        return str(v["stringValue"])
    if "nullValue" in v:
        return None
    if "arrayValue" in v:
        vals = v["arrayValue"].get("values") or []
        return [from_fs_value(item) for item in vals]
    if "mapValue" in v:
        flds = v["mapValue"].get("fields") or {}
        return {k: from_fs_value(val) for k, val in flds.items()}
    return None


def from_fs_doc(doc: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in (doc.get("fields") or {}).items():
        out[k] = from_fs_value(v)
    return out


async def fs_get(session: ClientSession, collection: str, doc_id: str) -> dict[str, Any] | None:
    if not SAFE_ID_RE.match(collection) or not SAFE_ID_RE.match(str(doc_id)):
        return None
    url = f"{FIRESTORE_BASE}/{collection}/{doc_id}"
    headers = get_firestore_auth_headers()
    try:
        async with session.get(url, headers=headers, timeout=HTTP_TIMEOUT) as resp:
            if resp.status == 200:
                return from_fs_doc(await resp.json())
            return None
    except Exception as exc:
        logger.warning("Firestore get error (%s/%s): %s", collection, doc_id, exc)
        return None


async def fs_list(
    session: ClientSession,
    collection: str,
    page_size: int = 200,
) -> list[dict[str, Any]] | None:
    if not SAFE_ID_RE.match(collection):
        return None
    url = f"{FIRESTORE_BASE}/{collection}?pageSize={int(page_size)}"
    headers = get_firestore_auth_headers()
    try:
        async with session.get(url, headers=headers, timeout=HTTP_TIMEOUT) as resp:
            if resp.status != 200:
                return None
            payload = await resp.json()
            docs = payload.get("documents") or []
            return [from_fs_doc(d) for d in docs]
    except Exception as exc:
        logger.warning("Firestore list error (%s): %s", collection, exc)
        return None


async def fs_upsert(
    session: ClientSession,
    collection: str,
    doc_id: str,
    data: dict[str, Any],
    update_mask: list[str] | None = None,
) -> bool:
    if not SAFE_ID_RE.match(collection) or not SAFE_ID_RE.match(str(doc_id)):
        return False
    url = f"{FIRESTORE_BASE}/{collection}/{doc_id}"
    if update_mask:
        mask_q = "&".join(f"updateMask.fieldPaths={k}" for k in update_mask if SAFE_ID_RE.match(k))
        if mask_q:
            url = f"{url}?{mask_q}"
    headers = {"Content-Type": "application/json", **get_firestore_auth_headers()}
    payload = to_fs_fields(data)
    try:
        async with session.patch(url, json=payload, headers=headers, timeout=HTTP_TIMEOUT) as resp:
            if resp.status in (200, 201):
                if collection in ("clubs_status", "dev_clubs_status"):
                    _CLUB_CACHE.pop(f"{collection}:{doc_id}", None)
                return True
            err_txt = await resp.text()
            logger.error("Firestore upsert error (%s/%s -> %s): %s", collection, doc_id, resp.status, err_txt[:300])
            return False
    except Exception as exc:
        logger.error("Firestore network error (%s/%s): %s", collection, doc_id, exc)
        return False


async def fs_get_club_cached(
    session: ClientSession,
    env: str,
    club_id: int,
    ttl_sec: float = 20.0,
) -> dict[str, Any] | None:
    col = "dev_clubs_status" if env == "dev" else "clubs_status"
    ck = f"{col}:{club_id}"
    now = time.monotonic()
    hit = _CLUB_CACHE.get(ck)
    if hit and (now - hit[0]) < ttl_sec:
        return hit[1]
    doc = await fs_get(session, col, str(club_id))
    _CLUB_CACHE[ck] = (now, doc)
    return doc


def extract_club_admin_ids(club_doc: dict[str, Any] | None) -> list[int]:
    if not club_doc:
        return []
    raw = club_doc.get("adminIds")
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except Exception:
            raw = []
    if not isinstance(raw, list):
        return []
    out: list[int] = []
    for item in raw:
        s = str(item).strip()
        if s.isdigit():
            uid = int(s)
            if uid not in out:
                out.append(uid)
    return out


def extract_club_owner_ids(club_doc: dict[str, Any] | None) -> list[int]:
    if not club_doc:
        return []
    raw = club_doc.get("ownerIds")
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except Exception:
            raw = []
    if not isinstance(raw, list):
        return []
    out: list[int] = []
    for item in raw:
        s = str(item).strip()
        if s.isdigit():
            uid = int(s)
            if uid not in out:
                out.append(uid)
    return out
