"""
Nova Gaming — Точка входа 🎮 (Bot + Защищённый HTTP API на Render)
Запуск: py bot/main.py
"""
import asyncio
import logging
import os
import sys
import time
from pathlib import Path
from typing import Any

# Добавляем корень проекта в sys.path, чтобы импорты работали
sys.path.insert(0, str(Path(__file__).parent.parent))

from aiohttp import ClientSession, web
from aiogram import Bot, Dispatcher
from bot.config import BOT_TOKEN
from bot.firestore_client import (
    SAFE_ID_RE,
    extract_club_admin_ids,
    extract_club_owner_ids,
    fs_get,
    fs_get_club_cached,
    fs_list,
    fs_upsert,
    is_safe_raster_data_uri,
)
from bot.handlers import router
from bot.notifier import (
    is_user_authorized_for_booking,
    notify_new_booking_direct,
    notify_player_status_direct,
)
from bot.security import SUPER_ADMIN_IDS, validate_init_data


CORS_HEADERS = {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, X-Telegram-Init-Data",
}

# Поля клуба, которые имеет право менять админ конкретного клуба (НЕ Owner и НЕ Root)
CLUB_ADMIN_ALLOWED_FIELDS = {
    "id",
    "open",
    "close",
    "addr",
    "landmark",
    "lat",
    "lng",
    "mapUrl",
    "payMethods",
    "packages",
    "barItems",
    "hourPrice",
    "vipHourPrice",
    "ps5HourPrice",
    "vrHourPrice",
    "floorMap",
    "rooms",
}

# Поля клуба, которые имеет право менять Владелец клуба (Owner): + свои админы, фото/баннер и общие спеки,
# но БЕЗ Root-полей (ok, gone, subPaid, suspended, hidden, subFee, ownerIds, networkId, networkName, branchName).
CLUB_OWNER_ALLOWED_FIELDS = CLUB_ADMIN_ALLOWED_FIELDS | {
    "adminIds",
    "avatarImg",
    "avatarGlow",
    "bannerImg",
    "gpu",
    "specs",
    "contact",
    "amenities",
}


def _parse_seat_ids(seat_val: Any) -> set[str]:
    if isinstance(seat_val, list):
        return {str(x).strip().lstrip("#") for x in seat_val if str(x).strip()}
    raw = str(seat_val or "").strip()
    if not raw:
        return set()
    return {part.strip().lstrip("#") for part in raw.split(",") if part.strip()}


def _safe_float(val: Any, default: float = 0.0) -> float:
    if isinstance(val, bool):
        return default
    try:
        return float(val)
    except (ValueError, TypeError):
        return default


async def _has_booking_clash(
    session: ClientSession,
    col: str,
    club_id: int,
    seat_val: Any,
    date_str: str,
    day_idx: int,
    start_h: float,
    hours: float,
    exclude_id: str = "",
) -> bool:
    seats_req = _parse_seat_ids(seat_val)
    if not seats_req or club_id <= 0 or hours <= 0:
        return False
    remote = await fs_list(session, col)
    if not remote:
        return False
    req_start = float(start_h)
    req_end = req_start + float(hours)
    req_date = str(date_str or "").strip()
    for b in remote:
        if not isinstance(b, dict):
            continue
        bid = str(b.get("id") or "").strip()
        if exclude_id and bid == str(exclude_id):
            continue
        if str(b.get("st") or "") not in ("new", "ok"):
            continue
        if _safe_int(b.get("club"), 0) != club_id:
            continue
        b_date = str(b.get("dateStr") or "").strip()
        if req_date and b_date:
            if req_date != b_date:
                continue
        elif _safe_int(b.get("day"), -1) != day_idx:
            continue
        b_seats = _parse_seat_ids(b.get("seat"))
        if not (seats_req & b_seats):
            continue
        b_start = _safe_float(b.get("start"), 0.0)
        b_hours = max(0.25, _safe_float(b.get("hours"), 1.0))
        b_end = b_start + b_hours
        if req_start < b_end and b_start < req_end:
            return True
    return False


def _safe_int(val: Any, default: int = 0) -> int:
    if isinstance(val, bool):
        return default
    try:
        return int(val)
    except (ValueError, TypeError):
        return default


def _verify_tg_request(request: web.Request) -> tuple[dict[str, Any] | None, web.Response | None]:
    """Проверяет криптографическую подпись Telegram WebApp initData (HMAC-SHA256)."""
    init_data = request.headers.get("X-Telegram-Init-Data", "").strip()
    if not init_data:
        return None, web.json_response(
            {"ok": False, "error": "Отсутствует подпись Telegram (X-Telegram-Init-Data)"},
            status=401,
            headers=CORS_HEADERS,
        )
    verified = validate_init_data(init_data, BOT_TOKEN)
    if not verified:
        return None, web.json_response(
            {"ok": False, "error": "Недействительная подпись Telegram (HMAC mismatch)"},
            status=403,
            headers=CORS_HEADERS,
        )
    return verified, None


async def _is_club_owner(
    session: ClientSession,
    env: str,
    club_id: int,
    uid: int,
) -> bool:
    if club_id <= 0:
        return False
    club_doc = await fs_get_club_cached(session, env, club_id)
    return uid in extract_club_owner_ids(club_doc)


async def _is_club_admin_or_root(
    session: ClientSession,
    env: str,
    club_id: int,
    uid: int,
) -> bool:
    if uid in SUPER_ADMIN_IDS:
        return True
    if club_id <= 0:
        return False
    club_doc = await fs_get_club_cached(session, env, club_id)
    return uid in extract_club_admin_ids(club_doc) or uid in extract_club_owner_ids(club_doc)


async def _start_http_server(port: int, bot: Bot, logger: logging.Logger):
    """Защищённый HTTP сервер: health-check + HMAC-защищённые push-уведомления + защищённый Write-Proxy в Firestore."""
    http_session = ClientSession()

    async def handle_health(_request):
        return web.Response(text="Nova Gaming Bot OK", headers=CORS_HEADERS)

    async def handle_options(_request):
        return web.Response(status=204, headers=CORS_HEADERS)

    async def handle_notify(request: web.Request):
        """Уведомление админам о новой броне (данные и ownerId читаются только из Firestore!)."""
        verified, err = _verify_tg_request(request)
        if err:
            return err
        assert verified is not None
        caller_uid = int(verified["user"]["id"])

        try:
            payload = await request.json()
            if not isinstance(payload, dict):
                return web.json_response({"ok": False, "error": "bad payload"}, status=400, headers=CORS_HEADERS)
            env = "dev" if payload.get("env") == "dev" else "prod"
            col = "dev_bookings" if env == "dev" else "bookings"
            booking = payload.get("booking") or {}
            bid = str(booking.get("id") or "").strip()
            if not bid or not SAFE_ID_RE.match(bid):
                return web.json_response({"ok": False, "error": "invalid booking.id"}, status=400, headers=CORS_HEADERS)

            real_bk = await fs_get(http_session, col, bid)
            if real_bk is None:
                return web.json_response({"ok": False, "error": "booking not found"}, status=404, headers=CORS_HEADERS)

            # Игрок может отправлять пуш только по своей реальной броне (либо Root)
            owner_id = str(real_bk.get("ownerId") or "").strip()
            if caller_uid not in SUPER_ADMIN_IDS and owner_id != str(caller_uid):
                return web.json_response({"ok": False, "error": "forbidden ownerId"}, status=403, headers=CORS_HEADERS)

            asyncio.create_task(notify_new_booking_direct(bot, env, real_bk, None))
            return web.json_response({"ok": True}, headers=CORS_HEADERS)
        except Exception as exc:
            logger.error("Ошибка /api/notify: %s", exc)
            return web.json_response({"ok": False, "error": "bad payload"}, status=400, headers=CORS_HEADERS)

    async def handle_notify_status(request: web.Request):
        """Уведомление игроку о решении по броне (бронь и получатель всегда берутся из Firestore!)."""
        verified, err = _verify_tg_request(request)
        if err:
            return err
        assert verified is not None
        caller_uid = int(verified["user"]["id"])

        try:
            payload = await request.json()
            if not isinstance(payload, dict):
                return web.json_response({"ok": False, "error": "bad payload"}, status=400, headers=CORS_HEADERS)
            env = "dev" if payload.get("env") == "dev" else "prod"
            col = "dev_bookings" if env == "dev" else "bookings"
            booking = payload.get("booking") or {}
            bid = str(booking.get("id") or "").strip()
            new_st = str(payload.get("status") or "").strip()
            if not bid or not SAFE_ID_RE.match(bid) or new_st not in ("ok", "no"):
                return web.json_response({"ok": False, "error": "invalid status payload"}, status=400, headers=CORS_HEADERS)

            real_bk = await fs_get(http_session, col, bid)
            if real_bk is None:
                return web.json_response({"ok": False, "error": "booking not found"}, status=404, headers=CORS_HEADERS)

            club_id = _safe_int(real_bk.get("club"), 0)
            authorized = await _is_club_admin_or_root(http_session, env, club_id, caller_uid)
            if not authorized:
                authorized = await is_user_authorized_for_booking(env, bid, caller_uid)
            if not authorized:
                logger.warning("⛔ /api/notify-status отклонён: TG ID=%s не админ клуба #%s", caller_uid, club_id)
                return web.json_response({"ok": False, "error": "forbidden"}, status=403, headers=CORS_HEADERS)

            real_club = await fs_get_club_cached(http_session, env, club_id) if club_id > 0 else None
            asyncio.create_task(notify_player_status_direct(bot, real_bk, real_club, new_st))
            return web.json_response({"ok": True}, headers=CORS_HEADERS)
        except Exception as exc:
            logger.error("Ошибка /api/notify-status: %s", exc)
            return web.json_response({"ok": False, "error": "bad payload"}, status=400, headers=CORS_HEADERS)

    async def handle_write_booking(request: web.Request):
        """Защищённая запись/обновление брони в Firestore с проверкой Telegram HMAC + RBAC."""
        verified, err = _verify_tg_request(request)
        if err:
            return err
        assert verified is not None
        caller_uid = int(verified["user"]["id"])

        try:
            payload = await request.json()
            if not isinstance(payload, dict):
                return web.json_response({"ok": False, "error": "bad payload"}, status=400, headers=CORS_HEADERS)
            env = "dev" if payload.get("env") == "dev" else "prod"
            col = "dev_bookings" if env == "dev" else "bookings"
            item = payload.get("booking")
            if not isinstance(item, dict):
                return web.json_response({"ok": False, "error": "missing booking"}, status=400, headers=CORS_HEADERS)

            bid = str(item.get("id") or "").strip()
            club_id = _safe_int(item.get("club"), 0)
            if not bid or not SAFE_ID_RE.match(bid) or club_id <= 0:
                return web.json_response({"ok": False, "error": "invalid booking id/club"}, status=400, headers=CORS_HEADERS)

            existing = await fs_get(http_session, col, bid)
            real_club_id = _safe_int(existing.get("club"), club_id) if existing else club_id
            is_admin = await _is_club_admin_or_root(http_session, env, real_club_id, caller_uid)

            if is_admin:
                # Админ этого клуба, Владелец или Root может обновлять/подтверждать/переносить/сажать manual
                safe_doc = dict(item)
                safe_doc["id"] = bid
                safe_doc["club"] = real_club_id
            else:
                # Обычный игрок: может ТОЛЬКО создать новую заявку (st="new", by="user") от своего verified ID
                if existing is not None:
                    return web.json_response({"ok": False, "error": "Игрок не может изменять существующую бронь"}, status=403, headers=CORS_HEADERS)
                safe_doc = dict(item)
                safe_doc["id"] = bid
                safe_doc["club"] = club_id
                safe_doc["st"] = "new"
                safe_doc["by"] = "user"
                safe_doc["ownerId"] = str(caller_uid)
                if not safe_doc.get("created"):
                    safe_doc["created"] = int(time.time() * 1000)

            shot_raw = safe_doc.get("shotImg")
            if shot_raw:
                if not is_safe_raster_data_uri(shot_raw):
                    return web.json_response({"ok": False, "error": "Некорректный формат изображения чека"}, status=400, headers=CORS_HEADERS)

            if str(safe_doc.get("st") or "") in ("new", "ok"):
                clash_found = await _has_booking_clash(
                    http_session,
                    col,
                    _safe_int(safe_doc.get("club"), real_club_id),
                    safe_doc.get("seat"),
                    str(safe_doc.get("dateStr") or ""),
                    _safe_int(safe_doc.get("day"), 0),
                    _safe_float(safe_doc.get("start"), 0.0),
                    max(0.25, _safe_float(safe_doc.get("hours"), 1.0)),
                    exclude_id=bid if existing is not None else "",
                )
                if clash_found:
                    return web.json_response({"ok": False, "error": "Выбранное место уже занято на это время"}, status=409, headers=CORS_HEADERS)

            ok = await fs_upsert(http_session, col, bid, safe_doc)
            if not ok:
                return web.json_response({"ok": False, "error": "firestore write failed"}, status=502, headers=CORS_HEADERS)
            return web.json_response({"ok": True, "id": bid}, headers=CORS_HEADERS)
        except Exception as exc:
            logger.error("Ошибка /api/write/booking: %s", exc)
            return web.json_response({"ok": False, "error": "server error"}, status=500, headers=CORS_HEADERS)

    async def handle_write_club(request: web.Request):
        """Защищённая запись настроек/бара/чертежа клуба (Root, Владелец или Админ этого клуба)."""
        verified, err = _verify_tg_request(request)
        if err:
            return err
        assert verified is not None
        caller_uid = int(verified["user"]["id"])

        try:
            payload = await request.json()
            if not isinstance(payload, dict):
                return web.json_response({"ok": False, "error": "bad payload"}, status=400, headers=CORS_HEADERS)
            env = "dev" if payload.get("env") == "dev" else "prod"
            col = "dev_clubs_status" if env == "dev" else "clubs_status"
            club_data = payload.get("club")
            if not isinstance(club_data, dict):
                return web.json_response({"ok": False, "error": "missing club"}, status=400, headers=CORS_HEADERS)

            club_id = _safe_int(club_data.get("id"), 0)
            if club_id <= 0:
                return web.json_response({"ok": False, "error": "invalid club.id"}, status=400, headers=CORS_HEADERS)

            is_root = caller_uid in SUPER_ADMIN_IDS
            if is_root:
                safe_doc = dict(club_data)
                safe_doc["id"] = club_id
            elif await _is_club_owner(http_session, env, club_id, caller_uid):
                safe_doc = {k: v for k, v in club_data.items() if k in CLUB_OWNER_ALLOWED_FIELDS}
                safe_doc["id"] = club_id
                if "adminIds" in safe_doc:
                    raw_admins = safe_doc.get("adminIds")
                    if not isinstance(raw_admins, list):
                        return web.json_response({"ok": False, "error": "invalid adminIds"}, status=400, headers=CORS_HEADERS)
                    clean_admins: list[str] = []
                    for aid in raw_admins:
                        s_aid = str(aid).strip()
                        if s_aid.isdigit() and 1 <= len(s_aid) <= 20 and s_aid not in clean_admins:
                            clean_admins.append(s_aid)
                    clean_admins = clean_admins[:6]
                    if not clean_admins:
                        return web.json_response({"ok": False, "error": "Минимум 1 админ обязателен"}, status=400, headers=CORS_HEADERS)
                    safe_doc["adminIds"] = clean_admins
            elif await _is_club_admin_or_root(http_session, env, club_id, caller_uid):
                # Админ клуба НЕ может менять adminIds и Root-поля!
                safe_doc = {k: v for k, v in club_data.items() if k in CLUB_ADMIN_ALLOWED_FIELDS}
                safe_doc["id"] = club_id
            else:
                return web.json_response({"ok": False, "error": "forbidden"}, status=403, headers=CORS_HEADERS)

            for img_field in ("avatarImg", "bannerImg"):
                if img_field in safe_doc and safe_doc[img_field]:
                    if not is_safe_raster_data_uri(safe_doc[img_field]):
                        safe_doc[img_field] = ""

            mask = list(safe_doc.keys())
            ok = await fs_upsert(http_session, col, str(club_id), safe_doc, update_mask=mask)
            if not ok:
                return web.json_response({"ok": False, "error": "firestore write failed"}, status=502, headers=CORS_HEADERS)
            return web.json_response({"ok": True, "id": club_id}, headers=CORS_HEADERS)
        except Exception as exc:
            logger.error("Ошибка /api/write/club: %s", exc)
            return web.json_response({"ok": False, "error": "server error"}, status=500, headers=CORS_HEADERS)

    async def handle_write_bar_order(request: web.Request):
        """Защищённая запись заказа бара (игрок создаёт st='wait', админ клуба/Root меняет на ok/no)."""
        verified, err = _verify_tg_request(request)
        if err:
            return err
        assert verified is not None
        caller_uid = int(verified["user"]["id"])

        try:
            payload = await request.json()
            if not isinstance(payload, dict):
                return web.json_response({"ok": False, "error": "bad payload"}, status=400, headers=CORS_HEADERS)
            env = "dev" if payload.get("env") == "dev" else "prod"
            col = "dev_bar_orders" if env == "dev" else "bar_orders"
            order = payload.get("order")
            if not isinstance(order, dict):
                return web.json_response({"ok": False, "error": "missing order"}, status=400, headers=CORS_HEADERS)

            oid = str(order.get("id") or "").strip()
            club_id = _safe_int(order.get("club"), 0)
            if not oid or not SAFE_ID_RE.match(oid) or club_id <= 0:
                return web.json_response({"ok": False, "error": "invalid order id/club"}, status=400, headers=CORS_HEADERS)

            existing = await fs_get(http_session, col, oid)
            real_club_id = _safe_int(existing.get("club"), club_id) if existing else club_id
            is_admin = await _is_club_admin_or_root(http_session, env, real_club_id, caller_uid)

            if existing is not None:
                if not is_admin:
                    return web.json_response({"ok": False, "error": "forbidden"}, status=403, headers=CORS_HEADERS)
                new_st = str(order.get("st") or "").strip()
                if new_st not in ("ok", "no"):
                    return web.json_response({"ok": False, "error": "invalid status"}, status=400, headers=CORS_HEADERS)
                ok = await fs_upsert(http_session, col, oid, {"st": new_st}, update_mask=["st"])
            else:
                safe_order = dict(order)
                safe_order["id"] = oid
                safe_order["club"] = club_id
                safe_order["uid"] = str(caller_uid)
                safe_order["st"] = "wait"
                if not safe_order.get("at"):
                    safe_order["at"] = int(time.time() * 1000)
                ok = await fs_upsert(http_session, col, oid, safe_order)

            if not ok:
                return web.json_response({"ok": False, "error": "firestore write failed"}, status=502, headers=CORS_HEADERS)
            return web.json_response({"ok": True, "id": oid}, headers=CORS_HEADERS)
        except Exception as exc:
            logger.error("Ошибка /api/write/bar-order: %s", exc)
            return web.json_response({"ok": False, "error": "server error"}, status=500, headers=CORS_HEADERS)

    async def handle_write_rating(request: web.Request):
        """Защищённая запись оценки клуба (только от своего verified Telegram ID, 1..5 звёзд)."""
        verified, err = _verify_tg_request(request)
        if err:
            return err
        assert verified is not None
        caller_uid = int(verified["user"]["id"])

        try:
            payload = await request.json()
            if not isinstance(payload, dict):
                return web.json_response({"ok": False, "error": "bad payload"}, status=400, headers=CORS_HEADERS)
            env = "dev" if payload.get("env") == "dev" else "prod"
            col = "dev_club_ratings" if env == "dev" else "club_ratings"
            club_id = _safe_int(payload.get("clubId"), 0)
            stars = _safe_int(payload.get("stars"), 0)
            if club_id <= 0 or not (1 <= stars <= 5):
                return web.json_response({"ok": False, "error": "invalid rating"}, status=400, headers=CORS_HEADERS)

            doc_id = f"{club_id}_{caller_uid}"
            rec = {"clubId": club_id, "uid": str(caller_uid), "stars": stars, "updatedAt": int(time.time() * 1000)}
            ok = await fs_upsert(http_session, col, doc_id, rec)
            if not ok:
                return web.json_response({"ok": False, "error": "firestore write failed"}, status=502, headers=CORS_HEADERS)
            return web.json_response({"ok": True, "id": doc_id}, headers=CORS_HEADERS)
        except Exception as exc:
            logger.error("Ошибка /api/write/rating: %s", exc)
            return web.json_response({"ok": False, "error": "server error"}, status=500, headers=CORS_HEADERS)

    async def on_cleanup(_app):
        await http_session.close()

    app = web.Application(client_max_size=3 * 1024 * 1024)
    app.on_cleanup.append(on_cleanup)
    app.router.add_get("/", handle_health)
    app.router.add_get("/health", handle_health)
    for route_path, handler_fn in [
        ("/api/notify", handle_notify),
        ("/api/notify-status", handle_notify_status),
        ("/api/write/booking", handle_write_booking),
        ("/api/write/club", handle_write_club),
        ("/api/write/bar-order", handle_write_bar_order),
        ("/api/write/rating", handle_write_rating),
    ]:
        app.router.add_route("OPTIONS", route_path, handle_options)
        app.router.add_post(route_path, handler_fn)

    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "0.0.0.0", port)
    await site.start()
    logger.info("🛡️ Защищённый HTTP API запущен на порту %d (/health, /api/notify*, /api/write/*)", port)
    return runner


async def main():
    """Запуск бота."""
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
    )
    logger = logging.getLogger(__name__)

    bot = Bot(token=BOT_TOKEN)
    dp = Dispatcher()
    dp.include_router(router)

    http_runner = None
    port_env = os.environ.get("PORT", "").strip()
    if port_env.isdigit():
        http_runner = await _start_http_server(int(port_env), bot, logger)

    bot_info = await bot.get_me()
    logger.info("=" * 50)
    logger.info("🎮 Nova Gaming Bot запущен! (HMAC-SHA256 защищённые push & write API)")
    logger.info(f"🤖 Имя: {bot_info.full_name}")
    logger.info(f"📎 Username: @{bot_info.username}")
    logger.info("=" * 50)
    logger.info("Бот слушает сообщения... (Ctrl+C для остановки)")

    await bot.delete_webhook(drop_pending_updates=True)
    try:
        await dp.start_polling(bot)
    finally:
        if http_runner is not None:
            await http_runner.cleanup()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\n👋 Бот остановлен. До встречи!")
