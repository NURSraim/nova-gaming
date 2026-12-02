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
    fs_get,
    fs_get_club_cached,
    fs_upsert,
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

# Поля клуба, которые имеет право менять админ конкретного клуба (НЕ Root)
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
}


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
    return uid in extract_club_admin_ids(club_doc)


async def _start_http_server(port: int, bot: Bot, logger: logging.Logger):
    """Защищённый HTTP сервер: health-check + HMAC-защищённые push-уведомления + защищённый Write-Proxy в Firestore."""
    http_session = ClientSession()

    async def handle_health(_request):
        return web.Response(text="Nova Gaming Bot OK", headers=CORS_HEADERS)

    async def handle_options(_request):
        return web.Response(status=204, headers=CORS_HEADERS)

    async def handle_notify(request: web.Request):
        """Уведомление админам о новой броне (только после проверки HMAC-SHA256 и реального ownerId!)."""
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
            booking = payload.get("booking") or {}
            bid = str(booking.get("id") or "").strip()
            if not bid or not SAFE_ID_RE.match(bid):
                return web.json_response({"ok": False, "error": "invalid booking.id"}, status=400, headers=CORS_HEADERS)

            # Игрок может отправлять пуш только по своей броне (либо Root)
            owner_id = str(booking.get("ownerId") or "").strip()
            if caller_uid not in SUPER_ADMIN_IDS and owner_id != str(caller_uid):
                return web.json_response({"ok": False, "error": "forbidden ownerId"}, status=403, headers=CORS_HEADERS)

            # Игнорируем club из POST-тела — реальные adminIds всегда читаются из Firestore!
            asyncio.create_task(notify_new_booking_direct(bot, env, booking, None))
            return web.json_response({"ok": True}, headers=CORS_HEADERS)
        except Exception as exc:
            logger.error("Ошибка /api/notify: %s", exc)
            return web.json_response({"ok": False, "error": "bad payload"}, status=400, headers=CORS_HEADERS)

    async def handle_notify_status(request: web.Request):
        """Уведомление игроку о решении по броне (только от реального админа этого клуба или Root!)."""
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
            booking = payload.get("booking") or {}
            bid = str(booking.get("id") or "").strip()
            new_st = str(payload.get("status") or "").strip()
            if not bid or not SAFE_ID_RE.match(bid) or new_st not in ("ok", "no"):
                return web.json_response({"ok": False, "error": "invalid status payload"}, status=400, headers=CORS_HEADERS)

            club_id = _safe_int(booking.get("club"), 0)
            authorized = await _is_club_admin_or_root(http_session, env, club_id, caller_uid)
            if not authorized:
                authorized = await is_user_authorized_for_booking(env, bid, caller_uid)
            if not authorized:
                logger.warning("⛔ /api/notify-status отклонён: TG ID=%s не админ клуба #%s", caller_uid, club_id)
                return web.json_response({"ok": False, "error": "forbidden"}, status=403, headers=CORS_HEADERS)

            real_club = await fs_get_club_cached(http_session, env, club_id) if club_id > 0 else None
            asyncio.create_task(notify_player_status_direct(bot, booking, real_club, new_st))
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
                # Админ этого клуба или Root может обновлять/подтверждать/переносить/сажать manual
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

            ok = await fs_upsert(http_session, col, bid, safe_doc)
            if not ok:
                return web.json_response({"ok": False, "error": "firestore write failed"}, status=502, headers=CORS_HEADERS)
            return web.json_response({"ok": True, "id": bid}, headers=CORS_HEADERS)
        except Exception as exc:
            logger.error("Ошибка /api/write/booking: %s", exc)
            return web.json_response({"ok": False, "error": "server error"}, status=500, headers=CORS_HEADERS)

    async def handle_write_club(request: web.Request):
        """Защищённая запись настроек/бара/чертежа клуба (только Root или админ этого клуба)."""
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
                mask = list(safe_doc.keys())
            else:
                is_admin = await _is_club_admin_or_root(http_session, env, club_id, caller_uid)
                if not is_admin:
                    return web.json_response({"ok": False, "error": "forbidden"}, status=403, headers=CORS_HEADERS)
                # Админ клуба НЕ может менять ok/subPaid/suspended/hidden/adminIds!
                safe_doc = {k: v for k, v in club_data.items() if k in CLUB_ADMIN_ALLOWED_FIELDS}
                safe_doc["id"] = club_id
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
