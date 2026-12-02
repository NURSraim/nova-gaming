"""
Nova Gaming — Обработчики команд бота
"""
import html
from aiogram import Router, types
from aiogram.filters import CommandStart, Command
from aiogram.types import (
    InlineKeyboardMarkup,
    InlineKeyboardButton,
    WebAppInfo,
)
from bot.config import WEBAPP_URL
from bot.notifier import (
    is_user_authorized_for_booking,
    mark_admin_messages_decided,
    notify_player_by_cached_id,
    update_booking_status,
)

router = Router()


@router.message(CommandStart())
async def cmd_start(message: types.Message):
    """
    Команда /start — приветствие и запуск Telegram Mini App
    """
    raw_name = (message.from_user.first_name if message.from_user else None) or "Игрок"
    name = html.escape(raw_name)

    text = (
        f"🎮 <b>Привет, {name}!</b>\n\n"
        f"Добро пожаловать в <b>Nova Gaming</b> — "
        f"сервис мгновенного бронирования ПК в компьютерных клубах!\n\n"
        f"🖥 Выбирай киберарену рядом с собой\n"
        f"🪑 Бронируй свободное место (Standart / VIP)\n"
        f"🍕 Заказывай напитки и снеки к столу\n\n"
        f"Нажми кнопку ниже, чтобы открыть приложение 👇"
    )

    base_url = WEBAPP_URL.split("?")[0] if WEBAPP_URL else "https://nursraim.github.io/nova-gaming/"
    fresh_webapp_url = f"{base_url}?v=7"

    keyboard = InlineKeyboardMarkup(
        inline_keyboard=[
            [InlineKeyboardButton(
                text="🚀 Открыть Nova Gaming",
                web_app=WebAppInfo(url=fresh_webapp_url),
            )],
            [InlineKeyboardButton(
                text="📖 Как это работает?",
                callback_data="how_it_works",
            )],
            [InlineKeyboardButton(
                text="💬 Поддержка",
                callback_data="support",
            )],
        ]
    )

    await message.answer(text, reply_markup=keyboard, parse_mode="HTML")


@router.message(Command("help"))
async def cmd_help(message: types.Message):
    text = (
        "📖 <b>Как пользоваться Nova Gaming:</b>\n\n"
        "1️⃣ Нажми кнопку <b>«🚀 Открыть Nova Gaming»</b>\n"
        "2️⃣ Выбери клуб в каталоге\n"
        "3️⃣ Ткни на свободный ПК на интерактивной карте зала\n"
        "4️⃣ Выбери время и тариф, оплати по номеру карты\n"
        "5️⃣ Приходи и садись за свой ПК — он ждёт тебя!\n"
    )
    await message.answer(text, parse_mode="HTML")


@router.callback_query(lambda c: c.data == "how_it_works")
async def cb_how_it_works(callback: types.CallbackQuery):
    await callback.answer()
    if callback.message:
        await cmd_help(callback.message)


@router.message(Command("id"))
async def cmd_id(message: types.Message):
    uid = message.from_user.id if message.from_user else 0
    await message.answer(
        f"🆔 Твой неизменяемый Telegram ID: <code>{uid}</code>",
        parse_mode="HTML",
    )


@router.callback_query(lambda c: c.data == "support")
async def cb_support(callback: types.CallbackQuery):
    await callback.answer()
    if callback.message:
        await callback.message.answer(
            "💬 <b>Поддержка Nova Gaming</b>\n\n"
            "Если у тебя есть вопросы или предложения, напиши нам: @FGH_ccc\n"
            "Мы всегда рады помочь! 🤝",
            parse_mode="HTML",
        )


@router.callback_query(lambda c: c.data and (c.data.startswith("bk_ok:") or c.data.startswith("bk_no:")))
async def cb_booking_decision(callback: types.CallbackQuery):
    """Обрабатывает нажатие админом кнопок Одобрить / Отклонить прямо в Telegram."""
    data = callback.data or ""
    parts = data.split(":", 2)
    if len(parts) != 3:
        await callback.answer("Некорректные данные заявки", show_alert=True)
        return

    action, env, booking_id = parts
    uid = callback.from_user.id if callback.from_user else 0
    if not await is_user_authorized_for_booking(env, booking_id, uid):
        await callback.answer("⛔ Только администратор этого клуба может менять статус брони!", show_alert=True)
        return

    new_st = "ok" if action == "bk_ok" else "no"
    saved = await update_booking_status(env, booking_id, new_st)
    if not saved:
        await callback.answer("❌ Ошибка обновления статуса в базе", show_alert=True)
        return

    stamp = "\n\n✅ <b>СТАТУС: ОДОБРЕНО АДМИНИСТРАТОРОМ</b>" if new_st == "ok" else "\n\n❌ <b>СТАТУС: ОТКЛОНЕНО АДМИНИСТРАТОРОМ</b>"

    # 1. Сначала мгновенно убираем кнопки и ставим штамп на сообщении
    if callback.message:
        try:
            if callback.message.photo:
                base_cap = callback.message.html_caption or callback.message.caption or ""
                if "СТАТУС:" not in base_cap:
                    base_cap += stamp
                await callback.message.edit_caption(
                    caption=base_cap,
                    reply_markup=None,
                    parse_mode="HTML",
                )
            else:
                base_txt = callback.message.html_text or callback.message.text or ""
                if "СТАТУС:" not in base_txt:
                    base_txt += stamp
                await callback.message.edit_text(
                    text=base_txt,
                    reply_markup=None,
                    parse_mode="HTML",
                )
        except Exception:
            try:
                await callback.message.edit_reply_markup(reply_markup=None)
            except Exception:
                pass

    await callback.answer("✅ Бронь подтверждена!" if new_st == "ok" else "❌ Бронь отклонена")

    # 2. Обновляем сообщения у остальных админов (если их несколько) и уведомляем игрока
    if callback.bot:
        try:
            cur_chat = callback.message.chat.id if callback.message else None
            cur_msg = callback.message.message_id if callback.message else None
            await mark_admin_messages_decided(
                callback.bot,
                booking_id,
                new_st,
                skip_chat_id=cur_chat,
                skip_message_id=cur_msg,
            )
        except Exception:
            pass
        try:
            await notify_player_by_cached_id(callback.bot, env, booking_id, new_st)
        except Exception:
            pass
