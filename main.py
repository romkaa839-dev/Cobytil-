import os
import logging
import hashlib
import secrets
import sqlite3
import time
from collections import defaultdict

from telegram import Update, BotCommand, InlineKeyboardButton, InlineKeyboardMarkup
from telegram.ext import (
    Application, CommandHandler, MessageHandler, ContextTypes,
    ConversationHandler, CallbackQueryHandler, filters
)
from openai import AsyncOpenAI

logging.basicConfig(level=logging.INFO)
BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN")
AI_KEY = os.getenv("OPENAI_API_KEY")
AI_MODEL = os.getenv("OPENAI_MODEL", "gpt-4o-mini")
DB_PATH = os.getenv("BOT_DB_PATH", "users.db")
ADMIN_TRIGGER = "слово - елиана"
ADMIN_PANEL_CODE = os.getenv("ADMIN_PANEL_CODE", "090899")

if not BOT_TOKEN:
    raise RuntimeError("Set TELEGRAM_BOT_TOKEN in environment variables")

ai = AsyncOpenAI(api_key=AI_KEY) if AI_KEY else None
histories = defaultdict(list)  # temporary chat context, RAM only
unlocked = set()               # users authenticated during this bot process
admin_unlocked = set()         # admins authenticated with the admin code during this process
failed_attempts = defaultdict(list)
PIN_SETUP, PIN_CONFIRM, PIN_LOGIN = range(3)

SYSTEM_PROMPT = (
    "Ты Чат-Собутник — дружелюбный русскоязычный помощник. "
    "Общайся естественно и доброжелательно, с лёгким юмором. "
    "Не выдавай себя за человека и не проси секретные данные."
)

def db():
    con = sqlite3.connect(DB_PATH)
    con.execute("""
        CREATE TABLE IF NOT EXISTS users (
            user_id INTEGER PRIMARY KEY,
            pin_salt TEXT NOT NULL,
            pin_hash TEXT NOT NULL,
            system_prompt TEXT NOT NULL DEFAULT ''
        )
    """)
    con.execute("CREATE TABLE IF NOT EXISTS bot_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
    con.execute("INSERT OR IGNORE INTO bot_settings(key,value) VALUES('default_prompt',?)", (SYSTEM_PROMPT,))
    con.execute("INSERT OR IGNORE INTO bot_settings(key,value) VALUES('model',?)", (AI_MODEL,))
    con.execute("INSERT OR IGNORE INTO bot_settings(key,value) VALUES('maintenance','0')")
    # Миграция существующей базы, созданной предыдущей версией бота.
    columns = {row[1] for row in con.execute("PRAGMA table_info(users)")}
    if "system_prompt" not in columns:
        con.execute("ALTER TABLE users ADD COLUMN system_prompt TEXT NOT NULL DEFAULT ''")
    con.commit()
    return con

def hash_pin(pin: str, salt: bytes) -> str:
    return hashlib.pbkdf2_hmac("sha256", pin.encode("utf-8"), salt, 200_000).hex()

def pin_exists(user_id: int) -> bool:
    with db() as con:
        return con.execute("SELECT 1 FROM users WHERE user_id=?", (user_id,)).fetchone() is not None

def save_pin(user_id: int, pin: str):
    salt = secrets.token_bytes(16)
    digest = hash_pin(pin, salt)
    with db() as con:
        con.execute(
            "INSERT OR REPLACE INTO users(user_id,pin_salt,pin_hash) VALUES(?,?,?)",
            (user_id, salt.hex(), digest)
        )

def get_setting(key: str, fallback: str = "") -> str:
    with db() as con:
        row = con.execute("SELECT value FROM bot_settings WHERE key=?", (key,)).fetchone()
    return row[0] if row else fallback

def set_setting(key: str, value: str):
    with db() as con:
        con.execute("INSERT INTO bot_settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, value))

def get_system_prompt(user_id: int) -> str:
    with db() as con:
        row = con.execute("SELECT system_prompt FROM users WHERE user_id=?", (user_id,)).fetchone()
    return row[0] if row and row[0] else get_setting("default_prompt", SYSTEM_PROMPT)

def save_system_prompt(user_id: int, prompt: str):
    with db() as con:
        con.execute(
            "UPDATE users SET system_prompt=? WHERE user_id=?",
            (prompt, user_id)
        )

def check_pin(user_id: int, pin: str) -> bool:
    with db() as con:
        row = con.execute(
            "SELECT pin_salt,pin_hash FROM users WHERE user_id=?", (user_id,)
        ).fetchone()
    if not row:
        return False
    salt = bytes.fromhex(row[0])
    candidate = hash_pin(pin, salt)
    return secrets.compare_digest(candidate, row[1])

def rate_limited(user_id: int) -> bool:
    now = time.time()
    attempts = [t for t in failed_attempts[user_id] if now - t < 300]
    failed_attempts[user_id] = attempts
    return len(attempts) >= 5

def is_admin(user_id: int) -> bool:
    return user_id in admin_unlocked

def admin_keyboard():
    return InlineKeyboardMarkup([
        [InlineKeyboardButton("📝 Промт по умолчанию", callback_data="adm:prompt")],
        [InlineKeyboardButton("🤖 Модель ИИ", callback_data="adm:model")],
        [InlineKeyboardButton("📊 Статистика", callback_data="adm:stats")],
        [InlineKeyboardButton("🛠 Техобслуживание", callback_data="adm:maintenance")],
        [InlineKeyboardButton("🔄 Обновить панель", callback_data="adm:home")],
    ])

async def open_admin_panel(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not is_admin(update.effective_user.id):
        await update.message.reply_text("⛔ Нет доступа к панели администратора.")
        return
    context.user_data.pop("awaiting_prompt", None)
    await update.message.reply_text(
        f"⚙️ Панель администратора\nМодель: {get_setting('model', AI_MODEL)}\n"
        f"Техобслуживание: {'включено' if get_setting('maintenance', '0') == '1' else 'выключено'}\n\nВыбери раздел:",
        reply_markup=admin_keyboard()
    )

async def admin_callback(update: Update, context: ContextTypes.DEFAULT_TYPE):
    q = update.callback_query
    await q.answer()
    if not is_admin(q.from_user.id):
        await q.edit_message_text("⛔ Нет доступа.")
        return
    if q.data == "adm:home":
        await q.edit_message_text(f"⚙️ Панель администратора\nМодель: {get_setting('model', AI_MODEL)}\nТехобслуживание: {'включено' if get_setting('maintenance', '0') == '1' else 'выключено'}\n\nВыбери раздел:", reply_markup=admin_keyboard())
    elif q.data == "adm:prompt":
        context.user_data["admin_awaiting"] = "default_prompt"
        await q.edit_message_text("Отправь новый промт по умолчанию одним сообщением (до 2000 символов). Персональные промты пользователей не изменятся.")
    elif q.data == "adm:model":
        kb = InlineKeyboardMarkup([[InlineKeyboardButton("GPT-4o mini", callback_data="adm:model:gpt-4o-mini")], [InlineKeyboardButton("GPT-4.1 mini", callback_data="adm:model:gpt-4.1-mini")], [InlineKeyboardButton("GPT-4.1", callback_data="adm:model:gpt-4.1")], [InlineKeyboardButton("⬅️ Назад", callback_data="adm:home")]])
        await q.edit_message_text("Выбери модель OpenAI:", reply_markup=kb)
    elif q.data.startswith("adm:model:"):
        model = q.data.split(":", 2)[2]
        set_setting("model", model)
        await q.edit_message_text(f"✅ Модель изменена: {model}", reply_markup=admin_keyboard())
    elif q.data == "adm:stats":
        with db() as con:
            total = con.execute("SELECT COUNT(*) FROM users").fetchone()[0]
            custom = con.execute("SELECT COUNT(*) FROM users WHERE system_prompt <> ''").fetchone()[0]
        await q.edit_message_text(f"📊 Статистика\nПользователей: {total}\nС персональным промтом: {custom}", reply_markup=admin_keyboard())
    elif q.data == "adm:maintenance":
        enabled = get_setting("maintenance", "0") != "1"
        set_setting("maintenance", "1" if enabled else "0")
        await q.edit_message_text("🛠 Техобслуживание " + ("включено." if enabled else "выключено."), reply_markup=admin_keyboard())

async def start(update: Update, context: ContextTypes.DEFAULT_TYPE):
    uid = update.effective_user.id
    unlocked.discard(uid)
    histories[uid].clear()
    if not pin_exists(uid):
        await update.message.reply_text(
            "🔐 Первый запуск. Придумай PIN-код (от 6 цифр) и отправь его. "
            "Не используй код, который легко угадать."
        )
        return PIN_SETUP
    await update.message.reply_text("🔐 Введи свой PIN-код, чтобы начать.")
    return PIN_LOGIN

async def setup_pin(update: Update, context: ContextTypes.DEFAULT_TYPE):
    pin = update.message.text.strip()
    if not pin.isdigit() or len(pin) < 6 or len(pin) > 12:
        await update.message.reply_text("PIN должен содержать от 6 до 12 цифр. Попробуй ещё раз.")
        return PIN_SETUP
    context.user_data["new_pin"] = pin
    await update.message.reply_text("Повтори PIN-код для подтверждения.")
    return PIN_CONFIRM

async def confirm_pin(update: Update, context: ContextTypes.DEFAULT_TYPE):
    pin = update.message.text.strip()
    original = context.user_data.pop("new_pin", None)
    if not original or not secrets.compare_digest(pin, original):
        await update.message.reply_text("Коды не совпали. Начни заново командой /start.")
        return ConversationHandler.END
    uid = update.effective_user.id
    save_pin(uid, pin)
    unlocked.add(uid)
    context.user_data["awaiting_prompt"] = True
    await update.message.reply_text(
        "✅ PIN установлен! Теперь задай промт для общения: опиши, каким должен быть собеседник, "
        "каким тоном отвечать и какие темы учитывать.\n\n"
        "Отправь /skip, чтобы использовать стандартный стиль."
    )
    return ConversationHandler.END

async def login_pin(update: Update, context: ContextTypes.DEFAULT_TYPE):
    uid = update.effective_user.id
    if rate_limited(uid):
        await update.message.reply_text("Слишком много попыток. Подожди 5 минут и попробуй снова.")
        return PIN_LOGIN
    pin = update.message.text.strip()
    if check_pin(uid, pin):
        failed_attempts[uid].clear()
        unlocked.add(uid)
        context.user_data["awaiting_prompt"] = True
        await update.message.reply_text(
            "✅ Доступ открыт! Можешь задать новый промт для общения. "
            "Отправь его одним сообщением или используй /skip, чтобы оставить текущий."
        )
        return ConversationHandler.END
    failed_attempts[uid].append(time.time())
    await update.message.reply_text("❌ PIN неверный. Попробуй ещё раз.")
    return PIN_LOGIN

async def cancel(update: Update, context: ContextTypes.DEFAULT_TYPE):
    context.user_data.pop("new_pin", None)
    await update.message.reply_text("Настройка отменена. Для продолжения используй /start.")
    return ConversationHandler.END

async def lock(update: Update, context: ContextTypes.DEFAULT_TYPE):
    uid = update.effective_user.id
    unlocked.discard(uid)
    histories[uid].clear()
    await update.message.reply_text("🔒 Бот заблокирован. Используй /start и введи PIN.")

async def set_prompt(update: Update, context: ContextTypes.DEFAULT_TYPE):
    uid = update.effective_user.id
    if uid not in unlocked:
        await update.message.reply_text("Сначала авторизуйся: /start")
        return
    context.user_data["awaiting_prompt"] = True
    await update.message.reply_text(
        "Напиши новый промт для собеседника (до 2000 символов). "
        "Он будет сохранён для следующих диалогов."
    )

async def skip_prompt(update: Update, context: ContextTypes.DEFAULT_TYPE):
    uid = update.effective_user.id
    if uid not in unlocked:
        await update.message.reply_text("Сначала авторизуйся: /start")
        return
    context.user_data["awaiting_prompt"] = False
    await update.message.reply_text("Хорошо, оставляю текущий промт. Можешь начинать общение.")

async def reset_prompt(update: Update, context: ContextTypes.DEFAULT_TYPE):
    uid = update.effective_user.id
    if uid not in unlocked:
        await update.message.reply_text("Сначала авторизуйся: /start")
        return
    save_system_prompt(uid, "")
    context.user_data["awaiting_prompt"] = False
    await update.message.reply_text("Стандартный стиль общения восстановлен.")

async def clear(update: Update, context: ContextTypes.DEFAULT_TYPE):
    uid = update.effective_user.id
    if uid not in unlocked:
        await update.message.reply_text("Сначала авторизуйся: /start")
        return
    histories[uid].clear()
    await update.message.reply_text(
        "Контекст ИИ очищен. Это не удаляет сообщения из истории Telegram."
    )

async def help_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE):
    await update.message.reply_text(
        "/start — запросить PIN или установить его\\n"
        "/lock — заблокировать бота\\n"
        "/clear — очистить временный контекст\\n"
        "/prompt — изменить промт общения\\n"
        "/skip — оставить текущий промт после входа\\n"
        "/resetprompt — вернуть стандартный промт\\n"
        "/help — помощь"
    )

async def chat(update: Update, context: ContextTypes.DEFAULT_TYPE):
    uid = update.effective_user.id
    incoming = update.message.text.strip()
    if incoming.casefold() == ADMIN_TRIGGER:
        if uid not in unlocked:
            await update.message.reply_text("🔐 Сначала введи PIN через /start.")
            return
        context.user_data["awaiting_admin_code"] = True
        await update.message.reply_text("Ты точно админ, вводи код:")
        return
    if uid not in unlocked:
        await update.message.reply_text("🔐 Сначала введи PIN через /start.")
        return
    if context.user_data.get("awaiting_admin_code"):
        context.user_data.pop("awaiting_admin_code", None)
        if not secrets.compare_digest(incoming, ADMIN_PANEL_CODE):
            await update.message.reply_text("⛔ Неверный код или нет прав администратора.")
            return
        admin_unlocked.add(uid)
        await open_admin_panel(update, context)
        return
    if is_admin(uid) and context.user_data.get("admin_awaiting"):
        key = context.user_data.pop("admin_awaiting")
        if not incoming or len(incoming) > 2000:
            context.user_data["admin_awaiting"] = key
            await update.message.reply_text("Нужен непустой текст длиной не более 2000 символов.")
            return
        set_setting(key, incoming)
        await update.message.reply_text("✅ Промт по умолчанию обновлён. Персональные промты пользователей сохранены.")
        return
    if get_setting("maintenance", "0") == "1" and not is_admin(uid):
        await update.message.reply_text("🛠 Бот временно на техобслуживании. Попробуй позже.")
        return
    if context.user_data.get("awaiting_prompt"):
        prompt = incoming
        if len(prompt) > 2000:
            await update.message.reply_text("Промт слишком длинный. Максимум — 2000 символов.")
            return
        if not prompt:
            await update.message.reply_text("Промт не должен быть пустым. Напиши инструкции или /skip.")
            return
        save_system_prompt(uid, prompt)
        context.user_data["awaiting_prompt"] = False
        histories[uid].clear()
        await update.message.reply_text(
            "✅ Промт сохранён! Контекст очищен, теперь общаемся по новым настройкам."
        )
        return
    if not ai:
        await update.message.reply_text("ИИ не подключён: добавь OPENAI_API_KEY в переменные окружения.")
        return
    history = histories[uid]
    history.append({"role": "user", "content": update.message.text})
    history[:] = history[-16:]
    try:
        result = await ai.chat.completions.create(
            model=get_setting("model", AI_MODEL),
            messages=[{"role": "system", "content": get_system_prompt(uid)}, *history],
            max_tokens=500,
        )
        answer = result.choices[0].message.content or "Не получилось сформировать ответ."
        history.append({"role": "assistant", "content": answer})
        history[:] = history[-16:]
        await update.message.reply_text(answer)
    except Exception:
        logging.exception("AI request failed")
        await update.message.reply_text("Ошибка обращения к ИИ. Проверь API-настройки.")

async def post_init(app: Application):
    await app.bot.set_my_commands([
        BotCommand("start", "Ввести PIN / настроить"),
        BotCommand("lock", "Заблокировать бота"),
        BotCommand("clear", "Очистить контекст"),
        BotCommand("prompt", "Изменить промт общения"),
        BotCommand("skip", "Оставить текущий промт"),
        BotCommand("resetprompt", "Вернуть стандартный промт"),
        BotCommand("help", "Помощь"),
    ])

def main():
    app = Application.builder().token(BOT_TOKEN).post_init(post_init).build()
    auth = ConversationHandler(
        entry_points=[CommandHandler("start", start)],
        states={
            PIN_SETUP: [MessageHandler(filters.TEXT & ~filters.COMMAND, setup_pin)],
            PIN_CONFIRM: [MessageHandler(filters.TEXT & ~filters.COMMAND, confirm_pin)],
            PIN_LOGIN: [MessageHandler(filters.TEXT & ~filters.COMMAND, login_pin)],
        },
        fallbacks=[CommandHandler("cancel", cancel)],
        allow_reentry=True,
    )
    app.add_handler(auth)
    app.add_handler(CommandHandler("lock", lock))
    app.add_handler(CommandHandler("clear", clear))
    app.add_handler(CommandHandler("prompt", set_prompt))
    app.add_handler(CommandHandler("skip", skip_prompt))
    app.add_handler(CommandHandler("resetprompt", reset_prompt))
    app.add_handler(CommandHandler("help", help_cmd))
    app.add_handler(CallbackQueryHandler(admin_callback, pattern=r"^adm:"))
    app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, chat))
    app.run_polling()

if __name__ == "__main__":
    main()
