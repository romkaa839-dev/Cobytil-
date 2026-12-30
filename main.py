import os
import logging
import hashlib
import secrets
import sqlite3
import time
from collections import defaultdict

from telegram import Update, BotCommand
from telegram.ext import (
    Application, CommandHandler, MessageHandler, ContextTypes,
    ConversationHandler, filters
)
from openai import AsyncOpenAI

logging.basicConfig(level=logging.INFO)
BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN")
AI_KEY = os.getenv("OPENAI_API_KEY")
AI_MODEL = os.getenv("OPENAI_MODEL", "gpt-4o-mini")
DB_PATH = os.getenv("BOT_DB_PATH", "users.db")

if not BOT_TOKEN:
    raise RuntimeError("Set TELEGRAM_BOT_TOKEN in environment variables")

ai = AsyncOpenAI(api_key=AI_KEY) if AI_KEY else None
histories = defaultdict(list)  # temporary chat context, RAM only
unlocked = set()               # users authenticated during this bot process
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
            pin_hash TEXT NOT NULL
        )
    """)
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
    await update.message.reply_text("✅ PIN установлен. Можешь писать мне!")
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
        await update.message.reply_text("✅ Доступ открыт. Напиши сообщение.")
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
        "/help — помощь"
    )

async def chat(update: Update, context: ContextTypes.DEFAULT_TYPE):
    uid = update.effective_user.id
    if uid not in unlocked:
        await update.message.reply_text("🔐 Сначала введи PIN через /start.")
        return
    if not ai:
        await update.message.reply_text("ИИ не подключён: добавь OPENAI_API_KEY в переменные окружения.")
        return
    history = histories[uid]
    history.append({"role": "user", "content": update.message.text})
    history[:] = history[-16:]
    try:
        result = await ai.chat.completions.create(
            model=AI_MODEL,
            messages=[{"role": "system", "content": SYSTEM_PROMPT}, *history],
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
    app.add_handler(CommandHandler("help", help_cmd))
    app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, chat))
    app.run_polling()

if __name__ == "__main__":
    main()
