import os
import hashlib
import secrets
import time
from contextlib import contextmanager
from datetime import datetime, timezone

import psycopg2
from psycopg2.extras import RealDictCursor
from fastapi import FastAPI, Request, Response, HTTPException, Depends
from fastapi.responses import FileResponse
from pydantic import BaseModel

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATABASE_URL = os.environ.get("DATABASE_URL")
if not DATABASE_URL:
    raise RuntimeError("Переменная окружения DATABASE_URL не задана")

SESSION_COOKIE = "session"
SESSION_TTL = 60 * 60 * 24 * 30          # 30 дней
COOKIE_SECURE = os.environ.get("COOKIE_SECURE", "1") == "1" # На Render всегда HTTPS

app = FastAPI(title="Задачник")

@contextmanager
def get_db():
    # statement_cache_size=0 отключает кэш подготовленных выражений для совместимости с пулером
    conn = psycopg2.connect(DATABASE_URL, cursor_factory=RealDictCursor, options="-c statement_cache_size=0")
    try:
        yield conn
    finally:
        conn.close()

def init_db():
    with get_db() as conn:
        with conn.cursor() as cur:
            cur.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id SERIAL PRIMARY KEY,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS sessions (
                token TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                expires_at BIGINT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS tasks (
                id SERIAL PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                text TEXT NOT NULL,
                priority INTEGER NOT NULL CHECK(priority BETWEEN 1 AND 6),
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS notes (
                id SERIAL PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                title TEXT NOT NULL,
                body TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_tasks_user ON tasks(user_id, priority, created_at);
            CREATE INDEX IF NOT EXISTS idx_notes_user ON notes(user_id, created_at);
            """)
            conn.commit()

init_db()

# ---------- Пароли ----------
def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    iterations = 200_000
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return f"pbkdf2_sha256${iterations}${salt.hex()}${dk.hex()}"

def verify_password(password: str, stored: str) -> bool:
    try:
        algo, iters_s, salt_hex, hash_hex = stored.split("$")
        if algo != "pbkdf2_sha256":
            return False
        dk = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), int(iters_s)
        )
        return secrets.compare_digest(dk.hex(), hash_hex)
    except Exception:
        return False

# ---------- Сессии ----------
def create_session(conn, user_id: int) -> str:
    token = secrets.token_urlsafe(32)
    expires_at = int(time.time()) + SESSION_TTL
    with conn.cursor() as cur:
        cur.execute(
            "INSERT INTO sessions (token, user_id, expires_at) VALUES (%s,%s,%s)",
            (token, user_id, expires_at),
        )
    conn.commit()
    return token

def set_session_cookie(response: Response, token: str):
    response.set_cookie(
        key=SESSION_COOKIE,
        value=token,
        max_age=SESSION_TTL,
        httponly=True,
        samesite="lax",
        secure=COOKIE_SECURE,
        path="/",
    )

def require_user(request: Request) -> int:
    token = request.cookies.get(SESSION_COOKIE)
    if not token:
        raise HTTPException(status_code=401, detail="Не авторизован")
    with get_db() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT user_id, expires_at FROM sessions WHERE token=%s", (token,)
            )
            row = cur.fetchone()
            if not row:
                raise HTTPException(status_code=401, detail="Не авторизован")
            if row["expires_at"] < time.time():
                cur.execute("DELETE FROM sessions WHERE token=%s", (token,))
                conn.commit()
                raise HTTPException(status_code=401, detail="Сессия истекла")
            return row["user_id"]

# ---------- Модели ----------
class AuthIn(BaseModel):
    username: str
    password: str
class TaskIn(BaseModel):
    text: str
    priority: int
class NoteIn(BaseModel):
    title: str
    body: str = ""

# ---------- Статика ----------
@app.get("/")
def index():
    return FileResponse(os.path.join(BASE_DIR, "static", "index.html"))

# ---------- Аутентификация ----------
@app.post("/api/register")
def register(data: AuthIn, response: Response):
    username = (data.username or "").strip()
    if not username or not data.password:
        raise HTTPException(400, "Заполните логин и пароль")
    if len(username) > 64:
        raise HTTPException(400, "Слишком длинный логин")
    with get_db() as conn:
        try:
            with conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO users (username, password_hash, created_at) VALUES (%s,%s,%s) RETURNING id",
                    (username, hash_password(data.password),
                     datetime.now(timezone.utc).isoformat()),
                )
                user_id = cur.fetchone()["id"]
            conn.commit()
        except psycopg2.IntegrityError:
            conn.rollback()
            raise HTTPException(400, "Аккаунт с таким логином уже существует")
        token = create_session(conn, user_id)
    set_session_cookie(response, token)
    return {"ok": True}

@app.post("/api/login")
def login(data: AuthIn, response: Response):
    username = (data.username or "").strip()
    with get_db() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT id, password_hash FROM users WHERE username=%s", (username,)
            )
            row = cur.fetchone()
        if not row:
            raise HTTPException(400, "Аккаунт не существует")
        if not verify_password(data.password, row["password_hash"]):
            raise HTTPException(400, "Пароль не верный")
        token = create_session(conn, row["id"])
    set_session_cookie(response, token)
    return {"ok": True}

@app.post("/api/logout")
def logout(request: Request, response: Response):
    token = request.cookies.get(SESSION_COOKIE)
    if token:
        with get_db() as conn:
            with conn.cursor() as cur:
                cur.execute("DELETE FROM sessions WHERE token=%s", (token,))
            conn.commit()
    response.delete_cookie(SESSION_COOKIE, path="/")
    return {"ok": True}

@app.get("/api/me")
def me(user_id: int = Depends(require_user)):
    with get_db() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT username FROM users WHERE id=%s", (user_id,))
            row = cur.fetchone()
    return {"id": user_id, "username": row["username"]}

# ---------- Задачи ----------
@app.get("/api/tasks")
def list_tasks(user_id: int = Depends(require_user)):
    with get_db() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT id, text, priority, created_at FROM tasks WHERE user_id=%s ORDER BY priority ASC, created_at ASC",
                (user_id,),
            )
            rows = cur.fetchall()
    return [dict(r) for r in rows]

@app.post("/api/tasks")
def create_task(data: TaskIn, user_id: int = Depends(require_user)):
    text = (data.text or "").strip()
    if not text:
        raise HTTPException(400, "Текст задачи не может быть пустым")
    if not (1 <= data.priority <= 6):
        raise HTTPException(400, "Некорректный приоритет")
    with get_db() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO tasks (user_id, text, priority, created_at) VALUES (%s,%s,%s,%s) RETURNING id, text, priority, created_at",
                (user_id, text, data.priority, datetime.now(timezone.utc).isoformat()),
            )
            row = cur.fetchone()
        conn.commit()
    return dict(row)

@app.put("/api/tasks/{task_id}")
def update_task(task_id: int, data: TaskIn, user_id: int = Depends(require_user)):
    text = (data.text or "").strip()
    if not text:
        raise HTTPException(400, "Текст задачи не может быть пустым")
    if not (1 <= data.priority <= 6):
        raise HTTPException(400, "Некорректный приоритет")
    with get_db() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT id FROM tasks WHERE id=%s AND user_id=%s", (task_id, user_id))
            if not cur.fetchone():
                raise HTTPException(404, "Задача не найдена")
            cur.execute(
                "UPDATE tasks SET text=%s, priority=%s WHERE id=%s RETURNING id, text, priority, created_at",
                (text, data.priority, task_id),
            )
            row = cur.fetchone()
        conn.commit()
    return dict(row)

@app.delete("/api/tasks/{task_id}")
def delete_task(task_id: int, user_id: int = Depends(require_user)):
    with get_db() as conn:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM tasks WHERE id=%s AND user_id=%s", (task_id, user_id))
            if cur.rowcount == 0:
                raise HTTPException(404, "Задача не найдена")
        conn.commit()
    return {"ok": True}

# ---------- Заметки ----------
@app.get("/api/notes")
def list_notes(user_id: int = Depends(require_user)):
    with get_db() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT id, title, created_at FROM notes WHERE user_id=%s ORDER BY created_at DESC",
                (user_id,),
            )
            rows = cur.fetchall()
    return [dict(r) for r in rows]

@app.get("/api/notes/{note_id}")
def get_note(note_id: int, user_id: int = Depends(require_user)):
    with get_db() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT id, title, body, created_at FROM notes WHERE id=%s AND user_id=%s",
                (note_id, user_id),
            )
            row = cur.fetchone()
    if not row:
        raise HTTPException(404, "Заметка не найдена")
    return dict(row)

@app.post("/api/notes")
def create_note(data: NoteIn, user_id: int = Depends(require_user)):
    title = (data.title or "").strip()
    if not title:
        raise HTTPException(400, "Заголовок не может быть пустым")
    with get_db() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO notes (user_id, title, body, created_at) VALUES (%s,%s,%s,%s) RETURNING id, title, created_at",
                (user_id, title, data.body or "", datetime.now(timezone.utc).isoformat()),
            )
            row = cur.fetchone()
        conn.commit()
    return dict(row)

@app.put("/api/notes/{note_id}")
def update_note(note_id: int, data: NoteIn, user_id: int = Depends(require_user)):
    title = (data.title or "").strip()
    if not title:
        raise HTTPException(400, "Заголовок не может быть пустым")
    with get_db() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT id FROM notes WHERE id=%s AND user_id=%s", (note_id, user_id))
            if not cur.fetchone():
                raise HTTPException(404, "Заметка не найдена")
            cur.execute(
                "UPDATE notes SET title=%s, body=%s WHERE id=%s RETURNING id, title, created_at",
                (title, data.body or "", note_id),
            )
            row = cur.fetchone()
        conn.commit()
    return dict(row)

@app.delete("/api/notes/{note_id}")
def delete_note(note_id: int, user_id: int = Depends(require_user)):
    with get_db() as conn:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM notes WHERE id=%s AND user_id=%s", (note_id, user_id))
            if cur.rowcount == 0:
                raise HTTPException(404, "Заметка не найдена")
        conn.commit()
    return {"ok": True}