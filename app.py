import os
import hashlib
import secrets
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from dateutil.relativedelta import relativedelta

import psycopg2
from psycopg2.extras import RealDictCursor
from fastapi import FastAPI, Request, Response, HTTPException, Depends
from fastapi.responses import FileResponse
from pydantic import BaseModel
from typing import List, Optional

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATABASE_URL = os.environ.get("DATABASE_URL")
if not DATABASE_URL:
    raise RuntimeError("Переменная окружения DATABASE_URL не задана")

SESSION_COOKIE = "session"
SESSION_TTL = 60 * 60 * 24 * 30
COOKIE_SECURE = os.environ.get("COOKIE_SECURE", "1") == "1"

app = FastAPI(title="Задачник PRO")

@contextmanager
def get_db():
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
            CREATE TABLE IF NOT EXISTS subtasks (
                id SERIAL PRIMARY KEY,
                task_id INTEGER NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
                text TEXT NOT NULL,
                is_done BOOLEAN DEFAULT FALSE
            );
            """)
            
            # Миграции для tasks
            cur.execute("ALTER TABLE tasks ADD COLUMN IF NOT EXISTS description TEXT DEFAULT '';")
            cur.execute("ALTER TABLE tasks ADD COLUMN IF NOT EXISTS deadline TEXT DEFAULT '';")
            cur.execute("ALTER TABLE tasks ADD COLUMN IF NOT EXISTS reminder_at TEXT DEFAULT '';")
            cur.execute("ALTER TABLE tasks ADD COLUMN IF NOT EXISTS is_done BOOLEAN DEFAULT FALSE;")
            cur.execute("ALTER TABLE tasks ADD COLUMN IF NOT EXISTS tags TEXT DEFAULT '';")
            cur.execute("ALTER TABLE tasks ADD COLUMN IF NOT EXISTS recurrence TEXT DEFAULT 'none';")
            cur.execute("ALTER TABLE tasks ADD COLUMN IF NOT EXISTS share_token TEXT UNIQUE;")
            cur.execute("ALTER TABLE tasks ADD COLUMN IF NOT EXISTS sort_order DOUBLE PRECISION DEFAULT 0;")
            
            conn.commit()

init_db()

# ---------- Утилиты ----------
def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 200_000)
    return f"pbkdf2_sha256$200000${salt.hex()}${dk.hex()}"

def verify_password(password: str, stored: str) -> bool:
    try:
        algo, iters_s, salt_hex, hash_hex = stored.split("$")
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), int(iters_s))
        return secrets.compare_digest(dk.hex(), hash_hex)
    except Exception:
        return False

def create_session(conn, user_id: int) -> str:
    token = secrets.token_urlsafe(32)
    expires_at = int(time.time()) + SESSION_TTL
    with conn.cursor() as cur:
        cur.execute("INSERT INTO sessions (token, user_id, expires_at) VALUES (%s,%s,%s)", (token, user_id, expires_at))
    conn.commit()
    return token

def set_session_cookie(response: Response, token: str):
    response.set_cookie(key=SESSION_COOKIE, value=token, max_age=SESSION_TTL, httponly=True, samesite="lax", secure=COOKIE_SECURE, path="/")

def require_user(request: Request) -> int:
    token = request.cookies.get(SESSION_COOKIE)
    if not token: raise HTTPException(401, "Не авторизован")
    with get_db() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT user_id, expires_at FROM sessions WHERE token=%s", (token,))
            row = cur.fetchone()
            if not row or row["expires_at"] < time.time():
                raise HTTPException(401, "Сессия истекла")
            return row["user_id"]

# ---------- Модели ----------
class AuthIn(BaseModel):
    username: str
    password: str

class SubtaskIn(BaseModel):
    text: str
    is_done: bool = False

class TaskIn(BaseModel):
    text: str
    priority: int
    description: str = ""
    deadline: str = ""
    reminder_at: str = ""
    tags: str = ""
    recurrence: str = "none"
    is_done: bool = False

class TaskOrderIn(BaseModel):
    id: int
    sort_order: float

# ---------- Статика и Авторизация ----------
@app.get("/")
def index(): return FileResponse(os.path.join(BASE_DIR, "static", "index.html"))

@app.post("/api/register")
def register(data: AuthIn, response: Response):
    username = data.username.strip()
    if not username or not data.password: raise HTTPException(400, "Заполните поля")
    with get_db() as conn:
        try:
            with conn.cursor() as cur:
                cur.execute("INSERT INTO users (username, password_hash, created_at) VALUES (%s,%s,%s) RETURNING id", (username, hash_password(data.password), datetime.now(timezone.utc).isoformat()))
                user_id = cur.fetchone()["id"]
            conn.commit()
        except psycopg2.IntegrityError:
            conn.rollback(); raise HTTPException(400, "Логин занят")
        token = create_session(conn, user_id)
    set_session_cookie(response, token)
    return {"ok": True}

@app.post("/api/login")
def login(data: AuthIn, response: Response):
    with get_db() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT id, password_hash FROM users WHERE username=%s", (data.username.strip(),))
            row = cur.fetchone()
        if not row: raise HTTPException(400, "Аккаунт не существует")
        if not verify_password(data.password, row["password_hash"]): raise HTTPException(400, "Пароль не верный")
        token = create_session(conn, row["id"])
    set_session_cookie(response, token)
    return {"ok": True}

@app.post("/api/logout")
def logout(response: Response):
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
def get_task_with_subtasks(cur, task_id, user_id=None, share_token=None):
    if share_token:
        cur.execute("SELECT * FROM tasks WHERE share_token=%s", (share_token,))
    else:
        cur.execute("SELECT * FROM tasks WHERE id=%s AND user_id=%s", (task_id, user_id))
    task = cur.fetchone()
    if task:
        cur.execute("SELECT id, text, is_done FROM subtasks WHERE task_id=%s ORDER BY id ASC", (task["id"],))
        task["subtasks"] = [dict(r) for r in cur.fetchall()]
    return task

@app.get("/api/tasks")
def list_tasks(user_id: int = Depends(require_user)):
    with get_db() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT * FROM tasks WHERE user_id=%s ORDER BY is_done ASC, priority ASC, sort_order ASC, created_at ASC", (user_id,))
            tasks = [dict(r) for r in cur.fetchall()]
            # Подгружаем подзадачи для всех задач
            for t in tasks:
                cur.execute("SELECT id, text, is_done FROM subtasks WHERE task_id=%s ORDER BY id ASC", (t["id"],))
                t["subtasks"] = [dict(r) for r in cur.fetchall()]
    return tasks

@app.post("/api/tasks")
def create_task(data: TaskIn, user_id: int = Depends(require_user)):
    if not data.text.strip(): raise HTTPException(400, "Пустой текст")
    with get_db() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                INSERT INTO tasks (user_id, text, priority, description, deadline, reminder_at, tags, recurrence, created_at)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id
            """, (user_id, data.text.strip(), data.priority, data.description, data.deadline, data.reminder_at, data.tags, data.recurrence, datetime.now(timezone.utc).isoformat()))
            task_id = cur.fetchone()["id"]
            task = get_task_with_subtasks(cur, task_id, user_id=user_id)
        conn.commit()
    return task

@app.put("/api/tasks/{task_id}")
def update_task(task_id: int, data: TaskIn, user_id: int = Depends(require_user)):
    with get_db() as conn:
        with conn.cursor() as cur:
            # Если ставим галочку "Выполнено" и задача повторяющаяся
            if data.is_done and data.recurrence != "none":
                cur.execute("SELECT is_done, deadline FROM tasks WHERE id=%s AND user_id=%s", (task_id, user_id))
                old = cur.fetchone()
                if old and not old["is_done"]:
                    # Создаем копию на следующий период
                    next_date = ""
                    if data.deadline:
                        dt = datetime.fromisoformat(data.deadline.replace("Z", "+00:00"))
                        if data.recurrence == "daily": dt += relativedelta(days=1)
                        elif data.recurrence == "weekly": dt += relativedelta(weeks=1)
                        elif data.recurrence == "monthly": dt += relativedelta(months=1)
                        next_date = dt.isoformat()
                    
                    cur.execute("""
                        INSERT INTO tasks (user_id, text, priority, description, deadline, reminder_at, tags, recurrence, created_at)
                        VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)
                    """, (user_id, data.text, data.priority, data.description, next_date, "", data.tags, data.recurrence, datetime.now(timezone.utc).isoformat()))

            cur.execute("""
                UPDATE tasks SET text=%s, priority=%s, description=%s, deadline=%s, reminder_at=%s, tags=%s, recurrence=%s, is_done=%s 
                WHERE id=%s AND user_id=%s
            """, (data.text, data.priority, data.description, data.deadline, data.reminder_at, data.tags, data.recurrence, data.is_done, task_id, user_id))
            
            task = get_task_with_subtasks(cur, task_id, user_id=user_id)
        conn.commit()
    return task

@app.delete("/api/tasks/{task_id}")
def delete_task(task_id: int, user_id: int = Depends(require_user)):
    with get_db() as conn:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM tasks WHERE id=%s AND user_id=%s", (task_id, user_id))
        conn.commit()
    return {"ok": True}

@app.post("/api/tasks/reorder")
def reorder_tasks(data: List[TaskOrderIn], user_id: int = Depends(require_user)):
    with get_db() as conn:
        with conn.cursor() as cur:
            for item in data:
                cur.execute("UPDATE tasks SET sort_order=%s WHERE id=%s AND user_id=%s", (item.sort_order, item.id, user_id))
        conn.commit()
    return {"ok": True}

@app.post("/api/tasks/{task_id}/share")
def share_task(task_id: int, user_id: int = Depends(require_user)):
    token = secrets.token_urlsafe(16)
    with get_db() as conn:
        with conn.cursor() as cur:
            cur.execute("UPDATE tasks SET share_token=%s WHERE id=%s AND user_id=%s RETURNING share_token", (token, task_id, user_id))
            res = cur.fetchone()
        conn.commit()
    return {"share_token": res["share_token"] if res else None}

# ---------- Подзадачи ----------
@app.post("/api/tasks/{task_id}/subtasks")
def create_subtask(task_id: int, data: SubtaskIn, user_id: int = Depends(require_user)):
    with get_db() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT id FROM tasks WHERE id=%s AND user_id=%s", (task_id, user_id))
            if not cur.fetchone(): raise HTTPException(404, "Не найдено")
            cur.execute("INSERT INTO subtasks (task_id, text) VALUES (%s, %s) RETURNING id, text, is_done", (task_id, data.text))
            sub = cur.fetchone()
        conn.commit()
    return dict(sub)

@app.put("/api/subtasks/{sub_id}")
def update_subtask(sub_id: int, data: SubtaskIn, user_id: int = Depends(require_user)):
    with get_db() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                UPDATE subtasks SET text=%s, is_done=%s 
                WHERE id=%s AND task_id IN (SELECT id FROM tasks WHERE user_id=%s) RETURNING *
            """, (data.text, data.is_done, sub_id, user_id))
            sub = cur.fetchone()
        conn.commit()
    return dict(sub)

@app.delete("/api/subtasks/{sub_id}")
def delete_subtask(sub_id: int, user_id: int = Depends(require_user)):
    with get_db() as conn:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM subtasks WHERE id=%s AND task_id IN (SELECT id FROM tasks WHERE user_id=%s)", (sub_id, user_id))
        conn.commit()
    return {"ok": True}

# ---------- Публичный доступ (Совместные задачи) ----------
@app.get("/api/public/tasks/{share_token}")
def public_get_task(share_token: str):
    with get_db() as conn:
        with conn.cursor() as cur:
            task = get_task_with_subtasks(cur, None, share_token=share_token)
            if not task: raise HTTPException(404, "Задача не найдена")
            # Скрываем приватные данные
            del task["user_id"]
            del task["share_token"]
    return dict(task)

@app.post("/api/public/tasks/{share_token}/subtasks")
def public_add_subtask(share_token: str, data: SubtaskIn):
    with get_db() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT id FROM tasks WHERE share_token=%s", (share_token,))
            row = cur.fetchone()
            if not row: raise HTTPException(404, "Не найдено")
            cur.execute("INSERT INTO subtasks (task_id, text) VALUES (%s, %s) RETURNING id, text, is_done", (row["id"], data.text))
            sub = cur.fetchone()
        conn.commit()
    return dict(sub)

@app.put("/api/public/tasks/{share_token}/subtasks/{sub_id}")
def public_update_subtask(share_token: str, sub_id: int, data: SubtaskIn):
    with get_db() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                UPDATE subtasks SET text=%s, is_done=%s 
                WHERE id=%s AND task_id IN (SELECT id FROM tasks WHERE share_token=%s) RETURNING *
            """, (data.text, data.is_done, sub_id, share_token))
            sub = cur.fetchone()
        conn.commit()
    return dict(sub)
