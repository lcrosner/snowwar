import base64
import glob
import hashlib
import hmac
import io
import os
import secrets
import sqlite3
import time
from typing import Optional

from fastapi import Depends, FastAPI, File, Header, HTTPException, UploadFile
from fastapi.responses import FileResponse, HTMLResponse
from pydantic import BaseModel
from PIL import Image, ImageOps

try:
    from pillow_heif import register_heif_opener
    register_heif_opener()
except ImportError:
    pass

DB_PATH = os.getenv("DB_PATH", "/data/snowwar.db")
AVATAR_DIR = "/data/avatars"
STATIC_DIR = os.path.join(os.path.dirname(__file__), "static")
GAME_SECRET = os.getenv("GAME_SECRET", "snowwar2026")
ADMIN_SECRET = os.getenv("ADMIN_SECRET", GAME_SECRET)

app = FastAPI(title="SnowWar Leaderboard")


def get_db():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=10.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA busy_timeout=5000;")
    return conn


def init_db():
    os.makedirs(AVATAR_DIR, exist_ok=True)
    with get_db() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS players (
                username TEXT PRIMARY KEY,
                tid TEXT,
                password_hash TEXT,
                password_salt TEXT,
                score INTEGER DEFAULT 0,
                hits_given INTEGER DEFAULT 0,
                hits_taken INTEGER DEFAULT 0,
                avatar_url TEXT,
                created_at INTEGER DEFAULT 0
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS sessions (
                token TEXT PRIMARY KEY,
                username TEXT NOT NULL,
                created_at INTEGER NOT NULL
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS hits (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                attacker TEXT NOT NULL,
                target TEXT NOT NULL,
                hit_type TEXT NOT NULL,
                points INTEGER NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending',
                created_at INTEGER NOT NULL
            )
        """)
        existing_cols = {r[1] for r in conn.execute("PRAGMA table_info(players)").fetchall()}
        for col_def in [
            ("password_hash", "TEXT"),
            ("password_salt", "TEXT"),
            ("score", "INTEGER DEFAULT 0"),
            ("hits_given", "INTEGER DEFAULT 0"),
            ("hits_taken", "INTEGER DEFAULT 0"),
            ("avatar_url", "TEXT"),
            ("created_at", "INTEGER DEFAULT 0"),
        ]:
            if col_def[0] not in existing_cols:
                conn.execute(f"ALTER TABLE players ADD COLUMN {col_def[0]} {col_def[1]}")
        conn.commit()


@app.on_event("startup")
def on_startup():
    init_db()


def hash_password(password: str, salt_hex: Optional[str] = None) -> tuple[str, str]:
    salt = bytes.fromhex(salt_hex) if salt_hex else secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 120_000)
    return dk.hex(), salt.hex()


def verify_password(password: str, stored_hash: Optional[str], stored_salt: Optional[str]) -> bool:
    if not stored_hash or not stored_salt:
        return False
    computed, _ = hash_password(password, stored_salt)
    return hmac.compare_digest(computed, stored_hash)


def issue_session(conn: sqlite3.Connection, username: str) -> str:
    token = secrets.token_urlsafe(32)
    conn.execute(
        "INSERT INTO sessions (token, username, created_at) VALUES (?, ?, ?)",
        (token, username, int(time.time()))
    )
    return token


def get_current_player(x_session_token: Optional[str] = Header(None)) -> str:
    if not x_session_token:
        raise HTTPException(status_code=401, detail="Authentication required.")
    with get_db() as conn:
        row = conn.execute("SELECT username FROM sessions WHERE token = ?", (x_session_token,)).fetchone()
        if not row:
            raise HTTPException(status_code=401, detail="Session expired. Please sign in again.")
        return row["username"]


def verify_viewer(
    x_session_token: Optional[str] = Header(None),
    x_game_secret: Optional[str] = Header(None),
) -> str:
    if x_session_token:
        with get_db() as conn:
            row = conn.execute("SELECT username FROM sessions WHERE token = ?", (x_session_token,)).fetchone()
            if row:
                return row["username"]
    if x_game_secret and hmac.compare_digest(x_game_secret, GAME_SECRET):
        return "spectator"
    raise HTTPException(status_code=401, detail="Unauthorized.")


def verify_admin(x_admin_secret: Optional[str] = Header(None)):
    if not x_admin_secret or not hmac.compare_digest(x_admin_secret, ADMIN_SECRET):
        raise HTTPException(status_code=401, detail="Invalid admin passcode.")
    return x_admin_secret


def purge_user_avatars(username: str):
    os.makedirs(AVATAR_DIR, exist_ok=True)
    for old_file in glob.glob(f"{AVATAR_DIR}/{username}.*") + glob.glob(f"{AVATAR_DIR}/{username}_*"):
        try:
            os.remove(old_file)
        except OSError:
            pass


# --- Models ---

class RegisterRequest(BaseModel):
    username: str
    password: str
    invite_code: str


class LoginRequest(BaseModel):
    username: str
    password: str


class SpectatorRequest(BaseModel):
    invite_code: str


class ClaimHitRequest(BaseModel):
    target: str
    hit_type: str = "standard"


class ResolveHitRequest(BaseModel):
    action: str


class AvatarUpdateRequest(BaseModel):
    avatar_data: str


class AdminScoreRequest(BaseModel):
    username: str
    score: int
    hits_given: int
    hits_taken: int


class AdminResetPasswordRequest(BaseModel):
    username: str
    new_password: str


# --- Auth Endpoints ---

@app.post("/api/auth/register")
def register_user(req: RegisterRequest):
    if not hmac.compare_digest(req.invite_code.strip(), GAME_SECRET):
        raise HTTPException(status_code=403, detail="Invalid game invite code.")

    u = req.username.lower().strip()
    if not u or len(u) < 2 or len(u) > 20 or not u.isalnum():
        raise HTTPException(status_code=400, detail="Username must be 2–20 letters or numbers.")
    if u in {"spectator", "admin"}:
        raise HTTPException(status_code=400, detail="That username is reserved.")
    if len(req.password) < 4:
        raise HTTPException(status_code=400, detail="Password must be at least 4 characters.")

    pw_hash, pw_salt = hash_password(req.password)
    now = int(time.time())

    with get_db() as conn:
        existing = conn.execute("SELECT username FROM players WHERE username = ?", (u,)).fetchone()
        if existing:
            raise HTTPException(status_code=409, detail="Username already taken. Try signing in.")
        conn.execute(
            """INSERT INTO players (username, tid, password_hash, password_salt, score, hits_given, hits_taken, created_at)
               VALUES (?, ?, ?, ?, 0, 0, 0, ?)""",
            (u, u[:2].upper(), pw_hash, pw_salt, now)
        )
        token = issue_session(conn, u)
        conn.commit()
    return {"ok": True, "username": u, "token": token}


@app.post("/api/auth/login")
def login_user(req: LoginRequest):
    u = req.username.lower().strip()
    if not u or not req.password:
        raise HTTPException(status_code=400, detail="Enter your username and password.")

    with get_db() as conn:
        row = conn.execute(
            "SELECT username, password_hash, password_salt FROM players WHERE username = ?", (u,)
        ).fetchone()
        if not row or not verify_password(req.password, row["password_hash"], row["password_salt"]):
            raise HTTPException(status_code=401, detail="Invalid username or password.")
        token = issue_session(conn, u)
        conn.commit()
    return {"ok": True, "username": u, "token": token}


@app.post("/api/auth/spectator")
def spectator_login(req: SpectatorRequest):
    if not hmac.compare_digest(req.invite_code.strip(), GAME_SECRET):
        raise HTTPException(status_code=403, detail="Invalid game invite code.")
    return {"ok": True, "username": "spectator", "game_secret": GAME_SECRET}


@app.post("/api/auth/logout")
def logout_user(x_session_token: Optional[str] = Header(None)):
    if x_session_token:
        with get_db() as conn:
            conn.execute("DELETE FROM sessions WHERE token = ?", (x_session_token,))
            conn.commit()
    return {"ok": True}


# --- Game & Player Endpoints ---

@app.get("/api/state")
def get_state(viewer: str = Depends(verify_viewer)):
    with get_db() as conn:
        players = [
            dict(r) for r in conn.execute("""
                SELECT username, tid, COALESCE(score, 0) AS score,
                       COALESCE(hits_given, 0) AS hits_given,
                       COALESCE(hits_taken, 0) AS hits_taken,
                       avatar_url
                FROM players
                ORDER BY score DESC, hits_given DESC, hits_taken ASC, username ASC
            """).fetchall()
        ]
        pending_hits = [
            dict(r) for r in conn.execute("""
                SELECT id, attacker, target, hit_type, points, status, created_at
                FROM hits
                WHERE status IN ('pending', 'contested')
                ORDER BY created_at DESC
            """).fetchall()
        ]
        recent_hits = [
            dict(r) for r in conn.execute("""
                SELECT id, attacker, target, hit_type, points, status, created_at
                FROM hits
                ORDER BY created_at DESC
                LIMIT 50
            """).fetchall()
        ]
    return {
        "viewer": viewer,
        "players": players,
        "pending_hits": pending_hits,
        "recent_hits": recent_hits,
        "server_time": int(time.time()),
    }


@app.post("/api/hits/claim")
def claim_hit(req: ClaimHitRequest, attacker: str = Depends(get_current_player)):
    tgt = req.target.lower().strip()
    if not tgt or attacker == tgt:
        raise HTTPException(status_code=400, detail="Invalid target.")

    pts = 2 if req.hit_type == "snipe" else 1
    htype = "snipe" if pts == 2 else "standard"
    now = int(time.time())

    with get_db() as conn:
        t_row = conn.execute("SELECT username FROM players WHERE username = ?", (tgt,)).fetchone()
        if not t_row:
            raise HTTPException(status_code=404, detail="Target player not found.")
        conn.execute(
            "INSERT INTO hits (attacker, target, hit_type, points, status, created_at) VALUES (?, ?, ?, ?, 'pending', ?)",
            (attacker, tgt, htype, pts, now)
        )
        conn.commit()
    return {"ok": True}



@app.delete("/api/hits/{hit_id}")
def cancel_hit(hit_id: int, user: str = Depends(get_current_player)):
    with get_db() as conn:
        hit = conn.execute("SELECT * FROM hits WHERE id = ?", (hit_id,)).fetchone()
        if not hit:
            raise HTTPException(status_code=404, detail="Hit record not found.")
        if hit["attacker"] != user:
            raise HTTPException(status_code=403, detail="Only the player who logged this hit can cancel it.")
        if hit["status"] != "pending":
            raise HTTPException(status_code=400, detail="Only pending hits can be canceled.")
        conn.execute("DELETE FROM hits WHERE id = ?", (hit_id,))
        conn.commit()
    return {"ok": True}


@app.post("/api/hits/{hit_id}/resolve")
def resolve_hit(hit_id: int, req: ResolveHitRequest, user: str = Depends(get_current_player)):
    with get_db() as conn:
        hit = conn.execute("SELECT * FROM hits WHERE id = ?", (hit_id,)).fetchone()
        if not hit:
            raise HTTPException(status_code=404, detail="Hit record not found.")
        if hit["status"] != "pending":
            raise HTTPException(status_code=400, detail="This hit has already been resolved.")
        if hit["target"] != user:
            raise HTTPException(status_code=403, detail="Only the tagged player can verify this hit.")

        if req.action == "confirm":
            conn.execute("UPDATE hits SET status = 'confirmed' WHERE id = ?", (hit_id,))
            conn.execute(
                "UPDATE players SET score = COALESCE(score, 0) + ?, hits_given = COALESCE(hits_given, 0) + 1 WHERE username = ?",
                (hit["points"], hit["attacker"])
            )
            conn.execute(
                "UPDATE players SET hits_taken = COALESCE(hits_taken, 0) + 1 WHERE username = ?",
                (hit["target"],)
            )
        elif req.action == "contest":
            conn.execute("UPDATE hits SET status = 'contested' WHERE id = ?", (hit_id,))
        else:
            raise HTTPException(status_code=400, detail="Invalid action.")
        conn.commit()
    return {"ok": True}


@app.post("/api/avatar/normalize")
async def normalize_avatar_file(file: UploadFile = File(...), _: str = Depends(get_current_player)):
    try:
        raw = await file.read()
        img = Image.open(io.BytesIO(raw))
        img = ImageOps.exif_transpose(img).convert("RGB")
        img.thumbnail((1024, 1024))
        buf = io.BytesIO()
        img.save(buf, format="JPEG", quality=88)
        b64 = base64.b64encode(buf.getvalue()).decode("ascii")
        return {"data_url": f"data:image/jpeg;base64,{b64}"}
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Unsupported image format: {e}")


@app.post("/api/avatar")
def save_avatar(req: AvatarUpdateRequest, u: str = Depends(get_current_player)):
    if not req.avatar_data.startswith("data:image/"):
        raise HTTPException(status_code=400, detail="Invalid image format.")

    purge_user_avatars(u)
    try:
        _, encoded = req.avatar_data.split(",", 1)
        raw_bytes = base64.b64decode(encoded)
        img = Image.open(io.BytesIO(raw_bytes))
        img = ImageOps.exif_transpose(img).convert("RGB").resize((160, 160), Image.Resampling.LANCZOS)
        buf = io.BytesIO()
        img.save(buf, format="JPEG", quality=85)
        raw_bytes = buf.getvalue()
    except Exception:
        raise HTTPException(status_code=400, detail="Could not decode image.")

    filename = f"{u}_{int(time.time())}.jpg"
    filepath = os.path.join(AVATAR_DIR, filename)
    with open(filepath, "wb") as f:
        f.write(raw_bytes)

    avatar_url = f"/api/avatar/{filename}"
    with get_db() as conn:
        conn.execute("UPDATE players SET avatar_url = ? WHERE username = ?", (avatar_url, u))
        conn.commit()
    return {"ok": True, "avatar_url": avatar_url}


@app.delete("/api/avatar")
def delete_avatar(u: str = Depends(get_current_player)):
    purge_user_avatars(u)
    with get_db() as conn:
        conn.execute("UPDATE players SET avatar_url = NULL WHERE username = ?", (u,))
        conn.commit()
    return {"ok": True}


@app.get("/api/avatar/{filename}")
def get_avatar(filename: str):
    safe_name = os.path.basename(filename)
    filepath = os.path.join(AVATAR_DIR, safe_name)
    if not os.path.exists(filepath):
        raise HTTPException(status_code=404, detail="Avatar not found")
    return FileResponse(filepath, headers={"Cache-Control": "public, max-age=86400"})


# --- Admin Endpoints ---

@app.get("/api/admin/verify")
def admin_verify(_: str = Depends(verify_admin)):
    return {"ok": True}


@app.post("/api/admin/player")
def admin_update_player(req: AdminScoreRequest, _: str = Depends(verify_admin)):
    u = req.username.lower().strip()
    with get_db() as conn:
        conn.execute(
            "UPDATE players SET score = ?, hits_given = ?, hits_taken = ? WHERE username = ?",
            (req.score, req.hits_given, req.hits_taken, u)
        )
        conn.commit()
    return {"ok": True}


@app.post("/api/admin/player/password")
def admin_reset_password(req: AdminResetPasswordRequest, _: str = Depends(verify_admin)):
    u = req.username.lower().strip()
    if len(req.new_password) < 4:
        raise HTTPException(status_code=400, detail="New password must be at least 4 characters.")
    pw_hash, pw_salt = hash_password(req.new_password)
    with get_db() as conn:
        conn.execute(
            "UPDATE players SET password_hash = ?, password_salt = ? WHERE username = ?",
            (pw_hash, pw_salt, u)
        )
        conn.execute("DELETE FROM sessions WHERE username = ?", (u,))
        conn.commit()
    return {"ok": True}


@app.delete("/api/admin/player/{username}")
def admin_delete_player(username: str, _: str = Depends(verify_admin)):
    u = username.lower().strip()
    purge_user_avatars(u)
    with get_db() as conn:
        conn.execute("DELETE FROM players WHERE username = ?", (u,))
        conn.execute("DELETE FROM sessions WHERE username = ?", (u,))
        conn.commit()
    return {"ok": True}


@app.post("/api/admin/hit/{hit_id}/{decision}")
def admin_resolve_hit(hit_id: int, decision: str, _: str = Depends(verify_admin)):
    with get_db() as conn:
        hit = conn.execute("SELECT * FROM hits WHERE id = ?", (hit_id,)).fetchone()
        if not hit:
            raise HTTPException(status_code=404, detail="Hit not found.")
        if decision == "approve":
            if hit["status"] != "confirmed":
                conn.execute("UPDATE hits SET status = 'confirmed' WHERE id = ?", (hit_id,))
                conn.execute(
                    "UPDATE players SET score = COALESCE(score, 0) + ?, hits_given = COALESCE(hits_given, 0) + 1 WHERE username = ?",
                    (hit["points"], hit["attacker"])
                )
                conn.execute(
                    "UPDATE players SET hits_taken = COALESCE(hits_taken, 0) + 1 WHERE username = ?",
                    (hit["target"],)
                )
        elif decision == "void":
            if hit["status"] == "confirmed":
                conn.execute(
                    "UPDATE players SET score = MAX(0, COALESCE(score, 0) - ?), hits_given = MAX(0, COALESCE(hits_given, 0) - 1) WHERE username = ?",
                    (hit["points"], hit["attacker"])
                )
                conn.execute(
                    "UPDATE players SET hits_taken = MAX(0, COALESCE(hits_taken, 0) - 1) WHERE username = ?",
                    (hit["target"],)
                )
            conn.execute("DELETE FROM hits WHERE id = ?", (hit_id,))
        conn.commit()
    return {"ok": True}


@app.post("/api/admin/reset")
def admin_reset_season(_: str = Depends(verify_admin)):
    with get_db() as conn:
        conn.execute("UPDATE players SET score = 0, hits_given = 0, hits_taken = 0")
        conn.execute("DELETE FROM hits")
        conn.commit()
    return {"ok": True}


# --- Static HTML Pages ---

@app.get("/", response_class=HTMLResponse)
def serve_index():
    return FileResponse(os.path.join(STATIC_DIR, "index.html"))


@app.get("/admin", response_class=HTMLResponse)
def serve_admin():
    return FileResponse(os.path.join(STATIC_DIR, "admin.html"))
