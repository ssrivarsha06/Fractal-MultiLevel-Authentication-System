import os
"""
database.py — SQLite layer for Fractal Auth v2
"""
import sqlite3, json, uuid, hashlib, secrets
from datetime import datetime, timedelta

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'data', 'auth.db')

def conn():
    c = sqlite3.connect(DB_PATH)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA journal_mode=WAL")
    c.execute("PRAGMA foreign_keys=ON")
    return c

def init():
    db = conn()
    db.executescript("""
    CREATE TABLE IF NOT EXISTS users (
        id               TEXT PRIMARY KEY,
        username         TEXT UNIQUE NOT NULL,
        password_hash    TEXT NOT NULL,
        -- Level 2: fractal click coords (secure)
        l2_fractal_type  TEXT DEFAULT 'mandelbrot',
        l2_coord_salt    TEXT,
        l2_signature     TEXT,   -- PBKDF2-derived, not raw coords
        -- Level 5: deep traversal
        l5_fractal_type  TEXT DEFAULT 'sierpinski',
        l5_coord_salt    TEXT,
        l5_signature     TEXT,
        -- Behavioral model
        behavioral_model TEXT,
        -- IP / Device / Geo baseline (auto-captured at registration)
        registered_device_id  TEXT,   -- stable browser+OS fingerprint hash
        registered_geo        TEXT,   -- JSON: {country, lat, lon, timezone, city}
        registered_ip_hash    TEXT,   -- SHA-256 prefix of registration IP
        last_login_geo        TEXT,   -- JSON: geo of last successful login
        last_login_ip_hash    TEXT,   -- hash of last login IP
        -- Meta
        created_at       TEXT NOT NULL,
        login_count      INTEGER DEFAULT 0,
        failed_attempts  INTEGER DEFAULT 0,
        last_login       TEXT
    );
    CREATE TABLE IF NOT EXISTS sessions (
        id           TEXT PRIMARY KEY,
        user_id      TEXT REFERENCES users(id),
        level        INTEGER DEFAULT 0,   -- highest level passed
        trust_score  REAL DEFAULT 0,
        access_tier  TEXT DEFAULT 'NONE',
        risk_level   TEXT DEFAULT 'LOW',
        behavior_score REAL DEFAULT 0,
        fractal_score  REAL DEFAULT 0,
        created_at   TEXT NOT NULL,
        expires_at   TEXT NOT NULL,
        active       INTEGER DEFAULT 1
    );
    CREATE TABLE IF NOT EXISTS nonces (
        id         TEXT PRIMARY KEY,
        user_id    TEXT,
        nonce      TEXT NOT NULL,
        challenge  TEXT NOT NULL,
        used       INTEGER DEFAULT 0,
        expires_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS audit (
        id        INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id   TEXT,
        event     TEXT NOT NULL,
        detail    TEXT,
        ts        TEXT NOT NULL
    );
    """)
    db.commit(); db.close()

# ── User ──────────────────────────────────────────────────────────────────────

def hash_password(pw: str) -> str:
    salt = secrets.token_hex(32)
    key  = hashlib.pbkdf2_hmac('sha256', ('FGA_PEPPER_v2'+pw).encode(), salt.encode(), 260_000)
    return f"{salt}:{key.hex()}"

def verify_password(pw: str, stored: str) -> bool:
    try:
        salt, key = stored.split(':')
        k = hashlib.pbkdf2_hmac('sha256', ('FGA_PEPPER_v2'+pw).encode(), salt.encode(), 260_000)
        import hmac
        return hmac.compare_digest(k.hex(), key)
    except Exception:
        return False

def create_user(username, password_hash, l2_fractal_type, l2_salt, l2_sig,
                l5_fractal_type, l5_salt, l5_sig) -> str:
    uid = str(uuid.uuid4())
    db  = conn()
    try:
        db.execute("""
            INSERT INTO users (id, username, password_hash, l2_fractal_type, l2_coord_salt,
              l2_signature, l5_fractal_type, l5_coord_salt, l5_signature, created_at)
            VALUES (?,?,?,?,?,?,?,?,?,?)""",
            (uid, username, password_hash, l2_fractal_type, l2_salt, l2_sig,
             l5_fractal_type, l5_salt, l5_sig, datetime.utcnow().isoformat()))
        db.commit(); return uid
    except sqlite3.IntegrityError:
        return None
    finally:
        db.close()

def get_user(username):
    db = conn()
    row = db.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
    db.close()
    return dict(row) if row else None

def get_user_by_id(uid):
    db = conn()
    row = db.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
    db.close()
    return dict(row) if row else None

def update_behavioral_model(uid, model_json):
    db = conn()
    db.execute("UPDATE users SET behavioral_model=? WHERE id=?", (model_json, uid))
    db.commit(); db.close()

def inc_login(uid):
    db = conn()
    db.execute("UPDATE users SET login_count=login_count+1, last_login=?, failed_attempts=0 WHERE id=?",
               (datetime.utcnow().isoformat(), uid))
    db.commit(); db.close()

def inc_fail(uid):
    db = conn()
    db.execute("UPDATE users SET failed_attempts=failed_attempts+1 WHERE id=?", (uid,))
    db.commit(); db.close()


def update_device_geo_baseline(uid, registered_device_id, registered_geo, registered_ip_hash):
    """Store device + geo baseline captured at registration."""
    db = conn()
    db.execute("""UPDATE users SET registered_device_id=?, registered_geo=?,
                  registered_ip_hash=? WHERE id=?""",
               (registered_device_id, registered_geo, registered_ip_hash, uid))
    db.commit(); db.close()


def update_last_login_geo(uid, geo_json, ip_hash):
    """Update last-login geo after every successful Level 4 pass."""
    db = conn()
    db.execute("UPDATE users SET last_login_geo=?, last_login_ip_hash=? WHERE id=?",
               (geo_json, ip_hash, uid))
    db.commit(); db.close()

# ── Session ───────────────────────────────────────────────────────────────────

def create_session(user_id, level=0, trust=0, access='NONE', risk='LOW',
                   behavior_score=0, fractal_score=0) -> str:
    sid = str(uuid.uuid4())
    now = datetime.utcnow()
    db  = conn()
    db.execute("""
        INSERT INTO sessions (id, user_id, level, trust_score, access_tier, risk_level,
          behavior_score, fractal_score, created_at, expires_at)
        VALUES (?,?,?,?,?,?,?,?,?,?)""",
        (sid, user_id, level, trust, access, risk, behavior_score, fractal_score,
         now.isoformat(), (now + timedelta(hours=8)).isoformat()))
    db.commit(); db.close()
    return sid

def update_session(sid, **kwargs):
    db = conn()
    for k, v in kwargs.items():
        db.execute(f"UPDATE sessions SET {k}=? WHERE id=?", (v, sid))
    db.commit(); db.close()

def get_session(sid):
    db = conn()
    row = db.execute("SELECT * FROM sessions WHERE id=? AND active=1", (sid,)).fetchone()
    db.close()
    return dict(row) if row else None

def close_session(sid):
    db = conn()
    db.execute("UPDATE sessions SET active=0 WHERE id=?", (sid,))
    db.commit(); db.close()

# ── Nonces ────────────────────────────────────────────────────────────────────

def issue_nonce(user_id: str) -> dict:
    nid  = secrets.token_hex(8)
    n    = secrets.token_hex(32)
    ch   = secrets.token_hex(16)
    exp  = (datetime.utcnow() + timedelta(seconds=90)).isoformat()
    db   = conn()
    db.execute("INSERT INTO nonces (id,user_id,nonce,challenge,expires_at) VALUES (?,?,?,?,?)",
               (nid, user_id, n, ch, exp))
    db.commit(); db.close()
    return {'nonce_id': nid, 'nonce': n, 'challenge': ch}

def consume_nonce(nonce_id: str) -> dict | None:
    db  = conn()
    row = db.execute("SELECT * FROM nonces WHERE id=? AND used=0", (nonce_id,)).fetchone()
    if not row:
        db.close(); return None
    row = dict(row)
    if row['expires_at'] < datetime.utcnow().isoformat():
        db.close(); return None
    db.execute("UPDATE nonces SET used=1 WHERE id=?", (nonce_id,))
    db.commit(); db.close()
    return row

# ── Audit ─────────────────────────────────────────────────────────────────────

def log(event, detail='', user_id=None):
    db = conn()
    db.execute("INSERT INTO audit (user_id,event,detail,ts) VALUES (?,?,?,?)",
               (user_id, event, detail, datetime.utcnow().isoformat()))
    db.commit(); db.close()

def get_audit(n=20):
    db  = conn()
    rows = db.execute("SELECT * FROM audit ORDER BY ts DESC LIMIT ?", (n,)).fetchall()
    db.close()
    return [dict(r) for r in rows]
