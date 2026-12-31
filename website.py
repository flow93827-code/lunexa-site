import os
import re
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone
from functools import wraps
from pathlib import Path

from flask import Flask, g, jsonify, render_template, request, session, send_from_directory
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.environ.get("LUNEXA_SECRET_KEY") or secrets.token_hex(32),
    DATABASE=os.environ.get("LUNEXA_DATABASE", str(Path(__file__).with_name("lunexa.sqlite3"))),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=timedelta(days=30),
    UPLOAD_FOLDER=str(Path(__file__).with_name("static") / "uploads"),
    MAX_CONTENT_LENGTH=10 * 1024 * 1024,
)

ALLOWED_VIDEO_EXTS = {"mp4", "webm", "mov", "m4v"}

def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")

def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(app.config["DATABASE"], timeout=10)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db

def init_db():
    Path(app.config["DATABASE"]).parent.mkdir(parents=True, exist_ok=True)
    Path(app.config["UPLOAD_FOLDER"]).mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(app.config["DATABASE"], timeout=10) as db:
        db.execute("PRAGMA journal_mode = WAL")
        db.executescript("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY,
                username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                name TEXT NOT NULL,
                key_hash TEXT NOT NULL,
                bio TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                last_seen TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS swipes (
                from_user INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                to_user INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                decision TEXT NOT NULL CHECK (decision IN ('like', 'pass')),
                created_at TEXT NOT NULL,
                PRIMARY KEY (from_user, to_user),
                CHECK (from_user != to_user)
            );
            CREATE TABLE IF NOT EXISTS messages (
                id INTEGER PRIMARY KEY,
                sender_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                recipient_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                body TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS messages_pair_idx
                ON messages(sender_id, recipient_id, id);
            CREATE TABLE IF NOT EXISTS videos (
                id INTEGER PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                filename TEXT NOT NULL,
                caption TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL
            );
        """)

def public_profile(row, online=False):
    return {
        "username": row["username"],
        "name": row["name"],
        "bio": row["bio"],
        "interests": [],
        "online": online,
    }

def current_user():
    user_id = session.get("user_id")
    if user_id is None:
        return None
    return get_db().execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()

def require_login(handler):
    @wraps(handler)
    def wrapped(*args, **kwargs):
        if current_user() is None:
            return jsonify(error="Please sign in to continue."), 401
        return handler(*args, **kwargs)
    return wrapped

def matched_user(db, user_id, other_id):
    row = db.execute("""
        SELECT EXISTS (
            SELECT 1 FROM swipes mine
            JOIN swipes theirs ON theirs.from_user = mine.to_user
                              AND theirs.to_user = mine.from_user
            WHERE mine.from_user = ? AND mine.to_user = ?
              AND mine.decision = 'like' AND theirs.decision = 'like'
        )
    """, (user_id, other_id)).fetchone()
    return bool(row[0])

@app.teardown_appcontext
def close_db(_error=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()

@app.route("/")
def landing():
    return render_template("website.html")

@app.route("/home")
def home():
    return render_template("home.html")

@app.route("/favicon.ico")
def favicon():
    return "", 204

@app.post("/api/register")
def register():
    data = request.get_json(silent=True) or {}
    username = str(data.get("username", "")).strip().lower()
    name = str(data.get("name", "")).strip()
    access_key = str(data.get("access_key", ""))
    bio = str(data.get("bio", "")).strip()
    if not re.fullmatch(r"[a-z0-9_]{3,20}", username):
        return jsonify(error="Choose a username with 3–20 letters, numbers, or underscores."), 400
    if not name or len(name) > 40:
        return jsonify(error="Enter a name between 1 and 40 characters."), 400
    if len(access_key) < 8 or len(access_key) > 128:
        return jsonify(error="Your profile key must be between 8 and 128 characters."), 400
    if len(bio) > 240:
        return jsonify(error="Your introduction must be 240 characters or fewer."), 400
    db = get_db()
    try:
        cursor = db.execute(
            "INSERT INTO users (username, name, key_hash, bio, created_at, last_seen) VALUES (?, ?, ?, ?, ?, ?)",
            (username, name, generate_password_hash(access_key), bio, now(), now()),
        )
        db.commit()
    except sqlite3.IntegrityError:
        return jsonify(error="That username is already in use. Try another one."), 409
    session.clear()
    session["user_id"] = cursor.lastrowid
    session.permanent = True
    profile = db.execute("SELECT * FROM users WHERE id = ?", (cursor.lastrowid,)).fetchone()
    return jsonify(profile=public_profile(profile)), 201

@app.post("/api/login")
def login():
    data = request.get_json(silent=True) or {}
    username = str(data.get("username", "")).strip()
    access_key = str(data.get("access_key", ""))
    user = get_db().execute(
        "SELECT * FROM users WHERE username = ? COLLATE NOCASE", (username,)
    ).fetchone()
    if user is None or not check_password_hash(user["key_hash"], access_key):
        return jsonify(error="That username and profile key don’t match."), 401
    db = get_db()
    db.execute("UPDATE users SET last_seen = ? WHERE id = ?", (now(), user["id"]))
    db.commit()
    session.clear()
    session["user_id"] = user["id"]
    session.permanent = True
    return jsonify(profile=public_profile(user))

@app.post("/api/logout")
@require_login
def logout():
    session.clear()
    return jsonify(ok=True)

@app.get("/api/me")
def me():
    user = current_user()
    return jsonify(profile=public_profile(user) if user else None)

@app.post("/api/heartbeat")
@require_login
def heartbeat():
    user = current_user()
    db = get_db()
    db.execute("UPDATE users SET last_seen = ? WHERE id = ?", (now(), user["id"]))
    db.commit()
    return jsonify(ok=True)

@app.get("/api/online")
@require_login
def online():
    user = current_user()
    cutoff = (datetime.now(timezone.utc) - timedelta(seconds=90)).isoformat(timespec="seconds")
    count = get_db().execute(
        "SELECT COUNT(*) FROM users WHERE id != ? AND last_seen >= ?", (user["id"], cutoff)
    ).fetchone()[0]
    return jsonify(count=count)

@app.get("/api/discover")
@require_login
def discover():
    user = current_user()
    cutoff = (datetime.now(timezone.utc) - timedelta(seconds=90)).isoformat(timespec="seconds")
    rows = get_db().execute("""
        SELECT users.*, (users.last_seen >= ?) AS online
        FROM users
        WHERE users.id != ?
          AND users.id NOT IN (SELECT to_user FROM swipes WHERE from_user = ?)
        ORDER BY online DESC, users.created_at DESC
        LIMIT 100
    """, (cutoff, user["id"], user["id"])).fetchall()
    return jsonify(profiles=[public_profile(row, bool(row["online"])) for row in rows])

@app.post("/api/swipes")
@require_login
def swipe():
    user = current_user()
    data = request.get_json(silent=True) or {}
    username = str(data.get("username", "")).strip()
    decision = data.get("decision")
    if decision not in ("like", "pass"):
        return jsonify(error="Choose like or pass."), 400
    db = get_db()
    target = db.execute("SELECT * FROM users WHERE username = ? COLLATE NOCASE", (username,)).fetchone()
    if target is None or target["id"] == user["id"]:
        return jsonify(error="That profile is no longer available."), 404
    db.execute("""
        INSERT INTO swipes (from_user, to_user, decision, created_at) VALUES (?, ?, ?, ?)
        ON CONFLICT(from_user, to_user) DO UPDATE SET decision = excluded.decision, created_at = excluded.created_at
    """, (user["id"], target["id"], decision, now()))
    db.commit()
    return jsonify(match=decision == "like" and matched_user(db, user["id"], target["id"]))

@app.get("/api/matches")
@require_login
def matches():
    user = current_user()
    cutoff = (datetime.now(timezone.utc) - timedelta(seconds=90)).isoformat(timespec="seconds")
    rows = get_db().execute("""
        SELECT other.*, (other.last_seen >= ?) AS online
        FROM swipes mine
        JOIN swipes theirs ON theirs.from_user = mine.to_user
                          AND theirs.to_user = mine.from_user
        JOIN users other ON other.id = mine.to_user
        WHERE mine.from_user = ? AND mine.decision = 'like'
          AND theirs.decision = 'like'
        ORDER BY other.name COLLATE NOCASE
    """, (cutoff, user["id"])).fetchall()
    return jsonify(matches=[public_profile(row, bool(row["online"])) for row in rows])

@app.route("/api/messages/<username>", methods=["GET", "POST"])
@require_login
def messages(username):
    user = current_user()
    db = get_db()
    other = db.execute("SELECT * FROM users WHERE username = ? COLLATE NOCASE", (username,)).fetchone()
    if other is None or not matched_user(db, user["id"], other["id"]):
        return jsonify(error="Messages are available after you both like each other."), 403
    if request.method == "POST":
        data = request.get_json(silent=True) or {}
        body = str(data.get("body", "")).strip()
        if not body or len(body) > 2000:
            return jsonify(error="Messages must be between 1 and 2,000 characters."), 400
        timestamp = now()
        db.execute(
            "INSERT INTO messages (sender_id, recipient_id, body, created_at) VALUES (?, ?, ?, ?)",
            (user["id"], other["id"], body, timestamp),
        )
        db.commit()
        return jsonify(ok=True, created_at=timestamp), 201
    rows = db.execute("""
        SELECT * FROM messages
        WHERE (sender_id = ? AND recipient_id = ?) OR (sender_id = ? AND recipient_id = ?)
        ORDER BY id
    """, (user["id"], other["id"], other["id"], user["id"])).fetchall()
    return jsonify(messages=[{
        "body": row["body"],
        "created_at": row["created_at"],
        "mine": row["sender_id"] == user["id"],
    } for row in rows])

@app.patch("/api/profile")
@require_login
def update_profile():
    data = request.get_json(silent=True) or {}
    bio = str(data.get("bio", "")).strip()
    if len(bio) > 240:
        return jsonify(error="Your introduction must be 240 characters or fewer."), 400
    user = current_user()
    db = get_db()
    db.execute("UPDATE users SET bio = ? WHERE id = ?", (bio, user["id"]))
    db.commit()
    profile = db.execute("SELECT * FROM users WHERE id = ?", (user["id"],)).fetchone()
    return jsonify(profile=public_profile(profile))

# --- NEW: VIDEOS / CREATE ---
@app.post("/api/upload_video")
@require_login
def upload_video():
    user = current_user()
    if "video" not in request.files:
        return jsonify(error="No video file."), 400
    file = request.files["video"]
    if not file or not file.filename:
        return jsonify(error="Pick a video first."), 400
    ext = file.filename.rsplit(".", 1)[-1].lower() if "." in file.filename else ""
    if ext not in ALLOWED_VIDEO_EXTS:
        return jsonify(error="Use MP4, WebM or MOV."), 400
    caption = str(request.form.get("caption", "")).strip()[:120]
    safe = secure_filename(file.filename)
    filename = f"{user['id']}_{int(datetime.now(timezone.utc).timestamp())}_{safe}"
    Path(app.config["UPLOAD_FOLDER"]).mkdir(parents=True, exist_ok=True)
    file.save(str(Path(app.config["UPLOAD_FOLDER"]) / filename))
    db = get_db()
    db.execute("INSERT INTO videos (user_id, filename, caption, created_at) VALUES (?, ?, ?, ?)", (user["id"], filename, caption, now()))
    db.commit()
    return jsonify(ok=True), 201

@app.get("/api/videos")
@require_login
def list_videos():
    rows = get_db().execute("""
        SELECT videos.*, users.username FROM videos
        JOIN users ON users.id = videos.user_id
        ORDER BY videos.id DESC LIMIT 50
    """).fetchall()
    return jsonify(videos=[{
        "username": r["username"],
        "caption": r["caption"],
        "created_at": r["created_at"],
        "url": f"/static/uploads/{r['filename']}"
    } for r in rows])

@app.route("/admin")
def admin():
    db = get_db()
    total_users = db.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    total_swipes = db.execute("SELECT COUNT(*) FROM swipes").fetchone()[0]
    total_messages = db.execute("SELECT COUNT(*) FROM messages").fetchone()[0]
    total_videos = db.execute("SELECT COUNT(*) FROM videos").fetchone()[0]
    last_users = db.execute("SELECT username, name, bio, created_at, last_seen FROM users ORDER BY id DESC LIMIT 20").fetchall()
    html = f"""
    <body style="background:#0b0b12;color:white;font-family:sans-serif;padding:20px">
    <h1>👑 LUNEXA ADMIN - Boss Only</h1>
    <h2>Total Users: {total_users}</h2>
    <p>Total Swipes: {total_swipes} | Total Messages: {total_messages} | Total Videos: {total_videos}</p>
    <h3>Last 20 People:</h3>
    """
    for u in last_users:
        html += f"<p>👤 <b>{u['username']}</b> ({u['name']}) - {u['bio'][:60]}<br><small>Joined: {u['created_at']} | Last seen: {u['last_seen']}</small></p><hr>"
    if not last_users:
        html += "<p>No users yet.</p>"
    html += "<br><a href='/' style='color:#ff4d8d'>Back to Lunexa</a></body>"
    return html

init_db()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)