import os
import sqlite3
import smtplib
import sys
import time
import uuid
from datetime import datetime
from email.message import EmailMessage

from flask import (
    Flask,
    flash,
    g,
    redirect,
    render_template,
    request,
    send_from_directory,
    url_for,
)
from flask_login import (
    LoginManager,
    UserMixin,
    current_user,
    login_required,
    login_user,
    logout_user,
)
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "chat.db")
UPLOAD_FOLDER = os.path.join(BASE_DIR, "static", "uploads")
EMAIL_LOG_PATH = os.path.join(BASE_DIR, "verification_emails.log")
ENV_FILE_PATH = os.path.join(BASE_DIR, ".env")
ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "gif", "mp4", "webm", "mov", "ogg"}
ALLOWED_IMAGE_EXTENSIONS = {"png", "jpg", "jpeg", "gif"}
MAX_USERS = 20

os.makedirs(UPLOAD_FOLDER, exist_ok=True)

def load_mail_config(env_file_path=ENV_FILE_PATH):
    config = {}
    if os.path.exists(env_file_path):
        with open(env_file_path, "r", encoding="utf-8") as handle:
            for raw_line in handle:
                line = raw_line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, value = line.split("=", 1)
                config[key.strip()] = value.strip().strip('"').strip("'")

    os.environ.setdefault("VERIFICATION_EMAIL", config.get("VERIFICATION_EMAIL", "zewicmsm@gmail.com"))
    os.environ.setdefault("VERIFICATION_PASSWORD", config.get("VERIFICATION_PASSWORD", "321456987os"))
    os.environ.setdefault("SMTP_HOST", config.get("SMTP_HOST", "smtp.gmail.com"))
    os.environ.setdefault("SMTP_PORT", config.get("SMTP_PORT", "587"))
    os.environ.setdefault("SMTP_USE_TLS", config.get("SMTP_USE_TLS", "1"))
    return config


app = Flask(__name__)
app.secret_key = os.urandom(24)
app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER
app.config["MAX_LOGIN_ATTEMPTS"] = 5
load_mail_config()
app.config["VERIFICATION_EMAIL"] = os.getenv("VERIFICATION_EMAIL", "zewicmsm@gmail.com")
app.config["VERIFICATION_PASSWORD"] = os.getenv("VERIFICATION_PASSWORD", "321456987os")
app.config["SMTP_HOST"] = os.getenv("SMTP_HOST", "smtp.gmail.com")
app.config["SMTP_PORT"] = int(os.getenv("SMTP_PORT", "587"))
app.config["SMTP_USE_TLS"] = os.getenv("SMTP_USE_TLS", "1").lower() in {"1", "true", "yes", "on"}
app.config["LOGIN_LOCKOUT_SECONDS"] = 300
app.config["MAX_REGISTER_ATTEMPTS"] = 3
app.config["REGISTER_LOCKOUT_SECONDS"] = 900

login_manager = LoginManager()
login_manager.login_view = "login"
login_manager.init_app(app)

ATTEMPT_STORE = {}


def send_verification_email(recipient_email, token):
    msg = EmailMessage()
    msg["Subject"] = "Verify your account"
    msg["From"] = app.config["VERIFICATION_EMAIL"]
    msg["To"] = recipient_email
    verification_url = f"http://localhost:5000/verify_email/{token}"
    msg.set_content(
        "Hello,\n\n"
        "Here your ZewicMSM email verify link:\n\n"
        f"{verification_url}\n\n"
        "If you did not create this account, you can ignore this message."
    )

    sender_email = app.config["VERIFICATION_EMAIL"]
    sender_password = app.config["VERIFICATION_PASSWORD"]
    if not sender_email or not sender_password:
        try:
            with open(EMAIL_LOG_PATH, "a", encoding="utf-8") as handle:
                handle.write(f"To: {recipient_email}\nLink: {verification_url}\n\n")
        except OSError:
            pass
        return False

    try:
        with smtplib.SMTP(app.config["SMTP_HOST"], app.config["SMTP_PORT"]) as smtp:
            if app.config["SMTP_USE_TLS"]:
                smtp.starttls()
            smtp.login(sender_email, sender_password)
            smtp.send_message(msg)
        return True
    except Exception as exc:
        print(f"[EMAIL ERROR] {exc}")
        print("[EMAIL] If you use Gmail, make sure you are using an App Password instead of a normal password.")
        try:
            with open(EMAIL_LOG_PATH, "a", encoding="utf-8") as handle:
                handle.write(f"To: {recipient_email}\nLink: {verification_url}\n\n")
        except OSError:
            pass
        return False


def get_client_ip():
    forwarded = request.headers.get("X-Forwarded-For", "")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.remote_addr or "unknown"


def is_rate_limited(action, limit, window_seconds, key=None):
    ip = key or get_client_ip()
    now = time.time()
    bucket_key = (action, ip)
    attempts = ATTEMPT_STORE.get(bucket_key, [])
    attempts = [stamp for stamp in attempts if now - stamp < window_seconds]
    if len(attempts) >= limit:
        ATTEMPT_STORE[bucket_key] = attempts
        return True
    attempts.append(now)
    ATTEMPT_STORE[bucket_key] = attempts
    return False


def reset_rate_limit(action, key=None):
    ip = key or get_client_ip()
    ATTEMPT_STORE.pop((action, ip), None)


class User(UserMixin):
    def __init__(self, id_, username, display_name=None, profile_picture=None, banner_picture=None, is_admin=False, is_banned=False, email=None, email_verified=False):
        self.id = id_
        self.username = username
        self.display_name = display_name or username
        self.profile_picture = profile_picture
        self.banner_picture = banner_picture
        self.is_admin = bool(is_admin)
        self.is_banned = bool(is_banned)
        self.email = email
        self.email_verified = bool(email_verified)


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(exception=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


@login_manager.user_loader
def load_user(user_id):
    db = get_db()
    row = db.execute(
        "SELECT id, username, display_name, profile_picture, banner_picture, "
        "COALESCE(is_admin, 0) AS is_admin, COALESCE(is_banned, 0) AS is_banned "
        "FROM users WHERE id = ?",
        (user_id,),
    ).fetchone()
    if row is None:
        return None
    return User(
        row["id"],
        row["username"],
        display_name=row["display_name"],
        profile_picture=row["profile_picture"],
        banner_picture=row["banner_picture"],
        is_admin=row["is_admin"],
        is_banned=row["is_banned"],
    )


def init_db():
    db = sqlite3.connect(DB_PATH)
    db.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            display_name TEXT,
            profile_picture TEXT,
            banner_picture TEXT,
            email TEXT,
            email_verified INTEGER NOT NULL DEFAULT 0,
            email_verification_token TEXT,
            is_admin INTEGER NOT NULL DEFAULT 0,
            is_banned INTEGER NOT NULL DEFAULT 0
        )
        """
    )
    db.execute(
        """
        CREATE TABLE IF NOT EXISTS friend_requests (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            from_user_id INTEGER NOT NULL,
            to_user_id INTEGER NOT NULL,
            status TEXT NOT NULL DEFAULT 'pending',
            created_at TEXT NOT NULL,
            UNIQUE(from_user_id, to_user_id)
        )
        """
    )
    db.execute(
        """
        CREATE TABLE IF NOT EXISTS friendships (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            friend_id INTEGER NOT NULL,
            UNIQUE(user_id, friend_id)
        )
        """
    )
    db.execute(
        """
        CREATE TABLE IF NOT EXISTS messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            sender_id INTEGER NOT NULL,
            recipient_id INTEGER NOT NULL,
            body TEXT,
            media_filename TEXT,
            media_type TEXT,
            created_at TEXT NOT NULL
        )
        """
    )
    db.execute(
        """
        CREATE TABLE IF NOT EXISTS servers (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            owner_id INTEGER NOT NULL,
            banner_filename TEXT,
            created_at TEXT NOT NULL
        )
        """
    )
    db.execute(
        """
        CREATE TABLE IF NOT EXISTS server_memberships (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            server_id INTEGER NOT NULL,
            user_id INTEGER NOT NULL,
            UNIQUE(server_id, user_id)
        )
        """
    )
    db.execute(
        """
        CREATE TABLE IF NOT EXISTS server_messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            server_id INTEGER NOT NULL,
            sender_id INTEGER NOT NULL,
            body TEXT,
            media_filename TEXT,
            media_type TEXT,
            created_at TEXT NOT NULL
        )
        """
    )

    columns = [row[1] for row in db.execute("PRAGMA table_info(users)").fetchall()]
    if "display_name" not in columns:
        db.execute("ALTER TABLE users ADD COLUMN display_name TEXT")
    if "profile_picture" not in columns:
        db.execute("ALTER TABLE users ADD COLUMN profile_picture TEXT")
    if "banner_picture" not in columns:
        db.execute("ALTER TABLE users ADD COLUMN banner_picture TEXT")
    if "email" not in columns:
        db.execute("ALTER TABLE users ADD COLUMN email TEXT")
    if "email_verified" not in columns:
        db.execute("ALTER TABLE users ADD COLUMN email_verified INTEGER NOT NULL DEFAULT 0")
    if "email_verification_token" not in columns:
        db.execute("ALTER TABLE users ADD COLUMN email_verification_token TEXT")
    if "is_admin" not in columns:
        db.execute("ALTER TABLE users ADD COLUMN is_admin INTEGER NOT NULL DEFAULT 0")
    if "is_banned" not in columns:
        db.execute("ALTER TABLE users ADD COLUMN is_banned INTEGER NOT NULL DEFAULT 0")

    db.commit()
    db.close()


def delete_uploaded_files(filenames):
    for filename in filenames:
        if not filename:
            continue
        path = os.path.join(UPLOAD_FOLDER, filename)
        if os.path.isfile(path):
            try:
                os.remove(path)
            except OSError:
                pass


def reset_server_state():
    db = sqlite3.connect(DB_PATH)
    db.row_factory = sqlite3.Row
    message_files = [row["media_filename"] for row in db.execute("SELECT media_filename FROM messages WHERE media_filename IS NOT NULL").fetchall()]
    server_message_files = [row["media_filename"] for row in db.execute("SELECT media_filename FROM server_messages WHERE media_filename IS NOT NULL").fetchall()]
    server_banners = [row["banner_filename"] for row in db.execute("SELECT banner_filename FROM servers WHERE banner_filename IS NOT NULL").fetchall()]
    db.execute("DELETE FROM friend_requests")
    db.execute("DELETE FROM friendships")
    db.execute("DELETE FROM messages")
    db.execute("DELETE FROM server_messages")
    db.execute("DELETE FROM server_memberships")
    db.execute("DELETE FROM servers")
    db.commit()
    db.close()

    delete_uploaded_files(message_files + server_message_files + server_banners)
    print("Server reset complete. User accounts remain intact.")


def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


def allowed_image_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_IMAGE_EXTENSIONS


def save_image_file(file):
    if not file or not file.filename or not allowed_image_file(file.filename):
        return None
    extension = file.filename.rsplit(".", 1)[1].lower()
    filename = f"{uuid.uuid4().hex}.{extension}"
    file_path = os.path.join(app.config["UPLOAD_FOLDER"], filename)
    file.save(file_path)
    return filename


def get_user_row(user_id):
    db = get_db()
    return db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()


def get_user(user_id):
    row = get_user_row(user_id)
    if not row:
        return None
    return User(
        row["id"],
        row["username"],
        display_name=row["display_name"],
        profile_picture=row["profile_picture"],
        banner_picture=row["banner_picture"],
    )


def get_user_by_username(username):
    db = get_db()
    return db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()


def is_admin_user(user):
    if not user:
        return False
    if getattr(user, "is_admin", False):
        return True
    username = user.username.lower().lstrip("@")
    return user.id == 2 or username == "shoit" or username == "zewiczewcat"


def ban_protected(user_id):
    return user_id == 2


def ban_protected(user_id):
    return user_id == 2


def are_friends(user_id, friend_id):
    db = get_db()
    row = db.execute(
        "SELECT 1 FROM friendships WHERE user_id = ? AND friend_id = ?",
        (user_id, friend_id),
    ).fetchone()
    return row is not None


def get_friend_list(user_id):
    db = get_db()
    rows = db.execute(
        "SELECT u.id, u.username FROM users u JOIN friendships f ON u.id = f.friend_id WHERE f.user_id = ?",
        (user_id,),
    ).fetchall()
    return rows


def get_pending_requests(user_id):
    db = get_db()
    return db.execute(
        "SELECT fr.id, fr.from_user_id, u.username AS from_username, fr.created_at FROM friend_requests fr "
        "JOIN users u ON u.id = fr.from_user_id "
        "WHERE fr.to_user_id = ? AND fr.status = 'pending'",
        (user_id,),
    ).fetchall()


def get_servers_for_user(user_id):
    db = get_db()
    return db.execute(
        "SELECT s.*, u.username AS owner_name, "
        "EXISTS(SELECT 1 FROM server_memberships m WHERE m.server_id = s.id AND m.user_id = ?) AS is_member "
        "FROM servers s "
        "JOIN users u ON u.id = s.owner_id "
        "WHERE s.owner_id = ? OR EXISTS(SELECT 1 FROM server_memberships m WHERE m.server_id = s.id AND m.user_id = ?) "
        "ORDER BY s.created_at DESC",
        (user_id, user_id, user_id),
    ).fetchall()


def get_server_by_id(server_id):
    db = get_db()
    return db.execute(
        "SELECT s.*, u.username AS owner_name FROM servers s JOIN users u ON u.id = s.owner_id WHERE s.id = ?",
        (server_id,),
    ).fetchone()


def get_server_members(server_id):
    db = get_db()
    return db.execute(
        "SELECT u.id, u.username FROM users u "
        "JOIN server_memberships m ON u.id = m.user_id "
        "WHERE m.server_id = ? ORDER BY u.username",
        (server_id,),
    ).fetchall()


def is_server_member(server_id, user_id):
    db = get_db()
    return db.execute(
        "SELECT 1 FROM server_memberships WHERE server_id = ? AND user_id = ?",
        (server_id, user_id),
    ).fetchone() is not None


def add_server_member(server_id, user_id):
    db = get_db()
    db.execute(
        "INSERT OR IGNORE INTO server_memberships (server_id, user_id) VALUES (?, ?)",
        (server_id, user_id),
    )
    db.commit()


def create_server(name, owner_id, banner_filename=None):
    db = get_db()
    cur = db.execute(
        "INSERT INTO servers (name, owner_id, banner_filename, created_at) VALUES (?, ?, ?, ?)",
        (name, owner_id, banner_filename, datetime.utcnow().isoformat()),
    )
    server_id = cur.lastrowid
    db.execute(
        "INSERT INTO server_memberships (server_id, user_id) VALUES (?, ?)",
        (server_id, owner_id),
    )
    db.commit()
    return server_id


def get_server_messages(server_id):
    db = get_db()
    return db.execute(
        "SELECT sm.*, u.username AS sender_name FROM server_messages sm "
        "JOIN users u ON u.id = sm.sender_id "
        "WHERE sm.server_id = ? ORDER BY datetime(sm.created_at)",
        (server_id,),
    ).fetchall()


def get_chat_messages(user_a, user_b):
    db = get_db()
    rows = db.execute(
        "SELECT m.*, s.username AS sender_name FROM messages m "
        "JOIN users s ON s.id = m.sender_id "
        "WHERE (m.sender_id = ? AND m.recipient_id = ?) OR (m.sender_id = ? AND m.recipient_id = ?) "
        "ORDER BY datetime(m.created_at)",
        (user_a, user_b, user_b, user_a),
    ).fetchall()
    return rows


@app.route("/")
@login_required
def index():
    friends = get_friend_list(current_user.id)
    requests = get_pending_requests(current_user.id)
    servers = get_servers_for_user(current_user.id)
    return render_template("index.html", friends=friends, requests=requests, servers=servers)


@app.route("/profile/<int:user_id>")
@login_required
def profile(user_id):
    user = get_user(user_id)
    if not user:
        flash("Profile not found.", "error")
        return redirect(url_for("index"))
    is_self = user.id == current_user.id
    return render_template("profile.html", profile_user=user, is_self=is_self)


@app.route("/edit_profile", methods=["GET", "POST"])
@login_required
def edit_profile():
    if request.method == "POST":
        display_name = request.form.get("display_name", "").strip() or current_user.username
        profile_file = request.files.get("profile_picture")
        banner_file = request.files.get("banner_picture")
        profile_filename = save_image_file(profile_file) if profile_file and profile_file.filename else current_user.profile_picture
        banner_filename = save_image_file(banner_file) if banner_file and banner_file.filename else current_user.banner_picture
        db = get_db()
        db.execute(
            "UPDATE users SET display_name = ?, profile_picture = ?, banner_picture = ? WHERE id = ?",
            (display_name, profile_filename, banner_filename, current_user.id),
        )
        db.commit()
        flash("Profile updated.", "success")
        return redirect(url_for("profile", user_id=current_user.id))
    return render_template("edit_profile.html", profile_user=current_user)


@app.route("/servers")
@login_required
def servers():
    servers = get_servers_for_user(current_user.id)
    return render_template("servers.html", servers=servers)


@app.route("/create_server", methods=["GET", "POST"])
@login_required
def create_server_view():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        banner_file = request.files.get("banner_picture")
        if not name:
            flash("Server name is required.", "error")
            return redirect(url_for("create_server_view"))
        banner_filename = save_image_file(banner_file) if banner_file and banner_file.filename else None
        server_id = create_server(name, current_user.id, banner_filename)
        flash("Server created.", "success")
        return redirect(url_for("view_server", server_id=server_id))
    return render_template("create_server.html")


@app.route("/server/<int:server_id>", methods=["GET", "POST"])
@login_required
def view_server(server_id):
    server = get_server_by_id(server_id)
    if not server:
        flash("Server not found.", "error")
        return redirect(url_for("servers"))
    members = get_server_members(server_id)
    member_count = len(members)
    is_member = is_server_member(server_id, current_user.id)
    if request.method == "POST":
        if not is_member:
            flash("You must join the server to post in chat.", "error")
            return redirect(url_for("view_server", server_id=server_id))
        body = request.form.get("body", "").strip()
        filename = None
        media_type = None
        file = request.files.get("media")
        if file and file.filename:
            if allowed_file(file.filename):
                extension = file.filename.rsplit(".", 1)[1].lower()
                filename = f"{uuid.uuid4().hex}.{extension}"
                file_path = os.path.join(app.config["UPLOAD_FOLDER"], filename)
                file.save(file_path)
                media_type = "video" if extension in {"mp4", "webm", "mov", "ogg"} else "image"
            else:
                flash("Only images and video files are allowed.", "error")
                return redirect(url_for("view_server", server_id=server_id))
        if not body and not filename:
            flash("Type a message or attach a file to send.", "error")
            return redirect(url_for("view_server", server_id=server_id))
        db = get_db()
        db.execute(
            "INSERT INTO server_messages (server_id, sender_id, body, media_filename, media_type, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            (
                server_id,
                current_user.id,
                body,
                filename,
                media_type,
                datetime.utcnow().isoformat(),
            ),
        )
        db.commit()
        return redirect(url_for("view_server", server_id=server_id))
    messages = get_server_messages(server_id) if is_member else []
    return render_template(
        "server.html",
        server=server,
        members=members,
        member_count=member_count,
        is_member=is_member,
        messages=messages,
    )


@app.route("/join_server/<int:server_id>")
@login_required
def join_server(server_id):
    if not get_server_by_id(server_id):
        flash("Server not found.", "error")
        return redirect(url_for("servers"))
    if is_server_member(server_id, current_user.id):
        flash("You are already a member.", "info")
        return redirect(url_for("view_server", server_id=server_id))
    add_server_member(server_id, current_user.id)
    flash("Joined server.", "success")
    return redirect(url_for("view_server", server_id=server_id))


@app.route("/leave_server/<int:server_id>")
@login_required
def leave_server(server_id):
    server = get_server_by_id(server_id)
    if not server:
        flash("Server not found.", "error")
        return redirect(url_for("servers"))
    if server["owner_id"] == current_user.id:
        flash("Server owners cannot leave their own server.", "error")
        return redirect(url_for("view_server", server_id=server_id))
    db = get_db()
    db.execute("DELETE FROM server_memberships WHERE server_id = ? AND user_id = ?", (server_id, current_user.id))
    db.commit()
    flash("Left server.", "success")
    return redirect(url_for("servers"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        if request.form.get("website"):
            flash("Bot activity detected.", "error")
            return redirect(url_for("register"))
        if is_rate_limited(
            "register",
            limit=app.config["MAX_REGISTER_ATTEMPTS"],
            window_seconds=app.config["REGISTER_LOCKOUT_SECONDS"],
        ):
            flash("Too many registration attempts. Please wait a few minutes before trying again.", "error")
            return redirect(url_for("register"))

        username = request.form["username"].strip()
        password = request.form["password"]
        email = request.form.get("email", "").strip().lower() or None
        if not username or not password:
            flash("Username and password are required.", "error")
            return redirect(url_for("register"))
        if get_user_by_username(username):
            flash("That username is already taken.", "error")
            return redirect(url_for("register"))
        db = get_db()
        user_count = db.execute("SELECT COUNT(*) AS count FROM users").fetchone()["count"]
        if user_count >= MAX_USERS:
            flash(f"The server has reached the maximum of {MAX_USERS} users.", "error")
            return redirect(url_for("register"))
        db.execute(
            "INSERT INTO users (username, password, display_name, email, email_verified, email_verification_token) VALUES (?, ?, ?, ?, ?, ?)",
            (username, generate_password_hash(password), username, email, 1, None),
        )
        db.commit()
        reset_rate_limit("register")
        flash("Registration successful. You can now log in.", "success")
        return redirect(url_for("login"))
    return render_template("register.html")


@app.route("/verify_email/<token>")
def verify_email(token):
    db = get_db()
    user_row = db.execute(
        "SELECT id FROM users WHERE email_verification_token = ?",
        (token,),
    ).fetchone()
    if not user_row:
        flash("That verification link is invalid or has already been used.", "error")
        return redirect(url_for("login"))
    db.execute(
        "UPDATE users SET email_verified = 1, email_verification_token = NULL WHERE id = ?",
        (user_row["id"],),
    )
    db.commit()
    flash("Email verified successfully. You can now log in.", "success")
    return redirect(url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        if request.form.get("website"):
            flash("Bot activity detected.", "error")
            return redirect(url_for("login"))
        if is_rate_limited(
            "login",
            limit=app.config["MAX_LOGIN_ATTEMPTS"],
            window_seconds=app.config["LOGIN_LOCKOUT_SECONDS"],
        ):
            flash("Too many login attempts. Please wait a few minutes before trying again.", "error")
            return redirect(url_for("login"))

        username = request.form["username"].strip()
        password = request.form["password"]
        user_row = get_user_by_username(username)
        if user_row and check_password_hash(user_row["password"], password):
            is_banned = user_row["is_banned"] if "is_banned" in user_row.keys() else 0
            if is_banned:
                flash("This account has been banned.", "error")
                return redirect(url_for("login"))
            display_name = user_row["display_name"] if "display_name" in user_row.keys() else None
            profile_picture = user_row["profile_picture"] if "profile_picture" in user_row.keys() else None
            banner_picture = user_row["banner_picture"] if "banner_picture" in user_row.keys() else None
            is_admin = user_row["is_admin"] if "is_admin" in user_row.keys() else 0
            email_verified = int(user_row["email_verified"]) if "email_verified" in user_row.keys() else 1
            user = User(
                user_row["id"],
                user_row["username"],
                display_name=display_name,
                profile_picture=profile_picture,
                banner_picture=banner_picture,
                is_admin=is_admin,
                is_banned=is_banned,
                email=user_row["email"] if "email" in user_row.keys() else None,
                email_verified=email_verified,
            )
            reset_rate_limit("login")
            login_user(user)
            return redirect(url_for("index"))
        flash("Invalid username or password.", "error")
        return redirect(url_for("login"))
    return render_template("login.html")


@app.route("/logout")
@login_required
def logout():
    logout_user()
    flash("You have been logged out.", "success")
    return redirect(url_for("login"))


@app.route("/users")
@login_required
def users():
    if current_user.is_banned:
        logout_user()
        flash("Your account has been banned.", "error")
        return redirect(url_for("login"))
    db = get_db()
    rows = db.execute(
        "SELECT id, username, is_banned FROM users WHERE id != ? ORDER BY username",
        (current_user.id,),
    ).fetchall()
    return render_template("users.html", users=rows, admin=is_admin_user(current_user))


@app.route("/ban_user/<int:user_id>")
@login_required
def ban_user(user_id):
    if not is_admin_user(current_user):
        flash("Admin privileges required.", "error")
        return redirect(url_for("users"))
    if ban_protected(user_id) or user_id == current_user.id:
        flash("You cannot ban that account.", "error")
        return redirect(url_for("users"))
    db = get_db()
    db.execute("UPDATE users SET is_banned = 1 WHERE id = ?", (user_id,))
    db.commit()
    flash("User banned.", "success")
    return redirect(url_for("users"))


@app.route("/unban_user/<int:user_id>")
@login_required
def unban_user(user_id):
    if not is_admin_user(current_user):
        flash("Admin privileges required.", "error")
        return redirect(url_for("users"))
    db = get_db()
    db.execute("UPDATE users SET is_banned = 0 WHERE id = ?", (user_id,))
    db.commit()
    flash("User unbanned.", "success")
    return redirect(url_for("users"))


@app.route("/delete_user/<int:user_id>")
@login_required
def delete_user(user_id):
    if not is_admin_user(current_user):
        flash("Admin privileges required.", "error")
        return redirect(url_for("users"))
    if ban_protected(user_id) or user_id == current_user.id:
        flash("You cannot delete that account.", "error")
        return redirect(url_for("users"))
    db = get_db()
    user_row = db.execute("SELECT profile_picture, banner_picture FROM users WHERE id = ?", (user_id,)).fetchone()
    if not user_row:
        flash("User not found.", "error")
        return redirect(url_for("users"))
    profile_files = [user_row["profile_picture"], user_row["banner_picture"]]
    server_files = [row["banner_filename"] for row in db.execute("SELECT banner_filename FROM servers WHERE owner_id = ?", (user_id,)).fetchall()]
    server_message_files = [row["media_filename"] for row in db.execute(
        "SELECT sm.media_filename FROM server_messages sm JOIN servers s ON sm.server_id = s.id WHERE s.owner_id = ? AND sm.media_filename IS NOT NULL",
        (user_id,),
    ).fetchall()]
    user_message_files = [row["media_filename"] for row in db.execute(
        "SELECT media_filename FROM messages WHERE (sender_id = ? OR recipient_id = ?) AND media_filename IS NOT NULL",
        (user_id, user_id),
    ).fetchall()]
    db.execute("DELETE FROM friend_requests WHERE from_user_id = ? OR to_user_id = ?", (user_id, user_id))
    db.execute("DELETE FROM friendships WHERE user_id = ? OR friend_id = ?", (user_id, user_id))
    db.execute("DELETE FROM messages WHERE sender_id = ? OR recipient_id = ?", (user_id, user_id))
    db.execute("DELETE FROM server_messages WHERE sender_id = ?", (user_id,))
    db.execute("DELETE FROM server_memberships WHERE user_id = ?", (user_id,))
    db.execute("DELETE FROM servers WHERE owner_id = ?", (user_id,))
    db.execute("DELETE FROM users WHERE id = ?", (user_id,))
    db.commit()
    delete_uploaded_files(profile_files + server_files + server_message_files + user_message_files)
    flash("User account deleted.", "success")
    return redirect(url_for("users"))


@app.route("/add_friend/<int:user_id>")
@login_required
def add_friend(user_id):
    if user_id == current_user.id:
        flash("You cannot add yourself.", "error")
        return redirect(url_for("users"))
    if are_friends(current_user.id, user_id):
        flash("You are already friends.", "info")
        return redirect(url_for("users"))
    db = get_db()
    existing = db.execute(
        "SELECT * FROM friend_requests WHERE from_user_id = ? AND to_user_id = ?",
        (current_user.id, user_id),
    ).fetchone()
    if existing:
        flash("Friend request already sent.", "info")
        return redirect(url_for("users"))
    db.execute(
        "INSERT INTO friend_requests (from_user_id, to_user_id, created_at) VALUES (?, ?, ?)",
        (current_user.id, user_id, datetime.utcnow().isoformat()),
    )
    db.commit()
    flash("Friend request sent.", "success")
    return redirect(url_for("users"))


@app.route("/requests")
@login_required
def requests_page():
    requests = get_pending_requests(current_user.id)
    return render_template("requests.html", requests=requests)


@app.route("/respond_request/<int:request_id>/<action>")
@login_required
def respond_request(request_id, action):
    db = get_db()
    request_row = db.execute(
        "SELECT * FROM friend_requests WHERE id = ? AND to_user_id = ? AND status = 'pending'",
        (request_id, current_user.id),
    ).fetchone()
    if not request_row:
        flash("Request not found.", "error")
        return redirect(url_for("requests_page"))
    if action == "accept":
        db.execute(
            "UPDATE friend_requests SET status = 'accepted' WHERE id = ?", (request_id,)
        )
        db.execute(
            "INSERT OR IGNORE INTO friendships (user_id, friend_id) VALUES (?, ?)",
            (current_user.id, request_row["from_user_id"]),
        )
        db.execute(
            "INSERT OR IGNORE INTO friendships (user_id, friend_id) VALUES (?, ?)",
            (request_row["from_user_id"], current_user.id),
        )
        db.commit()
        flash("Friend request accepted.", "success")
    else:
        db.execute(
            "UPDATE friend_requests SET status = 'rejected' WHERE id = ?", (request_id,)
        )
        db.commit()
        flash("Friend request rejected.", "info")
    return redirect(url_for("requests_page"))


@app.route("/chat/<int:user_id>", methods=["GET", "POST"])
@login_required
def chat(user_id):
    if user_id == current_user.id:
        flash("You cannot chat with yourself.", "error")
        return redirect(url_for("index"))
    if not are_friends(current_user.id, user_id):
        flash("You can only chat with friends.", "error")
        return redirect(url_for("index"))
    recipient = get_user(user_id)
    if not recipient:
        flash("User not found.", "error")
        return redirect(url_for("index"))
    if request.method == "POST":
        body = request.form.get("body", "").strip()
        filename = None
        media_type = None
        file = request.files.get("media")
        if file and file.filename:
            if allowed_file(file.filename):
                extension = file.filename.rsplit(".", 1)[1].lower()
                filename = f"{uuid.uuid4().hex}.{extension}"
                file_path = os.path.join(app.config["UPLOAD_FOLDER"], filename)
                file.save(file_path)
                if extension in {"mp4", "webm", "mov", "ogg"}:
                    media_type = "video"
                else:
                    media_type = "image"
            else:
                flash("Only images and video files are allowed.", "error")
                return redirect(url_for("chat", user_id=user_id))
        if not body and not filename:
            flash("Add a message or upload a file.", "error")
            return redirect(url_for("chat", user_id=user_id))
        db = get_db()
        db.execute(
            "INSERT INTO messages (sender_id, recipient_id, body, media_filename, media_type, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            (
                current_user.id,
                user_id,
                body,
                filename,
                media_type,
                datetime.utcnow().isoformat(),
            ),
        )
        db.commit()
        return redirect(url_for("chat", user_id=user_id))
    messages = get_chat_messages(current_user.id, user_id)
    return render_template("chat.html", recipient=recipient, messages=messages)


@app.route("/call/<int:user_id>")
@login_required
def call(user_id):
    if user_id == current_user.id:
        flash("You cannot call yourself.", "error")
        return redirect(url_for("index"))
    if not are_friends(current_user.id, user_id):
        flash("You can only start voice/video calls with friends.", "error")
        return redirect(url_for("index"))
    recipient = get_user(user_id)
    if not recipient:
        flash("User not found.", "error")
        return redirect(url_for("index"))
    return render_template("call.html", recipient=recipient)


if __name__ == "__main__":
    init_db()
    if len(sys.argv) > 1 and sys.argv[1] == "reset-server":
        reset_server_state()
    else:
        app.run(host="0.0.0.0", port=5000, debug=True)
