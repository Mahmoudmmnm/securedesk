import os
import secrets
import sqlite3
import time
from flask import Flask, render_template, request, redirect, url_for, session
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)

# يقرأ المفتاح من متغير البيئة SECRET_KEY، وإذا لم يوجد يولّد مفتاحاً عشوائياً مؤقتاً للتطوير
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)

DB_NAME = "securedesk.db"

# --- إعدادات حماية Brute Force (Rate Limiting) ---
MAX_FAILED_ATTEMPTS = 5      # الحد الأقصى للمحاولات الفاشلة
LOCKOUT_WINDOW = 300         # المدة بالثواني (300 ثانية = 5 دقائق)

def get_db_connection():
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn

def init_security_tables():
    conn = get_db_connection()
    conn.execute("""
        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT,
            action TEXT NOT NULL,
            details TEXT,
            ip_address TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS failed_logins (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip_address TEXT NOT NULL,
            attempted_at REAL NOT NULL
        )
    """)
    conn.commit()
    conn.close()

def log_event(username, action, details=""):
    conn = get_db_connection()
    conn.execute(
        "INSERT INTO audit_logs (username, action, details, ip_address) VALUES (?, ?, ?, ?)",
        (username, action, details, request.remote_addr)
    )
    conn.commit()
    conn.close()

def is_rate_limited(ip_address):
    cutoff = time.time() - LOCKOUT_WINDOW
    conn = get_db_connection()
    # تنظيف المحاولات القديمة التي مضى عليها أكثر من 5 دقائق
    conn.execute("DELETE FROM failed_logins WHERE attempted_at < ?", (cutoff,))
    row = conn.execute(
        "SELECT COUNT(*) AS cnt FROM failed_logins WHERE ip_address = ?",
        (ip_address,)
    ).fetchone()
    conn.commit()
    conn.close()
    return row["cnt"] >= MAX_FAILED_ATTEMPTS

def record_failed_login(ip_address):
    conn = get_db_connection()
    conn.execute(
        "INSERT INTO failed_logins (ip_address, attempted_at) VALUES (?, ?)",
        (ip_address, time.time())
    )
    conn.commit()
    conn.close()

def clear_failed_logins(ip_address):
    conn = get_db_connection()
    conn.execute("DELETE FROM failed_logins WHERE ip_address = ?", (ip_address,))
    conn.commit()
    conn.close()

# إنشاء الجداول الأمنية تلقائياً عند تشغيل التطبيق
init_security_tables()

# --- حماية CSRF ---
def generate_csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(32)
    return session["csrf_token"]

app.jinja_env.globals["csrf_token"] = generate_csrf_token

@app.before_request
def check_csrf():
    if request.method == "POST":
        token = request.form.get("csrf_token", "")
        session_token = session.get("csrf_token", "")
        if not token or not secrets.compare_digest(token, session_token):
            return "Forbidden: رمز الحماية CSRF غير صالح أو مفقود.", 403

# --- إضافة ترويسات الأمان (Security Headers) لكل رد ---
@app.after_request
def add_security_headers(response):
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Content-Security-Policy"] = "default-src 'self'"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response

@app.route("/")
def home():
    if "user_id" in session:
        return redirect(url_for("dashboard"))
    return """
        <h1>SecureDesk is Running!</h1>
        <p>مرحباً بك في نظام بلاغات الدعم الفني الآمن.</p>
        <a href="/login">تسجيل الدخول</a> | <a href="/register">إنشاء حساب جديد</a>
    """

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if not username or not password:
            return render_template("register.html", error="يرجى إدخال اسم المستخدم وكلمة المرور.")

        password_hash = generate_password_hash(password)

        conn = get_db_connection()
        try:
            conn.execute(
                "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                (username, password_hash)
            )
            conn.commit()
            log_event(username, "register", "تم إنشاء حساب جديد")
            return redirect(url_for("login"))
        except sqlite3.IntegrityError:
            return render_template("register.html", error="اسم المستخدم موجود مسبقاً، اختر اسماً آخر.")
        finally:
            conn.close()

    return render_template("register.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        ip_address = request.remote_addr
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        # التحقق أولاً مما إذا كان الـ IP محظوراً مؤقتاً
        if is_rate_limited(ip_address):
            log_event(username, "login_blocked", "تم الحظر المؤقت بسبب كثرة المحاولات الفاشلة")
            return render_template(
                "login.html",
                error="تم حظر المحاولات مؤقتاً بسبب كثرة المحاولات الخاطئة. يرجى المحاولة بعد 5 دقائق."
            ), 429

        conn = get_db_connection()
        user = conn.execute(
            "SELECT id, username, password_hash, role FROM users WHERE username = ?",
            (username,)
        ).fetchone()
        conn.close()

        if user is None or not check_password_hash(user["password_hash"], password):
            record_failed_login(ip_address)
            log_event(username, "login_failed", "محاولة تسجيل دخول فاشلة")
            return render_template("login.html", error="اسم المستخدم أو كلمة المرور غير صحيحة.")

        # تصفير عدّاد المحاولات عند نجاح تسجيل الدخول
        clear_failed_logins(ip_address)

        session.clear()
        session["user_id"] = user["id"]
        session["username"] = user["username"]
        session["role"] = user["role"]

        log_event(user["username"], "login_success", f"دخول ناجح بصلاحية {user['role']}")
        return redirect(url_for("dashboard"))

    return render_template("login.html")

@app.route("/dashboard")
def dashboard():
    if "user_id" not in session:
        return redirect(url_for("login"))

    conn = get_db_connection()
    audit_logs = []
    if session["role"] == "admin":
        tickets = conn.execute("""
            SELECT tickets.id, users.username, tickets.title, tickets.description, tickets.status, tickets.created_at
            FROM tickets
            JOIN users ON tickets.user_id = users.id
            ORDER BY tickets.created_at DESC
        """).fetchall()
        audit_logs = conn.execute(
            "SELECT username, action, details, ip_address, created_at FROM audit_logs ORDER BY created_at DESC LIMIT 20"
        ).fetchall()
    else:
        tickets = conn.execute(
            "SELECT id, title, description, status, created_at FROM tickets WHERE user_id = ? ORDER BY created_at DESC",
            (session["user_id"],)
        ).fetchall()
    conn.close()

    return render_template(
        "dashboard.html",
        username=session["username"],
        role=session["role"],
        tickets=tickets,
        audit_logs=audit_logs
    )

@app.route("/tickets/new", methods=["POST"])
def create_ticket():
    if "user_id" not in session:
        return redirect(url_for("login"))

    title = request.form.get("title", "").strip()
    description = request.form.get("description", "").strip()

    if not title or not description:
        return redirect(url_for("dashboard"))

    conn = get_db_connection()
    conn.execute(
        "INSERT INTO tickets (user_id, title, description) VALUES (?, ?, ?)",
        (session["user_id"], title, description)
    )
    conn.commit()
    conn.close()

    log_event(session["username"], "ticket_created", f"عنوان البلاغ: {title}")
    return redirect(url_for("dashboard"))

@app.route("/tickets/<int:ticket_id>/status", methods=["POST"])
def update_ticket_status(ticket_id):
    if "user_id" not in session:
        return redirect(url_for("login"))

    if session["role"] != "admin":
        return "Forbidden: غير مصرح لك بتغيير حالة البلاغات.", 403

    new_status = request.form.get("status", "")
    if new_status not in ("open", "in_progress", "closed"):
        return redirect(url_for("dashboard"))

    conn = get_db_connection()
    conn.execute(
        "UPDATE tickets SET status = ? WHERE id = ?",
        (new_status, ticket_id)
    )
    conn.commit()
    conn.close()

    log_event(session["username"], "status_updated", f"البلاغ #{ticket_id} → {new_status}")
    return redirect(url_for("dashboard"))

@app.route("/logout")
def logout():
    username = session.get("username", "unknown")
    log_event(username, "logout", "تسجيل خروج")
    session.clear()
    return redirect(url_for("home"))

if __name__ == "__main__":
    app.run(debug=True)
