from flask import Flask, render_template, request, redirect, url_for, session
from werkzeug.security import generate_password_hash, check_password_hash
import sqlite3

app = Flask(__name__)

# مفتاح سري لتأمين الجلسات (Sessions) — لاحقاً سننقله لمتغير بيئة أكثر أماناً
app.secret_key = "dev-secret-key-change-in-production"

DB_NAME = "securedesk.db"

def get_db_connection():
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn

@app.route("/")
def home():
    if "user_id" in session:
        return f"""
            <h1>مرحباً بك يا {session['username']} في SecureDesk!</h1>
            <p>صلاحيتك الحالية: <strong>{session['role']}</strong></p>
            <a href="/logout">تسجيل الخروج</a>
        """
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
            return redirect(url_for("login"))
        except sqlite3.IntegrityError:
            return render_template("register.html", error="اسم المستخدم موجود مسبقاً، اختر اسماً آخر.")
        finally:
            conn.close()

    return render_template("register.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        conn = get_db_connection()
        user = conn.execute(
            "SELECT id, username, password_hash, role FROM users WHERE username = ?",
            (username,)
        ).fetchone()
        conn.close()

        # التحقق الآمن من اسم المستخدم وكلمة المرور
        if user is None or not check_password_hash(user["password_hash"], password):
            # رسالة عامة موحّدة لمنع تخمين أسماء المستخدمين (User Enumeration)
            return render_template("login.html", error="اسم المستخدم أو كلمة المرور غير صحيحة.")

        # فتح جلسة آمنة بعد مسح أي بيانات قديمة
        session.clear()
        session["user_id"] = user["id"]
        session["username"] = user["username"]
        session["role"] = user["role"]

        return redirect(url_for("home"))

    return render_template("login.html")

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("home"))

if __name__ == "__main__":
    app.run(debug=True)
