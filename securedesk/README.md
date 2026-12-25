# SecureDesk — Secure IT Help Desk System

نظام بلاغات دعم فني (Help Desk) مبني بـ **Flask** و **SQLite** مع تركيز كامل على مبادئ الأمن السيبراني والبرمجة الدفاعية (**Defense in Depth**).

## أبرز طبقات الأمان المطبّقة
* **تشفير كلمات المرور (Password Hashing):** استخدام `scrypt` مع `Salt` عشوائي عبر `Werkzeug`.
* **الحماية من حقن قواعد البيانات (SQL Injection):** جميع الاستعلامات مُعلّمة (Parameterized Queries) مع تفعيل `PRAGMA foreign_keys = ON`.
* **إدارة الصلاحيات (RBAC):** فصل كامل بين صلاحيات المستخدم العادي (`user`) والمدير (`admin`) على مستوى الخادم (Backend).
* **الحماية من CSRF:** توليد رمز عشوائي خاص بكل جلسة والتحقق منه باستخدام `secrets.compare_digest` في جميع طلبات `POST`.
* **حماية Brute Force (Rate Limiting) دائمة:** حظر مؤقت (`429 Too Many Requests`) بعد 5 محاولات فاشلة خلال 5 دقائق، مع تخزين المحاولات داخل **SQLite** حتى لا يُفك الحظر عند إعادة تشغيل الخادم.
* **سجل التدقيق الأمني (Audit Log):** تسجيل جميع الأحداث الحساسة (`register`, `login_success`, `login_failed`, `login_blocked`, `ticket_created`, `status_updated`, `logout`) مع عنوان الـ IP والوقت.
* **ترويسات الأمان (Security Headers):**
  * `X-Frame-Options: DENY` (منع Clickjacking)
  * `X-Content-Type-Options: nosniff` (منع MIME Sniffing)
  * `Content-Security-Policy: default-src 'self'` (منع XSS ومنع التنسيقات/السكربتات المحقونة)
  * `Referrer-Policy: no-referrer` (منع تسريب الروابط)

## طريقة التشغيل محلياً
```bash
pip install -r requirements.txt
export SECRET_KEY="your-strong-random-secret-key"
python3 app.py
