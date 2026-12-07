from flask import Flask, render_template, request, redirect, url_for, session
import sqlite3
import os
import requests

from dotenv import load_dotenv

from itsdangerous import (
    URLSafeTimedSerializer,
    SignatureExpired,
    BadSignature
)

from werkzeug.security import (
    generate_password_hash,
    check_password_hash
)


# =====================================
# LOAD ENVIRONMENT VARIABLES
# =====================================

load_dotenv()


# =====================================
# FLASK SETUP
# =====================================

app = Flask(__name__)

app.secret_key = os.getenv("SECRET_KEY")

if not app.secret_key:
    raise RuntimeError("SECRET_KEY missing")


# =====================================
# BREVO SETTINGS
# =====================================

BREVO_API_KEY = os.getenv("BREVO_API_KEY")

EMAIL_ADDRESS = os.getenv("EMAIL_ADDRESS")


# =====================================
# ADMIN LOGIN
# =====================================

ADMIN_USERNAME = os.getenv("ADMIN_USERNAME")

ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD")

ADMIN_PASSWORD_HASH = (
    generate_password_hash(ADMIN_PASSWORD)
    if ADMIN_PASSWORD
    else None
)


# =====================================
# DATABASE CONNECTION
# =====================================

def get_db():

    conn = sqlite3.connect("users.db")

    conn.row_factory = sqlite3.Row

    return conn


# =====================================
# CREATE DATABASE
# =====================================

def create_database():

    conn = get_db()

    conn.execute("""
        CREATE TABLE IF NOT EXISTS users (

            id INTEGER PRIMARY KEY AUTOINCREMENT,

            full_name TEXT NOT NULL,

            username TEXT UNIQUE NOT NULL,

            email TEXT UNIQUE NOT NULL,

            phone TEXT,

            password TEXT NOT NULL

        )
    """)

    conn.commit()

    conn.close()


# =====================================
# SEND EMAIL USING BREVO API
# =====================================

def send_email(receiver_email, reset_link):

    if not BREVO_API_KEY:
        raise ValueError("BREVO_API_KEY is missing")

    if not EMAIL_ADDRESS:
        raise ValueError("EMAIL_ADDRESS is missing")

    url = "https://api.brevo.com/v3/smtp/email"

    headers = {
        "accept": "application/json",
        "api-key": BREVO_API_KEY,
        "content-type": "application/json"
    }

    data = {
        "sender": {
            "name": "LoginSignup",
            "email": EMAIL_ADDRESS
        },

        "to": [
            {
                "email": receiver_email
            }
        ],

        "subject": "Reset Your Password",

        "textContent": f"""
Hello,

You requested to reset your password.

Click the link below to reset your password:

{reset_link}

This link will expire in 30 minutes.

If you did not request this, ignore this email.

Thank you!
        """
    }

    response = requests.post(
        url,
        headers=headers,
        json=data,
        timeout=20
    )

    response.raise_for_status()

    return response.json()


# =====================================
# GENERATE RESET TOKEN
# =====================================

def generate_reset_token(email):

    serializer = URLSafeTimedSerializer(app.secret_key)

    token = serializer.dumps(
        email,
        salt="password-reset"
    )

    return token


# =====================================
# VERIFY RESET TOKEN
# =====================================

def verify_reset_token(token):

    serializer = URLSafeTimedSerializer(app.secret_key)

    try:

        email = serializer.loads(
            token,
            salt="password-reset",
            max_age=1800
        )

        return email

    except (SignatureExpired, BadSignature):

        return None


# =====================================
# LOGIN
# =====================================

@app.route("/", methods=["GET", "POST"])
def home():

    if request.method == "POST":

        email = request.form.get(
            "email", ""
        ).strip().lower()

        password = request.form.get("password", "")

        conn = get_db()

        user = conn.execute(
            "SELECT * FROM users WHERE email = ?",
            (email,)
        ).fetchone()

        conn.close()

        if user is None:

            return render_template(
                "login.html",
                error="Account not found! Please create an account first."
            )

        if not check_password_hash(
            user["password"],
            password
        ):

            return render_template(
                "login.html",
                error="Incorrect password!"
            )

        session.clear()

        session["user_id"] = user["id"]

        session["full_name"] = user["full_name"]

        return redirect(url_for("dashboard"))

    return render_template("login.html")


# =====================================
# SIGNUP
# =====================================

@app.route("/signup", methods=["GET", "POST"])
def signup():

    if request.method == "POST":

        full_name = request.form.get(
            "full_name", ""
        ).strip()

        username = request.form.get(
            "username", ""
        ).strip()

        email = request.form.get(
            "email", ""
        ).strip().lower()

        phone = request.form.get(
            "phone", ""
        ).strip()

        password = request.form.get("password", "")

        confirm_password = request.form.get(
            "confirm_password", ""
        )

        if not full_name or not username or not email or not password:

            return render_template(
                "signup.html",
                error="Please fill all required fields!"
            )

        if password != confirm_password:

            return render_template(
                "signup.html",
                error="Password and Confirm Password do not match!"
            )

        hashed_password = generate_password_hash(password)

        conn = get_db()

        try:

            conn.execute("""
                INSERT INTO users
                (full_name, username, email, phone, password)

                VALUES (?, ?, ?, ?, ?)

            """, (
                full_name,
                username,
                email,
                phone,
                hashed_password
            ))

            conn.commit()

            conn.close()

            return render_template(
                "login.html",
                success="Account created successfully! Please login."
            )

        except sqlite3.IntegrityError:

            conn.close()

            return render_template(
                "signup.html",
                error="Username or Email already exists!"
            )

    return render_template("signup.html")


# =====================================
# DASHBOARD
# =====================================

@app.route("/dashboard")
def dashboard():

    if "user_id" not in session:

        return redirect(url_for("home"))

    conn = get_db()

    user = conn.execute("""
        SELECT id, full_name, username, email, phone

        FROM users

        WHERE id = ?

    """, (session["user_id"],)).fetchone()

    conn.close()

    if user is None:

        session.clear()

        return redirect(url_for("home"))

    return render_template(
        "dashboard.html",
        user=user
    )


# =====================================
# EDIT PROFILE
# =====================================

@app.route("/edit-profile", methods=["GET", "POST"])
def edit_profile():

    if "user_id" not in session:

        return redirect(url_for("home"))

    conn = get_db()

    if request.method == "POST":

        full_name = request.form.get(
            "full_name", ""
        ).strip()

        username = request.form.get(
            "username", ""
        ).strip()

        email = request.form.get(
            "email", ""
        ).strip().lower()

        phone = request.form.get(
            "phone", ""
        ).strip()

        if not full_name or not username or not email:

            user = conn.execute(
                "SELECT * FROM users WHERE id = ?",
                (session["user_id"],)
            ).fetchone()

            conn.close()

            return render_template(
                "edit_profile.html",
                user=user,
                error="Please fill all required fields!"
            )

        try:

            conn.execute("""
                UPDATE users

                SET full_name = ?,
                    username = ?,
                    email = ?,
                    phone = ?

                WHERE id = ?

            """, (
                full_name,
                username,
                email,
                phone,
                session["user_id"]
            ))

            conn.commit()

            session["full_name"] = full_name

            conn.close()

            return redirect(url_for("dashboard"))

        except sqlite3.IntegrityError:

            user = conn.execute(
                "SELECT * FROM users WHERE id = ?",
                (session["user_id"],)
            ).fetchone()

            conn.close()

            return render_template(
                "edit_profile.html",
                user=user,
                error="Username or Email already exists!"
            )

    user = conn.execute(
        "SELECT * FROM users WHERE id = ?",
        (session["user_id"],)
    ).fetchone()

    conn.close()

    if user is None:

        session.clear()

        return redirect(url_for("home"))

    return render_template(
        "edit_profile.html",
        user=user
    )


# =====================================
# FORGOT PASSWORD
# =====================================

@app.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():

    if request.method == "POST":

        email = request.form.get(
            "email", ""
        ).strip().lower()

        conn = get_db()

        user = conn.execute(
            "SELECT * FROM users WHERE email = ?",
            (email,)
        ).fetchone()

        conn.close()

        if user:

            token = generate_reset_token(email)

            reset_link = url_for(
                "reset_password",
                token=token,
                _external=True
            )

            try:

                send_email(email, reset_link)

            except Exception as e:

                print("Email Error:", e)

                return render_template(
                    "forgot_password.html",
                    error="Email could not be sent. Please try again later."
                )

        return render_template(
            "forgot_password.html",
            success="If an account exists with this email, a password reset link has been sent."
        )

    return render_template("forgot_password.html")


# =====================================
# RESET PASSWORD
# =====================================

@app.route("/reset-password/<token>", methods=["GET", "POST"])
def reset_password(token):

    email = verify_reset_token(token)

    if email is None:

        return render_template(
            "reset_password.html",
            error="Reset link is invalid or expired!",
            token=""
        )

    if request.method == "POST":

        password = request.form.get("password", "")

        confirm_password = request.form.get(
            "confirm_password", ""
        )

        if len(password) < 8:

            return render_template(
                "reset_password.html",
                token=token,
                error="Password must be at least 8 characters long!"
            )

        if password != confirm_password:

            return render_template(
                "reset_password.html",
                token=token,
                error="Passwords do not match!"
            )

        hashed_password = generate_password_hash(password)

        conn = get_db()

        conn.execute("""
            UPDATE users

            SET password = ?

            WHERE email = ?

        """, (
            hashed_password,
            email
        ))

        conn.commit()

        conn.close()

        return render_template(
            "login.html",
            success="Password changed successfully! Please login."
        )

    return render_template(
        "reset_password.html",
        token=token
    )


# =====================================
# LOGOUT
# =====================================

@app.route("/logout")
def logout():

    session.clear()

    return redirect(url_for("home"))


# =====================================
# ADMIN LOGIN
# =====================================

@app.route("/admin", methods=["GET", "POST"])
def admin_login():

    if request.method == "POST":

        username = request.form.get("username", "")

        password = request.form.get("password", "")

        if (
            ADMIN_USERNAME
            and ADMIN_PASSWORD_HASH
            and username == ADMIN_USERNAME
            and check_password_hash(
                ADMIN_PASSWORD_HASH,
                password
            )
        ):

            session.clear()

            session["is_admin"] = True

            return redirect(url_for("admin_dashboard"))

        return render_template(
            "admin_login.html",
            error="Invalid Admin Username or Password!"
        )

    return render_template("admin_login.html")


# =====================================
# ADMIN DASHBOARD
# =====================================

@app.route("/admin/dashboard")
def admin_dashboard():

    if not session.get("is_admin"):

        return redirect(url_for("admin_login"))

    conn = get_db()

    total_users = conn.execute(
        "SELECT COUNT(*) FROM users"
    ).fetchone()[0]

    users = conn.execute("""
        SELECT id, full_name, username, email, phone

        FROM users

        ORDER BY id DESC

    """).fetchall()

    conn.close()

    return render_template(
        "admin_dashboard.html",
        users=users,
        total_users=total_users
    )


# =====================================
# DELETE USER
# =====================================

@app.route("/admin/delete/<int:user_id>", methods=["POST"])
def delete_user(user_id):

    if not session.get("is_admin"):

        return redirect(url_for("admin_login"))

    conn = get_db()

    conn.execute(
        "DELETE FROM users WHERE id = ?",
        (user_id,)
    )

    conn.commit()

    conn.close()

    return redirect(url_for("admin_dashboard"))


# =====================================
# ADMIN LOGOUT
# =====================================

@app.route("/admin/logout")
def admin_logout():

    if not session.get("is_admin"):

        return redirect(url_for("admin_login"))

    session.clear()

    return redirect(url_for("admin_login"))


# =====================================
# RUN APPLICATION
# =====================================

create_database()

if __name__ == "__main__":

    app.run(debug=True)