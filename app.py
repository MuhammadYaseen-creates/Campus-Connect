
import sqlite3
import secrets
import os
import click

from flask import Flask, render_template, request
from flask import redirect, url_for, session, flash
from flask import jsonify, abort

from werkzeug.security import generate_password_hash
from werkzeug.security import check_password_hash

from database import get_db, init_db
from contextlib import closing

app = Flask(__name__)

app.secret_key = os.environ.get(
    "SECRET_KEY"
) or secrets.token_hex(32)


CATEGORIES = [
    "Maintenance",
    "Classroom",
    "Wi-Fi",
    "Washroom",
    "Water Supply",
    "Lost and Found",
    "Other"
]

STATUSES = [
    "Pending",
    "In Progress",
    "Resolved"
]


# CSRF protection
@app.context_processor
def security_token():

    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(32)

    return {"csrf_token": session["csrf_token"]}


@app.before_request
def protect_forms():

    if request.method == "POST":

        token = session.get("csrf_token", "")
        submitted = request.form.get("csrf_token", "")

        if not token or not secrets.compare_digest(
            token, submitted
        ):
            abort(400)


# Home page
@app.route("/")
def home():

    if "user_id" in session:
        return redirect(url_for("dashboard"))

    return redirect(url_for("login"))


# Student registration
@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "POST":

        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if not name or "@" not in email or len(password) < 8:

            flash("Enter valid details and an 8-character password.")
            return redirect(url_for("register"))

        try:

            with closing(get_db()) as conn:

                conn.execute("""
                    INSERT INTO users
                    (name, email, password, role)
                    VALUES (?, ?, ?, ?)
                """, (
                    name,
                    email,
                    generate_password_hash(password),
                    "student"
                ))

                conn.commit()

            flash("Registration successful! Please login.")

            return redirect(url_for("login"))

        except sqlite3.IntegrityError:

            flash("Email already registered.")

    return render_template("register.html")


# Login
@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        with closing(get_db()) as conn:

            user = conn.execute("""
                SELECT * FROM users WHERE email = ?
            """, (email,)).fetchone()

        if user and check_password_hash(
            user["password"], password
        ):

            session.clear()

            session["user_id"] = user["id"]
            session["name"] = user["name"]
            session["role"] = user["role"]

            return redirect(url_for("dashboard"))

        flash("Invalid email or password.")

    return render_template("login.html")


# Dashboard statistics
def get_dashboard_stats(conn, role, user_id):

    if role == "admin":

        rows = conn.execute("""
            SELECT status FROM complaints
        """).fetchall()

    else:

        rows = conn.execute("""
            SELECT status FROM complaints
            WHERE user_id = ?
        """, (user_id,)).fetchall()

    return {
        "total": len(rows),

        "pending": sum(
            row["status"] == "Pending"
            for row in rows
        ),

        "in_progress": sum(
            row["status"] == "In Progress"
            for row in rows
        ),

        "resolved": sum(
            row["status"] == "Resolved"
            for row in rows
        )
    }


# Dashboard with search and filters
@app.route("/dashboard")
def dashboard():

    if "user_id" not in session:
        return redirect(url_for("login"))

    role = session.get("role")
    user_id = session["user_id"]

    if role not in ["admin", "student"]:
        abort(403)

    search = request.args.get("q", "").strip()[:100]
    category = request.args.get("category", "").strip()
    status = request.args.get("status", "").strip()

    if category not in CATEGORIES:
        category = ""

    if status not in STATUSES:
        status = ""

    with closing(get_db()) as conn:

        announcements = conn.execute("""
            SELECT * FROM announcements
            ORDER BY id DESC
        """).fetchall()

        stats = get_dashboard_stats(
            conn, role, user_id
        )

        conditions = []
        params = []

        # Administrator dashboard
        if role == "admin":

            query = """
                SELECT c.*, u.name
                FROM complaints AS c
                JOIN users AS u
                ON c.user_id = u.id
            """

            page = "admin.html"

        # Student dashboard
        else:

            query = """
                SELECT c.*
                FROM complaints AS c
            """

            conditions.append("c.user_id = ?")
            params.append(user_id)

            page = "student.html"

        # Search
        if search:

            keyword = f"%{search}%"

            if role == "admin":

                conditions.append("""
                    (
                        c.title LIKE ?
                        OR c.description LIKE ?
                        OR u.name LIKE ?
                    )
                """)

                params.extend([
                    keyword,
                    keyword,
                    keyword
                ])

            else:

                conditions.append("""
                    (
                        c.title LIKE ?
                        OR c.description LIKE ?
                    )
                """)

                params.extend([
                    keyword,
                    keyword
                ])

        # Category filter
        if category:

            conditions.append("c.category = ?")
            params.append(category)

        # Status filter
        if status:

            conditions.append("c.status = ?")
            params.append(status)

        # Build SQL query
        if conditions:

            query += " WHERE " + " AND ".join(conditions)

        query += " ORDER BY c.id DESC"

        complaints = conn.execute(
            query, params
        ).fetchall()

    return render_template(
        page,
        complaints=complaints,
        announcements=announcements,
        stats=stats,
        categories=CATEGORIES,
        statuses=STATUSES,
        search=search,
        selected_category=category,
        selected_status=status
    )


# Submit complaint
@app.route("/submit_complaint", methods=["POST"])
def submit_complaint():

    if "user_id" not in session:
        return redirect(url_for("login"))

    if session.get("role") != "student":
        abort(403)

    title = request.form.get("title", "").strip()
    category = request.form.get("category", "")
    description = request.form.get("description", "").strip()

    if (
        not title
        or not description
        or category not in CATEGORIES
        or len(title) > 150
        or len(description) > 2000
    ):

        flash("Please enter valid complaint details.")
        return redirect(url_for("dashboard"))

    with closing(get_db()) as conn:

        conn.execute("""
            INSERT INTO complaints
            (user_id, title, category, description)
            VALUES (?, ?, ?, ?)
        """, (
            session["user_id"],
            title,
            category,
            description
        ))

        conn.commit()

    flash("Complaint submitted successfully!")

    return redirect(url_for("dashboard"))


# Administrator updates complaint status
@app.route("/update_status/<int:complaint_id>",
           methods=["POST"])
def update_status(complaint_id):

    if "user_id" not in session:
        return redirect(url_for("login"))

    if session.get("role") != "admin":
        abort(403)

    status = request.form.get("status", "")

    if status not in STATUSES:
        abort(400)

    with closing(get_db()) as conn:

        result = conn.execute("""
            UPDATE complaints
            SET status = ?,
                updated_at = CURRENT_TIMESTAMP
            WHERE id = ?
        """, (status, complaint_id))

        if result.rowcount == 0:
            abort(404)

        conn.commit()

    flash("Complaint status updated successfully!")

    return redirect(url_for("dashboard"))


# Publish announcement
@app.route("/add_announcement", methods=["POST"])
def add_announcement():

    if "user_id" not in session:
        return redirect(url_for("login"))

    if session.get("role") != "admin":
        abort(403)

    title = request.form.get("title", "").strip()
    content = request.form.get("content", "").strip()

    if (
        not title
        or not content
        or len(title) > 150
        or len(content) > 2000
    ):

        flash("Please enter valid announcement details.")
        return redirect(url_for("dashboard"))

    with closing(get_db()) as conn:

        conn.execute("""
            INSERT INTO announcements
            (title, content)
            VALUES (?, ?)
        """, (title, content))

        conn.commit()

    flash("Announcement published successfully!")

    return redirect(url_for("dashboard"))


# Delete announcement
@app.route("/delete_announcement/<int:announcement_id>",
           methods=["POST"])
def delete_announcement(announcement_id):

    if "user_id" not in session:
        return redirect(url_for("login"))

    if session.get("role") != "admin":
        abort(403)

    with closing(get_db()) as conn:

        result = conn.execute("""
            DELETE FROM announcements
            WHERE id = ?
        """, (announcement_id,))

        if result.rowcount == 0:
            abort(404)

        conn.commit()

    flash("Announcement deleted successfully!")

    return redirect(url_for("dashboard"))


# Logout
@app.route("/logout", methods=["POST"])
def logout():

    session.clear()

    return redirect(url_for("login"))


# API health check
@app.route("/api/health")
def health():

    return jsonify({"status": "success"})


# REST API - Complaints
@app.route("/api/complaints", methods=["GET"])
def api_complaints():

    if "user_id" not in session:
        return jsonify({"error": "Unauthorized"}), 401

    with closing(get_db()) as conn:

        if session.get("role") == "admin":

            complaints = conn.execute("""
                SELECT c.*, u.name
                FROM complaints AS c
                JOIN users AS u
                ON c.user_id = u.id
                ORDER BY c.id DESC
            """).fetchall()

        else:

            complaints = conn.execute("""
                SELECT * FROM complaints
                WHERE user_id = ?
                ORDER BY id DESC
            """, (session["user_id"],)).fetchall()

    return jsonify([dict(c) for c in complaints])


# REST API - Statistics
@app.route("/api/stats", methods=["GET"])
def api_stats():

    if "user_id" not in session:
        return jsonify({"error": "Unauthorized"}), 401

    with closing(get_db()) as conn:

        stats = get_dashboard_stats(
            conn,
            session.get("role"),
            session["user_id"]
        )

    return jsonify(stats)


# REST API - Announcements
@app.route("/api/announcements", methods=["GET"])
def api_announcements():

    if "user_id" not in session:
        return jsonify({"error": "Unauthorized"}), 401

    with closing(get_db()) as conn:

        announcements = conn.execute("""
            SELECT * FROM announcements
            ORDER BY id DESC
        """).fetchall()

    return jsonify([dict(a) for a in announcements])


# Create administrator account
@app.cli.command("create-admin")
def create_admin():

    init_db()

    email = click.prompt("Admin email").strip().lower()

    password = click.prompt(
        "Admin password",
        hide_input=True,
        confirmation_prompt=True
    )

    if "@" not in email or len(password) < 8:

        click.echo("Invalid email or password too short.")
        return

    try:

        with closing(get_db()) as conn:

            conn.execute("""
                INSERT INTO users
                (name, email, password, role)
                VALUES (?, ?, ?, ?)
            """, (
                "Administrator",
                email,
                generate_password_hash(password),
                "admin"
            ))

            conn.commit()

        click.echo("Admin account created successfully!")

    except sqlite3.IntegrityError:

        click.echo("Email already registered.")


# Start application
if __name__ == "__main__":

    init_db()

    app.run(debug=False)
