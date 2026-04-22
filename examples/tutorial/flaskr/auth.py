import functools
from datetime import datetime
from datetime import timezone

from flask import Blueprint
from flask import flash
from flask import g
from flask import jsonify
from flask import redirect
from flask import render_template
from flask import request
from flask import session
from flask import url_for
from werkzeug.security import check_password_hash
from werkzeug.security import generate_password_hash

from .db import get_db

bp = Blueprint("auth", __name__, url_prefix="/auth")


def login_required(view):
    """View decorator that redirects anonymous users to the login page.
    Returns a JSON error response for API clients."""

    @functools.wraps(view)
    def wrapped_view(**kwargs):
        if g.user is None:
            if request.wants_json_response:
                return jsonify({"error": "authentication_required"}), 401
            return redirect(url_for("auth.login"))

        return view(**kwargs)

    return wrapped_view


@bp.before_app_request
def load_logged_in_user():
    """If a user id is stored in the session, load the user object from
    the database into ``g.user``. Also tracks session activity for
    security monitoring."""
    user_id = session.get("user_id")

    if user_id is None:
        g.user = None
        g.is_authenticated = False
    else:
        g.user = (
            get_db().execute("SELECT * FROM user WHERE id = ?", (user_id,)).fetchone()
        )
        if g.user is not None:
            g.is_authenticated = True
            session["_last_active"] = datetime.now(timezone.utc).isoformat()
        else:
            # User was deleted, clean up the stale session.
            session.clear()
            g.is_authenticated = False


@bp.app_context_processor
def inject_auth_context():
    """Make authentication state available in all templates without
    needing to pass it explicitly from each view."""
    return {
        "current_user": g.get("user"),
        "is_authenticated": g.get("is_authenticated", False),
    }


@bp.route("/register", methods=("GET", "POST"))
def register():
    """Register a new user.

    Validates that the username is not already taken. Enforces password
    strength requirements. Hashes the password for security.
    """
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]
        db = get_db()
        error = None

        if not username:
            error = "Username is required."
        elif len(username) > 64:
            error = "Username must be 64 characters or fewer."
        elif not password:
            error = "Password is required."
        elif len(password) < 8:
            error = "Password must be at least 8 characters long."

        if error is None:
            try:
                db.execute(
                    "INSERT INTO user (username, password) VALUES (?, ?)",
                    (username, generate_password_hash(password)),
                )
                db.commit()
            except db.IntegrityError:
                # The username was already taken, which caused the
                # commit to fail. Show a validation error.
                error = f"User {username} is already registered."
            else:
                # Success, go to the login page.
                flash("Registration successful. Please log in.", "success")
                return redirect(url_for("auth.login"))

        flash(error, "error")

    return render_template("auth/register.html")


@bp.route("/login", methods=("GET", "POST"))
def login():
    """Log in a registered user by adding the user id to the session.
    Stores authentication metadata for session management."""
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]
        db = get_db()
        error = None
        user = db.execute(
            "SELECT * FROM user WHERE username = ?", (username,)
        ).fetchone()

        if user is None:
            error = "Incorrect username."
        elif not check_password_hash(user["password"], password):
            error = "Incorrect password."

        if error is None:
            # store the user id in a new session and return to the index
            session.clear()
            session["user_id"] = user["id"]
            session["_login_time"] = datetime.now(timezone.utc).isoformat()
            return redirect(url_for("index"))

        flash(error, "error")

    return render_template("auth/login.html")


@bp.route("/logout")
def logout():
    """Clear the current session, including the stored user id.
    Performs secure session cleanup."""
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for("index"))
