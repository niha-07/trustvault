import os, hashlib, secrets
from datetime import datetime, timezone
from functools import wraps

from flask import Flask, render_template, request, redirect, url_for, flash, abort, send_file
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user, current_user
from flask_wtf import FlaskForm, CSRFProtect
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from wtforms import StringField, PasswordField, SubmitField
from wtforms.validators import DataRequired, Email, Length, EqualTo
from sqlalchemy import event

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
STORAGE_DIR = os.path.join(BASE_DIR, "storage")
os.makedirs(STORAGE_DIR, exist_ok=True)

app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.environ.get("TRUSTVAULT_SECRET", "dev-only-change-this-secret-before-deployment"),
    SQLALCHEMY_DATABASE_URI=os.environ.get("DATABASE_URL", "sqlite:///" + os.path.join(BASE_DIR, "trustvault.db")),
    SQLALCHEMY_TRACK_MODIFICATIONS=False,
    MAX_CONTENT_LENGTH=25 * 1024 * 1024,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "0") == "1",
    WTF_CSRF_TIME_LIMIT=None,
)
db = SQLAlchemy(app)
csrf = CSRFProtect(app)
login_manager = LoginManager(app)
login_manager.login_view = "login"
login_manager.login_message_category = "error"


def utcnow():
    return datetime.now(timezone.utc)


class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(254), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(20), nullable=False, default="user")
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)


class Document(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    owner_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False, index=True)
    original_name = db.Column(db.String(255), nullable=False)
    stored_name = db.Column(db.String(80), nullable=False, unique=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)
    owner = db.relationship("User", backref="documents")


class Permission(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    document_id = db.Column(db.Integer, db.ForeignKey("document.id"), nullable=False, index=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False, index=True)
    level = db.Column(db.String(10), nullable=False)
    active = db.Column(db.Boolean, nullable=False, default=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)
    revoked_at = db.Column(db.DateTime(timezone=True))
    __table_args__ = (db.UniqueConstraint("document_id", "user_id", name="uq_document_user"),)
    user = db.relationship("User")


class AuditLog(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    actor_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    action = db.Column(db.String(30), nullable=False)
    document_id = db.Column(db.Integer, nullable=True)
    detail = db.Column(db.String(255), nullable=False, default="")
    timestamp = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)
    previous_hash = db.Column(db.String(64), nullable=False)
    entry_hash = db.Column(db.String(64), nullable=False)
    actor = db.relationship("User")


def add_audit(actor_id, action, document_id=None, detail=""):
    # Hash chain makes later edits detectable. For production, anchor/sign hashes externally.
    previous = AuditLog.query.order_by(AuditLog.id.desc()).first()
    previous_hash = previous.entry_hash if previous else "0" * 64
    stamp = utcnow()
    payload = "|".join([
        previous_hash, str(actor_id), action, str(document_id or ""),
        stamp.isoformat(), detail[:255]
    ])
    entry_hash = hashlib.sha256(payload.encode("utf-8")).hexdigest()
    db.session.add(AuditLog(
        actor_id=actor_id, action=action, document_id=document_id,
        detail=detail[:255], timestamp=stamp,
        previous_hash=previous_hash, entry_hash=entry_hash
    ))


@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))


class RegisterForm(FlaskForm):
    email = StringField("Email address", validators=[DataRequired(), Email(), Length(max=254)])
    password = PasswordField("Password (at least 12 characters)", validators=[DataRequired(), Length(min=12, max=128)])
    confirm = PasswordField("Confirm password", validators=[DataRequired(), EqualTo("password", message="Passwords must match.")])
    submit = SubmitField("Create account")


class LoginForm(FlaskForm):
    email = StringField("Email address", validators=[DataRequired(), Email()])
    password = PasswordField("Password", validators=[DataRequired()])
    submit = SubmitField("Log in")


def get_document_or_404(doc_id):
    doc = db.session.get(Document, doc_id)
    if doc is None:
        abort(404)
    return doc


def require_owner_or_admin(doc):
    if current_user.role != "admin" and doc.owner_id != current_user.id:
        abort(403)


def may_access(doc, requested):
    if current_user.role == "admin" or doc.owner_id == current_user.id:
        return True
    permission = Permission.query.filter_by(
        document_id=doc.id, user_id=current_user.id, active=True
    ).first()
    if permission is None:
        return False
    if requested == "download":
        return permission.level == "download"
    return permission.level in ("view", "download")


@app.route("/")
def index():
    return redirect(url_for("dashboard") if current_user.is_authenticated else url_for("login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    form = RegisterForm()
    if form.validate_on_submit():
        email = form.email.data.strip().lower()
        if User.query.filter_by(email=email).first():
            flash("That email address is already registered.", "error")
        else:
            user = User(email=email)
            user.set_password(form.password.data)
            db.session.add(user)
            db.session.commit()
            flash("Account created. You can now log in.", "success")
            return redirect(url_for("login"))
    return render_template("register.html", form=form)


@app.route("/login", methods=["GET", "POST"])
def login():
    form = LoginForm()
    if form.validate_on_submit():
        user = User.query.filter_by(email=form.email.data.strip().lower()).first()
        if user and user.check_password(form.password.data):
            login_user(user, fresh=True)
            add_audit(user.id, "login", detail="successful login")
            db.session.commit()
            return redirect(url_for("dashboard"))
        flash("Invalid email or password.", "error")
    return render_template("login.html", form=form)


@app.post("/logout")
@login_required
def logout():
    logout_user()
    return redirect(url_for("login"))


@app.route("/dashboard")
@login_required
def dashboard():
    owned = Document.query.filter_by(owner_id=current_user.id).order_by(Document.created_at.desc()).all()
    shared = (Document.query.join(Permission, Permission.document_id == Document.id)
              .filter(Permission.user_id == current_user.id, Permission.active.is_(True),
                      Document.owner_id != current_user.id).order_by(Document.created_at.desc()).all())
    return render_template("dashboard.html", owned=owned, shared=shared)


@app.route("/upload", methods=["GET", "POST"])
@login_required
def upload():
    if request.method == "POST":
        uploaded = request.files.get("file")
        if not uploaded or not uploaded.filename:
            flash("Choose a file to upload.", "error")
            return redirect(url_for("upload"))
        safe_name = secure_filename(uploaded.filename)[:255]
        if not safe_name:
            flash("The filename is not valid.", "error")
            return redirect(url_for("upload"))
        stored_name = secrets.token_hex(32)
        uploaded.save(os.path.join(STORAGE_DIR, stored_name))
        doc = Document(owner_id=current_user.id, original_name=safe_name, stored_name=stored_name)
        db.session.add(doc)
        db.session.flush()
        add_audit(current_user.id, "upload", doc.id, "private upload")
        db.session.commit()
        flash("Upload complete. The document is private by default.", "success")
        return redirect(url_for("dashboard"))
    return render_template("upload.html")


@app.route("/document/<int:doc_id>/share", methods=["GET", "POST"])
@login_required
def share(doc_id):
    doc = get_document_or_404(doc_id)
    require_owner_or_admin(doc)
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        level = request.form.get("level", "")
        recipient = User.query.filter_by(email=email).first()
        if not recipient or recipient.id == doc.owner_id or level not in ("view", "download"):
            flash("Choose an existing colleague and a valid permission level.", "error")
        else:
            permission = Permission.query.filter_by(document_id=doc.id, user_id=recipient.id).first()
            if permission:
                permission.level = level
                permission.active = True
                permission.revoked_at = None
            else:
                db.session.add(Permission(document_id=doc.id, user_id=recipient.id, level=level))
            add_audit(current_user.id, "share", doc.id, f"recipient={recipient.id};permission={level}")
            db.session.commit()
            flash("Access granted.", "success")
            return redirect(url_for("share", doc_id=doc.id))
    permissions = Permission.query.filter_by(document_id=doc.id).order_by(Permission.id.desc()).all()
    users = User.query.filter(User.id != doc.owner_id).order_by(User.email).all()
    return render_template("share.html", doc=doc, permissions=permissions, users=users)


@app.post("/document/<int:doc_id>/revoke/<int:user_id>")
@login_required
def revoke(doc_id, user_id):
    doc = get_document_or_404(doc_id)
    require_owner_or_admin(doc)
    permission = Permission.query.filter_by(
        document_id=doc.id, user_id=user_id, active=True
    ).first()
    if permission:
        permission.active = False
        permission.revoked_at = utcnow()
        add_audit(current_user.id, "revoke", doc.id, f"recipient={user_id}")
        db.session.commit()
        flash("Access revoked.", "success")
    return redirect(url_for("share", doc_id=doc.id))


@app.route("/document/<int:doc_id>/view")
@login_required
def view_document(doc_id):
    doc = get_document_or_404(doc_id)
    if not may_access(doc, "view"):
        abort(403)
    path = os.path.join(STORAGE_DIR, doc.stored_name)
    if not os.path.isfile(path):
        abort(404)
    add_audit(current_user.id, "view", doc.id, "document opened")
    db.session.commit()
    return send_file(path, as_attachment=False, download_name=doc.original_name)


@app.route("/document/<int:doc_id>/download")
@login_required
def download_document(doc_id):
    doc = get_document_or_404(doc_id)
    if not may_access(doc, "download"):
        abort(403)
    path = os.path.join(STORAGE_DIR, doc.stored_name)
    if not os.path.isfile(path):
        abort(404)
    add_audit(current_user.id, "download", doc.id, "document downloaded")
    db.session.commit()
    return send_file(path, as_attachment=True, download_name=doc.original_name)


@app.route("/audit")
@login_required
def audit_log():
    owned_ids = [d.id for d in Document.query.filter_by(owner_id=current_user.id).all()]
    query = AuditLog.query
    if current_user.role != "admin":
        query = query.filter(AuditLog.document_id.in_(owned_ids))
    entries = query.order_by(AuditLog.id.desc()).limit(500).all()
    return render_template("audit.html", entries=entries)


@app.route("/admin")
@login_required
def admin():
    if current_user.role != "admin":
        abort(403)
    users = User.query.order_by(User.created_at.desc()).all()
    return render_template("admin.html", users=users)


@app.errorhandler(403)
def forbidden(_):
    return render_template("error.html", code=403, message="You do not have permission to access this resource."), 403


@app.errorhandler(404)
def not_found(_):
    return render_template("error.html", code=404, message="The requested resource was not found."), 404


@app.errorhandler(413)
def too_large(_):
    return render_template("error.html", code=413, message="File is too large. Maximum size is 25 MB."), 413


@app.cli.command("init-db")
def init_db():
    db.create_all()
    print("Database tables created.")


@app.cli.command("verify-audit")
def verify_audit():
    previous = "0" * 64
    rows = AuditLog.query.order_by(AuditLog.id.asc()).all()
    for row in rows:
        payload = "|".join([
            previous, str(row.actor_id), row.action, str(row.document_id or ""),
            row.timestamp.isoformat(), row.detail[:255]
        ])
        expected = hashlib.sha256(payload.encode("utf-8")).hexdigest()
        if row.previous_hash != previous or row.entry_hash != expected:
            print(f"FAILED: audit row {row.id}")
            return
        previous = row.entry_hash
    print(f"OK: verified {len(rows)} audit entries.")


if __name__ == "__main__":
    with app.app_context():
        db.create_all()
    app.run(debug=os.environ.get("FLASK_DEBUG", "1") == "1")
