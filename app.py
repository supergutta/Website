import os
import sqlite3
from datetime import timedelta
from pathlib import Path
from functools import wraps

from flask import Flask, flash, g, redirect, render_template, request, session, url_for
from flask_wtf.csrf import CSRFProtect
from werkzeug.security import check_password_hash, generate_password_hash

BASE = Path(__file__).resolve().parent
app = Flask(__name__, instance_path=str(BASE / 'instance'))
Path(app.instance_path).mkdir(exist_ok=True)
app.config.update(
    SECRET_KEY=os.environ.get('SECRET_KEY'),
    DATABASE=str(Path(app.instance_path) / 'users.db'),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
    SESSION_COOKIE_SECURE=os.environ.get('COOKIE_SECURE', '0') == '1',
    PERMANENT_SESSION_LIFETIME=timedelta(days=7),
    MAX_CONTENT_LENGTH=16 * 1024,
)
if not app.config['SECRET_KEY']:
    raise RuntimeError('Set SECRET_KEY in your environment before running the app.')
CSRFProtect(app)


def db():
    if 'db' not in g:
        g.db = sqlite3.connect(app.config['DATABASE'])
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(error=None):
    connection = g.pop('db', None)
    if connection is not None:
        connection.close()


def init_db():
    with app.app_context():
        db().execute('''
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                email TEXT NOT NULL UNIQUE COLLATE NOCASE,
                password_hash TEXT NOT NULL
            )
        ''')
        # Upgrade databases created by the earlier starter without deleting accounts.
        existing = {column['name'] for column in db().execute('PRAGMA table_info(users)')}
        for column in ('first_name', 'last_name'):
            if column not in existing:
                db().execute(f'ALTER TABLE users ADD COLUMN {column} TEXT NOT NULL DEFAULT \'\'')
        db().commit()


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if 'user_id' not in session:
            return redirect(url_for('login'))
        return view(*args, **kwargs)
    return wrapped


@app.route('/')
def index():
    return redirect(url_for('home'))


@app.before_request
def load_current_user():
    g.current_user = None
    if 'user_id' in session:
        g.current_user = db().execute('SELECT id, username, first_name FROM users WHERE id = ?', (session['user_id'],)).fetchone()
        if g.current_user is None:
            session.clear()


@app.context_processor
def inject_user():
    return {'current_user': getattr(g, 'current_user', None)}


@app.route('/home')
def home():
    return render_template('Hjem.html')


@app.route('/kontakt')
def kontakt():
    return render_template('Kontakt.html')


@app.route('/sittekart')
def sittekart():
    return render_template('Sittekart.html')


@app.route('/pamelding', methods=['GET'])
def pamelding():
    return render_template('Påmelding.html')


@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        first_name = request.form.get('first_name', '').strip()
        last_name = request.form.get('last_name', '').strip()
        username = request.form.get('username', '').strip()
        email = request.form.get('email', '').strip()
        password = request.form.get('password', '')
        if not (1 <= len(first_name) <= 80 and 1 <= len(last_name) <= 80):
            flash('Enter your first and last name.')
        elif not (3 <= len(username) <= 30 and username.replace('_', '').isalnum()):
            flash('Username must be 3–30 letters, numbers, or underscores.')
        elif not (3 <= len(email) <= 254 and '@' in email and '.' in email.split('@')[-1]):
            flash('Enter a valid email address.')
        elif not (12 <= len(password) <= 128):
            flash('Password must be 12–128 characters.')
        else:
            try:
                cursor = db().execute(
                    'INSERT INTO users (username, email, password_hash, first_name, last_name) VALUES (?, ?, ?, ?, ?)',
                    (username, email, generate_password_hash(password), first_name, last_name)
                )
                db().commit()
            except sqlite3.IntegrityError:
                flash('Username or email is already registered.')
            else:
                session.clear()
                session['user_id'] = cursor.lastrowid
                session.permanent = True
                return redirect(url_for('home'))
    return render_template('SignIn.html')


@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        identifier = request.form.get('identifier', '').strip()
        password = request.form.get('password', '')
        user = db().execute(
            'SELECT * FROM users WHERE username = ? OR email = ?',
            (identifier, identifier)
        ).fetchone()
        if user and check_password_hash(user['password_hash'], password):
            session.clear()
            session['user_id'] = user['id']
            session.permanent = True
            return redirect(url_for('home'))
        flash('Incorrect username/email or password.')
    return render_template('Login.html')


@app.route('/dashboard')
@login_required
def dashboard():
    return redirect(url_for('home'))


@app.route('/logout', methods=['POST'])
@login_required
def logout():
    session.clear()
    return redirect(url_for('home'))


init_db()

if __name__ == '__main__':
    app.run(debug=False)
