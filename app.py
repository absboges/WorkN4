import re
from flask import Flask, render_template, request, redirect, url_for, flash
from flask_login import LoginManager, UserMixin, login_user, logout_user, login_required, current_user
from werkzeug.security import generate_password_hash, check_password_hash
import sqlite3
from datetime import datetime

app = Flask(__name__)
application = app
app.secret_key = 'super-secret-key-change-in-production'

login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'
login_manager.login_message = 'Для доступа к этой странице необходимо войти в систему.'
login_manager.login_message_category = 'warning'

DB_PATH = 'users.db'


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    with get_db() as db:
        db.executescript('''
            CREATE TABLE IF NOT EXISTS roles (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                description TEXT
            );

            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                login TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                last_name TEXT,
                first_name TEXT NOT NULL,
                middle_name TEXT,
                role_id INTEGER REFERENCES roles(id),
                created_at TEXT NOT NULL
            );
        ''')
        # Seed roles
        roles = db.execute('SELECT COUNT(*) FROM roles').fetchone()[0]
        if roles == 0:
            db.execute("INSERT INTO roles (name, description) VALUES ('Администратор', 'Полный доступ к системе')")
            db.execute("INSERT INTO roles (name, description) VALUES ('Пользователь', 'Стандартный пользователь')")
            db.execute("INSERT INTO roles (name, description) VALUES ('Модератор', 'Модерация контента')")

        # Seed admin user
        users = db.execute('SELECT COUNT(*) FROM users').fetchone()[0]
        if users == 0:
            db.execute('''INSERT INTO users (login, password_hash, last_name, first_name, middle_name, role_id, created_at)
                          VALUES (?, ?, ?, ?, ?, 1, ?)''',
                       ('admin1', generate_password_hash('Admin123!'), 'Иванов', 'Иван', 'Иванович',
                        datetime.now().isoformat()))
        db.commit()



class User(UserMixin):
    def __init__(self, row):
        self.id = row['id']
        self.login = row['login']
        self.password_hash = row['password_hash']
        self.last_name = row['last_name']
        self.first_name = row['first_name']
        self.middle_name = row['middle_name']
        self.role_id = row['role_id']
        self.created_at = row['created_at']

    @property
    def full_name(self):
        parts = [self.last_name or '', self.first_name, self.middle_name or '']
        return ' '.join(p for p in parts if p).strip()


@login_manager.user_loader
def load_user(user_id):
    with get_db() as db:
        row = db.execute('SELECT * FROM users WHERE id = ?', (user_id,)).fetchone()
    return User(row) if row else None



PASSWORD_ALLOWED_SPECIAL = r"~!?@#$%^&*_\-+()\[\]{}<>/\\|\"'.,;:"

def validate_login(login):
    if not login:
        return 'Поле не может быть пустым.'
    if len(login) < 5:
        return 'Логин должен содержать не менее 5 символов.'
    if not re.fullmatch(r'[A-Za-z0-9]+', login):
        return 'Логин должен состоять только из латинских букв и цифр.'
    return None

def validate_password(password):
    if not password:
        return 'Поле не может быть пустым.'
    if len(password) < 8:
        return 'Пароль должен содержать не менее 8 символов.'
    if len(password) > 128:
        return 'Пароль не должен превышать 128 символов.'
    if ' ' in password:
        return 'Пароль не должен содержать пробелы.'
    if not re.search(r'[A-ZА-ЯЁ]', password):
        return 'Пароль должен содержать хотя бы одну заглавную букву.'
    if not re.search(r'[a-zа-яё]', password):
        return 'Пароль должен содержать хотя бы одну строчную букву.'
    if not re.search(r'[0-9]', password):
        return 'Пароль должен содержать хотя бы одну цифру.'
    allowed = r'^[A-Za-zА-ЯЁа-яё0-9' + re.escape(PASSWORD_ALLOWED_SPECIAL) + r']+$'
    if not re.fullmatch(allowed, password):
        return 'Пароль содержит недопустимые символы.'
    return None


@app.route('/')
def index():
    with get_db() as db:
        users = db.execute('''
            SELECT u.*, r.name as role_name
            FROM users u LEFT JOIN roles r ON u.role_id = r.id
            ORDER BY u.id
        ''').fetchall()
    return render_template('index.html', users=users)


@app.route('/login', methods=['GET', 'POST'])
def login():
    if current_user.is_authenticated:
        return redirect(url_for('index'))
    if request.method == 'POST':
        login_val = request.form.get('login', '').strip()
        password = request.form.get('password', '')
        with get_db() as db:
            row = db.execute('SELECT * FROM users WHERE login = ?', (login_val,)).fetchone()
        if row and check_password_hash(row['password_hash'], password):
            login_user(User(row))
            next_page = request.args.get('next') or url_for('index')
            return redirect(next_page)
        flash('Неверный логин или пароль.', 'danger')
    return render_template('login.html', title='Вход')


@app.route('/logout')
@login_required
def logout():
    logout_user()
    return redirect(url_for('index'))


@app.route('/users/<int:user_id>')
def user_view(user_id):
    with get_db() as db:
        user = db.execute('''
            SELECT u.*, r.name as role_name
            FROM users u LEFT JOIN roles r ON u.role_id = r.id
            WHERE u.id = ?
        ''', (user_id,)).fetchone()
    if not user:
        flash('Пользователь не найден.', 'danger')
        return redirect(url_for('index'))
    return render_template('user_view.html', title='Просмотр пользователя', user=user)


def get_roles():
    with get_db() as db:
        return db.execute('SELECT * FROM roles').fetchall()


@app.route('/users/create', methods=['GET', 'POST'])
@login_required
def user_create():
    roles = get_roles()
    errors = {}
    form = {}

    if request.method == 'POST':
        form = {
            'login': request.form.get('login', '').strip(),
            'password': request.form.get('password', ''),
            'last_name': request.form.get('last_name', '').strip(),
            'first_name': request.form.get('first_name', '').strip(),
            'middle_name': request.form.get('middle_name', '').strip(),
            'role_id': request.form.get('role_id', ''),
        }

        errors['login'] = validate_login(form['login'])
        errors['password'] = validate_password(form['password'])
        if not form['first_name']:
            errors['first_name'] = 'Поле не может быть пустым.'
        if not form['last_name']:
            errors['last_name'] = 'Поле не может быть пустым.'

        errors = {k: v for k, v in errors.items() if v}

        if not errors:
            try:
                with get_db() as db:
                    db.execute('''
                        INSERT INTO users (login, password_hash, last_name, first_name, middle_name, role_id, created_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?)
                    ''', (
                        form['login'],
                        generate_password_hash(form['password']),
                        form['last_name'] or None,
                        form['first_name'],
                        form['middle_name'] or None,
                        form['role_id'] or None,
                        datetime.now().isoformat()
                    ))
                    db.commit()
                flash('Пользователь успешно создан.', 'success')
                return redirect(url_for('index'))
            except sqlite3.IntegrityError:
                flash('Пользователь с таким логином уже существует.', 'danger')
            except Exception as e:
                flash(f'Ошибка при сохранении: {e}', 'danger')

    return render_template('user_form.html', title='Создание пользователя',
                           roles=roles, form=form, errors=errors, mode='create')


@app.route('/users/<int:user_id>/edit', methods=['GET', 'POST'])
@login_required
def user_edit(user_id):
    with get_db() as db:
        user = db.execute('SELECT * FROM users WHERE id = ?', (user_id,)).fetchone()
    if not user:
        flash('Пользователь не найден.', 'danger')
        return redirect(url_for('index'))

    roles = get_roles()
    errors = {}

    if request.method == 'POST':
        form = {
            'last_name': request.form.get('last_name', '').strip(),
            'first_name': request.form.get('first_name', '').strip(),
            'middle_name': request.form.get('middle_name', '').strip(),
            'role_id': request.form.get('role_id', ''),
        }
        if not form['first_name']:
            errors['first_name'] = 'Поле не может быть пустым.'
        if not form['last_name']:
            errors['last_name'] = 'Поле не может быть пустым.'

        if not errors:
            try:
                with get_db() as db:
                    db.execute('''
                        UPDATE users SET last_name=?, first_name=?, middle_name=?, role_id=?
                        WHERE id=?
                    ''', (
                        form['last_name'] or None,
                        form['first_name'],
                        form['middle_name'] or None,
                        form['role_id'] or None,
                        user_id
                    ))
                    db.commit()
                flash('Данные пользователя обновлены.', 'success')
                return redirect(url_for('index'))
            except Exception as e:
                flash(f'Ошибка при сохранении: {e}', 'danger')
    else:
        form = dict(user)

    return render_template('user_form.html', title='Редактирование пользователя',
                           roles=roles, form=form, errors=errors, mode='edit', user_id=user_id)


@app.route('/users/<int:user_id>/delete', methods=['POST'])
@login_required
def user_delete(user_id):
    try:
        with get_db() as db:
            db.execute('DELETE FROM users WHERE id = ?', (user_id,))
            db.commit()
        flash('Пользователь успешно удалён.', 'success')
    except Exception as e:
        flash(f'Ошибка при удалении: {e}', 'danger')
    return redirect(url_for('index'))


@app.route('/change-password', methods=['GET', 'POST'])
@login_required
def change_password():
    errors = {}
    if request.method == 'POST':
        old_pw = request.form.get('old_password', '')
        new_pw = request.form.get('new_password', '')
        confirm_pw = request.form.get('confirm_password', '')

        if not check_password_hash(current_user.password_hash, old_pw):
            errors['old_password'] = 'Неверный текущий пароль.'

        pw_error = validate_password(new_pw)
        if pw_error:
            errors['new_password'] = pw_error

        if new_pw and confirm_pw != new_pw:
            errors['confirm_password'] = 'Пароли не совпадают.'

        if not errors:
            try:
                with get_db() as db:
                    db.execute('UPDATE users SET password_hash=? WHERE id=?',
                               (generate_password_hash(new_pw), current_user.id))
                    db.commit()
                flash('Пароль успешно изменён.', 'success')
                return redirect(url_for('index'))
            except Exception as e:
                flash(f'Ошибка при смене пароля: {e}', 'danger')

    return render_template('change_password.html', title='Изменить пароль', errors=errors)


if __name__ == '__main__':
    init_db()
    app.run(debug=True)

# Init DB on import (for WSGI)
with app.app_context():
    init_db()
