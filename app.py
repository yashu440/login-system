from flask import Flask, render_template, request, redirect, session, flash
import sqlite3
from werkzeug.security import generate_password_hash, check_password_hash
import re

app = Flask(__name__)
app.secret_key = "secret123"
app.permanent_session_lifetime = 60*60*24*7  # 7 days for remember me

def init_db():
    conn = sqlite3.connect('database.db')
    cur = conn.cursor()
    cur.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE,
            email TEXT,
            password TEXT
        )
    ''')
    conn.commit()
    conn.close()

init_db()

@app.route('/')
def home():
    return redirect('/login')

@app.route('/register', methods=['GET','POST'])
def register():
    if request.method == 'POST':
        username = request.form['username']
        email = request.form['email']
        password = request.form['password']

        if not re.match(r'^[\w\.-]+@[\w\.-]+\.\w+$', email):
            flash("Invalid email format!", "error")
            return render_template('register.html')

        if len(password) < 4:
            flash("Password must be at least 4 characters", "error")
            return render_template('register.html')

        hashed_password = generate_password_hash(password)

        try:
            conn = sqlite3.connect('database.db')
            cur = conn.cursor()
            cur.execute("INSERT INTO users (username, email, password) VALUES (?, ?, ?)",
                        (username, email, hashed_password))
            conn.commit()
            conn.close()
            flash("Registration successful! Please login.", "success")
            return redirect('/login')
        except sqlite3.IntegrityError:
            flash("Username already exists!", "error")
            return render_template('register.html')
    return render_template('register.html')

@app.route('/login', methods=['GET','POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']

        conn = sqlite3.connect('database.db')
        cur = conn.cursor()
        cur.execute("SELECT * FROM users WHERE username=?", (username,))
        user = cur.fetchone()
        conn.close()

        if user and check_password_hash(user[3], password):
            session['user'] = username
            if 'remember' in request.form:
                session.permanent = True
            flash(f"Welcome {username}!", "success")
            return redirect('/dashboard')
        else:
            flash("Invalid username or password!", "error")
            return render_template('login.html')
    return render_template('login.html')

@app.route('/dashboard')
def dashboard():
    if 'user' in session:
        conn = sqlite3.connect('database.db')
        cur = conn.cursor()
        cur.execute("SELECT COUNT(*) FROM users")
        total_users = cur.fetchone()[0]
        conn.close()
        return render_template('dashboard.html', user=session['user'], total_users=total_users)
    return redirect('/login')

@app.route('/logout')
def logout():
    session.pop('user', None)
    flash("Logged out successfully", "success")
    return redirect('/login')

@app.route('/forgot', methods=['GET','POST'])
def forgot():
    if request.method=='POST':
        username = request.form['username']
        new_pass = request.form['new_password']
        if len(new_pass) < 4:
            flash("Password must be at least 4 characters", "error")
            return render_template('forgot.html')
        hashed = generate_password_hash(new_pass)
        conn = sqlite3.connect('database.db')
        cur = conn.cursor()
        cur.execute("UPDATE users SET password=? WHERE username=?", (hashed, username))
        conn.commit()
        conn.close()
        flash("Password reset successful!", "success")
        return redirect('/login')
    return render_template('forgot.html')

if __name__ == '__main__':
    app.run(debug=True)