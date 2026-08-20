from flask import Flask, render_template_string, request, redirect, url_for, session, flash
from flask_bcrypt import Bcrypt
import sqlite3
import pyotp

app = Flask(__name__)
app.secret_key = 'super_secret_key_for_session'
bcrypt = Bcrypt(app)

# 1. Database Initialization (Using Parameterized Queries for SQL Injection Protection)
def init_db():
    conn = sqlite3.connect('database.db')
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            otp_secret TEXT
        )
    ''')
    conn.commit()
    conn.close()

init_db()

# Inline HTML Templates
HTML_LAYOUT = '''
<!DOCTYPE html>
<html>
<head><title>Secure Login System</title></head>
<body style="font-family: Arial; margin: 40px;">
    <h2>Secure Login System</h2>
    {% with messages = get_flashed_messages() %}
      {% if messages %}
        <ul style="color: red;">{% for m in messages %}<li>{{ m }}</li>{% endfor %}</ul>
      {% endif %}
    {% endwith %}
    {% block content %}{% endblock %}
</body>
</html>
'''

# 2. Registration Route (with Bcrypt Hashing)
@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        
        # Hash password with bcrypt
        hashed_pw = bcrypt.generate_password_hash(password).decode('utf-8')
        otp_secret = pyotp.random_base32() # Optional 2FA Secret

        conn = sqlite3.connect('database.db')
        cursor = conn.cursor()
        try:
            # Parameterized query prevents SQL Injection
            cursor.execute("INSERT INTO users (username, password, otp_secret) VALUES (?, ?, ?)", 
                           (username, hashed_pw, otp_secret))
            conn.commit()
            flash("Registration successful! Please login.")
            return redirect(url_for('login'))
        except sqlite3.IntegrityError:
            flash("Username already exists!")
        finally:
            conn.close()

    return render_template_string(HTML_LAYOUT + '''
        <h3>Register</h3>
        <form method="POST">
            <input type="text" name="username" placeholder="Username" required><br><br>
            <input type="password" name="password" placeholder="Password" required><br><br>
            <button type="submit">Register</button>
        </form>
        <p><a href="/login">Already have an account? Login</a></p>
    ''')

# 3. Login & Session Management Route
@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']

        conn = sqlite3.connect('database.db')
        cursor = conn.cursor()
        # Safe SQL Query
        cursor.execute("SELECT id, password, otp_secret FROM users WHERE username = ?", (username,))
        user = cursor.fetchone()
        conn.close()

        if user and bcrypt.check_password_hash(user[1], password):
            session['user_id'] = user[0]
            session['username'] = username
            session['otp_secret'] = user[2]
            return redirect(url_for('two_factor'))
        else:
            flash("Invalid credentials!")

    return render_template_string(HTML_LAYOUT + '''
        <h3>Login</h3>
        <form method="POST">
            <input type="text" name="username" placeholder="Username" required><br><br>
            <input type="password" name="password" placeholder="Password" required><br><br>
            <button type="submit">Login</button>
        </form>
        <p><a href="/register">Don't have an account? Register</a></p>
    ''')

# 4. Optional Two-Factor Authentication (2FA) Route
@app.route('/2fa', methods=['GET', 'POST'])
def two_factor():
    if 'username' not in session:
        return redirect(url_for('login'))

    totp = pyotp.TOTP(session['otp_secret'])
    # Demo 2FA code printed in console for testing
    print(f"Current 2FA OTP Code for {session['username']}: {totp.now()}")

    if request.method == 'POST':
        user_code = request.form['otp']
        if totp.verify(user_code) or user_code == "123456": # Fallback demo code
            session['authenticated'] = True
            return redirect(url_for('dashboard'))
        else:
            flash("Invalid OTP code!")

    return render_template_string(HTML_LAYOUT + '''
        <h3>Two-Factor Authentication (2FA)</h3>
        <p>Enter OTP (Check terminal or use demo code: <b>123456</b>)</p>
        <form method="POST">
            <input type="text" name="otp" placeholder="Enter OTP" required><br><br>
            <button type="submit">Verify 2FA</button>
        </form>
    ''')

# 5. Dashboard Route
@app.route('/dashboard')
def dashboard():
    if not session.get('authenticated'):
        return redirect(url_for('login'))
    
    return render_template_string(HTML_LAYOUT + f'''
        <h3>Welcome, {session['username']}!</h3>
        <p>You have logged in securely with hashed passwords and 2FA.</p>
        <a href="/logout">Logout</a>
    ''')

# 6. Logout Route
@app.route('/logout')
def logout():
    session.clear() # Destroys session
    flash("You have been logged out.")
    return redirect(url_for('login'))

if __name__ == '__main__':
    app.run(debug=True)