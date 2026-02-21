from flask import Flask, render_template, request, redirect, url_for, session, flash
from datetime import datetime, timedelta

app = Flask(__name__)
app.secret_key = "your_secret_key"

# ---------------- HELPER FUNCTIONS ----------------
def hash_password(password):
    import hashlib
    return hashlib.sha256(password.encode()).hexdigest()

def get_db():
    import sqlite3
    conn = sqlite3.connect("database.db")
    return conn

# ---------------- INTRUSION DETECTION ----------------
def detect_intrusion(username, ip):
    db = get_db()
    cur = db.cursor()
    time_limit = datetime.now() - timedelta(minutes=5)

    cur.execute("""
        SELECT COUNT(*) FROM login_logs
        WHERE username=? AND status='failed' AND timestamp > ?
    """, (username, time_limit))

    failed_attempts = cur.fetchone()[0]

    if failed_attempts >= 3:
        cur.execute(
            "INSERT INTO alerts (username, ip_address, reason, timestamp) VALUES (?,?,?,?)",
            (username, ip, "Multiple failed login attempts", datetime.now())
        )
        db.commit()
    db.close()

# ---------------- REGISTER ROUTE ----------------
@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        confirm = request.form['confirm_password']

        if password != confirm:
            flash("Passwords do not match", "error")
            return redirect(url_for('register'))

        db = get_db()
        cur = db.cursor()

        # Check if user exists
        cur.execute("SELECT id FROM users WHERE username=?", (username,))
        if cur.fetchone():
            flash("Username already exists", "error")
            db.close()
            return redirect(url_for('register'))

        # Insert user
        cur.execute(
            "INSERT INTO users (username, password) VALUES (?,?)",
            (username, hash_password(password))
        )
        db.commit()
        db.close()

        flash("Account created successfully. You can now login.", "success")
        return redirect(url_for('login'))

    return render_template('register.html')

# ---------------- LOGIN ROUTE ----------------
@app.route('/', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        ip = request.remote_addr
        time_now = datetime.now()

        db = get_db()
        cur = db.cursor()

        cur.execute("SELECT password, role FROM users WHERE username=?", (username,))
        user = cur.fetchone()

        status = "failed"

        if user and user[0] == hash_password(password):
            status = "success"
            session['admin'] = username
            session['role'] = user[1] if user[1] else 'user'
            flash("Login successful. Welcome back.", "success")
        else:
            flash("Invalid username or password", "error")

        # Log every attempt (even non-existent users)
        cur.execute(
            "INSERT INTO login_logs (username, ip_address, timestamp, status) VALUES (?,?,?,?)",
            (username, ip, time_now, status)
        )
        db.commit()

        detect_intrusion(username, ip)
        db.close()

        if status == "success":
            if session.get('role') == 'admin':
                return redirect(url_for('admin'))
            return redirect(url_for('user_dashboard'))
        return redirect(url_for('login'))

    return render_template('login.html')

# Logout route
@app.route('/logout')
def logout():
    session.pop('admin', None)  # remove admin session
    session.pop('role', None)
    return redirect(url_for('login'))  # redirect to login page

# ---------------- ADMIN DASHBOARD ----------------
@app.route('/admin')
def admin():
    if 'admin' not in session:
        return redirect(url_for('login'))

    db = get_db()
    cur = db.cursor()

    cur.execute("SELECT * FROM login_logs ORDER BY timestamp DESC LIMIT 10")
    logs = cur.fetchall()

    cur.execute("SELECT * FROM alerts ORDER BY timestamp DESC")
    alerts = cur.fetchall()

    db.close()
    return render_template('admin.html', logs=logs, alerts=alerts)

# ---------------- USER DASHBOARD ----------------
@app.route('/user')
def user_dashboard():
    if 'admin' not in session:
        return redirect(url_for('login'))

    username = session['admin']
    return render_template('user.html', username=username)

# ---------------- DELETE ALERT ROUTE ----------------
@app.route('/alerts/delete/<int:alert_id>', methods=['POST'])
def delete_alert(alert_id):
    if 'admin' not in session:
        return redirect(url_for('login'))

    db = get_db()
    cur = db.cursor()
    cur.execute("DELETE FROM alerts WHERE id=?", (alert_id,))
    db.commit()
    db.close()

    flash("Alert deleted successfully.", "success")
    return redirect(url_for('admin'))

# ---------------- RUN APP ----------------
if __name__ == '__main__':
    app.run(debug=True)
