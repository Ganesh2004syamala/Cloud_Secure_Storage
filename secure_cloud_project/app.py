from flask import Flask, render_template, request, redirect, session, send_file
from flask_bcrypt import Bcrypt
import boto3
import io
import hashlib
import secrets
import mimetypes
import os
import uuid

from database import get_db
from encryption import encrypt_data, decrypt_data, derive_fernet_key

app = Flask(__name__)
app.secret_key = "super-secret-key"
bcrypt = Bcrypt(app)

# ================= CONFIG =================
USE_CLOUD = False        # False = Offline | True = AWS
UPLOAD_DIR = "uploads"

BUCKET_NAME = "securecloud357"
s3 = boto3.client('s3', region_name='ap-south-1')
# ==========================================


@app.route('/')
def home():
    return redirect('/login')


# ---------- REGISTER ----------
@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        email = request.form['email']
        phone = request.form['phone']
        password = request.form['password']

        user_key = secrets.token_urlsafe(16)
        derived_key = derive_fernet_key(user_key)

        password_hash = bcrypt.generate_password_hash(password).decode()
        key_hash = hashlib.sha256(derived_key).hexdigest()

        db = get_db()
        cur = db.cursor()

        try:
            # Insert user
            cur.execute(
                "INSERT INTO users (email, phone, password_hash) VALUES (%s,%s,%s)",
                (email, phone, password_hash)
            )
            user_id = cur.lastrowid

            # Store encryption key hash
            cur.execute(
                "INSERT INTO user_keys (user_id, key_hash) VALUES (%s,%s)",
                (user_id, key_hash)
            )

            db.commit()

        except Exception as e:
            db.rollback()

            if "Duplicate entry" in str(e):
                return "Email already registered. Please login instead."
            else:
                return "Registration failed. Try again."

        # ✅ SUCCESS RESPONSE
        return f"""
        <h2>Registration Successful</h2>
        <p><b>Save this Encryption Key carefully:</b></p>
        <p style="color:red;font-size:18px;">{user_key}</p>
        <a href="/login">Go to Login</a>
        """

    return render_template('register.html')

# ---------- LOGIN ----------
@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        email = request.form['email']
        password = request.form['password']

        db = get_db()
        cur = db.cursor()
        cur.execute("SELECT * FROM users WHERE email=%s", (email,))
        user = cur.fetchone()

        if not user or not bcrypt.check_password_hash(user['password_hash'], password):
            return "Invalid email or password"

        session['user_id'] = user['id']
        return redirect('/dashboard')

    return render_template('login.html')


@app.route('/logout')
def logout():
    session.clear()
    return redirect('/login')

#--------------------forgot password-------------------
@app.route('/forgot-password', methods=['GET', 'POST'])
def forgot_password():
    if request.method == 'POST':
        email = request.form['email']

        db = get_db()
        cur = db.cursor()
        cur.execute("SELECT id, phone FROM users WHERE email=%s", (email,))
        user = cur.fetchone()

        if not user:
            return "User not found"

        otp = str(secrets.randbelow(1000000)).zfill(6)

        cur.execute(
            "INSERT INTO password_reset (user_id, otp, expires_at) "
            "VALUES (%s,%s, NOW() + INTERVAL 5 MINUTE)",
            (user['id'], otp)
        )
        db.commit()

        # DEMO MODE (replace with SMS later)
        print("OTP:", otp)

        session['otp_user'] = user['id']
        return redirect('/verify-otp')

    return render_template('forgot_password.html')


#-------------Verify OTP----------------
@app.route('/verify-otp', methods=['GET', 'POST'])
def verify_otp():
    if request.method == 'POST':
        otp = request.form['otp']

        db = get_db()
        cur = db.cursor()
        cur.execute(
            "SELECT user_id FROM password_reset "
            "WHERE otp=%s AND expires_at > NOW()",
            (otp,)
        )
        row = cur.fetchone()

        if not row:
            return "Invalid or expired OTP"

        session['reset_user'] = row['user_id']
        return redirect('/reset-password')

    return render_template('verify_otp.html')


#--------------------reset Password----------------------
@app.route('/reset-password', methods=['GET', 'POST'])
def reset_password():
    if 'reset_user' not in session:
        return redirect('/login')

    if request.method == 'POST':
        new_password = request.form['password']
        password_hash = bcrypt.generate_password_hash(new_password).decode()

        db = get_db()
        cur = db.cursor()

        cur.execute(
            "UPDATE users SET password_hash=%s WHERE id=%s",
            (password_hash, session['reset_user'])
        )

        cur.execute(
            "DELETE FROM password_reset WHERE user_id=%s",
            (session['reset_user'],)
        )
        db.commit()

        session.clear()
        return redirect('/login')

    return render_template('reset_password.html')


# ---------- DASHBOARD ----------
@app.route('/dashboard')
def dashboard():
    if 'user_id' not in session:
        return redirect('/login')

    db = get_db()
    cur = db.cursor()
    cur.execute("SELECT * FROM files WHERE user_id=%s", (session['user_id'],))
    files = cur.fetchall()

    return render_template('dashboard.html', files=files)


# ---------- UPLOAD ----------
@app.route('/upload', methods=['POST'])
def upload():
    if 'user_id' not in session:
        return redirect('/login')

    user_id = session['user_id']
    user_key = request.form['decrypt_key']
    file = request.files['file']

    db = get_db()
    cur = db.cursor()

    cur.execute("SELECT key_hash FROM user_keys WHERE user_id=%s", (user_id,))
    stored_hash = cur.fetchone()['key_hash']

    derived_key = derive_fernet_key(user_key)
    if hashlib.sha256(derived_key).hexdigest() != stored_hash:
        return "Invalid encryption key"

    # 🔐 binary-safe read
    raw_data = file.stream.read()
    encrypted = encrypt_data(raw_data, derived_key)

    original_name = file.filename
    random_name = uuid.uuid4().hex[:12] + ".enc"
    file_path = f"{UPLOAD_DIR}/{user_id}/{random_name}"

    if USE_CLOUD:
        s3.put_object(Bucket=BUCKET_NAME, Key=file_path, Body=encrypted)
    else:
        os.makedirs(os.path.dirname(file_path), exist_ok=True)
        with open(file_path, "wb") as f:
            f.write(encrypted)

    cur.execute(
        "INSERT INTO files (user_id, original_filename, s3_key) VALUES (%s,%s,%s)",
        (user_id, original_name, file_path)
    )
    db.commit()

    return redirect('/dashboard')


# ---------- DOWNLOAD ----------
@app.route('/download/<int:file_id>', methods=['POST'])
def download(file_id):
    if 'user_id' not in session:
        return redirect('/login')

    user_id = session['user_id']
    user_key = request.form['decrypt_key']

    db = get_db()
    cur = db.cursor()

    cur.execute("SELECT key_hash FROM user_keys WHERE user_id=%s", (user_id,))
    stored_hash = cur.fetchone()['key_hash']

    cur.execute("SELECT * FROM files WHERE id=%s AND user_id=%s", (file_id, user_id))
    file = cur.fetchone()

    if not file:
        return "File not found"

    if USE_CLOUD:
        encrypted_data = s3.get_object(
            Bucket=BUCKET_NAME, Key=file['s3_key']
        )['Body'].read()
    else:
        with open(file['s3_key'], "rb") as f:
            encrypted_data = f.read()

    # 🔐 Decide encrypted vs decrypted
    if user_key:
        derived_key = derive_fernet_key(user_key)
        if hashlib.sha256(derived_key).hexdigest() != stored_hash:
            return "Invalid encryption key"

        data = decrypt_data(encrypted_data, derived_key)
        download_name = file['original_filename']
    else:
        data = encrypted_data
        base = os.path.splitext(file['original_filename'])[0]
        download_name = base + ".enc"

    stream = io.BytesIO(data)
    stream.seek(0)

    return send_file(
        stream,
        as_attachment=True,
        download_name=download_name,
        mimetype='application/octet-stream'
    )


# ---------- DELETE ----------
@app.route('/delete/<int:file_id>', methods=['POST'])
def delete(file_id):
    if 'user_id' not in session:
        return redirect('/login')

    user_key = request.form['decrypt_key']
    user_id = session['user_id']

    db = get_db()
    cur = db.cursor()

    cur.execute("SELECT key_hash FROM user_keys WHERE user_id=%s", (user_id,))
    stored_hash = cur.fetchone()['key_hash']

    derived_key = derive_fernet_key(user_key)
    if hashlib.sha256(derived_key).hexdigest() != stored_hash:
        return "Invalid encryption key"

    cur.execute("SELECT s3_key FROM files WHERE id=%s AND user_id=%s", (file_id, user_id))
    file = cur.fetchone()

    if not file:
        return "File not found"

    if USE_CLOUD:
        s3.delete_object(Bucket=BUCKET_NAME, Key=file['s3_key'])
    else:
        if os.path.exists(file['s3_key']):
            os.remove(file['s3_key'])

    cur.execute("DELETE FROM files WHERE id=%s", (file_id,))
    db.commit()

    return redirect('/dashboard')


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=True)
