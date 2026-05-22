from flask import Flask, render_template, request, redirect, session, send_file
import sqlite3, os
import bcrypt
from cryptography.fernet import Fernet

import random

# RSA imports
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes

app = Flask(__name__)
app.secret_key = "secretkey"

# create folders
if not os.path.exists("encrypted"):
    os.makedirs("encrypted")

# ---------------- RSA KEY GENERATION ---------------- #

def generate_rsa_keys():
    if not os.path.exists("private_key.pem"):
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048
        )

        public_key = private_key.public_key()

        with open("private_key.pem", "wb") as f:
            f.write(private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption()
            ))

        with open("public_key.pem", "wb") as f:
            f.write(public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo
            ))
def get_files():
    conn = sqlite3.connect("database.db")
    cur = conn.cursor()

    if session["role"] == "admin":
        cur.execute("SELECT * FROM files")
    else:
        cur.execute("SELECT * FROM files WHERE user_id=?", (session["user_id"],))

    files = cur.fetchall()
    conn.close()
    return files




def get_logs():
    conn = sqlite3.connect("database.db")
    cur = conn.cursor()
    cur.execute("SELECT * FROM logs")
    logs = cur.fetchall()
    conn.close()
    return logs

def load_keys():
    with open("private_key.pem", "rb") as f:
        private_key = serialization.load_pem_private_key(f.read(), password=None)

    with open("public_key.pem", "rb") as f:
        public_key = serialization.load_pem_public_key(f.read())

    return private_key, public_key


# ---------------- DATABASE ---------------- #

def init_db():
    conn = sqlite3.connect("database.db")
    cur = conn.cursor()

    cur.execute("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT, password BLOB, role TEXT)")
    cur.execute("CREATE TABLE IF NOT EXISTS files (id INTEGER PRIMARY KEY, user_id INT, filename TEXT, filepath TEXT, aes_key BLOB)")
    cur.execute("CREATE TABLE IF NOT EXISTS logs (id INTEGER PRIMARY KEY, user_id INT, action TEXT, time TIMESTAMP DEFAULT CURRENT_TIMESTAMP)")

    conn.commit()
    conn.close()

init_db()

generate_rsa_keys()


# ---------------- AUTH ---------------- #

@app.route("/", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]

        conn = sqlite3.connect("database.db")
        cur = conn.cursor()
        cur.execute("SELECT * FROM users WHERE username=?", (username,))
        user = cur.fetchone()

        if user and bcrypt.checkpw(password.encode(), user[2]):
            session["user_id"] = user[0]
            session["role"] = user[3]

            cur.execute("INSERT INTO logs(user_id, action) VALUES (?,?)", (user[0], "Login"))
            conn.commit()

            return redirect("/dashboard")

        return "Login Failed"

    return render_template("login.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form["username"]
        password = bcrypt.hashpw(request.form["password"].encode(), bcrypt.gensalt())
        role = request.form["role"]

        conn = sqlite3.connect("database.db")
        cur = conn.cursor()
        cur.execute("INSERT INTO users(username,password,role) VALUES (?,?,?)", (username, password, role))
        conn.commit()
        conn.close()

        return redirect("/")

    return render_template("register.html")


# ---------------- DASHBOARD ---------------- #

@app.route("/dashboard")
def dashboard():
    if "user_id" not in session:
        return redirect("/")

    conn = sqlite3.connect("database.db")
    cur = conn.cursor()

    # FILE ACCESS CONTROL
    if session["role"] == "admin":
        cur.execute("SELECT * FROM files")
    else:
        cur.execute("SELECT * FROM files WHERE user_id=?", (session["user_id"],))

    files = cur.fetchall()

    # LOG ACCESS CONTROL
    if session["role"] == "admin":
        cur.execute("SELECT * FROM logs")
        logs = cur.fetchall()
    else:
        logs = []   # user cannot see logs

    return render_template("dashboard.html", files=files, logs=logs, role=session["role"],message=None)

# ---------------- UPLOAD ---------------- #

@app.route("/upload", methods=["POST"])
def upload():
    file = request.files["file"]
    data = file.read()

    private_key, public_key = load_keys()

    # AES encryption
    aes_key = Fernet.generate_key()
    fernet = Fernet(aes_key)
    encrypted_data = fernet.encrypt(data)

    # RSA encrypt AES key
    encrypted_key = public_key.encrypt(
        aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    path = "encrypted/" + file.filename + ".enc"
    with open(path, "wb") as f:
        f.write(encrypted_data)

    conn = sqlite3.connect("database.db")
    cur = conn.cursor()

    cur.execute("INSERT INTO files(user_id,filename,filepath,aes_key) VALUES (?,?,?,?)",
                (session["user_id"], file.filename, path, encrypted_key))

    cur.execute("INSERT INTO logs(user_id, action) VALUES (?,?)", (session["user_id"], "Upload"))

    conn.commit()
    conn.close()

    return render_template("dashboard.html", 
                       files=get_files(), 
                       logs=get_logs(), 
                       message="File encrypted successfully 🔐")


# ---------------- DOWNLOAD ---------------- #

@app.route("/download/<int:file_id>")
def download(file_id):
    conn = sqlite3.connect("database.db")
    cur = conn.cursor()

    cur.execute("SELECT * FROM files WHERE id=?", (file_id,))
    file = cur.fetchone()

    path = file[3]
    encrypted_key = file[4]

    private_key, public_key = load_keys()

    # RSA decrypt AES key
    aes_key = private_key.decrypt(
        encrypted_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    with open(path, "rb") as f:
        encrypted_data = f.read()

    fernet = Fernet(aes_key)
    decrypted = fernet.decrypt(encrypted_data)

    temp_path = "temp_" + file[2]
    with open(temp_path, "wb") as f:
        f.write(decrypted)
    
    user_id = session.get("user_id")  # safe access

    if user_id:
        cur.execute("INSERT INTO logs(user_id, action) VALUES (?,?)", 
                (user_id, "Download"))
    
    
    
    conn.commit()

    return send_file(temp_path, as_attachment=True)

@app.route("/share/<int:file_id>", methods=["GET", "POST"])
def share(file_id):
    conn = sqlite3.connect("database.db")
    cur = conn.cursor()

    cur.execute("SELECT * FROM files WHERE id=?", (file_id,))
    file = cur.fetchone()

    if not file:
        return "File not found ❌"

    # expired check
    if file[7] == 1:
        return render_template("linkexp.html")

    if request.method == "POST":
        entered_otp = request.form["otp"]

        # correct OTP
        if entered_otp == file[5]:
            return render_template("shared_view.html", filename=file[2], file_id=file[0])

        else:
            attempts = file[6] + 1

            if attempts >= 3:
                cur.execute("UPDATE files SET expired=1 WHERE id=?", (file_id,))
                conn.commit()
                return render_template("expired.html")

            cur.execute("UPDATE files SET attempts=? WHERE id=?", (attempts, file_id))
            conn.commit()

            return render_template("otp.html", error="Wrong OTP ❌")

    return render_template("otp.html")

@app.route("/generate_link/<int:file_id>")
def generate_link(file_id):

    otp = str(random.randint(1000, 9999))  # 4-digit OTP

    conn = sqlite3.connect("database.db")
    cur = conn.cursor()

    cur.execute("UPDATE files SET otp=?, attempts=0, expired=0 WHERE id=?",
                (otp, file_id))

    conn.commit()
    conn.close()

    link = f"{request.host_url}share/{file_id}"

    return render_template("share.html", link=link, otp=otp)

@app.route("/delete/<int:file_id>")
def delete_file(file_id):

    # 🔒 Only admin allowed
    if "user_id" not in session or session.get("role") != "admin":
        return "Access Denied ❌"

    conn = sqlite3.connect("database.db")
    cur = conn.cursor()

    # Get file path
    cur.execute("SELECT filepath FROM files WHERE id=?", (file_id,))
    file = cur.fetchone()

    if file:
        path = file[0]

        # Delete file from folder
        if os.path.exists(path):
            os.remove(path)

        # Delete from DB
        cur.execute("DELETE FROM files WHERE id=?", (file_id,))

        # Log action
        cur.execute("INSERT INTO logs(user_id, action) VALUES (?,?)",
                    (session["user_id"], f"Deleted file {file_id}"))

    conn.commit()
    conn.close()

    return redirect("/dashboard")

app.run(debug=True)