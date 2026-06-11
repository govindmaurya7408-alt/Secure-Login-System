from flask import Flask, request, redirect, session, render_template_string, flash
from flask_bcrypt import Bcrypt
import sqlite3
import pyotp
import re

app = Flask(__name__)
app.secret_key = "super_secret_key_change_me"

bcrypt = Bcrypt(app)

# ---------------- DATABASE ---------------- #

def init_db():
    conn = sqlite3.connect("users.db")
    cur = conn.cursor()

    cur.execute("""
    CREATE TABLE IF NOT EXISTS users(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE,
        email TEXT UNIQUE,
        password TEXT,
        otp_secret TEXT
    )
    """)

    conn.commit()
    conn.close()

init_db()

# ---------------- CSS ---------------- #

STYLE = """
<style>
*{
margin:0;
padding:0;
box-sizing:border-box;
font-family:'Segoe UI',sans-serif;
}

body{
min-height:100vh;
display:flex;
justify-content:center;
align-items:center;
background:linear-gradient(135deg,#0f172a,#020617);
overflow:hidden;
}

body::before{
content:'';
position:absolute;
width:300px;
height:300px;
background:#06b6d4;
border-radius:50%;
top:-100px;
left:-100px;
filter:blur(100px);
opacity:.4;
}

body::after{
content:'';
position:absolute;
width:300px;
height:300px;
background:#22c55e;
border-radius:50%;
bottom:-100px;
right:-100px;
filter:blur(100px);
opacity:.4;
}

.card{
width:420px;
padding:35px;
background:rgba(255,255,255,.08);
backdrop-filter:blur(18px);
border:1px solid rgba(255,255,255,.1);
border-radius:20px;
box-shadow:0 8px 32px rgba(0,0,0,.3);
position:relative;
z-index:2;
}

.logo{
font-size:60px;
text-align:center;
margin-bottom:10px;
}

h2,h1{
color:white;
text-align:center;
margin-bottom:20px;
}

input{
width:100%;
padding:14px;
margin-bottom:15px;
border:none;
border-radius:12px;
background:rgba(255,255,255,.1);
color:white;
font-size:15px;
}

input::placeholder{
color:#cbd5e1;
}

button{
width:100%;
padding:14px;
border:none;
border-radius:12px;
background:#06b6d4;
color:white;
font-size:16px;
cursor:pointer;
transition:.3s;
}

button:hover{
transform:translateY(-2px);
}

a{
color:#38bdf8;
text-decoration:none;
}

.link{
margin-top:15px;
text-align:center;
}

.msg{
text-align:center;
color:#f87171;
margin-bottom:15px;
}

p{
color:#cbd5e1;
text-align:center;
line-height:1.8;
}

.logout{
background:#ef4444;
}
</style>
"""

# ---------------- REGISTER PAGE ---------------- #

REGISTER_PAGE = STYLE + """
<div class="card">
<div class="logo">🔐</div>

<h2>Create Account</h2>

{% with messages=get_flashed_messages() %}
{% if messages %}
<div class="msg">{{ messages[0] }}</div>
{% endif %}
{% endwith %}

<form method="POST">
<input type="text" name="username" placeholder="Username" required>
<input type="email" name="email" placeholder="Email Address" required>
<input type="password" name="password" placeholder="Password" required>

<button type="submit">Register</button>
</form>

<div class="link">
<a href="/login">Already have an account?</a>
</div>
</div>
"""

# ---------------- LOGIN PAGE ---------------- #

LOGIN_PAGE = STYLE + """
<div class="card">
<div class="logo">🛡️</div>

<h2>Secure Login</h2>

{% with messages=get_flashed_messages() %}
{% if messages %}
<div class="msg">{{ messages[0] }}</div>
{% endif %}
{% endwith %}

<form method="POST">
<input type="text" name="username" placeholder="Username" required>
<input type="password" name="password" placeholder="Password" required>

<button type="submit">Login</button>
</form>

<div class="link">
<a href="/register">Create Account</a>
</div>
</div>
"""

# ---------------- OTP PAGE ---------------- #

VERIFY_PAGE = STYLE + """
<div class="card">
<div class="logo">📲</div>

<h2>Two Factor Authentication</h2>

{% with messages=get_flashed_messages() %}
{% if messages %}
<div class="msg">{{ messages[0] }}</div>
{% endif %}
{% endwith %}

<form method="POST">
<input type="text" name="otp" placeholder="Enter OTP" required>

<button type="submit">Verify OTP</button>
</form>
</div>
"""

# ---------------- DASHBOARD ---------------- #

DASHBOARD_PAGE = STYLE + """
<div class="card">

<div class="logo">🚀</div>

<h1>Welcome {{username}}</h1>

<p>
✔ bcrypt Password Hashing<br>
✔ SQL Injection Protection<br>
✔ Session Management<br>
✔ Two Factor Authentication<br>
✔ Secure Authentication System
</p>

<br>

<a href="/logout">
<button class="logout">Logout</button>
</a>

</div>
"""

# ---------------- ROUTES ---------------- #

@app.route("/")
def home():
    return redirect("/login")

@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "POST":

        username = request.form["username"].strip()
        email = request.form["email"].strip()
        password = request.form["password"]

        if not re.match(r'^[A-Za-z0-9_]{3,20}$', username):
            flash("Invalid Username")
            return redirect("/register")

        if len(password) < 8:
            flash("Password must be at least 8 characters")
            return redirect("/register")

        hashed = bcrypt.generate_password_hash(password).decode("utf-8")

        secret = pyotp.random_base32()

        try:
            conn = sqlite3.connect("users.db")
            cur = conn.cursor()

            cur.execute(
                "INSERT INTO users(username,email,password,otp_secret) VALUES(?,?,?,?)",
                (username, email, hashed, secret)
            )

            conn.commit()
            conn.close()

            flash("Registration Successful")
            return redirect("/login")

        except:
            flash("Username or Email already exists")

    return render_template_string(REGISTER_PAGE)

@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        username = request.form["username"]
        password = request.form["password"]

        conn = sqlite3.connect("users.db")
        cur = conn.cursor()

        cur.execute(
            "SELECT * FROM users WHERE username=?",
            (username,)
        )

        user = cur.fetchone()
        conn.close()

        if user and bcrypt.check_password_hash(user[3], password):

            session["temp_user"] = user[0]

            totp = pyotp.TOTP(user[4])
            otp = totp.now()

            print("\n====================")
            print("OTP:", otp)
            print("====================\n")

            return redirect("/verify")

        flash("Invalid Credentials")

    return render_template_string(LOGIN_PAGE)

@app.route("/verify", methods=["GET", "POST"])
def verify():

    if "temp_user" not in session:
        return redirect("/login")

    if request.method == "POST":

        otp = request.form["otp"]

        conn = sqlite3.connect("users.db")
        cur = conn.cursor()

        cur.execute(
            "SELECT otp_secret,username FROM users WHERE id=?",
            (session["temp_user"],)
        )

        data = cur.fetchone()
        conn.close()

        secret = data[0]
        username = data[1]

        totp = pyotp.TOTP(secret)

        if totp.verify(otp):

            session["user"] = username
            session.pop("temp_user")

            return redirect("/dashboard")

        flash("Invalid OTP")

    return render_template_string(VERIFY_PAGE)

@app.route("/dashboard")
def dashboard():

    if "user" not in session:
        return redirect("/login")

    return render_template_string(
        DASHBOARD_PAGE,
        username=session["user"]
    )

@app.route("/logout")
def logout():
    session.clear()
    return redirect("/login")

if __name__ == "__main__":
    app.run(debug=True)