import streamlit as st
import sqlite3
import bcrypt
from datetime import datetime
import pandas as pd

# ---------- PAGE CONFIG ----------
st.set_page_config(page_title="Secure Login System", page_icon="🔐", layout="wide")

# ---------- CUSTOM CSS ----------
st.markdown("""
<style>
.main {
    background-color: #0E1117;
    color: white;
}
.stButton>button {
    background-color: #FF4B4B;
    color: white;
    border-radius: 8px;
    height: 3em;
    width: 100%;
    font-weight: bold;
}
.stTextInput>div>div>input {
    border-radius: 8px;
}
</style>
""", unsafe_allow_html=True)

# ---------- DATABASE SETUP ----------
conn = sqlite3.connect('database.db', check_same_thread=False)
c = conn.cursor()

c.execute('''
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE,
    password TEXT
)
''')

c.execute('''
CREATE TABLE IF NOT EXISTS logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT,
    time TEXT,
    ip TEXT,
    status TEXT,
    suspicious TEXT
)
''')

conn.commit()

# ---------- FUNCTIONS ----------
def add_user(username, password):
    hashed = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt())
    c.execute("INSERT INTO users (username,password) VALUES (?,?)",
              (username, hashed))
    conn.commit()

def login_user(username, password):
    c.execute("SELECT password FROM users WHERE username=?", (username,))
    result = c.fetchone()

    status = "FAIL"
    suspicious = "NO"

    if result:
        stored = result[0]
        if bcrypt.checkpw(password.encode('utf-8'), stored):
            status = "SUCCESS"

    if status == "FAIL":
        suspicious = "YES"

    ip = "LocalHost"

    c.execute("INSERT INTO logs (username,time,ip,status,suspicious) VALUES (?,?,?,?,?)",
              (username, str(datetime.now()), ip, status, suspicious))
    conn.commit()

    return status, suspicious

def get_logs():
    c.execute("SELECT * FROM logs")
    return c.fetchall()

# ---------- HEADER ----------
st.markdown("""
<h1 style='text-align: center; color: #FF4B4B;'>
🔐 Cyber Security Login Monitoring Dashboard
</h1>
""", unsafe_allow_html=True)

# ---------- SIDEBAR ----------
st.sidebar.title("🔧 Navigation")
menu = st.sidebar.radio("Go to", ["Signup", "Login", "Admin Dashboard"])

# ---------- SIGNUP ----------
if menu == "Signup":
    st.subheader("📝 Create Account")

    col1, col2 = st.columns(2)

    with col1:
        username = st.text_input("Username")

    with col2:
        password = st.text_input("Password", type="password")

    if st.button("Signup"):
        try:
            add_user(username, password)
            st.success("✅ Account created successfully!")
        except:
            st.error("❌ Username already exists")

# ---------- LOGIN ----------
elif menu == "Login":
    st.subheader("🔑 User Login")

    col1, col2 = st.columns(2)

    with col1:
        username = st.text_input("Username")

    with col2:
        password = st.text_input("Password", type="password")

    if st.button("Login"):
        with st.spinner("Checking credentials..."):
            status, suspicious = login_user(username, password)

        if status == "SUCCESS":
            st.success("✅ Login Successful")
            st.toast("Welcome back! 🎉")
        else:
            st.error("❌ Login Failed")

        if suspicious == "YES":
            st.warning("⚠️ Suspicious Activity Detected")

# ---------- DASHBOARD ----------
elif menu == "Admin Dashboard":
    st.subheader("📊 Login Activity Dashboard")

    logs = get_logs()

    if logs:
        df = pd.DataFrame(logs, columns=["ID", "User", "Time", "IP", "Status", "Suspicious"])

        # ----- METRICS -----
        col1, col2, col3 = st.columns(3)

        col1.metric("Total Attempts", len(df))
        col2.metric("Failed Logins", len(df[df["Status"] == "FAIL"]))
        col3.metric("Suspicious Activity", len(df[df["Suspicious"] == "YES"]))

        st.markdown("---")

        # ----- TABLE -----
        st.dataframe(df, use_container_width=True)

        st.markdown("---")

        # ----- CHART -----
        st.subheader("📈 Login Status Overview")
        st.bar_chart(df["Status"].value_counts())

    else:
        st.info("No logs available yet.")