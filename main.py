import streamlit as st
import pandas as pd
import numpy as np
import random
import json
import os
import cv2
import bcrypt
import altair as alt
import time
import smtplib
import uuid
from email.mime.text import MIMEText
from datetime import datetime
from sklearn.ensemble import RandomForestClassifier, IsolationForest

USER_FILE="users.json"
FACE_FOLDER="faces"

if not os.path.exists(FACE_FOLDER):
    os.makedirs(FACE_FOLDER)

# -----------------------------
# USER DATABASE
# -----------------------------

def load_users():
    if os.path.exists(USER_FILE):
        with open(USER_FILE,"r") as f:
            return json.load(f)
    return {}

def save_users(users):
    with open(USER_FILE,"w") as f:
        json.dump(users,f)

# -----------------------------
# PASSWORD SECURITY
# -----------------------------

def hash_password(password):
    return bcrypt.hashpw(password.encode(),bcrypt.gensalt()).decode()

def check_password(password,hashed):
    return bcrypt.checkpw(password.encode(),hashed.encode())

# -----------------------------
# FACE CAPTURE
# -----------------------------

def capture_face(username):

    face_cascade=cv2.CascadeClassifier(
        cv2.data.haarcascades+"haarcascade_frontalface_default.xml"
    )

    cap=cv2.VideoCapture(0)
    ret,frame=cap.read()
    cap.release()

    if not ret:
        return False

    gray=cv2.cvtColor(frame,cv2.COLOR_BGR2GRAY)
    faces=face_cascade.detectMultiScale(gray,1.3,5)

    if len(faces)>0:
        (x,y,w,h)=faces[0]
        face=gray[y:y+h,x:x+w]
        face=cv2.resize(face,(100,100))
        np.save(f"{FACE_FOLDER}/{username}.npy",face)
        return True

    return False

# -----------------------------
# FACE VERIFY
# -----------------------------

def verify_face(username):

    saved=np.load(f"{FACE_FOLDER}/{username}.npy")

    face_cascade=cv2.CascadeClassifier(
        cv2.data.haarcascades+"haarcascade_frontalface_default.xml"
    )

    cap=cv2.VideoCapture(0)
    ret,frame=cap.read()
    cap.release()

    gray=cv2.cvtColor(frame,cv2.COLOR_BGR2GRAY)
    faces=face_cascade.detectMultiScale(gray,1.3,5)

    if len(faces)==0:
        return False

    (x,y,w,h)=faces[0]
    face=gray[y:y+h,x:x+w]
    face=cv2.resize(face,(100,100))

    diff=np.mean((saved-face)**2)

    return diff<2000

# -----------------------------
# REGISTER
# -----------------------------

def register():

    st.title("Admin Registration")

    username=st.text_input("Username")
    password=st.text_input("Password",type="password")

    if st.button("Register"):

        users=load_users()

        if username in users:
            st.error("User already exists")

        else:

            users[username]=hash_password(password)
            save_users(users)

            st.info("Look at camera for face capture")

            if capture_face(username):
                st.success("Registration successful")

# -----------------------------
# LOGIN
# -----------------------------

def login():

    st.title("Admin Login")

    username=st.text_input("Username")
    password=st.text_input("Password",type="password")

    if st.button("Login"):

        users=load_users()

        if username in users and check_password(password,users[username]):

            if verify_face(username):

                st.session_state.auth=True
                st.session_state.admin=username
                st.rerun()

            else:
                st.error("Face authentication failed")

        else:
            st.error("Invalid credentials")

# -----------------------------
# AWS / AZURE CONNECT
# -----------------------------

def aws_connect():

    st.subheader("Connect AWS Account")

    access=st.text_input("AWS Access Key")
    secret=st.text_input("AWS Secret Key",type="password")

    if st.button("Connect AWS"):

        if access and secret:

            st.success("AWS Connected")
            st.session_state.aws=True

def azure_connect():

    st.subheader("Connect Azure Account")

    tenant=st.text_input("Tenant ID")
    client=st.text_input("Client ID")

    if st.button("Connect Azure"):

        if tenant and client:

            st.success("Azure Connected")
            st.session_state.azure=True

# -----------------------------
# CLOUD LOG GENERATOR
# -----------------------------

def generate_logs():

    users=["aws_admin","aws_dev","azure_user"]

    emails={
        "aws_admin":"aws_admin@gmail.com",
        "aws_dev":"aws_dev@gmail.com",
        "azure_user":"azure_user@gmail.com"
    }

    actions=["Upload","Download","Delete","GetObject"]

    files=["customer_db.csv","salary.xlsx","report.pdf","image.png"]

    regions=["India","USA","Germany","Russia"]

    user=random.choice(users)

    return pd.DataFrame([{

        "user":user,
        "email":emails[user],
        "action":random.choice(actions),
        "file":random.choice(files),
        "bytes":int(10**random.uniform(3,7)),
        "region":random.choice(regions),
        "time":datetime.utcnow()

    }])

# -----------------------------
# LEAK DETECTION
# -----------------------------

def detect_leak(df):

    df["sensitive"]=df["file"].str.contains("salary|customer|db")

    X=pd.DataFrame({

        "bytes":np.log1p(df["bytes"]),
        "sensitive":df["sensitive"].astype(int),
        "download":(df["action"]=="Download").astype(int)

    })

    y=((df["sensitive"])&(df["bytes"]>500000)).astype(int)

    rf=RandomForestClassifier()
    rf.fit(X,y)

    iso=IsolationForest()
    iso.fit(X)

    df["leak"]=(rf.predict(X)==1)|(iso.predict(X)==-1)

    return df

# -----------------------------
# AI EXPLANATION
# -----------------------------

def ai_explanation(row):

    return f"""
AI Security Assistant Report

User '{row['user']}' performed '{row['action']}' 
on file '{row['file']}' from region '{row['region']}'.

The file appears sensitive and the data transfer
size is unusually large.

This behaviour indicates possible
data exfiltration.

Recommended Actions
• Verify login activity
• Audit file access logs
• Restrict suspicious user
"""

# -----------------------------
# EMAIL ALERT
# -----------------------------

def send_email_alert(receiver_email,message):

    sender="yourgmail@gmail.com"
    password="your_app_password"

    msg=MIMEText(message)

    msg["Subject"]="⚠ Security Alert"
    msg["From"]=sender
    msg["To"]=receiver_email

    try:

        server=smtplib.SMTP("smtp.gmail.com",587)
        server.starttls()
        server.login(sender,password)
        server.sendmail(sender,receiver_email,msg.as_string())
        server.quit()

        st.success(f"Alert sent to {receiver_email}")

    except Exception as e:

        st.error("Email failed")

# -----------------------------
# SECURITY DASHBOARD
# -----------------------------

def security_dashboard(df):

    st.subheader("Security Dashboard")

    col1,col2,col3=st.columns(3)

    col1.metric("Total Events",len(df))
    col2.metric("Detected Leaks",df["leak"].sum())
    col3.metric("Users",df["user"].nunique())

    st.subheader("User Activity")

    chart=alt.Chart(df).mark_bar().encode(
        x="user:N",
        y="count()",
        color="action:N"
    )

    st.altair_chart(chart,use_container_width=True)

    st.subheader("Region Activity")

    chart2=alt.Chart(df).mark_arc().encode(
        theta="count()",
        color="region:N"
    )

    st.altair_chart(chart2,use_container_width=True)

# -----------------------------
# MONITORING
# -----------------------------

def monitoring():

    st.title("Cloud Data Leakage Detection System")

    cloud=st.sidebar.selectbox(
        "Connect Cloud",
        ["None","AWS","Azure"]
    )

    if cloud=="AWS":
        aws_connect()

    if cloud=="Azure":
        azure_connect()

    df=pd.DataFrame()
    placeholder=st.empty()

    if st.button("Start Monitoring"):

        for i in range(20):

            new_log=generate_logs()
            df=pd.concat([df,new_log])
            df=detect_leak(df)

            placeholder.dataframe(df)

            time.sleep(1)

    leaks = df[df["leak"] == True]

    if not leaks.empty:

        st.error("⚠ Suspicious Activity Detected")

        for index, row in leaks.iterrows():

            explanation = ai_explanation(row)

            st.warning(explanation)

            unique_key=f"alert_{uuid.uuid4()}"

            if st.button(
                f"Send Alert to {row['user']}",
                key=unique_key
            ):

                send_email_alert(
                    row["email"],
                    explanation
                )

    if not df.empty:
        security_dashboard(df)

# -----------------------------
# CONTROLLER
# -----------------------------

if "auth" not in st.session_state:
    st.session_state.auth=False

menu=st.sidebar.selectbox("Menu",["Login","Register"])

if st.session_state.auth:

    monitoring()

else:

    if menu=="Login":
        login()

    if menu=="Register":
        register()