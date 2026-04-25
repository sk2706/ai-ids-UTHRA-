import streamlit as st
import time
import pandas as pd
import matplotlib.pyplot as plt
import streamlit.components.v1 as components

from packet_sniffer import (
    start_sniffing,
    get_traffic_data,
    get_blocked_ips,
    get_packet_rate,
    get_blockchain_logs,
    trigger_demo_attack,
    trigger_suspicious_site
)

from model import train_model

# -----------------------------
# PAGE CONFIG
# -----------------------------
st.set_page_config(layout="wide")

st.title("🛡 AI-Based Intrusion Detection & Prevention System")

# -----------------------------
# DEMO BUTTONS
# -----------------------------
colA, colB = st.columns(2)

with colA:
    if st.button("🚀 Simulate Attack"):
        trigger_demo_attack()

with colB:
    if st.button("⚠ Simulate Suspicious Site"):
        trigger_suspicious_site()

st.caption("Real-Time Detection with Live Packet Capture + Blockchain Logging")

# -----------------------------
# START SNIFFER
# -----------------------------
INTERFACE = "Wi-Fi"

if "started" not in st.session_state:
    start_sniffing(INTERFACE)
    st.session_state.started = True
    st.session_state.history = []
    st.session_state.last_attack = 0

# -----------------------------
# GET DATA
# -----------------------------
traffic = get_traffic_data()
rate = get_packet_rate()
blocked = get_blocked_ips()

normal = traffic["Normal"]
attack = traffic["Attack"]

# -----------------------------
# 🚨 ALERT SYSTEM (POPUP + SOUND)
# -----------------------------
new_attack = attack > st.session_state.last_attack
st.session_state.last_attack = attack

if new_attack and attack > 0:

    # 🔴 BIG CENTER POPUP
    st.markdown("""
    <style>
    @keyframes blink {
        0% {opacity: 1;}
        50% {opacity: 0.3;}
        100% {opacity: 1;}
    }
    .alert-box {
        animation: blink 1s infinite;
    }
    </style>

    <div class="alert-box" style="
        position: fixed;
        top: 25%;
        left: 50%;
        transform: translate(-50%, -50%);
        background-color: red;
        color: white;
        padding: 30px;
        font-size: 30px;
        font-weight: bold;
        border-radius: 10px;
        z-index: 9999;
        text-align: center;
        box-shadow: 0px 0px 30px red;
    ">
    🚨 ATTACK DETECTED 🚨
    </div>
    """, unsafe_allow_html=True)

    # 🔊 SOUND ALERT (LOUD BEEP)
    components.html("""
    <script>
    var context = new (window.AudioContext || window.webkitAudioContext)();

    function beep(){
        var oscillator = context.createOscillator();
        var gainNode = context.createGain();

        oscillator.type = "square";
        oscillator.frequency.value = 1200;

        oscillator.connect(gainNode);
        gainNode.connect(context.destination);

        oscillator.start();

        gainNode.gain.exponentialRampToValueAtTime(
            0.00001, context.currentTime + 1
        );

        oscillator.stop(context.currentTime + 1);
    }

    beep();
    </script>
    """, height=0)

# -----------------------------
# THREAT LEVEL
# -----------------------------
total = normal + attack

if total == 0:
    threat = "🟢 LOW"
else:
    ratio = attack / total
    if ratio > 0.6:
        threat = "🔴 CRITICAL"
    elif ratio > 0.3:
        threat = "🟠 HIGH"
    elif ratio > 0.1:
        threat = "🟡 MEDIUM"
    else:
        threat = "🟢 LOW"

# -----------------------------
# METRICS
# -----------------------------
col1, col2, col3, col4 = st.columns(4)

col1.metric("Normal Traffic", normal)
col2.metric("Attack Traffic", attack)
col3.metric("Packet Rate", rate)
col4.metric("Threat Level", threat)

# -----------------------------
# HISTORY
# -----------------------------
st.session_state.history.append({
    "Normal": normal,
    "Attack": attack
})

st.session_state.history = st.session_state.history[-30:]
df = pd.DataFrame(st.session_state.history)

# -----------------------------
# GRAPH
# -----------------------------
st.subheader("📈 Traffic Analysis Over Time")

fig, ax = plt.subplots()
ax.plot(df["Normal"], label="Normal", color="green", linewidth=2)
ax.plot(df["Attack"], label="Attack", color="red", linewidth=2)
ax.set_title("Real-Time Traffic Monitoring")
ax.legend()
ax.grid(True)

st.pyplot(fig)

# -----------------------------
# PIE CHART
# -----------------------------
st.subheader("📊 Traffic Distribution")

fig2, ax2 = plt.subplots()
ax2.pie(
    [normal, attack],
    labels=["Normal", "Attack"],
    autopct="%1.1f%%",
    colors=["green", "red"],
    startangle=90
)
ax2.axis("equal")

st.pyplot(fig2)

# -----------------------------
# MODEL
# -----------------------------
st.subheader("🤖 Model Evaluation")

if "model_trained" not in st.session_state:
    model, acc, cm = train_model()
    st.session_state.accuracy = acc
    st.session_state.cm = cm
    st.session_state.model_trained = True

st.write(f"Accuracy: {st.session_state.accuracy * 100:.2f}%")

# -----------------------------
# BLOCKED IP
# -----------------------------
st.subheader("🚫 Blocked IPs")

if blocked:
    st.table(pd.DataFrame(blocked, columns=["Blocked IP"]))
else:
    st.write("No blocked IPs")

# -----------------------------
# LOGS
# -----------------------------
st.subheader("🔗 Blockchain Logs")

logs = get_blockchain_logs()
st.text_area("Logs", logs, height=200)

# -----------------------------
# AUTO REFRESH
# -----------------------------
time.sleep(2)
st.rerun()