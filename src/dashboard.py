import json
import os
from datetime import datetime

import streamlit as st
from streamlit_autorefresh import st_autorefresh

# Page Configuration
st.set_page_config(
    page_title="OT Threat Intel Agent",
    page_icon="🏭",
    layout="wide",
    initial_sidebar_state="expanded",
)

# Custom CSS for "Professional" Look
st.markdown(
    """
<style>
    .main {
        background-color: #0E1117;
    }
    .stMetric {
        background-color: #262730;
        padding: 15px;
        border-radius: 10px;
    }
    div[data-testid="stExpander"] div[role="button"] p {
        font-size: 1.1rem;
        font-weight: bold;
    }
</style>
""",
    unsafe_allow_html=True,
)

# ---------------------------------------------------------
# Sidebar
# ---------------------------------------------------------
with st.sidebar:
    st.image("https://cdn-icons-png.flaticon.com/512/3067/3067451.png", width=100)
    st.title("🛡️ ControlPoint AI")
    st.caption("Industrial Threat Intelligence")

    st.divider()

    st.write("### System Status")
    st.success("●  Agent Active")
    st.info("●  NVD Connection: OK")

    st.divider()

    if st.button("🔄 Refresh Data"):
        st.rerun()

# ---------------------------------------------------------
# Main Content
# ---------------------------------------------------------

st.title("🏭 Operational Technology (OT) Threat Monitor")
st.markdown(
    "Real-time AI analysis of global CVEs filtering for **ICS/SCADA** relevance."
)

# Load Data

# Auto-refresh every 30 seconds
count = st_autorefresh(interval=30 * 1000, limit=None, key="fizzbuzzcounter")

DATA_FILE = "data/ot_threats.json"


@st.cache_data(ttl=30)
def load_data():
    if not os.path.exists(DATA_FILE):
        return []
    try:
        with open(DATA_FILE, "r") as f:
            data = json.load(f)
        return data
    except Exception as e:
        st.error(f"Error loading data: {e}")
        return []


threats = load_data()

# ---------------------------------------------------------
# Metrics Row
# ---------------------------------------------------------
col1, col2, col3, col4 = st.columns(4)


# Helper to normalize CVSS
def get_cvss_score(threat):
    val = threat.get("cvss", 0)
    # Handle Numeric
    try:
        return float(val)
    except:
        pass

    # Handle String mapping for NVD V2/V3 qualitative ratings
    val_str = str(val).upper()
    if "CRITICAL" in val_str:
        return 9.5
    if "HIGH" in val_str:
        return 8.0
    if "MEDIUM" in val_str:
        return 5.5
    if "LOW" in val_str:
        return 2.0
    return 0.0


total_threats = len(threats)
critical_threats = len([t for t in threats if get_cvss_score(t) >= 9.0])
high_threats = len([t for t in threats if 7.0 <= get_cvss_score(t) < 9.0])
today_threats = 0

# Simple today check (assuming ISO format YYYY-MM-DD...)
today = datetime.now().strftime("%Y-%m-%d")
for t in threats:
    if t.get("published", "").startswith(today):
        today_threats += 1

with col1:
    st.metric("Total OT Threats Detected", total_threats)
with col2:
    st.metric("Critical Risks (CVSS 9+)", critical_threats, delta_color="inverse")
with col3:
    st.metric("High Risks (CVSS 7-9)", high_threats, delta_color="inverse")
with col4:
    st.metric("New Today", today_threats)

st.divider()

# ---------------------------------------------------------
# Threat Feed
# ---------------------------------------------------------
st.subheader("🚨 Latest Authenticated Threats")

if not threats:
    st.info("✅ No active OT threats detected. Systems are secure.")
else:
    # Sort by published date (newest first)
    # Be careful with sorting if format varies, but usually ISO is sortable string

    # Create valid DataFrame for display if needed, but iterating is better for custom UI

    for threat in reversed(
        threats
    ):  # Show newest at top (assuming append adds to bottom)
        # Color coding headers based on Severity
        cvss = threat.get("cvss", 0)
        try:
            cvss_val = float(cvss)
        except:
            cvss_val = 0.0

        emoji = "⚠️"
        if cvss_val >= 9.0:
            emoji = "🔥"
        elif cvss_val >= 7.0:
            emoji = "🛑"

        with st.expander(
            f"{emoji} [{threat.get('id')}] - {cvss_val} CVSS - {threat.get('description')[:80]}..."
        ):
            c1, c2 = st.columns([2, 1])

            with c1:
                st.markdown("#### 🧠 AI Analysis")
                st.info(threat.get("ai_analysis", "No analysis provided."))

                st.markdown("**Description:**")
                st.write(threat.get("description"))

            with c2:
                st.markdown("#### ⚙️ Affected Components")
                components = threat.get("affected_components", [])
                if components:
                    for comp in components:
                        st.code(comp, language="text")
                else:
                    st.write("Not specified.")

                st.markdown("#### 📅 Metadata")
                st.write(f"**Published:** {threat.get('published')}")
                st.write(f"**Severity:** {cvss}")

st.divider()
st.caption("© 2026 ControlPoint - AI Division | Data Source: NVD & Gemini Pro")
