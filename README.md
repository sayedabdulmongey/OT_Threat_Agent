# 🛡️ OT Threat Intel Agent

> **Autonomous AI Agent for Industrial Cybersecurity**

## 📖 Overview

In the world of cybersecurity, new vulnerabilities (CVEs) are discovered every minute. For an industrial plant manager, filtering through thousands of "IT" vulnerabilities (like Chrome or Android bugs) to find the one critical "OT" threat (like a PLC firmware flaw) is impossible.

The **OT Threat Intel Agent** solves this by:

1. **Fetching** the latest CVEs from the National Vulnerability Database (NVD).
2. **Analyzing** every single CVE using **Agentic AI (Gemini Pro)**.
3. **Filtering** noise to identify only threats relevant to Operational Technology (OT) and Industrial Control Systems (ICS).
4. **Visualizing** confirmed threats on a live, specialized dashboard.

---

## 🚀 Features

- **Real-time Monitoring**: Polling NVD API for the newest vulnerabilities.
- **AI-Powered "Brain"**: Uses `LangChain` + `Google Gemini` to read CVE descriptions like a human security analyst.
- **Context Awareness**: Distinguishes between a "Siemens HR Portal" bug (IT) and a "Siemens S7-1500" bug (OT).
- **Live Dashboard**: Interactive Streamlit UI for monitoring active threats.
- **Zero Noise**: Filters out 99% of irrelevant IT vulnerabilities.

---

## 🛠️ Architecture

The system follows a 4-stage pipeline:

```mermaid
graph LR
    A[NVD API] -->|Raw CVEs| B(Data Pipeline);
    B -->|JSON| C{AI Brain};
    C -->|It's just Chrome| D[Discard / Log];
    C -->|It's a PLC!| E[OT Threat DB];
    E -->|JSON| F[Streamlit Dashboard];
```

1. **Ingestion (`cve_fetcher.py`)**: Fetches raw data from NVD looking back `X` minutes.
2. **Analysis (`analyzer.py`)**:
   - Instead of simple keyword matching (which causes false positives), we send **every** CVE explanation to an LLM.
   - We inject a "Context Dictionary" of 50+ OT Vendors/Protocols to guide the AI.
   - The AI returns a structured JSON verdict: `is_ot_related: boolean`.
3. **Storage (`data/ot_threats.json`)**: Confirmed threats are appended to a local database.
4. **Visualization (`dashboard.py`)**: A live UI that reads the DB and presents KPIs.

---

## ⚙️ Installation

### Prerequisites

- Python 3.10+
- An NVD API Key (Free)
- A Google Gemini API Key (Free Tier available)

### Setup

1. **Clone the Repository**

   ```bash
   git clone https://github.com/sayedabdulmongey/OT_Threat_Agent.git
   cd OT-Threat-Agent
   ```
2. **Install Dependencies**

   ```bash
   pip install -r requirements.txt
   ```
3. **Configure Environment**
   Create a `.env` file (copy from `.env.example`) and add your keys:

   ```bash
   cp .env.example .env
   ```

   **Edit `.env`**:

   ```ini
   NVD_API_KEY="your_nvd_key"
   GOOGLE_API_KEY="your_gemini_key"
   ```

---

## 🏃 Usage

### 1. Run the Agent (The Backend)

This script fetches new CVEs and analyzes them.

```bash
python3 src/analyzer.py
```

_By default, it looks back 10 minutes. You can adjust `TEST_MINUTES` in the script._

### 2. Launch the Dashboard (The Frontend)

Open a new terminal and run:

```bash
streamlit run src/dashboard.py
```

The dashboard will open at `http://localhost:8501`.

---

## 🧠 The AI Logic (Prompt Engineering)

We use a **Few-Shot / Context-Injecting Prompt** strategy.

**Why not just keywords?**

- _Keyword Approach_: Matches "Siemens" -> Flags "Siemens Website Login Bug" -> **False Positive**.
- _AI Approach_: "This is a cross-site scripting vulnerability in a web portal. It does not affect industrial processes." -> **Dismissed**.

**The Prompt:**

> "You are an expert in Industrial Cybersecurity... Reference these terms as strong indicators (PLC, SCADA, Modbus...)... Ignore standard IT software UNLESS explicitly mentioned in an ICS context."

This allows the agent to "reason" about the impact rather than just grepping for strings.

---

## 📂 File Structure

```
OT_Threat_Agent/
├── data/
│   └── ot_threats.json    # The database of confirmed threats
├── src/
│   ├── analyzer.py        # Main logic: Fetch -> Analyze -> Save
│   ├── config.py          # Settings & API Keys
│   ├── cve_fetcher.py     # NVD API Interface
│   └── dashboard.py       # Streamlit App
├── requirements.txt       # Dependencies
├── .env                   # Secrets (Not committed)
└── README.md              # Documentation
```
