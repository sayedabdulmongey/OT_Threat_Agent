import os

from dotenv import load_dotenv

# Load environment variables from .env file
load_dotenv()


class Config:
    NVD_API_KEY = os.getenv("NVD_API_KEY")
    GOOGLE_API_KEY = os.getenv("GOOGLE_API_KEY")

    # Defaults
    CVE_LOOKBACK_MINUTES = 10  # Default lookback window
    OT_KEYWORDS = [
        "SCADA",
        "PLC",
        "HMI",
        "Siemens",
        "Rockwell",
        "Schneider",
        "Modbus",
        "DNP3",
        "ICS",
        "Industrial",
    ]

    @staticmethod
    def validate():
        if not Config.NVD_API_KEY:
            raise ValueError("Missing NVD_API_KEY in .env file.")
        if not Config.GOOGLE_API_KEY:
            print("WARNING: Missing GOOGLE_API_KEY. Phase 2 (AI Analysis) will fail.")


# Run validation on import
Config.validate()
