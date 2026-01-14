import datetime

import nvdlib

from config import Config


def fetch_latest_cves(lookback_minutes=None):
    """
    Fetches CVEs published within the last `lookback_minutes`.
    If not provided, uses the default from Config.
    """
    if lookback_minutes is None:
        lookback_minutes = Config.CVE_LOOKBACK_MINUTES

    end_time = datetime.datetime.now()
    start_time = end_time - datetime.timedelta(minutes=lookback_minutes)

    print(
        f"[*] Searching NVD for CVEs published between {start_time.strftime('%Y-%m-%d %H:%M')} and {end_time.strftime('%Y-%m-%d %H:%M')}..."
    )

    try:
        results = nvdlib.searchCVE(
            pubStartDate=start_time,
            pubEndDate=end_time,
            key=Config.NVD_API_KEY,
            verbose=False,
        )
        print(f"[+] Found {len(results)} new CVEs.")
        return results
    except Exception as e:
        print(f"[-] Error fetching from NVD: {e}")
        return []


if __name__ == "__main__":
    cves = fetch_latest_cves(lookback_minutes=500)  
    for cve in cves[:5]:
        print(
            f"- {cve.id}: {cve.score[2] if hasattr(cve, 'score') and len(cve.score) > 2 else 'N/A'}"
        )
