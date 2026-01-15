import json
import time

from langchain_core.output_parsers import JsonOutputParser
from langchain_core.prompts import PromptTemplate
from langchain_google_genai import ChatGoogleGenerativeAI
from pydantic import BaseModel, Field

from config import Config


# Define the expected JSON structure for the LLM output
class ThreatAnalysis(BaseModel):
    is_ot_related: bool = Field(
        description="True if the vulnerability affects Operational Technology (OT) or Industrial Control Systems (ICS), False otherwise."
    )
    risk_summary: str = Field(
        description="A brief explanation of why this is a risk to industrial operations. If not OT related, explain why."
    )
    affected_components: list[str] = Field(
        description="List of specific OT components mentioned (e.g., 'Siemens S7-1200', 'Modbus TCP')."
    )


def analyze_cve_batch(cve_list):
    """
    Analyzes a list of CVEs.
    1. Pre-filters by keyword.
    2. Sends potentially relevant ones to Gemini for deep analysis.
    """

    analyzed_threats = []

    # Setup LangChain
    if not Config.GOOGLE_API_KEY:
        print("[-] Skipping AI Analysis: No Google API Key found.")
        return []

    llm = ChatGoogleGenerativeAI(
        model="gemini-2.5-flash", google_api_key=Config.GOOGLE_API_KEY, temperature=0
    )

    parser = JsonOutputParser(pydantic_object=ThreatAnalysis)

    prompt = PromptTemplate(
        template="""
        You are an expert in Industrial Cybersecurity (OT/ICS).
        Your job is to analyze the following CVE description and determine if it poses a threat to factory environments, critical infrastructure, or industrial control systems.

        Ignore standard IT software (e.g., Firefox, Chrome, Android, WordPress, Office) UNLESS they are explicitly mentioned as part of an HMI or Scada environment context.
        
        Reference these terms as strong indicators of OT relevance (but use your judgement):
        {ot_keywords}

        CVE ID: {cve_id}
        Description: {description}
        Source: {source_id}

        Format your response as a valid JSON object.
        {format_instructions}
        """,
        input_variables=["cve_id", "description", "source_id", "ot_keywords"],
        partial_variables={"format_instructions": parser.get_format_instructions()},
    )

    chain = prompt | llm | parser

    for i, cve in enumerate(cve_list):
        if i > 0 and i % 8 == 0:
            print("[*] Rate limiting: Sleeping for 60 seconds...")
            time.sleep(60)

        description = getattr(cve, "descriptions", [])
        desc_text = description[0].value if description else ""
        source_id = cve.sourceIdentifier

        try:
            response = chain.invoke(
                {
                    "cve_id": cve.id,
                    "description": desc_text,
                    "source_id": source_id,
                    "ot_keywords": ", ".join(Config.OT_KEYWORDS),
                }
            )

            if response["is_ot_related"]:
                threat_entry = {
                    "id": cve.id,
                    "cvss": cve.score[2]
                    if hasattr(cve, "score") and len(cve.score) > 2
                    else "Unknown",
                    "description": desc_text,
                    "published": str(cve.published),
                    "ai_analysis": response["risk_summary"],
                    "affected_components": response["affected_components"],
                }
                analyzed_threats.append(threat_entry)

        except Exception as e:
            print(f"[-] Error analyzing {cve.id}: {e}")

    return analyzed_threats


def save_threats_to_file(new_threats, filename="data/ot_threats.json"):
    """
    Saves the analyzed threats to a JSON file, appending to existing data.
    Avoids duplicates based on CVE ID.
    """
    if not new_threats:
        return

    try:
        try:
            with open(filename, "r") as f:
                existing_data = json.load(f)
        except (FileNotFoundError, json.JSONDecodeError):
            existing_data = []

        existing_ids = {entry["id"] for entry in existing_data}

        added_count = 0
        for threat in new_threats:
            if threat["id"] not in existing_ids:
                existing_data.append(threat)
                added_count += 1

        with open(filename, "w") as f:
            json.dump(existing_data, f, indent=4)

        print(f"[+] Successfully saved {added_count} new threats to {filename}.")

    except Exception as e:
        print(f"[-] Error saving to file: {e}")


if __name__ == "__main__":
    import datetime

    from cve_fetcher import fetch_latest_cves


    while True:
        try:
            TEST_MINUTES = 10
            print(
                f"\n[-] [{datetime.datetime.now()}] Fetching CVEs (Last {TEST_MINUTES} minutes)..."
            )
            cves = fetch_latest_cves(lookback_minutes=TEST_MINUTES)

            if not cves:
                print("No new CVEs found.")
            else:
                print(f"[+] Found {len(cves)} new CVEs. Running Analysis...")

                # Optional: specific Print Summary
                for cve in cves:
                    print(f"   - {cve.id} : {cve.sourceIdentifier}")

                results = analyze_cve_batch(cves)

                if results:
                    print(f"\n[+] Final OT Threat Report ({len(results)} threats):")
                    print(json.dumps(results, indent=2))
                    save_threats_to_file(results)
                    print("[+] Saved to DB.")

            print("[*] Sleeping for 10 minutes...")
            time.sleep(600)

        except KeyboardInterrupt:
            print("\n[!] Stopping Agent.")
            break
        except Exception as e:
            print(f"[-] Error in main loop: {e}")
            time.sleep(60)
