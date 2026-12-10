"""SOC Response Actions for Microsoft Defender: quarantine_file (only writes the approved request; the response agent executes it)."""
from approved_response_common import run

if __name__ == "__main__":
    run("quarantine_file")
