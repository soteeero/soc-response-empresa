"""SOC Response Actions for Microsoft Defender: restore_file (only writes the approved request; the response agent executes it)."""
from approved_response_common import run

if __name__ == "__main__":
    run("restore_file")
