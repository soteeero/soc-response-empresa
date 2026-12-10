"""SOC Response Actions for Microsoft Defender: disable_user (only writes the approved request; the response agent executes it)."""
from approved_response_common import run

if __name__ == "__main__":
    run("disable_user")
