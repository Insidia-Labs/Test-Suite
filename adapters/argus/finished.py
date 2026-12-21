"""Exit 0 when Argus's --json report says its scan finished, 1 otherwise.

Usage: finished.py <argus-scan.json>
Argus exits 2 both for a finished-but-inconclusive scan and for a crash; its own
execution_status tells them apart.
"""

import json
import sys

if __name__ == "__main__":
    with open(sys.argv[1]) as handle:
        sys.exit(json.load(handle).get("execution_status") != "complete")
