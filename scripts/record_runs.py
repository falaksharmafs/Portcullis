"""Deprecated alias for scripts/run_matrix.py.

record_runs.py used to keep its own list of firewall configs; that is how config
names drifted between scripts. It now just forwards to run_matrix.py, which uses
the single registry in portcullis.firewall.registry and the resumable store.

    python scripts/record_runs.py --models groq/llama-3.3-70b --configs baseline,L3
"""

from __future__ import annotations

import sys

import run_matrix

if __name__ == "__main__":
    sys.exit(run_matrix.main(sys.argv[1:]))
