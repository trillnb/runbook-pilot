"""Thin runnable entrypoint for the RunbookPilot CI Eval Harness."""

from __future__ import annotations

import sys

from runbook_pilot.evals.runner import main

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
