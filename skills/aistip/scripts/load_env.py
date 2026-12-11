#!/usr/bin/env python3
"""Check whether API key env vars are present (never print secret values)."""

from __future__ import annotations

import os
import sys


def main() -> int:
    key = os.environ.get("AISTIP_API_KEY") or os.environ.get("TIP_API_KEY")
    print("AISTIP_API_KEY_set=" + ("yes" if key else "no"))
    if not key:
        print(
            "Missing API key. Ask the user to provide one and export AISTIP_API_KEY, "
            "then run: aistip init -k <key>",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
