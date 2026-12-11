#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Validate references/software_lists.json for cloud-security-vuln-judge-skill.

Usage:
    python scripts/validate_lists.py [path/to/software_lists.json]

Checks:
    - valid JSON with meta/blacklist/whitelist keys
    - each entry has n/scope/cat/r/d/s; scope in {vp, scan, both}
    - alias (if present) is a list of strings
    - date d is "YYYY-MM-DD" or the legacy literal "内置"
    - no case-insensitive duplicate names across n/alias (blacklist vs whitelist
      duplicates are errors; duplicates within the same list are errors too)
Exit code: 0 ok, 1 validation failure, 2 file/usage error.
Stdlib only (Python 3.8+; avoids 3.9+ only syntax for portability).
"""
import json
import re
import sys

DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
VALID_SCOPES = ("vp", "scan", "both")
REQUIRED_KEYS = ("n", "scope", "cat", "r", "d", "s")


def fail(msg, errors):
    errors.append(msg)


def check_entries(entries, list_name, errors, seen):
    if not isinstance(entries, list):
        fail("%s must be a list" % list_name, errors)
        return
    for i, e in enumerate(entries):
        where = "%s[%d]" % (list_name, i)
        if not isinstance(e, dict):
            fail("%s must be an object" % where, errors)
            continue
        for k in REQUIRED_KEYS:
            if k not in e or e[k] is None or (isinstance(e[k], str) and not e[k].strip()):
                fail("%s missing required key '%s'" % (where, k), errors)
        scope = e.get("scope")
        if scope not in VALID_SCOPES:
            fail("%s.scope must be one of %s, got %r" % (where, list(VALID_SCOPES), scope), errors)
        alias = e.get("alias", [])
        if alias is None:
            alias = []
        if not isinstance(alias, list) or any(not isinstance(a, str) or not a.strip() for a in alias):
            fail("%s.alias must be a list of non-empty strings" % where, errors)
            alias = []
        d = e.get("d", "")
        if d != "内置" and not (isinstance(d, str) and DATE_RE.match(d)):
            fail("%s.d must be YYYY-MM-DD or '内置', got %r" % (where, d), errors)
        names = []
        if isinstance(e.get("n"), str):
            names.append(e["n"])
        names.extend([a for a in alias if isinstance(a, str)])
        for nm in names:
            key = nm.strip().lower()
            if not key:
                continue
            if key in seen:
                fail("duplicate name %r (%s already defined in %s)" % (nm, where, seen[key]), errors)
            else:
                seen[key] = where


def main(argv):
    path = argv[1] if len(argv) > 1 else "references/software_lists.json"
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except FileNotFoundError:
        print("[FAIL] file not found: %s" % path)
        return 2
    except json.JSONDecodeError as exc:
        print("[FAIL] invalid JSON: %s" % exc)
        return 1
    errors = []
    for top in ("meta", "blacklist", "whitelist"):
        if top not in data:
            fail("missing top-level key '%s'" % top, errors)
    meta = data.get("meta", {})
    if not isinstance(meta, dict):
        fail("meta must be an object", errors)
    else:
        for k in ("skill", "version", "updated"):
            if k not in meta:
                fail("meta missing key '%s'" % k, errors)
        if "updated" in meta and meta.get("updated") != "内置":
            if not (isinstance(meta.get("updated"), str) and DATE_RE.match(meta["updated"])):
                fail("meta.updated must be YYYY-MM-DD, got %r" % (meta.get("updated"),), errors)
    seen = {}
    check_entries(data.get("blacklist", []), "blacklist", errors, seen)
    check_entries(data.get("whitelist", []), "whitelist", errors, seen)
    if errors:
        print("[FAIL] %d problem(s) in %s:" % (len(errors), path))
        for e in errors:
            print("  - %s" % e)
        return 1
    print("[OK] %s valid (blacklist=%d, whitelist=%d)" % (
        path, len(data.get("blacklist", [])), len(data.get("whitelist", []))))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
