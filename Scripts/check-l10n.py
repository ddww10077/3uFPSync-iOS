#!/usr/bin/env python3
"""Fails CI when a new L("...") string is missing a translation or when
printf placeholders in a translation no longer match the Chinese key."""
import glob
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
L10N = os.path.join(ROOT, "Shared", "L10n.swift")


def unescape(value: str) -> str:
    return (value.replace('\\"', '"').replace("\\n", "\n")
                 .replace("\\t", "\t").replace("\\\\", "\\"))


def swift_sources():
    files = []
    for pattern in ("FPSync/**/*.swift", "Shared/**/*.swift",
                    "FPSyncWidgets/**/*.swift", "FPSyncTunnel/**/*.swift"):
        files.extend(glob.glob(os.path.join(ROOT, pattern), recursive=True))
    return sorted(f for f in files if os.path.abspath(f) != os.path.abspath(L10N))


def extract_keys():
    keys = set()
    string_re = re.compile(r'L\("((?:[^"\\]|\\.)*)"')
    for path in swift_sources():
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
        for match in string_re.finditer(text):
            keys.add(unescape(match.group(1)))
    return keys


def parse_tables():
    with open(L10N, encoding="utf-8") as handle:
        lines = handle.read().splitlines()
    tables = {}
    current = None
    entry_re = re.compile(r'^\s*"((?:[^"\\]|\\.)*)"\s*:\s*"((?:[^"\\]|\\.)*)"\s*,?\s*$')
    for line in lines:
        m = re.match(r'^\s*"([A-Za-z-]+)"\s*:\s*\[\s*$', line)
        if m and m.group(1) not in ("zh-Hans",):
            current = m.group(1)
            tables[current] = {}
            continue
        if current:
            if re.match(r"^\s*\],?\s*$", line):
                current = None
                continue
            e = entry_re.match(line)
            if e:
                tables[current][unescape(e.group(1))] = unescape(e.group(2))
    return tables


FORMAT_RE = re.compile(r"%(?:\d+\$)?[-+0 #]*\d*(?:\.\d+)?(?:hh|h|ll|l|z|t)?[@dfuxs]")


def placeholders(text: str):
    return FORMAT_RE.findall(text)


def main() -> int:
    required_languages = ["zh-Hant", "en", "ja", "ko", "es", "ar"]
    keys = extract_keys()
    tables = parse_tables()
    problems = []
    for lang in required_languages:
        if lang not in tables:
            problems.append(f"missing language table: {lang}")
            continue
        table = tables[lang]
        missing = sorted(keys - set(table))
        for key in missing:
            problems.append(f"[{lang}] missing translation for L(\"{key}\")")
        for key, value in table.items():
            if key not in keys:
                continue
            if placeholders(key) != placeholders(value):
                problems.append(
                    f"[{lang}] placeholder mismatch for \"{key}\": "
                    f"{placeholders(key)} != {placeholders(value)}")
    if problems:
        print("L10n check failed:")
        for problem in problems:
            print("  -", problem)
        print(f"\n{len(problems)} problem(s). Add translations to Shared/L10n.swift.")
        return 1
    print(f"L10n check passed: {len(keys)} keys × {len(required_languages)} languages")
    return 0


if __name__ == "__main__":
    sys.exit(main())
