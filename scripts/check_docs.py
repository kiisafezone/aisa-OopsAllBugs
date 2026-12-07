#!/usr/bin/env python3
"""Regression checks for repository facts documented in Markdown files."""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path
from urllib.parse import unquote, urlsplit


def _read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return ""


def _report_basename(root: Path) -> str:
    source = _read(root / "scripts" / "aisa_common.py")
    match = re.search(r'^REPORT_BASENAME\s*=\s*["\']([^"\']+)["\']', source, re.M)
    return match.group(1) if match else ""


def _license_family(license_text: str) -> tuple[str, str]:
    if re.search(r"Apache License\s+Version 2\.0", license_text, re.I):
        return "Apache-2.0", "Apache_2.0"
    if re.search(r"MIT License", license_text, re.I):
        return "MIT", "MIT"
    return "", ""


def _markdown_links(content: str):
    pattern = r"!?(?:\[([^\]]*)\])\((?:<([^>]+)>|([^\s)]+))(?:\s+[^)]*)?\)"
    for match in re.finditer(pattern, content):
        target = (match.group(2) or match.group(3) or "").strip()
        if target:
            yield target


def check_repo(root: Path) -> list[str]:
    root = root.resolve()
    errors: list[str] = []
    readme = _read(root / "README.md")
    license_text = _read(root / "LICENSE")
    family, badge_token = _license_family(license_text)

    if not family:
        errors.append("LICENSE: could not identify a supported SPDX license family")
    badge = re.search(r"License-([A-Za-z0-9_.-]+)-", readme)
    if not badge or not badge_token or badge.group(1) != badge_token:
        errors.append("README.md: license badge does not match LICENSE")

    section = re.search(r"^## License\s*(.*?)(?=^## |\Z)", readme, re.M | re.S)
    section_text = section.group(1).lower() if section else ""
    if family == "Apache-2.0":
        section_matches = "apache license 2.0" in section_text or "apache-2.0" in section_text
    elif family == "MIT":
        section_matches = "mit license" in section_text
    else:
        section_matches = False
    if not section_matches:
        errors.append("README.md: License section does not match LICENSE")

    skill = _read(root / "SKILL.md")
    frontmatter = skill.split("---", 2)
    if len(frontmatter) == 3:
        license_field = re.search(r"^license:\s*(.+)$", frontmatter[1], re.M)
        if license_field and family and license_field.group(1).strip() != family:
            errors.append("SKILL.md: license field does not match LICENSE")

    old_owner = "the" + "cl16"
    for path in root.rglob("*"):
        if (
            not path.is_file()
            or ".git" in path.parts
            or path.suffix in {".zip", ".pyc", ".png", ".jpg", ".jpeg", ".gif"}
        ):
            continue
        content = _read(path)
        if content and old_owner in content and path.name != "CHANGELOG.md":
            errors.append(f"{path.relative_to(root)}: contains obsolete GitHub owner reference")

    basename = _report_basename(root)
    if not basename:
        errors.append("scripts/aisa_common.py: REPORT_BASENAME is missing")
    allowed = {f"{basename}.{ext}" for ext in ("md", "html", "json")} if basename else set()
    filename_pattern = re.compile(r"\b[\w.-]+-report\.(?:md|html|json)\b")
    for path in root.rglob("*.md"):
        if ".git" in path.parts:
            continue
        for filename in filename_pattern.findall(_read(path)):
            if filename not in allowed:
                errors.append(f"{path.relative_to(root)}: non-canonical report filename {filename}")

    if re.search(r"\b\d+\+?\s+tests?\b", readme, re.I):
        errors.append(
            "README.md: remove hard-coded test counts; describe how to run the suite instead"
        )

    for path in root.rglob("*.md"):
        if ".git" in path.parts:
            continue
        for target in _markdown_links(_read(path)):
            parsed = urlsplit(target)
            if parsed.scheme or target.startswith("#") or target.startswith("//"):
                continue
            relative = unquote(parsed.path)
            if not relative:
                continue
            resolved = (path.parent / relative).resolve()
            try:
                resolved.relative_to(root)
            except ValueError:
                errors.append(f"{path.relative_to(root)}: link escapes repository: {target}")
                continue
            if not resolved.exists():
                errors.append(f"{path.relative_to(root)}: broken relative link: {target}")

    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent)
    args = parser.parse_args()
    errors = check_repo(args.root)
    if errors:
        print("\n".join(f"ERROR: {item}" for item in errors), file=sys.stderr)
        return 1
    print("Documentation consistency checks passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
