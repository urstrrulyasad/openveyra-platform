#!/usr/bin/env python3
"""Portable source hygiene: UTF-8, LF, final newline and no trailing whitespace."""
import pathlib,sys
root=pathlib.Path(__file__).resolve().parents[1]
errors=[]
for directory in ("agent/src","collector/src","enterprise/src","benchmark/src","console/src","tools","tests","runtime","deploy"):
    for p in (root/directory).rglob("*"):
        if not p.is_file() or p.suffix not in {".java",".py",".sh",".ts",".mjs",".css",".yaml",".yml",".xml",".sql",".html",".properties"}:continue
        raw=p.read_bytes()
        try:text=raw.decode("utf-8")
        except UnicodeDecodeError:errors.append(f"{p.relative_to(root)}: invalid UTF-8");continue
        if "\r" in text or not text.endswith("\n"):errors.append(f"{p.relative_to(root)}: line ending")
        if any(line!=line.rstrip() for line in text.splitlines()):errors.append(f"{p.relative_to(root)}: trailing whitespace")
if errors:print("\n".join(errors));sys.exit(1)
print("Source hygiene checks passed")
