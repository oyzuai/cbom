#!/usr/bin/env python3
"""Pack the planted browser scripts, without running them."""

from pathlib import Path

HERE = Path(__file__).resolve().parent

for case in ("planted", "clean"):
    lines = (HERE / "src" / "cipher-marks" / f"{case}.js").read_bytes().splitlines()
    script = b"".join(line.strip() for line in lines if not line.startswith(b"//"))
    page = b"<!doctype html><title>Cipher example</title><script>" + script + b"</script>\n"
    (HERE / "built" / f"cipher-marks-{case}.html").write_bytes(page)
