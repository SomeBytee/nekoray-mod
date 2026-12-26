#!/usr/bin/env python3
"""Pre-push / pre-release guard for Nekoray 2.28-mod.

Born from 2026-12-26, when three separate release failures landed in one
morning. Each check below maps to one of them, so none can recur silently:

1. Patch generated without --binary  -> CI restore lost all 255 flag PNGs,
   ninja died on res/flags/ca.png (mod16 runs #13/#15/#16).
2. Engine embedded as base64 Qt resources -> nekoray.exe ballooned to
   12.7 MB and Windows Defender flagged it (mod16, fixed in mod17).
3. CI ZIP missing the proxifyre/ folder -> Split would have no engine
   (mod17 CI ZIP; covered by the in-app Download engine button, so this
   is a warning, not a failure, when that button exists in the source).
4. ndisrd.sys bundled in the ZIP -> free tier has no redistribution
   rights for the Windows Packet Filter driver; it must stay
   download-on-install only.

Usage:
    release_guard.py --patch patches/nekoray-2.28-mod17.patch \
                     --zip dist/nekoray-2.28-mod17-windows64.zip \
                     --tree repo-stage

Any subset of --patch / --zip / --tree may be given. Exit code 1 if any
FAIL, 0 otherwise (warnings do not fail).
"""
import argparse
import pathlib
import re
import sys
import zipfile

EXE_MAX_BYTES = 8_500_000          # mod9: 6.4 MB, mod17: 6.7 MB, mod16: 12.7 MB
MIN_BINARY_PATCHES = 200           # flag PNGs alone are 255

fails, warns, oks = [], [], []


def check_patch(path: pathlib.Path) -> None:
    text = path.read_bytes()
    n = text.count(b"GIT binary patch")
    if n >= MIN_BINARY_PATCHES:
        oks.append(f"patch: {n} binary patches (flags will restore in CI)")
    else:
        fails.append(
            f"patch: only {n} binary patches — regenerate with "
            f"`git diff HEAD --binary` or CI loses the flag PNGs")
    if b"res/flags/ca.png" in text:
        oks.append("patch: res/flags/ca.png present")
    else:
        fails.append("patch: res/flags/ca.png missing — CI build will die in ninja")
    added = [ln for ln in text.splitlines() if ln.startswith(b"+")]
    if any(b".b64" in ln and b"proxifyre" in ln.lower() for ln in added):
        warns.append("patch: adds proxifyre .b64 — confirm nothing is embedded")


def check_zip(path: pathlib.Path) -> None:
    with zipfile.ZipFile(path) as z:
        names = z.namelist()
        exe = [i for i in z.infolist() if i.filename.endswith("nekoray.exe")]
        if not exe:
            fails.append("zip: nekoray.exe not found")
        elif exe[0].file_size <= EXE_MAX_BYTES:
            oks.append(f"zip: nekoray.exe {exe[0].file_size:,} B (normal profile)")
        else:
            fails.append(
                f"zip: nekoray.exe {exe[0].file_size:,} B > {EXE_MAX_BYTES:,} B — "
                "embedded payload? Defender will likely flag it (mod16 lesson)")
        if any("proxifyre/ProxiFyre.exe" in n for n in names):
            oks.append("zip: proxifyre/ engine folder present")
        else:
            warns.append(
                "zip: no proxifyre/ folder — OK only if the in-app "
                "Download engine button is in this build (CI ZIP case)")
        if any(n.lower().endswith("ndisrd.sys") for n in names):
            fails.append("zip: ndisrd.sys bundled — no redistribution rights, remove it")
        else:
            oks.append("zip: no ndisrd.sys bundled (driver stays download-on-install)")


def check_tree(root: pathlib.Path) -> None:
    cmake = (root / "CMakeLists.txt").read_text(errors="replace") \
        if (root / "CMakeLists.txt").exists() else ""
    for qrc in sorted(root.rglob("*.qrc")):
        body = qrc.read_text(errors="replace")
        if ".b64" not in body:
            continue
        rel = qrc.relative_to(root).as_posix()
        if qrc.name in cmake:
            fails.append(f"tree: {rel} embeds .b64 payloads AND is linked in CMakeLists")
        else:
            warns.append(f"tree: {rel} embeds .b64 payloads but is not linked "
                         "(dead file — delete it so it can't be re-linked by accident)")
    if not any(".b64" in q.read_text(errors="replace") and q.name in cmake
               for q in root.rglob("*.qrc")):
        oks.append("tree: no linked .b64 payload resources")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--patch", type=pathlib.Path)
    ap.add_argument("--zip", type=pathlib.Path)
    ap.add_argument("--tree", type=pathlib.Path)
    args = ap.parse_args()
    if args.patch:
        check_patch(args.patch)
    if args.zip:
        check_zip(args.zip)
    if args.tree:
        check_tree(args.tree)
    for line in oks:
        print(f"  OK    {line}")
    for line in warns:
        print(f"  WARN  {line}")
    for line in fails:
        print(f"  FAIL  {line}")
    print("RESULT:", "FAIL — do not push/release" if fails else "PASS")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
