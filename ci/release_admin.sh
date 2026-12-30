#!/usr/bin/env bash
# Apply release_admin.txt directives to EXISTING releases
# (rename-all / bug / prerelease / promote / delete). Idempotent.
# delete <tag>: delete ONLY that exact release + its tag;
# absent = logged no-op. Never a wildcard/prefix match.
# Env in: GH_TOKEN, GITHUB_REPOSITORY. Mock-testable: put a fake
# `gh` first in PATH. All logic lives here, NOT in the workflow.
set -euo pipefail
python3 - <<'PYEOF'
import json, os, re, subprocess, sys

REPO = os.environ["GITHUB_REPOSITORY"]  # owner/repo
TAG_RE = re.compile(r"^v?(2\.28-mod(\d+))$")

def gh(*args, check=True):
    r = subprocess.run(["gh", "api", *args],
                       capture_output=True, text=True)
    if check and r.returncode != 0:
        print(f"::error::gh api {' '.join(args)} failed:\n{r.stderr}")
        sys.exit(1)
    return r

def fetch_releases():
    # --paginate + --jq '.[]' streams one JSON object per line
    out = gh("--paginate", f"repos/{REPO}/releases?per_page=100",
             "--jq", ".[]").stdout
    return [json.loads(l) for l in out.splitlines() if l.strip()]

def fetch_latest_tag():
    r = gh(f"repos/{REPO}/releases/latest", "--jq", ".tag_name",
           check=False)
    return r.stdout.strip() if r.returncode == 0 else None

# ---- parse directives -------------------------------------
# rename-all | bug <tag> | prerelease <tag> | promote <tag> | delete <tag>
rename_all, want = False, {}   # tag -> {kind, prerelease, latest}
with open("release_admin.txt", encoding="utf-8") as f:
    for n, raw in enumerate(f, 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if parts == ["rename-all"]:
            rename_all = True
            continue
        if len(parts) != 2 or parts[0] not in ("bug", "prerelease", "promote", "delete"):
            print(f"::error::release_admin.txt:{n}: bad directive {raw.strip()!r}")
            sys.exit(1)
        kind, tag = parts
        if not TAG_RE.match(tag):
            print(f"::error::release_admin.txt:{n}: bad tag {tag!r} (want 2.28-mod<N>)")
            sys.exit(1)
        if tag in want:
            print(f"::error::release_admin.txt:{n}: conflicting/duplicate directive for {tag}")
            sys.exit(1)
        want[tag] = {"kind": kind,
                     "prerelease": kind in ("bug", "prerelease"),
                     "latest": kind == "promote"}
print(f"Directives: rename_all={rename_all}, " +
      ", ".join(f"{v['kind']} {t}" for t, v in want.items()))

def title_for(version, kind, prerelease):
    if kind == "bug":
        return f"Nekoray {version} — BUG (PRE-RELEASE)"
    if prerelease:
        return f"Nekoray {version} — PRE-RELEASE"
    return f"Nekoray {version}"

releases = fetch_releases()
by_tag = {r["tag_name"]: r for r in releases}
latest_now = fetch_latest_tag()
print(f"Found {len(releases)} releases; current latest: {latest_now}")

# ---- build the plan ---------------------------------------
plan, errors = [], []   # (phase, modnum, release, fields, label)
seen = set()
deleted_tags = set()
for tag, w in want.items():
    if w["kind"] == "delete":
        # Exact tag only (no v-prefix variant): safe/idempotent.
        r = by_tag.get(tag)
        if r is None:
            print(f"OK    delete {tag}: no such release, no-op")
        else:
            print(f"DELETE {tag}: release id={r['id']} name={r['name']!r}")
            gh("--method", "DELETE", f"repos/{REPO}/releases/{r['id']}")
            print(f"      -> release {tag} deleted")
        # Delete the exact git tag too if present (404 = no-op).
        ref = gh(f"repos/{REPO}/git/refs/tags/{tag}", check=False)
        if ref.returncode == 0:
            gh("--method", "DELETE", f"repos/{REPO}/git/refs/tags/{tag}")
            print(f"      -> tag {tag} deleted")
        else:
            print(f"OK    delete {tag}: tag absent, no-op")
        deleted_tags.add(tag)
        seen.add(tag)
        continue
    r = by_tag.get(tag) or by_tag.get("v" + tag)
    if r is None:
        errors.append(f"{tag}: no such release (directive skipped)")
        continue
    if r["draft"]:
        errors.append(f"{tag}: release is a draft, not touching it")
        continue
    seen.add(r["tag_name"])
    version = TAG_RE.match(r["tag_name"]).group(1)
    fields = {"name": title_for(version, w["kind"], w["prerelease"]),
              "prerelease": w["prerelease"]}
    if w["latest"]:
        fields["make_latest"] = "true"   # API: string, not bool
    phase = 2 if w["kind"] == "promote" else 0  # promote LAST
    plan.append((phase, int(TAG_RE.match(r["tag_name"]).group(2)),
                 r, fields, f"{w['kind']} {tag}"))
if rename_all:
    for r in releases:
        m = TAG_RE.match(r["tag_name"])
        if not m or r["tag_name"] in seen:
            if not m:
                print(f"SKIP {r['tag_name']}: not a 2.28-mod tag")
            continue
        if r["draft"]:
            print(f"SKIP {r['tag_name']}: draft")
            continue
        # Title follows the release's CURRENT flag; flags untouched.
        fields = {"name": title_for(m.group(1), None, r["prerelease"])}
        plan.append((1, int(m.group(2)), r, fields,
                     f"rename {r['tag_name']}"))
plan.sort(key=lambda x: (x[0], x[1]))

# ---- apply (PATCH only what differs) ----------------------
for _, _, r, fields, label in plan:
    args = []
    if fields.get("name") != r["name"]:
        args += ["-f", f"name={fields['name']}"]
    if "prerelease" in fields and fields["prerelease"] != r["prerelease"]:
        args += ["-F", f"prerelease={str(fields['prerelease']).lower()}"]
    if fields.get("make_latest") and latest_now != r["tag_name"]:
        args += ["-f", "make_latest=true"]
    if not args:
        print(f"OK    {label}: already {r['name']!r} "
              f"prerelease={r['prerelease']}, no change")
        continue
    print(f"PATCH {label}: {r['name']!r} prerelease={r['prerelease']} "
          f"-> {fields}")
    out = gh("--method", "PATCH",
             f"repos/{REPO}/releases/{r['id']}", *args,
             "--jq", "{tag_name,name,prerelease,html_url}").stdout
    print(f"      -> {out.strip()}")
    if fields.get("make_latest"):
        latest_now = r["tag_name"]
for e in errors:
    print(f"::error::{e}")

# ---- verify final state -----------------------------------
print("\nFinal state (sorted by mod number; GitHub page itself "
      "stays in creation-date order):")
final = {r["tag_name"]: r for r in fetch_releases()}
rows = []
for tag, r in final.items():
    m = TAG_RE.match(tag)
    if m:
        rows.append((int(m.group(2)), tag, r))
for _, tag, r in sorted(rows):
    badge = "PRE-RELEASE" if r["prerelease"] else "stable"
    print(f"  {tag:<14} {badge:<12} {r['name']}")
latest_final = fetch_latest_tag()
print(f"Latest release now: {latest_final}")
promotes = [t for t, w in want.items() if w["latest"]]
if promotes:
    top = max(promotes, key=lambda t: int(TAG_RE.match(t).group(2)))
    if latest_final not in (top, "v" + top):
        errors.append(f"latest is {latest_final}, expected {top}")
for tag in deleted_tags:
    if tag in final:
        errors.append(f"{tag}: still present after delete")
    else:
        print(f"Verified delete {tag}: absent")
for tag, w in want.items():
    if w["kind"] == "delete":
        continue
    r = final.get(tag) or final.get("v" + tag)
    if r and r["prerelease"] != w["prerelease"]:
        errors.append(f"{tag}: prerelease={r['prerelease']}, "
                      f"expected {w['prerelease']}")
if errors:
    print("\n".join(f"::error::{e}" for e in errors))
    sys.exit(1)
print("release-admin: all directives applied and verified.")
PYEOF
