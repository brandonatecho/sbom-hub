#!/usr/bin/env python3
"""Poll Dependency-Track until the named projects have components, then check their tags.
usage: assert-inventory.py NAME [NAME...]        env: SBOMHUB_DTRACK_URL, SBOMHUB_DTRACK_API_KEY
Optionally EXPECT_VULNS=name1,name2 requires those projects to have at least one vulnerability.
Optionally EXPECT_TAGS='name=tag1,tag2;name2=tag' asserts exact (sorted, lower-cased) tag sets."""
import json, os, sys, time, urllib.request

url = os.environ["SBOMHUB_DTRACK_URL"].rstrip("/")
key = os.environ["SBOMHUB_DTRACK_API_KEY"]
names = sys.argv[1:]
vulns_expected = [n for n in os.environ.get("EXPECT_VULNS", "").split(",") if n]
expect = {}
for part in filter(None, os.environ.get("EXPECT_TAGS", "").split(";")):
    n, _, tags = part.partition("=")
    expect[n] = sorted(t.lower() for t in tags.split(","))


def projects():
    req = urllib.request.Request(f"{url}/api/v1/project?pageSize=100", headers={"X-Api-Key": key})
    with urllib.request.urlopen(req, timeout=30) as r:
        return {p["name"]: p for p in json.load(r)}


rows = {}
for _ in range(36):  # up to ~3 minutes: Dependency-Track processes uploads asynchronously
    ps = projects()
    rows = {n: ((ps.get(n) or {}).get("metrics") or {}).get("components") for n in names}
    vulns = {n: ((ps.get(n) or {}).get("metrics") or {}).get("vulnerabilities") for n in names}
    if all(rows.values()) and all(vulns.get(n) for n in vulns_expected):
        break
    time.sleep(5)

failed = False
for n in names:
    tags = sorted(t["name"] for t in (projects().get(n) or {}).get("tags", []))
    print(f"{n:16} components={rows[n]} vulnerabilities={vulns.get(n)} tags={tags}")
    if n in vulns_expected and not vulns.get(n):
        print(f"  FAIL: {n} should have vulnerabilities (OSV data not applied?)", file=sys.stderr)
        failed = True
    if not rows[n]:
        print(f"  FAIL: {n} has no components", file=sys.stderr)
        failed = True
    if n in expect and tags != expect[n]:
        print(f"  FAIL: {n} tags {tags} != {expect[n]}", file=sys.stderr)
        failed = True
sys.exit(1 if failed else 0)
