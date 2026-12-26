#!/usr/bin/env python3
"""Copy one upstream GitHub Release (v1.0.7 unless RELEASE_TAG says otherwise)
into this fork, 1:1.

What "1:1" means here:
  * git tag created at the exact same commit upstream's tag points to;
  * release title, body, prerelease flag identical;
  * the fork's "Latest" badge follows upstream's latest release;
  * every asset downloaded from upstream, verified against upstream's sha256
    digest, and uploaded with the same file name and content type.
Idempotent: existing tag / release / assets are checked and reused.

Environment variables:
  GH_TOKEN / GITHUB_TOKEN   token with write access to the fork (Actions provides it)
  UPSTREAM_REPO             default soci-art/3uFPSync-iOS
  TARGET_REPO               default ddww10077/3uFPSync-iOS
  RELEASE_TAG               default v1.0.7
  DRY_RUN=1                 print the plan only, write nothing
"""
import hashlib
import json
import os
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request

API = os.environ.get("GITHUB_API_BASE", "https://api.github.com")
UPLOADS = os.environ.get("GITHUB_UPLOADS_BASE", "https://uploads.github.com")
TOKEN = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN") or ""
UPSTREAM = os.environ.get("UPSTREAM_REPO", "soci-art/3uFPSync-iOS")
TARGET = os.environ.get("TARGET_REPO", "ddww10077/3uFPSync-iOS")
TAG = os.environ.get("RELEASE_TAG", "v1.0.7")
DRY_RUN = os.environ.get("DRY_RUN") == "1"
UA = "release-mirror"


def q(s):
    return urllib.parse.quote(s, safe="")


def request(method, path, payload=None, base=API, raw_body=None, headers=None):
    """Returns (status, parsed_json_or_None); never raises on HTTP status."""
    url = path if path.startswith("http") else base + path
    h = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28", "User-Agent": UA}
    if TOKEN:
        h["Authorization"] = "Bearer " + TOKEN
    if headers:
        h.update(headers)
    data = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        h["Content-Type"] = "application/json"
    elif raw_body is not None:
        data = raw_body
    req = urllib.request.Request(url, data=data, headers=h, method=method)
    try:
        with urllib.request.urlopen(req, timeout=900) as resp:
            status, body = resp.status, resp.read()
    except urllib.error.HTTPError as e:
        status, body = e.code, e.read()
    parsed = None
    if body:
        try:
            parsed = json.loads(body.decode("utf-8", "replace"))
        except ValueError:
            parsed = None
    return status, parsed, body


def must(status, ok, what, body=b""):
    if status not in ok:
        hint = ""
        if status == 403 and b"Resource not accessible" in body:
            hint = ("\n  -> token lacks write access: set Settings > Actions > General > "
                    "Workflow permissions to 'Read and write permissions'")
        raise SystemExit(f"FAILED: {what} (HTTP {status}){hint}")


def resolve_tag_commit(sha):
    """Dereference annotated tags until a commit object is reached."""
    for _ in range(5):
        st, obj, _ = request("GET", f"/repos/{UPSTREAM}/git/tags/{sha}")
        if st != 200:
            return sha  # lightweight tag: sha already points at a commit
        sha = obj["object"]["sha"]
    return sha


def download(url, dest, digest, size):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    h = hashlib.sha256()
    n = 0
    with urllib.request.urlopen(req, timeout=900) as resp, open(dest, "wb") as f:
        while True:
            chunk = resp.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
            f.write(chunk)
            n += len(chunk)
    sha = h.hexdigest()
    if n != size:
        raise SystemExit(f"FAILED: {url}: downloaded {n} bytes, upstream says {size}")
    if digest and digest != "sha256:" + sha:
        raise SystemExit(f"FAILED: {url}: sha256 {sha} != upstream digest {digest}")
    return sha


def main():
    if not TOKEN and not DRY_RUN:
        raise SystemExit("GH_TOKEN / GITHUB_TOKEN is not set")

    st, rel, _ = request("GET", f"/repos/{UPSTREAM}/releases/tags/{q(TAG)}")
    if st == 404:
        raise SystemExit(f"FAILED: upstream release {TAG} not found")
    must(st, (200,), f"fetch upstream release {TAG}")
    st, up_latest, _ = request("GET", f"/repos/{UPSTREAM}/releases/latest")
    must(st, (200,), "fetch upstream latest release")
    latest_tag = up_latest["tag_name"]
    st, ref, _ = request("GET", f"/repos/{UPSTREAM}/git/ref/tags/{q(TAG)}")
    must(st, (200,), f"fetch upstream tag {TAG}")
    tag_obj = ref.get("object") or {}
    sha = tag_obj.get("sha")
    if tag_obj.get("type") == "tag":
        sha = resolve_tag_commit(sha)

    print(f"Upstream {UPSTREAM} release {TAG}: '{rel['name']}', tag -> {sha}, "
          f"{len(rel['assets'])} asset(s), upstream latest={latest_tag}")

    if DRY_RUN:
        for a in rel["assets"]:
            print(f"  (dry-run) asset {a['name']} ({a['size']} bytes, {a.get('content_type')}, {a.get('digest')})")
        print("Dry run finished, nothing was written.")
        return

    # 0. the tag's commit must exist in the fork
    st, _, _ = request("GET", f"/repos/{TARGET}/git/commits/{sha}")
    must(st, (200,), f"upstream tag commit {sha} is missing in {TARGET}")

    # 1. tag at the exact upstream commit
    st, fref, _ = request("GET", f"/repos/{TARGET}/git/ref/tags/{q(TAG)}")
    if st == 404:
        st, _, body = request("POST", f"/repos/{TARGET}/git/refs", {"ref": f"refs/tags/{TAG}", "sha": sha})
        must(st, (201,), f"create tag {TAG} in {TARGET}", body)
        print(f"  + tag {TAG} -> {sha}")
    elif st == 200:
        got = (fref.get("object") or {}).get("sha")
        if got != sha:
            raise SystemExit(f"FAILED: tag {TAG} already exists in {TARGET} at {got}, upstream is {sha}")
        print(f"  = tag {TAG} -> {sha}")
    else:
        must(st, (200, 404), f"lookup tag {TAG} in {TARGET}")

    # 2. release
    want = {
        "name": rel["name"],
        "body": rel.get("body") or "",
        "draft": bool(rel.get("draft")),
        "prerelease": bool(rel.get("prerelease")),
        "make_latest": "true" if TAG == latest_tag else "false",
    }
    st, ex, _ = request("GET", f"/repos/{TARGET}/releases/tags/{q(TAG)}")
    if st == 404:
        payload = dict(want, tag_name=TAG, target_commitish=sha)
        st, ex, body = request("POST", f"/repos/{TARGET}/releases", payload)
        must(st, (201,), f"create release {TAG} in {TARGET}", body)
        print(f"  + release {TAG} created (id {ex['id']})")
    elif st == 200:
        patch = {}
        if ex.get("name") != want["name"]:
            patch["name"] = want["name"]
        if (ex.get("body") or "") != want["body"]:
            patch["body"] = want["body"]
        if bool(ex.get("prerelease")) != want["prerelease"]:
            patch["prerelease"] = want["prerelease"]
        if bool(ex.get("draft")) != want["draft"]:
            patch["draft"] = want["draft"]
        if patch:
            st, ex, body = request("PATCH", f"/repos/{TARGET}/releases/{ex['id']}", patch)
            must(st, (200,), f"update release {TAG}", body)
            print(f"  ~ release {TAG} updated: {sorted(patch)}")
        else:
            print(f"  = release {TAG} exists (id {ex['id']})")
    else:
        must(st, (200, 404), f"lookup release {TAG} in {TARGET}")

    # 3. assets
    st, existing, _ = request("GET", f"/repos/{TARGET}/releases/{ex['id']}/assets?per_page=100")
    must(st, (200,), f"list assets of {TAG}")
    have = {a["name"]: a for a in existing}
    up_assets = {a["name"]: a for a in rel["assets"]}
    extra = sorted(set(have) - set(up_assets))
    if extra:
        print(f"  note: fork release has assets upstream does not: {extra}")
    with tempfile.TemporaryDirectory() as td:
        for a in rel["assets"]:
            name = a["name"]
            if name in have:
                ha = have[name]
                if ha.get("size") != a["size"]:
                    raise SystemExit(f"FAILED: {TAG}/{name} exists with size {ha.get('size')}, upstream is {a['size']}")
                if ha.get("digest") and a.get("digest") and ha["digest"] != a["digest"]:
                    raise SystemExit(f"FAILED: {TAG}/{name} digest differs from upstream")
                print(f"  = asset {name} ({a['size']} bytes)")
                continue
            dest = os.path.join(td, "asset.bin")
            digest = a.get("digest")
            sha256 = download(a["browser_download_url"], dest, digest, a["size"])
            raw = open(dest, "rb").read()
            os.remove(dest)
            st, up, body = request(
                "POST", f"/repos/{TARGET}/releases/{ex['id']}/assets?name={q(name)}",
                base=UPLOADS, raw_body=raw,
                headers={"Content-Type": a.get("content_type") or "application/octet-stream"})
            must(st, (201,), f"upload {TAG}/{name}", body)
            if up.get("size") != a["size"]:
                raise SystemExit(f"FAILED: uploaded {name} size {up.get('size')} != {a['size']}")
            if digest and up.get("digest") and up["digest"] != digest:
                raise SystemExit(f"FAILED: uploaded {name} digest {up['digest']} != {digest}")
            print(f"  + asset {name} ({a['size']} bytes, sha256 {sha256[:16]}...)")

    # 4. verification pass: fork vs upstream
    print("Verifying fork release against upstream ...")
    st, fr, _ = request("GET", f"/repos/{TARGET}/releases/tags/{q(TAG)}")
    must(st, (200,), f"re-fetch fork release {TAG}")
    errors = []
    if fr.get("name") != rel["name"]:
        errors.append("title differs")
    if (fr.get("body") or "") != (rel.get("body") or ""):
        errors.append("body differs")
    if bool(fr.get("prerelease")) != bool(rel.get("prerelease")):
        errors.append("prerelease flag differs")
    if bool(fr.get("draft")) != bool(rel.get("draft")):
        errors.append("draft flag differs")
    got_assets = {a["name"]: a for a in fr.get("assets", [])}
    if set(got_assets) != set(up_assets):
        errors.append(f"asset set differs: missing={sorted(set(up_assets) - set(got_assets))} "
                      f"extra={sorted(set(got_assets) - set(up_assets))}")
    for name, want_a in up_assets.items():
        ga = got_assets.get(name)
        if ga is None:
            continue
        if ga.get("size") != want_a["size"]:
            errors.append(f"{name}: size differs")
        if ga.get("content_type") != want_a.get("content_type"):
            errors.append(f"{name}: content_type {ga.get('content_type')} != {want_a.get('content_type')}")
        if want_a.get("digest") and ga.get("digest") and ga["digest"] != want_a["digest"]:
            errors.append(f"{name}: digest differs")
    st, ftag, _ = request("GET", f"/repos/{TARGET}/git/ref/tags/{q(TAG)}")
    must(st, (200,), f"re-fetch fork tag {TAG}")
    fsha = (ftag.get("object") or {}).get("sha")
    if (ftag.get("object") or {}).get("type") == "tag":
        fsha = resolve_tag_commit(fsha)
    if fsha != sha:
        errors.append(f"tag {TAG} points to {fsha}, upstream is {sha}")
    st, flatest, _ = request("GET", f"/repos/{TARGET}/releases/latest")
    got_latest = flatest.get("tag_name") if st == 200 and isinstance(flatest, dict) else None
    if TAG == latest_tag and got_latest != TAG:
        errors.append(f"fork latest is {got_latest}, expected {TAG}")
    if errors:
        for e in errors:
            print("  MISMATCH:", e)
        raise SystemExit(f"FAILED: {len(errors)} mismatch(es)")
    print(f"OK: release {TAG} in {TARGET} matches upstream 1:1 "
          f"({len(up_assets)} asset(s), tag -> {sha}, latest={got_latest}).")


if __name__ == "__main__":
    main()
