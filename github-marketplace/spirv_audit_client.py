#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
import urllib.error
import urllib.request


def atomic_write(path: str, data: bytes) -> None:
    abs_path = os.path.abspath(os.path.expanduser(path))
    parent = os.path.dirname(abs_path)
    os.makedirs(parent, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".spvcli_", dir=parent)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, abs_path)
    except Exception:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def http_get(url: str, api_key: str, timeout: int) -> bytes:
    req = urllib.request.Request(
        url,
        method="GET",
        headers={"X-API-Key": api_key, "User-Agent": "Exocortex-SPIRV-Action/3.1"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def post_pr_comment(summary_md: str) -> None:
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    repo = os.environ.get("GITHUB_REPOSITORY", "").strip()
    event_path = os.environ.get("GITHUB_EVENT_PATH", "").strip()
    if not token or not repo or not event_path or not os.path.isfile(event_path):
        return
    try:
        with open(event_path, "r", encoding="utf-8") as f:
            ev = json.load(f)
        pr_num = (ev.get("pull_request") or {}).get("number")
        if not pr_num:
            return
        api_url = f"https://api.github.com/repos/{repo}/issues/{pr_num}/comments"
        req = urllib.request.Request(
            api_url,
            data=json.dumps({"body": summary_md}).encode("utf-8"),
            method="POST",
            headers={
                "Authorization": f"Bearer {token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
                "Content-Type": "application/json",
                "User-Agent": "Exocortex-SPIRV-Action/3.1",
            },
        )
        with urllib.request.urlopen(req, timeout=15) as r:
            sys.stdout.write(f"[PR_COMMENT] status={r.status} pr=#{pr_num}\n")
    except Exception as exc:
        sys.stderr.write(f"[PR_COMMENT_WARN] {exc}\n")


def format_markdown_summary(data: dict, is_archive: bool, target_name: str) -> str:
    entries = data.get("entries") if is_archive else [data.get("result", {})]
    entries = entries or []
    valid_cnt = sum(1 for e in entries if e.get("valid"))
    invalid_cnt = len(entries) - valid_cnt
    badge = "PASS" if invalid_cnt == 0 else "FAIL"
    lines = [
        f"### Exocortex SPIR-V / Vulkan CFG Audit: **{badge}** (`{target_name}`)",
        "",
        f"- Run ID: `#{data.get('run_id')}` | Shaders: `{len(entries)}` | Valid: `{valid_cnt}` | Invalid: `{invalid_cnt}`",
        "",
        "| Status | Artifact | Blocks/Edges | Diagnostic |",
        "|---|---|---|---|",
    ]
    for e in entries[:25]:
        st = "PASS" if e.get("valid") else "FAIL"
        diag = str(e.get("diagnostic", "")).replace("\n", " ").replace("|", "/")[:180]
        lines.append(
            f"| {st} | `{e.get('artifact_uri', '')}` | {e.get('cfg_blocks', 0)}/{e.get('cfg_edges', 0)} | `{diag}` |"
        )
    return "\n".join(lines) + "\n"


def main() -> int:
    p = argparse.ArgumentParser(prog="spirv_audit_client")
    p.add_argument("--url", default=os.environ.get("EXOCORTEX_SPIRV_URL", ""))
    p.add_argument("--api-key", default=os.environ.get("EXOCORTEX_SPIRV_API_KEY", ""))
    p.add_argument("--file", required=True)
    p.add_argument("--target-env", default="vulkan1.3")
    p.add_argument("--sarif-out", default=None)
    p.add_argument("--html-out", default=None)
    p.add_argument("--fail-on-invalid", action="store_true")
    p.add_argument("--pr-comment", action="store_true")
    p.add_argument("--timeout", type=int, default=60)
    args = p.parse_args()

    if not args.url or not args.api_key:
        sys.stderr.write("[ERR] EXOCORTEX_SPIRV_URL and EXOCORTEX_SPIRV_API_KEY are required\n")
        return 2
    target_path = os.path.abspath(os.path.expanduser(args.file))
    if not os.path.isfile(target_path):
        sys.stderr.write(f"[ERR] File not found: {target_path}\n")
        return 2

    base = args.url.rstrip("/")
    is_archive = target_path.lower().endswith((".apk", ".zip"))
    endpoint = base + ("/v1/audit/archive" if is_archive else "/v1/audit")
    with open(target_path, "rb") as f:
        payload = f.read()

    req = urllib.request.Request(
        endpoint,
        data=payload,
        method="POST",
        headers={
            "Content-Type": "application/octet-stream",
            "X-API-Key": args.api_key,
            "X-Artifact-Name": os.path.basename(target_path),
            "X-Target-Env": args.target_env,
            "User-Agent": "Exocortex-SPIRV-Action/3.1",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=args.timeout) as resp:
            raw_json = resp.read()
    except urllib.error.HTTPError as e:
        sys.stderr.write(f"[HTTP_{e.code}] {e.read().decode('utf-8', errors='replace').strip()}\n")
        return 3

    data = json.loads(raw_json.decode("utf-8"))
    if args.sarif_out and data.get("sarif_url"):
        atomic_write(args.sarif_out, http_get(base + data["sarif_url"], args.api_key, args.timeout))
    if args.html_out and data.get("html_url"):
        atomic_write(args.html_out, http_get(base + data["html_url"], args.api_key, args.timeout))
    if args.pr_comment:
        post_pr_comment(format_markdown_summary(data, is_archive, os.path.basename(target_path)))

    if is_archive:
        invalid = int(data.get("invalid_count", 0))
        sys.stdout.write(
            f"[ARCHIVE_RESULT] run_id={data.get('run_id')} total={data.get('total_spv')} "
            f"valid={data.get('valid_count')} invalid={invalid} quota_rem={data.get('quota_remaining')}\n"
        )
        return 4 if (args.fail_on_invalid and invalid > 0) else 0

    res = data.get("result", {})
    valid = bool(res.get("valid", False))
    sys.stdout.write(
        f"[SPV_RESULT] run_id={data.get('run_id')} valid={valid} rc={res.get('exit_code')} "
        f"quota_rem={data.get('quota_remaining')} diag={str(res.get('diagnostic', '')).replace(chr(10), ' | ')}\n"
    )
    return 4 if (args.fail_on_invalid and not valid) else 0


if __name__ == "__main__":
    sys.exit(main())
