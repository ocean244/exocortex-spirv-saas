from __future__ import annotations

import hashlib
import html
import io
import shutil
import subprocess
import tempfile
import time
import zipfile

SPIRV_MAGIC_LE = b"\x03\x02\x23\x07"
SPIRV_MAGIC_BE = b"\x07\x23\x02\x03"

MAX_SPV_BYTES = 16 * 1024 * 1024
MAX_ARCHIVE_BYTES = 64 * 1024 * 1024
MAX_ARCHIVE_MEMBERS = 256
MAX_MEMBER_BYTES = 32 * 1024 * 1024
MAX_TOTAL_UNCOMPRESSED_BYTES = 128 * 1024 * 1024


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def probe_tools() -> dict[str, str]:
    spirv_val = shutil.which("spirv-val")
    if not spirv_val:
        raise RuntimeError("spirv-val executable not found in PATH")
    return {
        "spirv_val": spirv_val,
        "spirv_val_sha256": sha256_file(spirv_val),
        "spirv_cfg": shutil.which("spirv-cfg") or "",
    }


def extract_spirv_from_archive(
    archive_bytes: bytes,
    archive_name: str,
) -> list[tuple[str, bytes]]:
    bio = io.BytesIO(archive_bytes)
    if not zipfile.is_zipfile(bio):
        raise ValueError("Payload is not a valid ZIP/APK archive")
    bio.seek(0)

    extracted: list[tuple[str, bytes]] = []
    total_read = 0
    with zipfile.ZipFile(bio, "r") as zf:
        infos = sorted(zf.infolist(), key=lambda x: x.filename)
        for info in infos:
            if info.is_dir():
                continue
            if info.file_size <= 0 or info.file_size > MAX_MEMBER_BYTES:
                continue
            is_ext = info.filename.lower().endswith(".spv")
            with zf.open(info, "r") as mf:
                head = mf.read(4)
                is_magic = head in (SPIRV_MAGIC_LE, SPIRV_MAGIC_BE)
                if not (is_ext or is_magic):
                    continue
                if len(extracted) >= MAX_ARCHIVE_MEMBERS:
                    raise ValueError(f"Archive exceeds max embedded SPIR-V count ({MAX_ARCHIVE_MEMBERS})")
                rest = mf.read(MAX_MEMBER_BYTES - 3)
                payload = head + rest
                if len(payload) > MAX_MEMBER_BYTES:
                    raise ValueError(f"Embedded member exceeds size limit ({info.filename})")
                total_read += len(payload)
                if total_read > MAX_TOTAL_UNCOMPRESSED_BYTES:
                    raise ValueError("Archive exceeds cumulative uncompressed SPIR-V limit")
            safe_member = info.filename.replace("\\", "/")
            extracted.append((f"{archive_name}!/{safe_member}", payload))
    return extracted


def audit_spv_bytes(
    data: bytes,
    artifact_uri: str,
    tools: dict[str, str],
    target_env: str,
) -> dict[str, object]:
    t0 = time.monotonic()
    head = data[:4]
    if head == SPIRV_MAGIC_LE:
        magic = "LITTLE_ENDIAN"
    elif head == SPIRV_MAGIC_BE:
        magic = "BIG_ENDIAN"
    else:
        magic = "INVALID_MAGIC"

    rec: dict[str, object] = {
        "artifact_uri": artifact_uri,
        "size_bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "magic": magic,
        "target_env": target_env,
        "valid": False,
        "exit_code": 2,
        "crashed_signal": False,
        "cfg_blocks": 0,
        "cfg_edges": 0,
        "diagnostic": "",
    }
    if magic == "INVALID_MAGIC":
        rec["diagnostic"] = "Rejected: INVALID_MAGIC"
        rec["elapsed_ms"] = round((time.monotonic() - t0) * 1000.0, 2)
        return rec

    with tempfile.TemporaryDirectory(prefix="spv_saas_") as td:
        tmp_spv = f"{td}/shader.spv"
        with open(tmp_spv, "wb") as f:
            f.write(data)
            f.flush()

        try:
            p_val = subprocess.run(
                [tools["spirv_val"], "--target-env", target_env, tmp_spv],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            rec["exit_code"] = p_val.returncode
            rec["crashed_signal"] = p_val.returncode < 0
            if p_val.returncode == 0:
                rec["valid"] = True
                rec["diagnostic"] = "OK"
            else:
                combined = " | ".join(
                    s.strip() for s in (p_val.stderr, p_val.stdout) if s and s.strip()
                )
                rec["diagnostic"] = combined or f"spirv-val rc={p_val.returncode}"
        except subprocess.TimeoutExpired:
            rec["exit_code"] = 124
            rec["diagnostic"] = "Validation timed out (15s limit)"

        if tools.get("spirv_cfg") and not rec["crashed_signal"] and rec["exit_code"] != 124:
            try:
                p_cfg = subprocess.run(
                    [tools["spirv_cfg"], tmp_spv],
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
                if p_cfg.returncode == 0 and p_cfg.stdout:
                    lines = p_cfg.stdout.splitlines()
                    rec["cfg_edges"] = sum(1 for ln in lines if "->" in ln)
                    rec["cfg_blocks"] = sum(1 for ln in lines if "[label=" in ln)
            except subprocess.TimeoutExpired:
                pass

    rec["elapsed_ms"] = round((time.monotonic() - t0) * 1000.0, 2)
    return rec


def render_sarif(run: dict[str, object], findings: list[dict[str, object]], spirv_val_sha: str) -> dict[str, object]:
    results = []
    for e in findings:
        if bool(e["valid"]):
            continue
        exit_code = int(e["exit_code"])
        results.append(
            {
                "ruleId": "SPV-CRASH-000" if exit_code < 0 else "SPV-CFG-001",
                "level": "error",
                "message": {"text": str(e["diagnostic"])},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": str(e["artifact_uri"])}
                        }
                    }
                ],
                "properties": {
                    "sha256": str(e["sha256"]),
                    "size_bytes": int(e["size_bytes"]),
                    "exit_code": exit_code,
                    "cfg_blocks": int(e["cfg_blocks"]),
                    "cfg_edges": int(e["cfg_edges"]),
                },
            }
        )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Exocortex SPIR-V Auditor",
                        "version": "3.1.0",
                        "informationUri": "https://github.com/KhronosGroup/SPIRV-Tools",
                        "properties": {
                            "run_id": int(run["run_id"]),
                            "target_env": str(run["target_env"]),
                            "spirv_val_sha256": spirv_val_sha,
                        },
                        "rules": [
                            {
                                "id": "SPV-CFG-001",
                                "name": "InvalidSpirvShaderOrCfg",
                                "shortDescription": {
                                    "text": "SPIR-V binary failed Vulkan / CFG validation"
                                },
                                "defaultConfiguration": {"level": "error"},
                            },
                            {
                                "id": "SPV-CRASH-000",
                                "name": "ValidatorSignalCrash",
                                "shortDescription": {
                                    "text": "Validator terminated abnormally by signal"
                                },
                                "defaultConfiguration": {"level": "error"},
                            },
                        ],
                    }
                },
                "results": results,
            }
        ],
    }


def render_html(run: dict[str, object], findings: list[dict[str, object]]) -> str:
    rows = []
    for e in findings:
        badge = (
            '<span style="color:#16a34a;font-weight:700;">PASS</span>'
            if bool(e["valid"])
            else '<span style="color:#dc2626;font-weight:700;">FAIL</span>'
        )
        rows.append(
            "<tr>"
            f"<td>{badge}</td>"
            f"<td><code>{html.escape(str(e['artifact_uri']))}</code></td>"
            f"<td>{int(e['size_bytes'])}</td>"
            f"<td>{int(e['cfg_blocks'])}/{int(e['cfg_edges'])}</td>"
            f"<td><code>{html.escape(str(e['sha256'])[:16])}</code></td>"
            f"<td><code>{html.escape(str(e['diagnostic']))}</code></td>"
            "</tr>"
        )
    tbody = "\n".join(rows) if rows else '<tr><td colspan="6">No SPIR-V shaders detected.</td></tr>'
    return (
        '<!doctype html>\n<html lang="en"><head><meta charset="utf-8">'
        f"<title>Exocortex SPIR-V Audit Run #{int(run['run_id'])}</title>"
        "<style>body{font-family:system-ui,-apple-system,sans-serif;background:#0b1020;color:#e5e7eb;margin:24px;}"
        ".card{background:#111827;border:1px solid #1f2937;border-radius:8px;padding:16px;margin-bottom:16px;}"
        "table{width:100%;border-collapse:collapse;font-size:13px;}th,td{border-bottom:1px solid #1f2937;padding:8px;text-align:left;vertical-align:top;}"
        "th{color:#93c5fd;}code{font-family:ui-monospace,monospace;word-break:break-all;}</style></head><body>"
        f'<div class="card"><h1>Exocortex SPIR-V Audit Report (Run #{int(run["run_id"])})</h1>'
        f"<p><strong>Source:</strong> <code>{html.escape(str(run['source_label']))}</code> | "
        f"<strong>Env:</strong> {html.escape(str(run['target_env']))} | "
        f"<strong>Total:</strong> {int(run['total_spv'])} | "
        f"<strong>Valid:</strong> {int(run['valid_count'])} | "
        f"<strong>Invalid:</strong> {int(run['invalid_count'])} | "
        f"<strong>Duration:</strong> {run['duration_ms']} ms</p></div>"
        '<div class="card"><table><thead><tr>'
        "<th>Status</th><th>Artifact</th><th>Bytes</th><th>Blocks/Edges</th><th>SHA-256 (16)</th><th>Diagnostic</th>"
        f"</tr></thead><tbody>{tbody}</tbody></table></div></body></html>\n"
    )
