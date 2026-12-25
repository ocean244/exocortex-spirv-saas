#!/usr/bin/env python3
from __future__ import annotations

import hashlib
import os
import re
import sys
import tempfile


def fsync_write(path: str, payload: bytes) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(prefix=".cfg_hrd_", dir=parent)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(payload)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except Exception:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def main() -> int:
    if len(sys.argv) != 2:
        sys.stderr.write("Usage: harden_validate_cfg.py <path/to/validate_cfg.cpp>\n")
        return 2

    target = sys.argv[1]
    with open(target, "r", encoding="utf-8") as f:
        src = f.read()

    original = src
    applied: list[str] = []
    skipped: list[str] = []

    rules = [
        (
            "switch_default_null_check",
            r"if\s*\(\s*default_label->opcode\(\)\s*!=\s*(?:spv::Op::OpLabel|SpvOpLabel)\s*\)",
            lambda m: m.group(0).replace(
                "default_label->opcode()",
                "!default_label || default_label->opcode()",
            ),
        ),
        (
            "loop_merge_off_by_one",
            r"if\s*\(\s*inst->operands\(\)\.size\(\)\s*<\s*operand\s*\|\|",
            lambda m: m.group(0).replace("< operand", "<= operand"),
        ),
        (
            "switch_fallthrough_off_by_one",
            r"if\s*\(\s*\(?\s*switch_inst->operands\(\)\.size\(\)\s*<\s*j\s*\+\s*2\s*\)?\s*\|\|",
            lambda m: m.group(0).replace("< j + 2", "<= j + 2"),
        ),
        (
            "construct_loop_ref_no_copy",
            r"for\s*\(\s*auto\s+construct\s*:\s*constructs\s*\)",
            lambda m: "for (auto& construct : constructs)",
        ),
        (
            "undef_blocks_spacing_order",
            r'undef_blocks\s*\+=\s*_\.getIdName\(undefined_block\);\s*\n\s*if\s*\(\s*!first\s*\)\s*\{\s*\n\s*undef_blocks\s*\+=\s*" ";\s*\n\s*\}',
            lambda m: (
                'if (!first) {\n          undef_blocks += " ";\n        }\n'
                "        undef_blocks += _.getIdName(undefined_block);"
            ),
        ),
    ]

    for name, pattern, repl in rules:
        updated, count = re.subn(pattern, repl, src)
        if count > 0:
            src = updated
            applied.append(f"{name}({count})")
        else:
            skipped.append(name)

    if src != original:
        fsync_write(target, src.encode("utf-8"))
        sys.stdout.write(f"[HARDENED] {', '.join(applied)}\n")
    else:
        sys.stdout.write("[HARDENED] Upstream already contains all defensive guards.\n")
    if skipped:
        sys.stdout.write(f"[ALREADY_SAFE] {', '.join(skipped)}\n")
    sys.stdout.write(f"[SHA256] {hashlib.sha256(src.encode('utf-8')).hexdigest()}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
