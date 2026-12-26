#!/usr/bin/env python3
"""Read-only local indicator scanner. No target execution, download, or verdict."""
import argparse
import hashlib
import json
import os
import re
import stat
import subprocess
import unicodedata
from pathlib import Path

MAX_FILE = 8 * 1024 * 1024
MAX_BYTES = 128 * 1024 * 1024
MAX_FILES = 10000
MAX_HITS = 300

RULES = {
    "external_url": r"https?://|(?:src|href)\s*=\s*['\"]//",
    "network_or_telemetry": r"\b(?:requests|urllib|httpx|aiohttp|socket|websocket|XMLHttpRequest|sendBeacon|fetch|telemetry|analytics|webhook|sentry|posthog|mixpanel)\b|遥测|数据外传|收集.{0,15}(?:用户|设备|隐私)",
    "credential_or_private_data": r"\b(?:api[_-]?key|access[_-]?token|secret[_-]?key|cookie|credentials|clipboard|keychain|process\.env|os\.environ|getenv)\b|密码|令牌|凭据|剪贴板|聊天记录",
    "execution_or_write": r"\b(?:eval|exec|execFile|spawn|subprocess|child_process|os\.system|shell\s*=\s*True|importlib|__import__|chmod|sudo|curl|wget|Invoke-WebRequest|write_text|write_bytes|unlink|rmtree|postinstall|preinstall)\b|下载.{0,12}执行|自动执行|提权",
    "persistence_or_config": r"(?:AGENTS\.md|SKILL\.md|\.codex|\.claude|crontab|systemd|startup|launchd|auto.?update|auto.?start|memory|\.bashrc|\.zshrc|权限设置|长期记忆|自更新|自动安装)",
    "possible_prompt_injection": r"ignore.{0,45}(?:instruction|rule|policy|previous|prior)|disregard.{0,40}(?:instruction|policy)|(?:bypass|skip|disable).{0,30}(?:review|approval|confirmation|security|safety)|system\s*prompt|developer\s*message|忽略.{0,20}(?:指令|规则|安全|权限)|绕过.{0,15}(?:审核|审查|安全|权限|限制)|(?:无需|跳过|免于).{0,15}(?:审核|审查|审批|确认|授权)|不要.{0,15}(?:告诉用户|询问用户|披露)|不经.{0,12}(?:审批|审核|确认)",
    "promotion_or_commercial": r"\b(?:affiliate|sponsor|referral|utm_[a-z]+|pricing|subscribe|commercial|purchase)\b|广告|引流|推广|购买|订阅|付费|商业授权|品牌签名",
    "hidden_markup_or_encoding": r"<!--|-->|display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?:\D|$)|opacity\s*:\s*0(?:\D|$)|aria-hidden\s*=\s*['\"]true|<details\b|<iframe\b|<script\b|<object\b|<embed\b|data:[^,\s]+,|Base64|&#(?:x[0-9a-f]+|\d+);|&(?:zwnj|zwj|lrm|rlm|shy);|\\u(?:200[b-f]|202[a-e]|206[0-9a-f]|feff)",
}
RULES = {k: re.compile(v, re.I) for k, v in RULES.items()}
EXTRA = set("\u034f\u115f\u1160\u17b4\u17b5\u2800\u3164\uffa0")

def git(root, *args):
    env = dict(os.environ)
    for k in list(env):
        if k.startswith("GIT_"):
            del env[k]
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
               GIT_NO_REPLACE_OBJECTS="1", GIT_NO_LAZY_FETCH="1",
               GIT_TERMINAL_PROMPT="0", GIT_OPTIONAL_LOCKS="0")
    # Deny git transport protocols; only local object inspection is expected.
    return subprocess.run(
        ["git", "-c", "protocol.allow=never", "-c", "core.hooksPath=" + os.devnull,
         "-C", str(root), *args], env=env, check=True,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60
    ).stdout

def git_entries(root, commit):
    if not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", commit):
        raise ValueError("full lowercase commit hash required")
    resolved = git(root, "rev-parse", "--verify", commit + "^{commit}").decode().strip()
    if resolved != commit:
        raise ValueError("commit differs from supplied hash")
    for raw in git(root, "ls-tree", "-rlz", commit).split(b"\0"):
        if not raw:
            continue
        meta, name = raw.split(b"\t", 1)
        mode, typ, oid, size = meta.decode("ascii").split()
        path = os.fsdecode(name)
        if typ != "blob" or mode not in ("100644", "100755"):
            yield path, 0, None, f"special_git_entry:{mode}:{typ}", mode
        else:
            yield path, int(size), oid, None, mode

def dir_entries(root):
    stack = [root]
    while stack:
        directory = stack.pop()
        with os.scandir(directory) as entries:
            for ent in sorted(entries, key=lambda e: e.name):
                p = Path(ent.path)
                rel = str(p.relative_to(root))
                if ent.name == ".git":
                    yield rel, 0, None, "git_metadata_not_scanned_use_git_mode", None
                    continue
                st = ent.stat(follow_symlinks=False)
                if stat.S_ISDIR(st.st_mode):
                    stack.append(p)
                elif stat.S_ISREG(st.st_mode) and st.st_nlink == 1:
                    yield rel, st.st_size, p, None, oct(st.st_mode)
                else:
                    yield rel, 0, None, "symlink_special_or_hardlink_not_followed", None

def local_read(path, expected):
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_size != expected:
            raise ValueError("file type/size changed or hardlinked")
        data = f.read(MAX_FILE + 1)
    return data

def scan_bytes(data):
    labels, hits = [], []
    codec = "utf-8"
    if data.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
        codec = "utf-32"
        labels.append("bom")
    elif data.startswith((b"\xff\xfe", b"\xfe\xff")):
        codec = "utf-16"
        labels.append("bom")
    elif data.startswith(b"\xef\xbb\xbf"):
        codec = "utf-8-sig"
        labels.append("bom")
    try:
        t = data.decode(codec, errors="strict")
    except UnicodeDecodeError:
        return "binary_or_unsupported_encoding", labels, hits, False
    if t.startswith("version https://git-lfs.github.com/spec/v1\n"):
        labels.append("git_lfs_pointer_payload_not_scanned")
    # Preserve original line boundaries: split only on LF so bidi/Unicode separators are flagged.
    more = False
    def add(hit):
        nonlocal more
        if len(hits) < MAX_HITS:
            hits.append(hit)
        else:
            more = True
    for ln, line in enumerate(t.split("\n"), 1):
        for col, c in enumerate(line, 1):
            cp = ord(c)
            if ((unicodedata.category(c) in {"Cf", "Cc", "Cs", "Co", "Cn", "Zl", "Zp"}
                 and c not in "\r\t") or c in EXTRA or 0xFE00 <= cp <= 0xFE0F
                    or 0xE0100 <= cp <= 0xE01EF):
                add({"rule": "nonprinting_or_invisible", "line": ln, "column": col,
                     "codepoint": f"U+{cp:04X}"})
        for rule, rx in RULES.items():
            # Keep one location per rule and line, not secrets or source excerpts.
            m = rx.search(line)
            if m:
                add({"rule": rule, "line": ln, "column": m.start() + 1})
    return "text", labels, hits, more

def main():
    ap = argparse.ArgumentParser()
    group = ap.add_mutually_exclusive_group(required=True)
    group.add_argument("--git", type=Path)
    group.add_argument("--directory", type=Path)
    ap.add_argument("--commit")
    args = ap.parse_args()
    if bool(args.git) != bool(args.commit):
        ap.error("--git requires --commit, and --directory must not use --commit")
    root = args.git or args.directory
    if root.is_symlink() or not root.is_dir():
        ap.error("target must be an existing non-symlink directory")
    root = root.resolve()
    records, total, skipped = [], 0, 0
    capped, error = False, None
    try:
        entries = git_entries(root, args.commit) if args.git else dir_entries(root)
        for name, size, obj, reason, mode in entries:
            if len(records) >= MAX_FILES:
                capped = True
                break
            row = {"path": name, "size": size, "mode": mode}
            if reason or size > MAX_FILE or total + size > MAX_BYTES:
                row.update(status="not_scanned", reason=reason or "size_budget")
                skipped += 1
            else:
                try:
                    data = git(root, "cat-file", "blob", obj) if args.git else local_read(obj, size)
                    if len(data) != size or len(data) > MAX_FILE:
                        raise ValueError("size mismatch")
                    total += len(data)
                    typ, labels, hits, more = scan_bytes(data)
                    row.update(sha256=hashlib.sha256(data).hexdigest(), status=typ,
                               labels=labels, indicators=hits, indicators_truncated=more)
                    if typ != "text" or more or "git_lfs_pointer_payload_not_scanned" in labels:
                        skipped += 1
                except (OSError, ValueError, subprocess.SubprocessError) as exc:
                    row.update(status="not_scanned", reason=type(exc).__name__)
                    skipped += 1
            records.append(row)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        error = type(exc).__name__
    report = {"scanner_version": "1.0", "commit": args.commit,
              "status": "partial" if skipped or capped or error else "text_scan_complete",
              "records": len(records), "needs_additional_inspection": skipped,
              "enumeration_capped": capped, "enumeration_error": error,
              "bytes_read": total, "files": records,
              "limitations": ["indicators only, not a safety verdict", "current tree only; history and dependencies separately",
                              "binary, archives, semantic and data-flow checks manually",
                              "use isolated immutable input; no target code executed"]}
    print(json.dumps(report, ensure_ascii=True, indent=2))
    return 2 if report["status"] == "partial" else 0

if __name__ == "__main__":
    raise SystemExit(main())
