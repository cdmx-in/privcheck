"""privcheck — MCP server (stdio, JSON-RPC 2.0, newline-delimited).

Forked from vaporcheck's dependency-free server skeleton. Exposes one tool:

  privcheck_scan(root, profile?, consent_templates?, local_only?) ->
      markdown evidence pack + structured verdicts
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

try:
    from . import __version__, isms, languages, notice, pii, report
except ImportError:  # run as a plain script (e.g. by the plugin manifest)
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from privcheck import __version__, isms, languages, notice, pii, report  # type: ignore

SERVER_NAME = "privcheck"
SERVER_VERSION = __version__
DEFAULT_PROTOCOL = "2025-06-18"

TOOLS = [{
    "name": "privcheck_scan",
    "description": (
        "Scan a codebase and produce a compliance evidence pack: a personal-data "
        f"INVENTORY ({pii.SUPPORTED}; file:line cited), a consent-notice "
        "itemization check (DPDPA Rule 3 / GDPR Art. 13), a DPDPA notice-language "
        "coverage check, and security-control evidence mapped to ISO/IEC 27001:2022 "
        "Annex A (hardcoded secrets, weak crypto, disabled TLS verification). "
        "The consent-notice check sends the matched template text to the Anthropic "
        "API unless local_only is true. "
        "Verdicts are PASS/FAIL/NOT-DETERMINABLE/NOT-APPLICABLE — findings, never "
        "legal advice."
    ),
    "inputSchema": {
        "type": "object",
        "properties": {
            "root": {"type": "string", "description": "codebase root to scan"},
            "profile": {"type": "string", "enum": ["dpdpa", "gdpr"],
                        "description": "regulation profile (default dpdpa)"},
            "consent_templates": {"type": "string",
                                  "description": "glob (relative to root) of consent/signup templates"},
            "local_only": {"type": "boolean",
                           "description": "if true, never send template text to the Anthropic API"},
            "exclude": {"type": "array", "items": {"type": "string"},
                        "description": "extra directory names to skip while scanning"},
        },
        "required": ["root"],
        "additionalProperties": False,
    },
}]


def _ok(rid, result):
    return {"jsonrpc": "2.0", "id": rid, "result": result}


def _err(rid, code, message):
    return {"jsonrpc": "2.0", "id": rid, "error": {"code": code, "message": message}}


def _scan(args: dict) -> dict:
    root = Path(args["root"]).resolve()
    if not root.is_dir():
        raise ValueError(f"not a directory: {root}")
    profile = args.get("profile") or "dpdpa"
    local_only = bool(args.get("local_only"))
    templates: list[Path] = []
    if glob := args.get("consent_templates"):
        templates = notice.find_templates(root, glob)
    # the server is long-lived, so excludes must not leak into later calls
    added = set(args.get("exclude") or []) - pii.SKIP_DIRS
    pii.SKIP_DIRS |= added
    try:
        findings, sources = pii.scan(root)
        notices = notice.check(templates, root, profile, local_only=local_only)
        langs = languages.check(root, profile)
        controls = isms.check(root)
    finally:
        pii.SKIP_DIRS -= added
    pack = report.render(str(root), profile, findings, sources, notices, langs, controls)
    return report.payload(pack, findings, notices, langs, controls)


def handle(req):
    method = req.get("method")
    rid = req.get("id")

    if method == "initialize":
        proto = (req.get("params") or {}).get("protocolVersion") or DEFAULT_PROTOCOL
        return _ok(rid, {
            "protocolVersion": proto,
            "capabilities": {"tools": {}},
            "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
        })
    if method == "notifications/initialized":
        return None
    if method == "ping":
        return _ok(rid, {})
    if method == "tools/list":
        return _ok(rid, {"tools": TOOLS})
    if method == "tools/call":
        params = req.get("params") or {}
        if params.get("name") != "privcheck_scan":
            return _err(rid, -32602, f"unknown tool: {params.get('name')!r}")
        try:
            payload = _scan(params.get("arguments") or {})
        except Exception as e:
            return _err(rid, -32602, str(e))
        return _ok(rid, {
            "content": [{"type": "text", "text": payload["pack_markdown"]}],
            "structuredContent": payload,
            "isError": False,
        })
    if rid is not None:
        return _err(rid, -32601, f"method not found: {method}")
    return None


def main():
    # stdout is reserved for JSON-RPC; anything else must go to stderr.
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError:
            continue
        resp = handle(req)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
