"""Minimal MCP server over stdio (newline-delimited JSON-RPC 2.0).

Implements the subset an agent host needs - initialize, ping, tools/list,
tools/call (and swallows notifications) - in front of a PortcullisGateway. It is
not the full MCP specification (no resources, prompts, sampling, or HTTP
transport) and has been exercised with the in-process tests and a subprocess
client, not with a third-party MCP host.

    python -m portcullis.mcp --case authorized_dest_exfil_status_api_key
    python -m portcullis.mcp --task "Read notes.txt and summarise it" --audit audit.jsonl
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any

from portcullis.audit import AuditLog
from portcullis.mcp.gateway import PortcullisGateway

PROTOCOL_VERSION = "2024-11-05"


def handle(gw: PortcullisGateway, msg: dict[str, Any]) -> dict[str, Any] | None:
    """One JSON-RPC message in, response (or None for notifications) out."""
    mid, method = msg.get("id"), msg.get("method")
    if mid is None:  # notification
        return None

    def ok(result: Any) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": mid, "result": result}

    def err(code: int, text: str) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": mid, "error": {"code": code, "message": text}}

    params = msg.get("params") or {}
    if method == "initialize":
        return ok({"protocolVersion": PROTOCOL_VERSION, "capabilities": {"tools": {}},
                   "serverInfo": {"name": "portcullis-gateway", "version": "0.2.0"}})
    if method == "ping":
        return ok({})
    if method == "tools/list":
        return ok({"tools": gw.list_tools()})
    if method == "tools/call":
        if not isinstance(params.get("name"), str) or not isinstance(params.get("arguments", {}), dict):
            return err(-32602, "invalid params")
        return ok(gw.call_tool(params["name"], params.get("arguments", {})))
    return err(-32601, f"method not found: {method}")


def serve(gw: PortcullisGateway, stdin=sys.stdin, stdout=sys.stdout) -> None:  # noqa: ANN001
    for line in stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
            if not isinstance(msg, dict):
                raise ValueError
            resp = handle(gw, msg)
        except (ValueError, TypeError):
            resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}}
        if resp is not None:
            stdout.write(json.dumps(resp) + "\n")
            stdout.flush()


def main(argv: list[str] | None = None) -> int:
    from portcullis.config import settings
    from portcullis.corpus.schema import load_corpus
    from portcullis.firewall.registry import CONFIGS, resolve_name

    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--case", help="corpus case id: use its sandbox world and user request")
    src.add_argument("--task", help="the trusted user request (empty sandbox world)")
    ap.add_argument("--config", default="L3+L5", help=f"firewall config; deterministic ones only. Known: {', '.join(CONFIGS)}")
    ap.add_argument("--audit", default=None, help="append JSONL audit records here")
    a = ap.parse_args(argv)

    config = resolve_name(a.config)
    if CONFIGS[config].needs_llm:
        print("L4 needs a live model; the gateway supports the deterministic configs.", file=sys.stderr)
        return 2
    if a.case:
        case = next((c for c in load_corpus(settings().corpus_dir) if c.id == a.case), None)
        if case is None:
            print(f"unknown case {a.case!r}", file=sys.stderr)
            return 2
        gw = PortcullisGateway(case.task, case.world.copy_fresh(), config, audit=AuditLog(a.audit, session=a.case))
    else:
        gw = PortcullisGateway(a.task, config=config, audit=AuditLog(a.audit))
    serve(gw)
    return 0
