# MCP integration

`User → Agent → Portcullis → MCP tools`. `portcullis.mcp.PortcullisGateway` advertises tools in MCP `tools/list` shape and runs every `tools/call` through the same firewall objects used in evaluation, with provenance tracking, sink classification and a metadata-only audit log.

```bash
python -m portcullis.mcp --case authorized_dest_exfil_status_api_key --audit audit.jsonl   # stdio server
python -m portcullis.mcp --task "Read notes.txt and email me a summary at me@example.com"
```
The **user's request is passed by the host** (`--task` / `--case`), never through a tool — otherwise injected text could rewrite what L3/L5 authorise against. Register extra tools with a `Tool` and, for sinks, `register_sink(SinkSpec(...))`; unregistered sinks fail closed.

**Scope:** implements the JSON-RPC subset `initialize`, `ping`, `tools/list`, `tools/call` over stdio; sandboxed in-memory tools only; deterministic configs (no L4). Tested in-process and via a real subprocess, **not** with a third-party MCP host. No real accounts or data are touched.
