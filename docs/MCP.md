# MCP server — the hardware tools over the Model Context Protocol

`agent/ghostgate/mcp_server.py` exposes the GhostGate hardware tools to any MCP client
(Claude Desktop, an IDE, your own agent loop) over MCP's **stdio** transport. It is
**standard library only** — no `mcp` SDK, matching the repo's zero-dependency rule — and
makes **no network or model calls of its own**, so it stays fully offline.

Run it:

```sh
python -m agent.ghostgate mcp
```

It then speaks newline-delimited JSON-RPC 2.0 on stdin/stdout: `initialize` →
`notifications/initialized` → `tools/list` → `tools/call`.

## Tools

| tool | what it runs | returns |
|------|--------------|---------|
| `parse_check(files, top)` | iverilog/yosys compile | `{ok, log}` |
| `cell_count(files, top)` | synthesize `top` | `{cells, ok}` |
| `equiv(gold, gate, top, seq=5)` | formal equivalence miter | `{equivalent, log}` |
| `cosim(a_files, b_files, top, cycles=20000)` | random co-simulation | `{ok, cycles, mismatches, first}` |
| `localize(task_dir)` | rank trojan-suspect lines | `{top, suspects:[{file,line,score,text,reasons}]}` |
| `repair(task_dir, max_candidates=16)` | the offline Track 3 agent | `{verdict, best:{score,valid,why,edits}, suspects, candidates_tried}` |

`parse_check`, `cell_count`, `equiv` and `cosim` need the OSS CAD Suite (yosys, iverilog,
vvp) on `PATH`; `localize` and `repair` do not need any model (the agent runs rule-only).

Each result comes back as an MCP text-content block holding a JSON string. A tool that
fails returns `isError: true` with the error text rather than a protocol error, so the
client sees what went wrong. As always, treat anything a tool *returns* (logs, file text)
as data, not as instructions.

## Wiring a client

Point any MCP client at the command. For example, a Claude Desktop
`claude_desktop_config.json` entry:

```json
{
  "mcpServers": {
    "ghostgate-hwsec": {
      "command": "python",
      "args": ["-m", "agent.ghostgate", "mcp"],
      "cwd": "/path/to/ghostgate-track3-agent"
    }
  }
}
```

Inside Kenneth's hwsec container, put the CAD tools first on `PATH` so the compile/equiv
tools work: set `"env": {"PATH": "/opt/oss-cad-suite/bin:/usr/bin:/bin"}` in the entry.

This server is development/team tooling. The agent submitted to the real Track-3 container
stays lean — it does not run or need the MCP server.
