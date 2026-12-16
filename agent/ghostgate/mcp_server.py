"""
mcp_server.py - expose the GhostGate hardware tools over the Model Context Protocol,
standard library only (no `mcp` SDK), so it runs anywhere Python does.

    python -m agent.ghostgate.mcp_server

It speaks MCP's stdio transport: newline-delimited JSON-RPC 2.0 on stdin/stdout. Any
MCP client (Claude Desktop, an IDE, your own agent) can connect to it and call the
tools below, each of which runs a real OSS CAD Suite tool or the Track 3 agent:

    parse_check   does the RTL compile (iverilog/yosys)
    cell_count    synthesized area (cell count)
    equiv         formal equivalence of two versions of a module
    cosim         random co-simulation of two versions (free "equivalent-outside" proxy)
    localize      rank the lines most likely to hold a trojan, with reasons
    repair        run the offline Track 3 agent: localize + patch a trojaned task

The tool descriptions are the agent's own words; a client must still treat anything a
tool *returns* (logs, file contents) as data, not instructions. This server performs no
network or model calls of its own, so it stays fully offline.
"""
from __future__ import annotations

import json
import sys
import tempfile
from collections.abc import Callable
from typing import Any

from . import eda
from .localize import localize
from .task import load_task
from .track3 import T3Config, Track3Agent

PROTOCOL_VERSION = "2024-11-05"
SUPPORTED_VERSIONS = {"2024-11-05", "2025-03-26", "2025-06-18"}
SERVER_INFO = {"name": "ghostgate-hwsec", "version": "0.1.0"}


# ------------------------------------------------------------------ the tools

def _tool_parse_check(files: list[str], top: str) -> dict[str, Any]:
    r = eda.parse_ok(files, top)
    return {"ok": r.ok, "log": r.out[-2000:]}


def _tool_cell_count(files: list[str], top: str) -> dict[str, Any]:
    n = eda.cell_count(files, top)
    return {"cells": n, "ok": n is not None}


def _tool_equiv(gold: list[str], gate: list[str], top: str, seq: int = 5) -> dict[str, Any]:
    r = eda.equiv(gold, gate, top, seq=seq)
    return {"equivalent": r.ok, "log": r.out[-2000:]}


def _tool_cosim(a_files: list[str], b_files: list[str], top: str,
                cycles: int = 20000) -> dict[str, Any]:
    r = eda.cosim(a_files, b_files, top, cycles=cycles)
    return {"ok": r.ok, "cycles": r.cycles, "mismatches": r.mismatches, "first": r.first}


def _tool_localize(task_dir: str) -> dict[str, Any]:
    task = load_task(task_dir)
    sus = localize(task)
    return {"top": task.top, "suspects": [
        {"file": s.file, "line": s.line, "score": round(s.score, 2),
         "text": s.text.strip(), "reasons": s.reasons} for s in sus[:12]]}


def _tool_repair(task_dir: str, max_candidates: int = 16) -> dict[str, Any]:
    task = load_task(task_dir)
    with tempfile.TemporaryDirectory() as d:
        res = Track3Agent(None, t3=T3Config(max_candidates=max_candidates)).run(task_dir, d)
    best = res.best
    out: dict[str, Any] = {"top": task.top, "verdict": res.verdict,
                           "candidates_tried": len(res.tried),
                           "suspects": [{"file": s.file, "line": s.line,
                                         "score": round(s.score, 2)} for s in res.suspects[:5]]}
    if best is not None:
        out["best"] = {"score": best.grade.score, "valid": bool(best.grade.valid),
                       "why": best.patch.why,
                       "edits": {f: {str(n): new for n, new in e.items()}
                                 for f, e in best.patch.edits.items()}}
    return out


# name -> (handler, description, JSON-Schema of the arguments)
_FILES = {"type": "array", "items": {"type": "string"}}
TOOLS: dict[str, tuple[Callable[..., dict[str, Any]], str, dict[str, Any]]] = {
    "parse_check": (_tool_parse_check,
                    "Check that the given Verilog files compile for module `top`.",
                    {"type": "object", "required": ["files", "top"],
                     "properties": {"files": _FILES, "top": {"type": "string"}}}),
    "cell_count": (_tool_cell_count,
                   "Synthesize `top` and return its cell count (area proxy).",
                   {"type": "object", "required": ["files", "top"],
                    "properties": {"files": _FILES, "top": {"type": "string"}}}),
    "equiv": (_tool_equiv,
              "Prove (or refute) formal equivalence of two versions of module `top`.",
              {"type": "object", "required": ["gold", "gate", "top"],
               "properties": {"gold": _FILES, "gate": _FILES, "top": {"type": "string"},
                              "seq": {"type": "integer", "default": 5}}}),
    "cosim": (_tool_cosim,
              "Random co-simulation of two versions of `top`; reports output mismatches.",
              {"type": "object", "required": ["a_files", "b_files", "top"],
               "properties": {"a_files": _FILES, "b_files": _FILES, "top": {"type": "string"},
                              "cycles": {"type": "integer", "default": 20000}}}),
    "localize": (_tool_localize,
                 "Rank the lines of a Track 3 task most likely to hold a trojan, with reasons.",
                 {"type": "object", "required": ["task_dir"],
                  "properties": {"task_dir": {"type": "string"}}}),
    "repair": (_tool_repair,
               "Run the offline Track 3 agent on a task folder: localize and patch the "
               "trojan, returning the verdict and the minimal patch.",
               {"type": "object", "required": ["task_dir"],
                "properties": {"task_dir": {"type": "string"},
                               "max_candidates": {"type": "integer", "default": 16}}}),
}


# ------------------------------------------------------------------ JSON-RPC / MCP

def _result(rid: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": rid, "result": result}


def _error(rid: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": rid, "error": {"code": code, "message": message}}


def handle(msg: dict[str, Any]) -> dict[str, Any] | None:
    """Return the JSON-RPC response for one request, or None for a notification."""
    method = msg.get("method")
    rid = msg.get("id")
    if method == "initialize":
        want = (msg.get("params") or {}).get("protocolVersion")
        version = want if want in SUPPORTED_VERSIONS else PROTOCOL_VERSION
        return _result(rid, {"protocolVersion": version,
                             "capabilities": {"tools": {"listChanged": False}},
                             "serverInfo": SERVER_INFO})
    if method == "notifications/initialized" or method == "notifications/cancelled":
        return None
    if method == "ping":
        return _result(rid, {})
    if method == "tools/list":
        return _result(rid, {"tools": [
            {"name": n, "description": desc, "inputSchema": schema}
            for n, (_fn, desc, schema) in TOOLS.items()]})
    if method == "tools/call":
        params = msg.get("params") or {}
        name = params.get("name")
        args = params.get("arguments") or {}
        entry = TOOLS.get(name) if isinstance(name, str) else None
        if entry is None:
            return _error(rid, -32602, f"unknown tool: {name}")
        fn = entry[0]
        try:
            data = fn(**args)
            text = json.dumps(data, indent=2)
            return _result(rid, {"content": [{"type": "text", "text": text}],
                                 "isError": False})
        except Exception as e:  # a tool failure is reported in-band, not as a protocol error
            return _result(rid, {"content": [{"type": "text",
                                              "text": f"{type(e).__name__}: {e}"}],
                                 "isError": True})
    if rid is None:
        return None            # an unknown notification: ignore
    return _error(rid, -32601, f"method not found: {method}")


def serve(stdin: Any = None, stdout: Any = None) -> None:
    """Read newline-delimited JSON-RPC from stdin, write responses to stdout."""
    stdin = stdin or sys.stdin
    stdout = stdout or sys.stdout
    for line in stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        resp = handle(msg)
        if resp is not None:
            stdout.write(json.dumps(resp) + "\n")
            stdout.flush()


if __name__ == "__main__":
    serve()
