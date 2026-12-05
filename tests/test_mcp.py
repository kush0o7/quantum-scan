"""MCP server: scan and explain through the official SDK's in-process client."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

pytest.importorskip("mcp")

from mcp import Client

from quantum_scan.mcp_server import server

CODE = (
    "from cryptography.hazmat.primitives.asymmetric import rsa\n"
    "rsa.generate_private_key(65537, 2048)\n"
)


def _payload(result) -> dict:  # type: ignore[no-untyped-def,type-arg]
    if getattr(result, "structured_content", None):
        return result.structured_content  # type: ignore[no-any-return]
    return json.loads(result.content[0].text)  # type: ignore[no-any-return]


def test_scan_and_redaction(tmp_path: Path) -> None:
    asyncio.run(_scan_case(tmp_path))


async def _scan_case(tmp_path: Path) -> None:
    (tmp_path / "keys.py").write_text(CODE)
    secret = "QUFB" * 20
    (tmp_path / "id.pem").write_text(
        f"-----BEGIN RSA PRIVATE KEY-----\n{secret}\n-----END RSA PRIVATE KEY-----\n"
    )
    async with Client(server) as client:
        result = await client.call_tool("scan", {"path": str(tmp_path)})
        data = _payload(result)
        assert data["grade"] in "ABCDF" and data["active_findings"] == 2
        assert {f["rule_id"] for f in data["findings"]} >= {"py.cryptography.rsa-keygen"}
        assert secret not in json.dumps(data)
        missing = await client.call_tool("scan", {"path": str(tmp_path / "nope")})
        assert "does not exist" in _payload(missing)["error"]


def test_explain() -> None:
    asyncio.run(_explain_case())


async def _explain_case() -> None:
    async with Client(server) as client:
        data = _payload(
            await client.call_tool("explain", {"rule_id": "py.cryptography.rsa-keygen"})
        )
        assert "ML-KEM-768" in data["how_to_fix"]
        bad = await client.call_tool("explain", {"rule_id": "nope"})
        assert "No rule called" in _payload(bad)["error"]
