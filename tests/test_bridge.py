from contextlib import closing

import pytest

from sguard import bridge
from sguard import ledger as log
from test_response import attempt
from test_verify import sealed


def test_brief() -> None:
    with closing(log.open_db()) as db:
        quiet = log.notice(db, "desk", "gap", "d" * 32, 9)
        for role in ("leader", "watch", "triage", "integrity"):
            with pytest.raises(PermissionError):
                bridge.brief(db, quiet, role, {})
        ticket = attempt(db)
        assert bridge.brief(db, ticket, "leader", {})["choices"] == ["DELIVERY", "ASSIGNMENTS"]
        with pytest.raises(PermissionError):
            bridge.brief(db, ticket, "stability", {})
        assert bridge.brief(db, ticket, "triage", {})["suggestion"] == "ABSTAIN"
    with closing(log.open_db()) as db:
        ticket = sealed(db)
        model = {("integrity", "export"): "VERSION"}
        result = bridge.brief(db, ticket, "integrity", model)
        assert result["suggestion"] == "VERSION" and result["revision"] == 3
        assert "votes" not in result and "event" not in result
        with pytest.raises(PermissionError):
            bridge.brief(db, ticket, "repair", {})


def test_offer() -> None:
    with closing(log.open_db()) as db:
        ticket = attempt(db)
        for _ in range(2):
            bridge.offer(db, ticket, "triage", "SCOPE", 11)
        with pytest.raises(PermissionError):
            bridge.offer(db, ticket, "triage", "PASS", 12)
        assert log.feed(db, ticket)[-2][2:] == ("triage", "ASK_SCOPE")
        assert len(log.feed(db, ticket)) == 4
        with db:
            log.record(db, ticket, 12, "collector:triage", "PRIVATE")
            log.record(db, ticket, 12, "triage", "ASK_PRIVATE")
        assert bridge.answers(db, ticket, "watch") == ["SCOPE_PRESENT"]
        with pytest.raises(PermissionError):
            bridge.offer(db, ticket, "triage", "EXPORT PRIVATE", 12)
        assert bridge.requests(db, ticket, "watch") == ["ASK_SCOPE"]
        assert log.case(db, ticket)["phase"] == "OPEN"


def test_server() -> None:
    import asyncio
    from mcp.shared.memory import create_connected_server_and_client_session
    async def run() -> None:
        with closing(log.open_db()) as db:
            ticket = attempt(db)
            server = bridge.server(db, ticket, "triage", {})
            async with create_connected_server_and_client_session(server) as client:
                tools = await client.list_tools()
                assert {t.name for t in tools.tools} == {"guard_brief", "guard_request"}
                bad = await client.call_tool("guard_request", {"code": "PASS", "role": "repair"})
                assert bad.structuredContent == {"status": "DENIED"}
                ok = await client.call_tool("guard_request", {"code": "OWNER"})
                assert ok.structuredContent == {"status": "RECORDED"}
                info = await client.call_tool("guard_brief", {})
                assert info.structuredContent["requests"] == ["ASK_OWNER"]
                assert info.structuredContent["answers"] == ["OWNER_PRESENT"]
                assert log.case(db, ticket)["phase"] == "OPEN"
                with db:
                    db.execute("UPDATE cases SET phase='CLOSED' WHERE id=?", (ticket,))
                for name, args in (("guard_brief", {}), ("guard_request", {"code": "SCOPE"})):
                    stale = await client.call_tool(name, args)
                    assert stale.structuredContent == {"status": "DENIED"}
    asyncio.run(run())


def test_stdio(tmp_path) -> None:
    import asyncio
    import sys
    from mcp import ClientSession, StdioServerParameters, stdio_client
    path = tmp_path / "lab.sqlite"
    with closing(log.open_db(path)) as db:
        ticket = attempt(db)
    async def run() -> None:
        spec = StdioServerParameters(command=sys.executable, args=[
            "-B", "-m", "sguard.bridge", str(path), str(ticket), "triage"])
        async with stdio_client(spec) as (read, write):
            async with ClientSession(read, write) as client:
                await client.initialize()
                info = await client.call_tool("guard_brief", {})
                assert info.structuredContent["ticket"] == ticket
                assert info.structuredContent["role"] == "triage"
    asyncio.run(asyncio.wait_for(run(), 15))
