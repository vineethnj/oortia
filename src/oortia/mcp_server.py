"""The MCP server: five tools, all read-only. There is no tool to approve, change or confirm anything."""

from __future__ import annotations

import time
from datetime import UTC, datetime
from inspect import cleandoc
from typing import Annotated, Any, Literal

from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations
from pydantic import Field

from . import INSTRUCTIONS, __version__, render
from .engine import HELP, NotConnected, Oortia
from .guard import review_command, review_tool
from .here import here
from .models import AREAS

Area = Literal["security", "backups", "reliability", "cost", "performance", "deployments", "upkeep", "incidents"]
READS_CLOUD = ToolAnnotations(read_only_hint=True, open_world_hint=True)
READS_LOCAL = ToolAnnotations(read_only_hint=True, open_world_hint=False)


def build(engine: Oortia | None = None, shared: bool = False) -> MCPServer:
    """shared: a team uses it from other computers, so only the person at its server can connect something."""
    assert set(Area.__args__) == set(AREAS)
    engine = engine or Oortia()
    server = MCPServer("oortia", title="OORTIA cloud engineer", version=__version__, instructions=INSTRUCTIONS)

    def tool(title: str, annotations: ToolAnnotations):
        # Python 3.13 trims these texts and older versions do not. An agent should read the same everywhere.
        return lambda work: server.tool(title=title, description=cleandoc(work.__doc__), annotations=annotations)(work)

    @tool(title="List connections", annotations=READS_LOCAL)
    def list_connections() -> dict[str, Any]:
        """Show which clouds and repositories a person has connected, and how to connect more."""
        connected = []
        for c in engine.store.connections():
            entry = {"target": c["id"], "account": c["account"], "access": "read-only", "confirmed": c["confirmed"]}
            if last := engine.store.last_scan(c["id"]):
                at = datetime.fromtimestamp(last["started"], UTC).isoformat(timespec="minutes")
                entry["last_check"] = {"scan_id": last["id"], "status": last["status"], "at": at, "problems": last["problems"]}
            connected.append(entry)
        if shared:
            note = "A team shares this OORTIA. Only the person who runs its server can connect more. Never ask for a password or key in the chat."
            return {"connected": connected, "always_available": "demo", "note": note}
        return here({
            "connected": connected,
            "always_available": "demo",
            "to_connect": {
                "server": "Any Linux server, from any hosting company. "
                "Ask the person to run in their own terminal: oortia connect server <name or user@address>",
                "google, azure": "Ask the person to run in their own terminal: oortia connect google <project ID>, or oortia connect azure",
                "digitalocean, hetzner, hostinger, ovh": "Ask the person to run in their own terminal: oortia connect <company>",
                "aws": "Ask the person to run in their own terminal: oortia connect aws",
                "github": "Ask the person to run in their own terminal: oortia connect github <owner>/<repo>",
            },
            "note": "OORTIA uses the login already on this computer. Never ask for a password or key in the chat.",
        })  # fmt: skip

    @tool(title="Check a cloud", annotations=READS_CLOUD)
    def check(
        target: Annotated[str, Field(description=f"Leave out if only one thing is connected. {HELP}")] = "",
        areas: Annotated[list[Area] | None, Field(description="Leave out to check all eight areas.")] = None,
        regions: Annotated[list[str] | None, Field(description="AWS regions. Leave out to check every region in use.")] = None,
    ) -> dict[str, Any]:
        """Start a read-only check of a cloud account, a Linux server at any company, or a repository.

        Returns a scan_id at once; ask get_findings for the result."""
        try:
            id = engine.start(target, areas, regions)
        except (NotConnected, ValueError) as error:
            raise ToolError(here(str(error))) from None
        return {"scan_id": id, "status": "running", "next": f'Call get_findings with scan_id "{id}".'}

    @tool(title="Get findings", annotations=READS_LOCAL)
    def get_findings(
        scan_id: Annotated[str | None, Field(description="From check. Leave out for the newest check.")] = None,
        limit: Annotated[int, Field(ge=1, le=50, description="How many kinds of problem to return, worst first.")] = 5,
        finding_id: Annotated[str | None, Field(description="Return one finding in full, with commands a person can run.")] = None,
    ) -> dict[str, Any]:
        """Get the ranked problems from a check, with evidence, fixes and what could not be checked."""
        deadline = time.monotonic() + 20  # wait a little, so agents do not need to ask again and again
        while (scan := engine.store.scan(scan_id)) and scan["status"] == "running" and time.monotonic() < deadline:
            time.sleep(0.25)
        if not scan:
            raise ToolError("There is no such check. Call check first.")
        if scan["status"] == "running":
            return {"scan_id": scan["id"], "status": "running", "next": "Large accounts take a few minutes. Ask again."}
        if scan["status"] == "failed":
            return {"scan_id": scan["id"], "status": "failed", "reason": here(scan["error"])}
        report = engine.report(scan["id"])
        if finding_id:
            found = next((f for f in report.findings if f.id == finding_id), None)
            if not found:
                raise ToolError("That finding is not in this check.")
            return {"finding": here({**found.__dict__}), "note": render.DATA_NOTE + " Commands are for a person to read and run."}
        return here(render.for_agents(report, engine.store.dismissed(), limit))

    @tool(title="Review a cloud action", annotations=READS_LOCAL)
    def review_action(
        action: Annotated[str, Field(description="The exact shell command, or the name of an MCP tool.")],
        kind: Annotated[Literal["bash", "powershell", "mcp_tool"], Field(description="How the action would run.")] = "bash",
        arguments: Annotated[dict[str, Any] | None, Field(description="The arguments, for an MCP tool.")] = None,
        server_name: Annotated[str, Field(description="The MCP server's name, for an MCP tool.")] = "",
    ) -> dict[str, str]:
        """Ask before touching a cloud. Answers: allowed, needs a person, blocked, or not a cloud action. Runs nothing."""
        if kind == "mcp_tool":
            decision = review_tool(action, arguments or {}, server_name)
        else:
            decision = review_command(action, windows=kind == "powershell")
        engine.store.log("review", {"decision": decision.decision, "action": decision.action, "reason": decision.reason})
        return decision.to_dict()

    @tool(title="List checks", annotations=READS_LOCAL)
    def list_checks() -> dict[str, Any]:
        """List everything OORTIA checks today, so you can say what it does not cover."""
        return {"checks": catalogue(), "not_covered_yet": NOT_COVERED}

    return server


#: Said openly, so that nobody mistakes silence for health.
NOT_COVERED = [
    "Accounts at other companies than AWS, Google Cloud, Azure, DigitalOcean, Hetzner, Hostinger and OVHcloud. "
    "Linux servers of every company can be checked over SSH",
    "Everything inside those accounts. Each check ends with a list of what it did not look at",
    "Windows servers, and what websites and apps do inside a server",
    "Aurora clusters, containers (ECS, EKS), queues and networks beyond open ports",
    "Slow queries, application errors and log contents",
    "Prices of servers and databases",
    "Root cause analysis, fixes and deployments",
]


def catalogue() -> list[dict[str, str]]:
    from .aws.checks import AWS
    from .cloud import COMPANIES, company
    from .cloud.checks import CLOUD
    from .github.checks import GITHUB
    from .server.checks import SERVER

    return [
        {"id": c.id, "place": place, "area": AREAS[c.area], "looks_for": c.looks_for}
        for place, registry in (
            ("AWS", AWS), ("Every other cloud", CLOUD), *((company(k).label, company(k).more) for k in COMPANIES if company(k).more),
            ("Server", SERVER), ("GitHub", GITHUB),
        )
        for c in registry.checks
    ]


def serve() -> None:
    build().run("stdio")
