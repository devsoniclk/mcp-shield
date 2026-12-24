"""CLI for mcp-shield — wrap, scan, report."""

from __future__ import annotations

import json
import sys

import click

from .audit import AuditLog, print_report
from .policy import PolicyError, load_policy as _load_policy


@click.group()
@click.version_option(package_name="mcp-shield")
def cli():
    """mcp-shield — Security gateway for MCP servers."""
    pass


def load_policy(path):
    """Load the policy, turning a broken file into a clean CLI error."""
    try:
        return _load_policy(path)
    except PolicyError as exc:
        raise click.ClickException(str(exc)) from exc


def build_detectors(policy):
    """The policy's detectors, refusing an LLM judge that cannot run.

    A judge call that fails flags nothing, so without the openai package or
    an API key the judge the policy turned on would never fire, silently.
    """
    import importlib.util
    import os

    from .detectors.llm_judge import LLMJudgeDetector

    detectors = policy.build_detectors()
    if any(isinstance(d, LLMJudgeDetector) for d in detectors):
        if importlib.util.find_spec("openai") is None:
            raise click.ClickException(
                "llm_judge is enabled in the policy, but the openai package is not installed:"
                " pip install 'mcp-shield[llm]'"
            )
        if not os.environ.get("OPENAI_API_KEY"):
            raise click.ClickException("llm_judge is enabled in the policy, but OPENAI_API_KEY is not set")
    return detectors


def warn_unmatched_server(policy, server_name: str) -> None:
    """Say so when the policy has per-tool rules but none for this server.

    Rules only apply under the name given with --server-name, so a missing
    or misspelled name used to drop every block rule without a word.
    """
    if policy.servers and server_name not in policy.servers:
        names = ", ".join(sorted(policy.servers))
        given = (
            f"--server-name {server_name!r} matches none of them" if server_name else "no --server-name was given"
        )
        click.echo(
            f"[mcp-shield] warning: the policy has tool rules for {names}, but {given}, so no tool rule applies",
            err=True,
        )


@cli.command(context_settings={"ignore_unknown_options": True, "allow_extra_args": True})
@click.option("--policy", "-p", type=click.Path(), default=None, help="Path to YAML policy file")
@click.option("--log-dir", type=click.Path(), default=None, help="Audit log directory")
@click.option("--server-name", "-n", default="", help="Name of the wrapped server under `servers:` in the policy; per-tool rules only apply when it matches")
@click.argument("command", nargs=-1, type=click.UNPROCESSED)
def wrap(policy: str | None, log_dir: str | None, server_name: str, command: tuple):
    """Transparent MCP proxy — intercepts and inspects all tool calls.

    Example: mcp-shield wrap -- npx -y @some/mcp-server
    """
    if not command:
        click.echo("Error: provide a server command after --", err=True)
        sys.exit(1)

    from .proxy import MCPProxy

    p = load_policy(policy)
    warn_unmatched_server(p, server_name)
    audit = AuditLog(log_dir)
    proxy = MCPProxy(
        server_cmd=list(command),
        policy=p,
        detectors=build_detectors(p),
        audit_log=audit,
        server_name=server_name,
    )
    proxy.run()


@cli.command(context_settings={"ignore_unknown_options": True, "allow_extra_args": True})
@click.option("--policy", "-p", type=click.Path(), default=None, help="Path to YAML policy file")
@click.option("--log-dir", type=click.Path(), default=None, help="Audit log directory")
@click.option("--server-name", "-n", default="", help="Name of the wrapped server under `servers:` in the policy; per-tool rules only apply when it matches")
@click.argument("command", nargs=-1, type=click.UNPROCESSED)
def scan(policy: str | None, log_dir: str | None, server_name: str, command: tuple):
    """Audit mode — scan tool schemas and log everything (does not block).

    Example: mcp-shield scan -- npx -y @some/mcp-server
    """
    if not command:
        click.echo("Error: provide a server command after --", err=True)
        sys.exit(1)

    from .proxy import MCPProxy
    from .policy import Policy

    p = load_policy(policy)
    warn_unmatched_server(p, server_name)
    # Override to log-only mode
    p.on_violation = "log"
    audit = AuditLog(log_dir)
    proxy = MCPProxy(
        server_cmd=list(command),
        policy=p,
        detectors=build_detectors(p),
        audit_log=audit,
        server_name=server_name,
    )
    proxy.run()


@cli.command()
@click.option("--since", "-s", default="24h", help="Time window (e.g., 24h, 7d, 30m)")
@click.option("--log-dir", type=click.Path(), default=None, help="Audit log directory")
@click.option("--json-output", "-j", is_flag=True, help="Output raw JSON")
def report(since: str, log_dir: str | None, json_output: bool):
    """Summarize flagged calls from the audit log.

    Example: mcp-shield report --since 7d
    """
    audit = AuditLog(log_dir)
    try:
        r = audit.report(since)
    except ValueError as exc:
        raise click.BadParameter(str(exc), param_hint="--since") from exc
    if json_output:
        click.echo(json.dumps(r, indent=2, default=str))
    else:
        print_report(r)


def _read_tool_file(tool_file: str) -> list[dict]:
    """The tool definitions in a file, as a list.

    The file may hold a list of definitions, an object with a `tools` list,
    a saved tools/list response, or a single definition. Anything else is a
    usage error rather than a traceback.
    """
    def bad(reason: str) -> click.BadParameter:
        return click.BadParameter(reason, param_hint="TOOL_FILE")

    try:
        with open(tool_file, encoding="utf-8") as f:
            tools = json.load(f)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise bad(f"{tool_file} is not valid JSON: {exc}") from exc
    if isinstance(tools, dict) and isinstance(tools.get("result"), dict) and "tools" in tools["result"]:
        tools = tools["result"]["tools"]
    elif isinstance(tools, dict) and "tools" in tools:
        tools = tools["tools"]
    elif isinstance(tools, dict) and "name" in tools:
        tools = [tools]
    if not isinstance(tools, list):
        raise bad(f"{tool_file} must hold a list of tool definitions, an object with a tools list, or one definition")
    for i, td in enumerate(tools):
        if not isinstance(td, dict):
            raise bad(f"entry {i} in {tool_file} is not a tool definition object")
    return tools


@cli.command()
@click.argument("tool_file", type=click.Path(exists=True))
@click.option("--policy", "-p", type=click.Path(), default=None, help="Path to YAML policy file")
def inspect(tool_file: str, policy: str | None):
    """Scan a JSON file of tool definitions for threats.

    Example: mcp-shield inspect tools.json
    """
    from .scanner import Scanner

    tools = _read_tool_file(tool_file)
    scanner = Scanner(detectors=build_detectors(load_policy(policy)))
    # One entry per definition, not per name: two definitions with the same
    # name used to be counted and listed as one, hiding the first's findings.
    names = [td.get("name", "<unknown>") for td in tools]
    results = []
    for i, td in enumerate(tools):
        det_results = scanner.scan_tool(td)
        if det_results:
            label = str(names[i])
            if names.count(names[i]) > 1:
                label += f" (entry {i})"
            results.append((label, det_results))

    if not results:
        click.echo("✅ No threats detected in tool definitions.")
        return

    click.echo(f"⚠️  Threats detected in {len(results)} tool(s):\n")
    for tool_name, det_results in results:
        click.echo(f"  🔴 {tool_name}")
        for det_name, result in det_results.items():
            for d in result.detections:
                click.echo(f"     [{d.severity.value}] {det_name}: {d.message}")
    sys.exit(1)


def main():
    cli()


if __name__ == "__main__":
    main()
