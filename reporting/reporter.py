import json
from datetime import datetime, timezone

from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table

SEVERITY_ORDER = {
    "CRITICAL": 0,
    "HIGH": 1,
    "MEDIUM": 2,
    "LOW-MEDIUM": 3,
    "LOW": 4,
    "INFO": 5,
}

SEVERITY_STYLES = {
    "CRITICAL": "bold red",
    "HIGH": "red",
    "MEDIUM": "yellow",
    "LOW-MEDIUM": "dark_orange",
    "LOW": "cyan",
    "INFO": "blue",
}

EXPORT_FILENAMES = {
    "json": "wraith_report.json",
    "markdown": "wraith_report.md",
}

console = Console()


def _split_and_sort_findings(findings: list[dict]) -> tuple[list[dict], list[dict]]:
    """Separate actionable findings from INFO items and sort actionable findings by severity."""
    sorted_all = sorted(
        findings,
        key=lambda item: SEVERITY_ORDER.get(str(item.get("severity", "INFO")).upper(), 99),
    )
    actionable = [item for item in sorted_all if str(item.get("severity", "")).upper() != "INFO"]
    informational = [item for item in sorted_all if str(item.get("severity", "")).upper() == "INFO"]
    return actionable, informational


def _build_findings_table(title: str, items: list[dict]) -> Table:
    """Create a formatted Rich table for a list of finding dictionaries."""
    table = Table(title=title, show_lines=True)
    table.add_column("Severity", style="bold", no_wrap=True)
    table.add_column("Module", no_wrap=True)
    table.add_column("Category", no_wrap=True)
    table.add_column("Endpoint", overflow="fold")
    table.add_column("Description", overflow="fold")

    for item in items:
        severity = str(item.get("severity", "INFO")).upper()
        style = SEVERITY_STYLES.get(severity, "white")
        table.add_row(
            f"[{style}]{severity}[/{style}]",
            escape(str(item.get("module", "-"))),
            escape(str(item.get("api_category", "-"))),
            escape(str(item.get("endpoint", "-"))),
            escape(str(item.get("description", ""))),
        )
    return table


def _render_markdown_table(items: list[dict]) -> list[str]:
    """Render a list of findings as Markdown table lines."""
    if not items:
        return ["_None._"]

    lines = [
        "| Severity | Module | Category | Endpoint | Description |",
        "|---|---|---|---|---|",
    ]
    for item in items:
        cells = [
            str(item.get("severity", "INFO")).upper(),
            str(item.get("module", "-")),
            str(item.get("api_category", "-")),
            str(item.get("endpoint", "-")),
            str(item.get("description", "")),
        ]
        escaped = [cell.replace("|", "\\|").replace("\n", " ") for cell in cells]
        lines.append(f"| {' | '.join(escaped)} |")
    return lines


def _render_markdown(
    actionable: list[dict],
    informational: list[dict],
    skipped: list[dict],
    scan_context: dict | None = None,
) -> str:
    """Build a complete Markdown pentest report string."""
    lines = [
        "# Wraith API Security Report",
        "",
        f"- **Generated (UTC):** {datetime.now(timezone.utc).isoformat()}",
        f"- **Actionable Findings:** {len(actionable)}",
        f"- **Informational Findings:** {len(informational)}",
        f"- **Skipped Modules:** {len(skipped)}",
    ]

    if scan_context:
        lines.extend(["", "## Scan Inputs", ""])
        for key, value in scan_context.items():
            lines.append(f"- **{key}**: {value}")

    lines.extend([
        "",
        "## Actionable Findings",
        "",
        *_render_markdown_table(actionable),
        "",
        "## Informational Findings",
        "",
        *_render_markdown_table(informational),
    ])

    if skipped:
        lines.extend(["", "## Skipped Modules", ""])
        for entry in skipped:
            module_name = str(entry.get("module", "unknown"))
            reason = str(entry.get("reason", "No reason provided"))
            lines.append(f"- **{module_name}**: {reason}")

    return "\n".join(lines) + "\n"


def print_results(
    findings: list,
    skipped_modules: list | None = None,
    scan_context: dict | None = None,
):
    """
    Prints findings to terminal using rich formatting (ADR-001, ADR-005, ADR-008).
    
    Features:
    - Displays run input context (targets, payloads, safe token labels) when provided.
    - Displays findings grouped by severity (CRITICAL, HIGH, MEDIUM, LOW, INFO).
    - INFO findings (e.g. server/framework disclosure) displayed separately from actionable findings.
    - Displays status of skipped modules along with plain-English reasons.

    Args:
        findings (list): Findings collected from executed modules.
        skipped_modules (list, optional): Modules skipped during the run with reasons.
        scan_context (dict, optional): Safe input summary for the scan.
    """
    skipped = skipped_modules or []
    actionable, informational = _split_and_sort_findings(findings or [])

    if scan_context:
        context_lines = "\n".join(
            f"[bold]{escape(str(k))}:[/bold] {escape(str(v))}"
            for k, v in scan_context.items()
        )
        console.print(Panel(context_lines, title="Scan Inputs", border_style="cyan", expand=False))

    if actionable:
        console.print(_build_findings_table("Wraith Actionable Findings", actionable))
    else:
        console.print("[green]No actionable findings discovered.[/green]")

    if informational:
        console.print(_build_findings_table("Informational Findings (INFO)", informational))

    if skipped:
        skipped_table = Table(title="Skipped Modules", show_lines=True)
        skipped_table.add_column("Module", style="yellow", no_wrap=True)
        skipped_table.add_column("Reason", overflow="fold")
        for entry in skipped:
            skipped_table.add_row(
                escape(str(entry.get("module", "-"))),
                escape(str(entry.get("reason", "-"))),
            )
        console.print(skipped_table)


def export_results(
    findings: list,
    format: str,
    skipped_modules: list | None = None,
    scan_context: dict | None = None,
):
    """
    Exports findings and run summary to JSON or Markdown (ADR-001).
    
    Args:
        findings (list): Findings collected from executed modules.
        format (str): Output format ("json" or "markdown").
        skipped_modules (list, optional): Modules skipped during the run with reasons.
        scan_context (dict, optional): Safe input summary for the scan.
    """
    if format not in EXPORT_FILENAMES:
        raise ValueError(f"Unsupported output format '{format}'. Expected 'json' or 'markdown'.")

    skipped = skipped_modules or []
    actionable, informational = _split_and_sort_findings(findings or [])
    output_path = EXPORT_FILENAMES[format]

    if format == "json":
        payload = {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "scan_context": scan_context or {},
            "summary": {
                "total_findings": len(actionable) + len(informational),
                "actionable_count": len(actionable),
                "info_count": len(informational),
                "skipped_count": len(skipped),
            },
            "actionable_findings": actionable,
            "informational_findings": informational,
            "skipped_modules": skipped,
        }
        content = json.dumps(payload, indent=2)
    else:
        content = _render_markdown(actionable, informational, skipped, scan_context=scan_context)

    with open(output_path, "w", encoding="utf-8") as f:
        f.write(content)

    console.print(f"[green][+] Report exported to {output_path}[/green]")
