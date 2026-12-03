import rich

def print_results(findings: list, skipped_modules: list | None = None):
    """
    Prints findings to terminal using rich formatting (ADR-001, ADR-005, ADR-008).
    
    Features:
    - Displays findings grouped by severity (CRITICAL, HIGH, MEDIUM, LOW, INFO).
    - INFO findings (e.g. server/framework disclosure) displayed separately from actionable findings.
    - Displays status of skipped modules along with plain-English reasons.

    Args:
        findings (list): Findings collected from executed modules.
        skipped_modules (list, optional): Modules skipped during the run with reasons.
    """
    pass

def export_results(findings: list, format: str, skipped_modules: list | None = None):
    """
    Exports findings and run summary to JSON or Markdown (ADR-001).
    
    Args:
        findings (list): Findings collected from executed modules.
        format (str): Output format ("json" or "markdown").
        skipped_modules (list, optional): Modules skipped during the run with reasons.
    """
    pass
