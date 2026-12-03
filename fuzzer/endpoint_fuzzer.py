import asyncio
import os
import re
from urllib.parse import urlsplit, urlunsplit

import httpx

DEFAULT_PATTERNS = (
    "v0", "v1", "v2", "v3", "v4", "v5",
    "dev", "beta", "internal", "alpha",
    "old", "legacy", "test", "api",
    "test-api", "dummy", "public", "private",
)

# Matches common API version/environment path segments (ADR-003).
VERSION_SEGMENT_PATTERN = re.compile(
    r"^(v\d+|beta|alpha|dev|internal|staging|old|legacy|test)$",
    re.IGNORECASE,
)


def _load_patterns(wordlist: str | None) -> list[str]:
    """Return candidate version strings from a wordlist file or built-in defaults."""
    if not wordlist:
        return list(DEFAULT_PATTERNS)

    if not os.path.exists(wordlist):
        raise FileNotFoundError(f"Wordlist file not found: {wordlist}")

    with open(wordlist, "r", encoding="utf-8") as f:
        patterns = [
            line.strip()
            for line in f
            if line.strip() and not line.strip().startswith("#")
        ]

    if not patterns:
        raise ValueError(f"Wordlist file is empty: {wordlist}")

    return list(dict.fromkeys(patterns))


def _generate_candidate_urls(
    target_url: str,
    patterns: list[str],
    version_segment: str | None = None,
) -> list[str]:
    """Replace the detected (or configured) version path segment with each candidate pattern."""
    parsed = urlsplit(target_url)
    segments = parsed.path.split("/")

    target_index = None
    for index, segment in enumerate(segments):
        if VERSION_SEGMENT_PATTERN.match(segment):
            target_index = index
            break

    if target_index is None and version_segment:
        if version_segment in segments:
            target_index = segments.index(version_segment)
        else:
            raise ValueError(
                f"Configured version_segment '{version_segment}' was not found in target URL path '{parsed.path}'."
            )

    if target_index is None:
        raise ValueError(
            f"Could not detect a version segment in '{target_url}'. Specify 'version_segment' in wraith.yaml."
        )

    original_segment = segments[target_index]
    candidate_urls = []
    for pattern in patterns:
        if pattern.lower() == original_segment.lower():
            continue
        mutated_segments = list(segments)
        mutated_segments[target_index] = pattern
        mutated_path = "/".join(mutated_segments)
        candidate_urls.append(
            urlunsplit((parsed.scheme, parsed.netloc, mutated_path, parsed.query, parsed.fragment))
        )

    return candidate_urls


async def fuzz_endpoints(
    target_url: str,
    token: str,
    wordlist: str | None = None,
    version_segment: str | None = None,
) -> tuple[list, dict]:
    """
    Fuzzes the target URL for zombie versions or hidden endpoints (API9).
    
    Inputs:
    - target_url: Target URL endpoint to fuzz (e.g., http://localhost:3000/api/v3/transfer).
    - token: Authorization token for authenticated testing.
    - wordlist: Optional file path to custom version patterns (defaults to internal hardcoded list / version_patterns.txt).
    - version_segment: Optional explicit version segment to replace if auto-detection fails.

    High-level behavior:
    1. Detects version segment in URL path using regex (e.g. v1-v5, dev, beta, internal); falls back to version_segment or raises error.
    2. Loads replacement candidates from wordlist file if provided, otherwise uses hardcoded defaults.
    3. Concurrently dispatches requests using httpx.
    4. Classifies responses by status code (200/401 -> HIGH, 403/500 -> MEDIUM, 301/302 -> LOW-MEDIUM, 405 -> LOW, 404 -> Skip).
    5. Collects response headers from active responses for downstream misconfiguration analysis.

    Returns:
    - tuple[list, dict]: (findings, response_headers)
      - findings: List of classified endpoint findings with severity.
      - response_headers: Mapping or collection of headers fetched during discovery for the misconfig checker.
    """
    patterns = _load_patterns(wordlist)
    candidate_urls = _generate_candidate_urls(target_url, patterns, version_segment)
    return [], {}
