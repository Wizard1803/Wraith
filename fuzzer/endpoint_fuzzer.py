import asyncio
import os
import re
from urllib.parse import urlsplit, urlunsplit

import httpx

DEFAULT_PATTERNS = (
    "v0", "v1", "v2", "v3", "v4", "v5",
    "dev", "beta", "internal", "alpha",
    "old", "legacy", "test", "api", "staging",
    "test-api", "dummy", "public", "private",
)

DEFAULT_TIMEOUT_SECONDS = 10.0

# Matches common API version/environment path segments (ADR-003).
VERSION_SEGMENT_PATTERN = re.compile(
    r"^(v\d+|beta|alpha|dev|internal|staging|old|legacy|test)$",
    re.IGNORECASE,
)

# Status code -> (severity, meaning) mapping per ADR-005 (404 is intentionally omitted/skipped).
STATUS_CLASSIFICATION: dict[int, tuple[str, str]] = {
    200: ("HIGH", "Alive, accessible, no auth required"),
    401: ("HIGH", "Alive, auth required - endpoint exists, possible bypass target"),
    403: ("MEDIUM", "Alive, authenticated but access denied - possible privilege escalation"),
    500: ("MEDIUM", "Alive but unstable - something executed and crashed"),
    301: ("LOW-MEDIUM", "Alive, redirects elsewhere (not followed)"),
    302: ("LOW-MEDIUM", "Alive, redirects elsewhere (not followed)"),
    400: ("LOW", "Alive, bad request - route exists and expects parameters"),
    405: ("LOW", "Alive, wrong HTTP method - endpoint exists"),
}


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
    if version_segment:
        if version_segment in segments:
            target_index = segments.index(version_segment)
        else:
            raise ValueError(
                f"Configured version_segment '{version_segment}' was not found in target URL path '{parsed.path}'."
            )

    if target_index is None:
        for index, segment in enumerate(segments):
            if VERSION_SEGMENT_PATTERN.match(segment):
                target_index = index
                break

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


async def _probe_endpoint(
    client: httpx.AsyncClient,
    url: str,
    headers: dict[str, str],
) -> tuple[str, str, httpx.Response | None, Exception | None]:
    """Send a non-redirecting GET probe, falling back to POST if Express/API returns 404."""
    try:
        method = "GET"
        response = await client.get(url, headers=headers, follow_redirects=False)
        if response.status_code == 404:
            # Express returns 404 instead of 405 on POST-only routes, so retry with POST.
            method = "POST"
            response = await client.post(url, headers=headers, json={}, follow_redirects=False)
        return url, method, response, None
    except httpx.RequestError as exc:
        return url, "GET", None, exc


def _classify_response(url: str, method: str, response: httpx.Response) -> dict | None:
    """Map an HTTP response to an ADR-005 finding dict, returning None for 404."""
    status_code = response.status_code
    if status_code == 404:
        return None

    if status_code in STATUS_CLASSIFICATION:
        severity, description = STATUS_CLASSIFICATION[status_code]
        if status_code in (301, 302):
            location = response.headers.get("location", "unknown")
            description = f"{description} -> {location}"
    else:
        severity = "INFO"
        description = f"Unknown response status code: {status_code}"

    return {
        "module": "fuzzer",
        "api_category": "API9",
        "endpoint": url,
        "method": method,
        "status_code": status_code,
        "severity": severity,
        "description": f"[{method} {status_code}] {description}",
    }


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

    headers = {}
    if token:
        auth_value = token if token.lower().startswith("bearer ") else f"Bearer {token}"
        headers["Authorization"] = auth_value

    async with httpx.AsyncClient(timeout=DEFAULT_TIMEOUT_SECONDS) as client:
        probe_results = await asyncio.gather(
            *(_probe_endpoint(client, url, headers) for url in candidate_urls)
        )

    findings = []
    response_headers = {}
    failed_requests = 0

    for url, method, response, error in probe_results:
        if error is not None or response is None:
            failed_requests += 1
            continue

        finding = _classify_response(url, method, response)
        if finding is not None:
            findings.append(finding)
            response_headers[url] = dict(response.headers)

    if failed_requests == len(candidate_urls) and candidate_urls:
        raise ConnectionError(f"Target unreachable: all {failed_requests} fuzzer requests failed.")

    return findings, response_headers
