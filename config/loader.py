import base64
import json
import os
from urllib.parse import urlparse
import yaml

IDENTITY_CLAIM_KEYS = ("id", "user_id", "sub")
USERNAME_CLAIM_KEYS = ("username", "user", "name", "email")


def describe_token_identity(label: str, token: str | None) -> str:
    """Return a safe display label (e.g. 'alice (id=1)') from non-secret JWT claims without exposing the token."""
    if not token:
        return label

    raw = token.strip()
    if raw.lower().startswith("bearer "):
        raw = raw[7:].strip()

    parts = raw.split(".")
    if len(parts) != 3:
        return label

    try:
        padded = parts[1] + "=" * (-len(parts[1]) % 4)
        claims = json.loads(base64.urlsafe_b64decode(padded).decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return label

    if not isinstance(claims, dict):
        return label

    details = []
    for key in IDENTITY_CLAIM_KEYS:
        if claims.get(key) is not None:
            details.append(f"{key}={claims[key]}")
            break

    for key in USERNAME_CLAIM_KEYS:
        val = claims.get(key)
        if val is not None and str(val).lower() != label.lower():
            details.append(f"user={val}")
            break

    if not details:
        return label
    return f"{label} ({', '.join(details)})"

def extract_token_pairs(config: dict) -> tuple[tuple[str, str | None], tuple[str, str | None]]:
    """
    Extract (primary_actor, baseline_owner) as ((name_a, token_a), (name_b, token_b)).

    Supports any two named keys under 'tokens' (e.g., alice/bob, user_a/user_b, jim/bender),
    a single token for fuzzer/BOPLA runs, or no tokens for unauthenticated endpoint fuzzing.
    """
    tokens = config.get("tokens")
    if not isinstance(tokens, dict) or not tokens:
        return ("anonymous", None), ("baseline", None)

    if "test" in tokens or "baseline" in tokens:
        return ("test", tokens.get("test")), ("baseline", tokens.get("baseline"))

    entries = list(tokens.items())
    first = entries[0]
    second = entries[1] if len(entries) > 1 else ("baseline", None)
    return first, second


def _resolve_config_file_path(path_value: object, config_dir: str, label: str) -> str:
    """Resolve an optional file path relative to CWD first, then relative to wraith.yaml's directory."""
    if not isinstance(path_value, str) or not path_value.strip():
        raise ValueError(f"Invalid path for '{label}'; expected a file path string.")
    if os.path.exists(path_value):
        return path_value
    rel_to_config = os.path.join(config_dir, path_value)
    if os.path.exists(rel_to_config):
        return rel_to_config
    raise FileNotFoundError(f"Custom {label} file specified in config not found: {path_value}")
def _validate_url(url: object, field_name: str) -> str:
    """Ensure a configuration field is a valid HTTP(S) URL with scheme and host."""
    if not url or not isinstance(url, str):
        raise ValueError(f"Missing or invalid field '{field_name}'. Must be a URL string.")
    parsed_url = urlparse(url)
    if not parsed_url.scheme or not parsed_url.netloc:
        raise ValueError(
            f"Invalid URL for '{field_name}': '{url}'. Must include scheme (e.g. http/https) and host."
        )
    return url


def load_config(config_path: str) -> dict:
    """
    Loads and validates the wraith.yaml configuration file.
    
    Required fields:
    - target (must be a valid URL string)

    Optional fields (ADR-003, ADR-004, ADR-007):
    - tokens: Mapping of named auth tokens (e.g. user_a/user_b or alice/bob). Optional for
      unauthenticated --fuzz/--bopla runs; 2 tokens required when running --bola.
    - wordlist: Path to custom version pattern file. If specified, must exist.
    - version_segment: Explicit version path segment if auto-detection cannot resolve it.
    - bola_target: Optional override URL for BOLA checks (defaults to target).
    - bopla_target: Optional override URL for BOPLA checks (defaults to target).
    - bopla_method: Optional HTTP write method for BOPLA checks ('POST', 'PUT', 'PATCH').
    - bopla_verify_url: Optional GET URL for BOPLA state verification.
    - bopla_payloads: Optional list/dict of property names or path to custom payload file.
    
    Raises:
        FileNotFoundError: If config file or specified custom wordlist/payload file does not exist.
        ValueError: If required fields are missing or invalid.
        
    Args:
        config_path (str): Path to wraith.yaml.
        
    Returns:
        dict: Validated configuration dictionary.
    """
    if not os.path.exists(config_path):
        raise FileNotFoundError(f"Configuration file not found: {config_path}")

    with open(config_path, "r", encoding="utf-8") as f:
        try:
            config = yaml.safe_load(f)
        except yaml.YAMLError as e:
            raise ValueError(f"Failed to parse YAML configuration: {e}")

    if not isinstance(config, dict):
        raise ValueError("Invalid configuration file: root must be a YAML mapping/dictionary.")

    # Validate required and optional target URLs uniformly
    _validate_url(config.get("target"), "target")
    for optional_url_key in ("bola_target", "bopla_target", "bopla_verify_url"):
        if config.get(optional_url_key) is not None:
            _validate_url(config[optional_url_key], optional_url_key)

    # Validate optional tokens mapping (any user key names allowed; empty/non-string values rejected)
    tokens = config.get("tokens")
    if tokens is not None:
        if not isinstance(tokens, dict):
            raise ValueError("Invalid section 'tokens'. Must be a mapping of user names to token strings.")
        for user_name, tok_val in tokens.items():
            if not isinstance(user_name, str) or not tok_val or not isinstance(tok_val, str):
                raise ValueError(f"Invalid token entry for '{user_name}' under 'tokens'. Must be a non-empty string.")

    # Validate optional file paths (resolving relative to CWD or config directory)
    config_dir = os.path.dirname(os.path.abspath(config_path))
    wordlist = config.get("wordlist")
    if wordlist:
        config["wordlist"] = _resolve_config_file_path(wordlist, config_dir, "wordlist")

    bopla_payloads = config.get("bopla_payloads")
    if isinstance(bopla_payloads, str):
        config["bopla_payloads"] = _resolve_config_file_path(bopla_payloads, config_dir, "BOPLA payload")

    bopla_method = config.get("bopla_method")
    if bopla_method is not None:
        if not isinstance(bopla_method, str) or bopla_method.upper() not in ("POST", "PUT", "PATCH"):
            raise ValueError("Invalid 'bopla_method'. Expected 'POST', 'PUT', or 'PATCH'.")

    return config

