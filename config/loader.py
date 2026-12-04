import os
from urllib.parse import urlparse
import yaml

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
    - tokens.alice (required authorization token)
    - tokens.bob (required authorization token)

    Optional fields (ADR-003, ADR-004, ADR-007):
    - wordlist: Path to custom version pattern file. If specified, must exist.
    - version_segment: Explicit version path segment if auto-detection cannot resolve it.
    - bola_target: Optional override URL for BOLA checks (defaults to target).
    - bopla_target: Optional override URL for BOPLA checks (defaults to target).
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

    # Validate tokens
    tokens = config.get("tokens")
    if not isinstance(tokens, dict):
        raise ValueError("Missing or invalid required section 'tokens'. Must be a mapping containing alice and bob.")
    
    alice = tokens.get("alice")
    bob = tokens.get("bob")
    if not alice or not isinstance(alice, str):
        raise ValueError("Missing required token 'tokens.alice'.")
    if not bob or not isinstance(bob, str):
        raise ValueError("Missing required token 'tokens.bob'.")

    # Validate optional file paths if supplied
    wordlist = config.get("wordlist")
    if wordlist:
        if not isinstance(wordlist, str) or not os.path.exists(wordlist):
            raise FileNotFoundError(f"Custom wordlist file specified in config not found: {wordlist}")

    bopla_payloads = config.get("bopla_payloads")
    if isinstance(bopla_payloads, str) and not os.path.exists(bopla_payloads):
        raise FileNotFoundError(f"Custom BOPLA payload file specified in config not found: {bopla_payloads}")

    return config

