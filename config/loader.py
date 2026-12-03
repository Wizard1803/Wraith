import os
from urllib.parse import urlparse
import yaml

def load_config(config_path: str) -> dict:
    """
    Loads and validates the wraith.yaml configuration file.
    
    Required fields:
    - target (must be a valid URL string)
    - tokens.alice (required authorization token)
    - tokens.bob (required authorization token)

    Optional fields (ADR-003, ADR-004):
    - wordlist: Path to custom version pattern file. If specified, must exist.
    - version_segment: Explicit version path segment if auto-detection cannot resolve it.
    
    Raises:
        FileNotFoundError: If config file or specified custom wordlist does not exist.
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

    # Validate target URL
    target = config.get("target")
    if not target or not isinstance(target, str):
        raise ValueError("Missing or invalid required field 'target'. Must be a URL string.")
    
    parsed_url = urlparse(target)
    if not parsed_url.scheme or not parsed_url.netloc:
        raise ValueError(f"Invalid target URL: '{target}'. Must include scheme (e.g. http/https) and host.")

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

    # Validate optional wordlist file if supplied
    wordlist = config.get("wordlist")
    if wordlist:
        if not isinstance(wordlist, str) or not os.path.exists(wordlist):
            raise FileNotFoundError(f"Custom wordlist file specified in config not found: {wordlist}")

    return config

