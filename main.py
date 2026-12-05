import argparse
import asyncio
import os
import shlex
import sys

from config.loader import describe_token_identity, extract_token_pairs, load_config
from fuzzer.endpoint_fuzzer import fuzz_endpoints
from exploits.bola import test_bola
from exploits.bopla import test_bopla
from exploits.misconfig import check_misconfig
from reporting.reporter import print_results, export_results


def _build_parser() -> argparse.ArgumentParser:
    """Create the CLI argument parser shared by direct CLI and interactive shell modes."""
    parser = argparse.ArgumentParser(prog="wraith", description="Wraith: API Exploitation Framework")
    parser.add_argument("--config", required=True, help="Path to wraith.yaml")
    parser.add_argument("--fuzz", action="store_true", help="Run endpoint fuzzer (API9)")
    parser.add_argument("--bola", action="store_true", help="Run BOLA engine (API1)")
    parser.add_argument("--bopla", action="store_true", help="Run BOPLA fuzzer (API3)")
    parser.add_argument("--misconfig", action="store_true", help="Run misconfig checker (API8)")
    parser.add_argument("--all", action="store_true", help="Run all modules in sequence")
    parser.add_argument(
        "--output",
        choices=["json", "markdown"],
        help="Output format: json or markdown (optional, default is rich terminal only)",
    )
    return parser


def _split_shell_args(raw: str) -> list[str]:
    """Tokenize interactive shell input without breaking Windows backslash paths."""
    tokens = shlex.split(raw, posix=(os.name != "nt"))
    return [tok.strip("\"'") for tok in tokens]


async def _execute_run(args: argparse.Namespace) -> None:
    """Validate flags, load config, run selected modules, and render reports."""
    if args.misconfig and not (args.fuzz or args.all):
        print("[!] Error: --misconfig requires --fuzz or --all to run, as it piggybacks on fuzzer responses.")
        return

    if not any([args.fuzz, args.bola, args.bopla, args.misconfig, args.all]):
        print("[!] No module selected. Use --fuzz, --bola, --bopla, --misconfig, or --all")
        return

    # Load and validate configuration
    try:
        config = load_config(args.config)
    except (FileNotFoundError, ValueError) as exc:
        print(f"[!] Config error: {exc}")
        return

    target_url = config["target"]
    (name_a, token_a), (name_b, token_b) = extract_token_pairs(config)
    label_a = describe_token_identity(name_a, token_a) if token_a else "none (unauthenticated)"
    label_b = describe_token_identity(name_b, token_b) if token_b else "missing"
    wordlist = config.get("wordlist")
    version_segment = config.get("version_segment")
    bola_target = config.get("bola_target") or target_url
    bola_method = config.get("bola_method", "GET")
    bola_payload = config.get("bola_payload")
    bopla_target = config.get("bopla_target") or target_url
    bopla_method = config.get("bopla_method", "POST")
    bopla_verify_url = config.get("bopla_verify_url")
    bopla_payloads = config.get("bopla_payloads")
    bopla_base_payload = config.get("bopla_base_payload")

    findings = []
    skipped_modules = []
    fuzzer_responses = {}
    if token_a and token_b:
        auth_summary = f"{label_a} [test] | {label_b} [baseline]"
    elif token_a:
        auth_summary = f"{label_a} [test]"
    else:
        auth_summary = "none (unauthenticated)"
    scan_context = {"Auth Tokens": auth_summary}

    def record_skip(label: str, module_key: str, reason: str) -> None:
        print(f"[!] {label} skipped: {reason}")
        skipped_modules.append({"module": module_key, "reason": reason})

    # Run Fuzzer
    if args.fuzz or args.all:
        scan_context["Fuzz Target"] = (
            f"{target_url} (segment={version_segment or 'auto'}, wordlist={wordlist or 'built-in defaults'})"
        )
        try:
            fuzz_results, fuzzer_responses = await fuzz_endpoints(
                target_url,
                token_a,
                wordlist=wordlist,
                version_segment=version_segment,
                token_label=label_a,
            )
            if fuzz_results:
                findings.extend(fuzz_results)
        except (ValueError, FileNotFoundError) as exc:
            record_skip("Fuzzer module", "fuzzer", str(exc))
        except ConnectionError:
            record_skip("Fuzzer module", "fuzzer", "Target unreachable. Check the server is running and the URL is correct.")
        except Exception:
            record_skip("Fuzzer module", "fuzzer", "Unexpected error while probing target endpoints.")

    # Run BOLA
    if args.bola or args.all:
        bola_input = f"{bola_method.upper()} {bola_target}"
        if bola_payload is not None:
            bola_input = f"{bola_input} | payload={bola_payload}"
        scan_context["BOLA Target"] = f"{bola_input} (cross: {label_a} -> {label_b})"
        try:
            bola_results = await test_bola(
                bola_target,
                token_a,
                token_b,
                method=bola_method,
                payload=bola_payload,
                label_a=label_a,
                label_b=label_b,
            )
            if bola_results:
                findings.extend(bola_results)
        except (ValueError, FileNotFoundError) as exc:
            record_skip("BOLA module", "bola", str(exc))
        except ConnectionError:
            record_skip("BOLA module", "bola", "Target unreachable during BOLA check.")
        except Exception:
            record_skip("BOLA module", "bola", "Unexpected error while running BOLA check.")

    # Run BOPLA
    if args.bopla or args.all:
        bopla_desc = f"{bopla_method.upper()} {bopla_target} | verify={bopla_verify_url or bopla_target}"
        if bopla_payloads is not None:
            bopla_desc = f"{bopla_desc} | fields={bopla_payloads}"
        scan_context["BOPLA Target"] = bopla_desc
        try:
            bopla_results = await test_bopla(
                bopla_target,
                payloads=bopla_payloads,
                token=token_a,
                verify_url=bopla_verify_url,
                base_payload=bopla_base_payload,
                token_label=label_a,
                method=bopla_method,
            )
            if bopla_results:
                findings.extend(bopla_results)
        except (ValueError, FileNotFoundError) as exc:
            record_skip("BOPLA module", "bopla", str(exc))
        except ConnectionError:
            record_skip("BOPLA module", "bopla", "Target unreachable during BOPLA check.")
        except Exception:
            record_skip("BOPLA module", "bopla", "Unexpected error while running BOPLA check.")

    # Run Misconfig
    if args.misconfig or args.all:
        scan_context["Misconfig"] = "Passive header inspection on fuzzer HTTP responses"
        try:
            # Piggybacks on fuzzer_responses (headers)
            misconfig_results = check_misconfig(fuzzer_responses)
            if misconfig_results:
                findings.extend(misconfig_results)
        except ValueError as exc:
            record_skip("Misconfig checker", "misconfig", str(exc))
        except Exception:
            record_skip("Misconfig checker", "misconfig", "Unexpected error while inspecting response headers.")

    # Report findings
    print_results(findings, skipped_modules=skipped_modules, scan_context=scan_context)
    if args.output:
        export_results(findings, args.output, skipped_modules=skipped_modules, scan_context=scan_context)


async def _interactive_shell(parser: argparse.ArgumentParser) -> None:
    """Run an interactive 'wraith>' prompt when main.py is launched without CLI flags."""
    print("Wraith — API Security Testing CLI")
    print("Type flags like: --all --config wraith.yaml  |  'help' for options  |  'exit' to quit")

    while True:
        try:
            raw = input("wraith> ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break

        if not raw:
            continue

        cmd_lower = raw.lower()
        if cmd_lower in ("exit", "quit"):
            break
        if cmd_lower in ("help", "?"):
            parser.print_help()
            continue
        if cmd_lower == "clear":
            os.system("cls" if os.name == "nt" else "clear")
            continue

        try:
            tokens = _split_shell_args(raw)
        except ValueError as exc:
            print(f"[!] Command parse error: {exc}")
            continue

        if tokens and tokens[0].lower() in ("wraith", "run"):
            tokens = tokens[1:]

        try:
            args = parser.parse_args(tokens)
        except SystemExit:
            # Keep interactive session alive after --help or invalid flag usage.
            continue

        await _execute_run(args)


async def main() -> None:
    """
    CLI entry point for Wraith.
    Launches interactive 'wraith>' shell when invoked with no flags, or executes once when flags are supplied.
    """
    parser = _build_parser()
    if len(sys.argv) == 1:
        await _interactive_shell(parser)
        return

    args = parser.parse_args()
    await _execute_run(args)


if __name__ == "__main__":
    asyncio.run(main())
