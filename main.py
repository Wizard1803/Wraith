import argparse
import asyncio
from config.loader import load_config
from fuzzer.endpoint_fuzzer import fuzz_endpoints
from exploits.bola import test_bola
from exploits.bopla import test_bopla
from exploits.misconfig import check_misconfig
from reporting.reporter import print_results, export_results

async def main():
    """
    CLI entry point for Wraith.
    Orchestrates configuration loading, module execution, and reporting.
    """
    parser = argparse.ArgumentParser(description="Wraith: API Exploitation Framework")
    parser.add_argument("--config", required=True, help="Path to wraith.yaml")
    parser.add_argument("--fuzz", action="store_true", help="Run endpoint fuzzer (API9)")
    parser.add_argument("--bola", action="store_true", help="Run BOLA engine (API1)")
    parser.add_argument("--bopla", action="store_true", help="Run BOPLA fuzzer (API3)")
    parser.add_argument("--misconfig", action="store_true", help="Run misconfig checker (API8)")
    parser.add_argument("--all", action="store_true", help="Run all modules in sequence")
    parser.add_argument("--output", choices=["json", "markdown"], help="Output format: json or markdown (optional, default is rich terminal only)")
    
    args = parser.parse_args()
    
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
    token_alice = config["tokens"]["alice"]
    token_bob = config["tokens"]["bob"]
    wordlist = config.get("wordlist")
    version_segment = config.get("version_segment")
    bola_target = config.get("bola_target") or target_url
    bola_method = config.get("bola_method", "GET")
    bola_payload = config.get("bola_payload")
    bopla_target = config.get("bopla_target") or target_url
    bopla_verify_url = config.get("bopla_verify_url")
    bopla_payloads = config.get("bopla_payloads")
    bopla_base_payload = config.get("bopla_base_payload")

    findings = []
    skipped_modules = []
    fuzzer_responses = {}

    def record_skip(label: str, module_key: str, reason: str) -> None:
        print(f"[!] {label} skipped: {reason}")
        skipped_modules.append({"module": module_key, "reason": reason})

    # Run Fuzzer
    if args.fuzz or args.all:
        try:
            fuzz_results, fuzzer_responses = await fuzz_endpoints(
                target_url,
                token_alice,
                wordlist=wordlist,
                version_segment=version_segment,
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
        try:
            bola_results = await test_bola(
                bola_target,
                token_alice,
                token_bob,
                method=bola_method,
                payload=bola_payload,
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
        try:
            bopla_results = await test_bopla(
                bopla_target,
                payloads=bopla_payloads,
                token=token_alice,
                verify_url=bopla_verify_url,
                base_payload=bopla_base_payload,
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
    print_results(findings, skipped_modules=skipped_modules)
    if args.output:
        export_results(findings, args.output, skipped_modules=skipped_modules)

if __name__ == "__main__":
    asyncio.run(main())
