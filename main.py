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
    config = load_config(args.config)
    target_url = config["target"]
    token_alice = config["tokens"]["alice"]
    token_bob = config["tokens"]["bob"] 
    
    findings = []
    fuzzer_responses = {}  # Placeholder for actual fuzzer responses/headers
    
    # Run Fuzzer
    if args.fuzz or args.all:
        try:
            fuzz_results = await fuzz_endpoints(target_url, token_alice)
            if fuzz_results:
                findings.extend(fuzz_results)
                # In actual implementation, fuzzer should also return responses for misconfig
        except Exception as e:
            print("[!] Fuzzer module failed: target unreachable or wrong URL. Check the URL is correct. Skipping and continuing...")
            
    # Run BOLA
    if args.bola or args.all:
        try:
            bola_results = await test_bola(target_url, token_alice, token_bob)
            if bola_results:
                findings.extend(bola_results)
        except Exception as e:
            print("[!] BOLA module failed: Token expired. Check the tokens are correct. Skipping and continuing...")
            
    # Run BOPLA
    if args.bopla or args.all:
        try:
            bopla_results = await test_bopla(target_url)
            if bopla_results:
                findings.extend(bopla_results)
        except Exception as e:
            print("[!] BOPLA module failed: No writable endpoint found. Check the endpoint is correct. Skipping and continuing...")
            
    # Run Misconfig
    if args.misconfig or args.all:
        try:
            # Piggybacks on fuzzer_responses (headers)
            misconfig_results = check_misconfig(fuzzer_responses)
            if misconfig_results:
                findings.extend(misconfig_results)
        except Exception as e:
            print("[!] Misconfig checker failed: Empty fuzzer response. Check if the fuzzer ran successfully. Skipping and continuing...")
            
    # Report findings
    print_results(findings)
    if args.output:
        export_results(findings, args.output)

if __name__ == "__main__":
    asyncio.run(main())
