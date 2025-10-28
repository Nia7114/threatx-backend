\
# Demo: scan a file and optionally invoke mitigation handler or VirusTotal lookup
from detection.file_scan import scan_and_report, virustotal_lookup
from run_integrated_system import handle_detection_and_mitigate
import sys, json, os

USAGE = """Usage: python tools/file_scan_demo.py /path/to/file [--mitigate] [--virustotal] [--vt-sim]
Options:
  --mitigate     : call the mitigation handler in dry-run mode after scanning
  --virustotal   : perform a VirusTotal lookup (requires VIRUSTOTAL_API_KEY env var)
  --vt-sim       : simulate a VirusTotal response (no network) for testing
"""

if len(sys.argv) < 2:
    print(USAGE)
    sys.exit(1)

path = sys.argv[1]
do_mitigate = "--mitigate" in sys.argv
do_vt = "--virustotal" in sys.argv
do_vt_sim = "--vt-sim" in sys.argv

print(f"Scanning: {path}")
res = scan_and_report(path, yara_dir=os.path.join(os.getcwd(), "yara_rules"), use_clamav=False, do_pe_checks=True, do_entropy=True, do_virustotal=False)
print("Scan result:")
print(json.dumps(res, indent=2))

if do_vt_sim:
    print("\n--- Simulated VirusTotal lookup ---")
    # Simulated sample response structure (simplified)
    simulated = {
        "data": {
            "id": "SIMULATED_HASH",
            "attributes": {
                "last_analysis_stats": {"malicious": 12, "undetected": 60, "suspicious": 2},
                "meaningful_name": os.path.basename(path),
                "popular_threat_classification": {"suggested_threat_label": "SimulatedMalware.Family"}
            }
        }
    }
    print(json.dumps(simulated, indent=2))
    # integrate simulated into the scan result for demo
    res['virustotal'] = simulated
    res['confidence'] = min(1.0, res.get('confidence', 0.0) + 0.8)
    print("\nCombined result with simulated VT:")
    print(json.dumps(res, indent=2))

if do_vt:
    # perform a real VirusTotal lookup via the file scanner's virustotal_lookup function
    api_key = os.environ.get("VIRUSTOTAL_API_KEY")
    if not api_key:
        print("ERROR: VIRUSTOTAL_API_KEY environment variable not set. Cannot perform real VirusTotal lookup.")
    else:
        print("\n--- VirusTotal lookup (real) ---")
        vt_res = virustotal_lookup(path, api_key=api_key)
        print(json.dumps(vt_res, indent=2))
        # attach to final result and bump confidence heuristically
        res['virustotal'] = vt_res
        if isinstance(vt_res, dict) and vt_res.get('data'):
            res['confidence'] = min(1.0, res.get('confidence', 0.0) + 0.8)
        print("\nCombined result with VT:")
        print(json.dumps(res, indent=2))

if do_mitigate:
    print("\n--- Invoking mitigation handler (dry-run) ---")
    handle_detection_and_mitigate(res, policy_name="semi_auto", dry_run=True)
