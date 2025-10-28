
"""
File scanning utilities:
- compute_file_hash(path)
- scan_file_with_yara(path, yara_rules_dir="yara_rules")
- scan_file_with_clamav(path)  # optional (requires `clamd` and clamd daemon)
- scan_and_report(path) -> detection dict for mitigation pipeline

Requires (optional):
    pip install yara-python clamd
"""
import os, hashlib, time, logging
from pathlib import Path

logger = logging.getLogger(__name__)
logger.addHandler(logging.NullHandler())

def compute_file_hash(path, algo="sha256"):
    h = hashlib.new(algo)
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()

def load_yara_rules(yara_dir="yara_rules"):
    """
    Load all .yar/.yara files in yara_dir into a compiled ruleset.
    Returns compiled rules or None if yara not available.
    """
    try:
        import yara
    except Exception as e:
        logger.debug("yara module not available: %s", e)
        return None

    rules = {}
    base = Path(yara_dir)
    if not base.exists():
        return None
    for f in sorted(base.glob("*.yar")) + sorted(base.glob("*.yara")):
        try:
            rules[str(f.name)] = yara.compile(str(f))
        except Exception as e:
            logger.warning("Failed to compile YARA %s: %s", f, e)
    # Combine into single rules object by including all rules under a namespace
    try:
        if rules:
            # Create a master ruleset by compiling a meta rule string that imports each file
            # Simpler approach: return dict of compiled rules
            return rules
    except Exception:
        return rules or None

def scan_file_with_yara(path, yara_rules_dir="yara_rules"):
    """
    Returns list of matches of the form "filename:rule_name" or empty list.
    """
    rules = load_yara_rules(yara_rules_dir)
    if not rules:
        return []

    matches = []
    import yara
    for fname, compiled in rules.items():
        try:
            matches_obj = compiled.match(path)
            for m in matches_obj:
                # m is a yara.Match object; use m.rule or str(m)
                try:
                    matches.append(f"{fname}:{m.rule}")
                except Exception:
                    matches.append(f"{fname}:{m}")
        except Exception as e:
            logger.debug("yara match error for %s on %s: %s", fname, path, e)
    return matches

def scan_file_with_clamav(path):
    """
    Try to query a local clamd daemon if available. Returns (found:bool, name:str) or (False, None)
    """
    try:
        import clamd
        cd = clamd.ClamdUnixSocket() if os.path.exists('/var/run/clamav/clamd.ctl') else clamd.ClamdNetworkSocket()
        res = cd.scan(path)
        # res example: {'/tmp/file': ('FOUND', 'SomeMalwareName')}
        if res and isinstance(res, dict):
            first = next(iter(res.values()))
            if first and isinstance(first, tuple) and first[0] == 'FOUND':
                return True, first[1]
    except Exception as e:
        logger.debug("clamd not available or scan failed: %s", e)
    return False, None

def scan_and_report(path, yara_dir="yara_rules", use_clamav=True):
    """
    High-level scanner that returns a detection dict compatible with mitigation.perform_actions.
    """
    path = str(path)
    out = {
        "timestamp": time.time(),
        "file_path": path,
        "exe_path": path,
        "file_hash": None,
        "yara_matches": [],
        "clamav_match": None,
        "anomaly_score": 0.0,
        "confidence": 0.0,
        "pid": None,
        "proc_info": {}
    }
    if not os.path.exists(path):
        out["note"] = "file_not_found"
        return out
    try:
        out["file_hash"] = compute_file_hash(path)
    except Exception as e:
        out["note"] = f"hash_error: {e}"
    # YARA scan
    try:
        ymatches = scan_file_with_yara(path, yara_dir=yara_dir)
        out["yara_matches"] = ymatches or []
    except Exception as e:
        out["yara_error"] = str(e)

    # ClamAV scan (optional)
    if use_clamav:
        try:
            found, name = scan_file_with_clamav(path)
            if found:
                out["clamav_match"] = name
        except Exception as e:
            out["clamav_error"] = str(e)

    # Compute simple confidence: YARA strong signal, clamav strong signal
    conf = 0.0
    if out["yara_matches"]:
        conf += 0.7
    if out.get("clamav_match"):
        conf += 0.9
    # cap at 1.0
    out["confidence"] = min(1.0, conf)
    # anomaly_score left as 0 (file scan), detection consumers can set thresholds based on confidence
    return out



# --- Extended file analysis: entropy, PE checks, VirusTotal lookup ---
import math, os, json, hashlib, logging
from pathlib import Path

logger = logging.getLogger(__name__)

def calculate_entropy(path):
    """
    Calculate byte entropy of the file (Shannon entropy).
    Returns entropy in bits per byte (0..8).
    """
    try:
        with open(path, "rb") as f:
            data = f.read()
        if not data:
            return 0.0
        freq = {}
        for b in data:
            freq[b] = freq.get(b, 0) + 1
        ent = 0.0
        ln = len(data)
        for count in freq.values():
            p = count / ln
            ent -= p * math.log2(p)
        return ent
    except Exception as e:
        logger.debug("entropy error: %s", e)
        return 0.0

def pe_header_checks(path):
    """
    Perform basic PE header heuristics using pefile if available.
    Returns a dict with findings. If pefile not available or not a PE, returns None.
    """
    try:
        import pefile
    except Exception as e:
        logger.debug("pefile not available: %s", e)
        return None

    try:
        pe = pefile.PE(path, fast_load=True)
        findings = {}
        # suspicious: very high entropy in sections (packed)
        sec_entropies = {}
        for sec in pe.sections:
            name = sec.Name.decode('utf-8', errors='ignore').strip("\x00")
            ent = 0.0
            try:
                data = sec.get_data()
                if data:
                    freq = {}
                    for b in data:
                        freq[b] = freq.get(b, 0) + 1
                    ln = len(data)
                    for count in freq.values():
                        p = count / ln
                        ent -= p * math.log2(p)
                    sec_entropies[name] = round(ent, 3)
            except Exception:
                continue
        findings['section_entropy'] = sec_entropies
        # suspicious imports (none or very few imports)
        try:
            imports = []
            if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
                for entry in pe.DIRECTORY_ENTRY_IMPORT:
                    imports.append(entry.dll.decode('utf-8', errors='ignore'))
            findings['import_count'] = len(imports)
            findings['imports'] = imports
        except Exception:
            findings['import_count'] = 0
            findings['imports'] = []
        # overlay size
        try:
            overlay_offset = pe.get_overlay_data_start_offset()
            if overlay_offset:
                overlay_size = os.path.getsize(path) - overlay_offset
            else:
                overlay_size = 0
            findings['overlay_size'] = overlay_size
        except Exception:
            findings['overlay_size'] = 0
        return findings
    except pefile.PEFormatError:
        return None
    except Exception as e:
        logger.debug("pe header check error: %s", e)
        return None

def virustotal_lookup(path, api_key=None, sleep_if_needed=True):
    """
    Query VirusTotal for a file hash.
    Requires `requests`. API key can be provided or read from env VIRUSTOTAL_API_KEY.
    This uses VT v3 file/report endpoint by hash (no file upload).
    Returns dict or {'error':...} on failure.
    NOTE: This function will NOT run here (no network). It is provided as usable code in your environment.
    """
    try:
        import requests, os, time
    except Exception as e:
        return {"error": "requests module not available"}

    if api_key is None:
        api_key = os.environ.get("VIRUSTOTAL_API_KEY")

    if not api_key:
        return {"error": "no_api_key_provided"}

    # compute sha256
    try:
        sha256 = compute_file_hash(path)
    except Exception as e:
        return {"error": f"hash_error: {e}"}

    headers = {"x-apikey": api_key}
    # VirusTotal v3 file report by id endpoint: https://www.virustotal.com/api/v3/files/{id}
    url = f"https://www.virustotal.com/api/v3/files/{sha256}"
    try:
        resp = requests.get(url, headers=headers, timeout=30)
        if resp.status_code == 200:
            return resp.json()
        elif resp.status_code == 404:
            return {"not_found": True}
        elif resp.status_code == 429:
            # rate limited
            if sleep_if_needed:
                # sleep a bit and retry once
                time.sleep(15)
                resp = requests.get(url, headers=headers, timeout=30)
                if resp.status_code == 200:
                    return resp.json()
            return {"error": "rate_limited", "status_code": 429}
        else:
            return {"error": f"vt_http_{resp.status_code}", "text": resp.text[:500]}
    except Exception as e:
        return {"error": str(e)}

# Integrate extended checks into scan_and_report by adding entropy, pe findings, and optional vt lookup
_orig_scan_and_report = scan_and_report  # existing function

def scan_and_report(path, yara_dir="yara_rules", use_clamav=True, do_pe_checks=True, do_entropy=True, do_virustotal=False):
    out = _orig_scan_and_report(path, yara_dir=yara_dir, use_clamav=use_clamav)
    # add entropy
    try:
        if do_entropy:
            out['entropy'] = calculate_entropy(path)
    except Exception as e:
        out['entropy_error'] = str(e)
    # add PE checks
    try:
        if do_pe_checks:
            pe = pe_header_checks(path)
            out['pe_checks'] = pe
    except Exception as e:
        out['pe_error'] = str(e)
    # optional virustotal
    try:
        if do_virustotal:
            vt = virustotal_lookup(path)
            out['virustotal'] = vt
            # boost confidence if VT positive
            if isinstance(vt, dict) and vt.get('data'):
                # heuristic: if vt data present, set confidence high
                out['confidence'] = min(1.0, out.get('confidence', 0.0) + 0.8)
    except Exception as e:
        out['virustotal_error'] = str(e)

    # adjust confidence slightly for entropy/PE heuristics
    try:
        conf = out.get('confidence', 0.0)
        # if high entropy (>7.5), add 0.15
        if do_entropy and out.get('entropy') and out.get('entropy') > 7.5:
            conf += 0.15
        # if PE checks show low import_count (<3) and overlay_size large, increase confidence
        pe = out.get('pe_checks') or {}
        if isinstance(pe, dict):
            if pe.get('import_count', 0) < 3:
                conf += 0.1
            if pe.get('overlay_size', 0) > 1024*50:
                conf += 0.1
        out['confidence'] = min(1.0, conf)
    except Exception as e:
        out['confidence_adjust_error'] = str(e)

    return out
