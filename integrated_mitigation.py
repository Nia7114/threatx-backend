"""
integrated_mitigation.py — ThreatX detection -> confidence -> mitigation glue.

Provides:
 - compute_confidence(detection)
 - scan_and_report(file_path, ...)
 - handle_detection_and_mitigate(detection, policy_name="semi_auto", dry_run=True)
"""

import os, time, json, traceback

# Try to import optional helpers; if they are missing, set to None and handle gracefully.
try:
    from mitigation.actions import kill_process, suspend_process, quarantine_file
except Exception:
    kill_process = None
    suspend_process = None
    quarantine_file = None

# File scanning helper (optional)
try:
    from detection.file_scan import scan_and_report as file_scan_and_report
except Exception:
    file_scan_and_report = None

# DB for alerts (optional)
try:
    from db.events_db import AlertsDB
except Exception:
    AlertsDB = None

# Small default policies (can be overridden by config file)
DEFAULT_POLICIES = {
    "monitor-only": {"require_confidence": 0.99, "auto_actions": []},
    "semi_auto": {"require_confidence": 0.8, "auto_actions": ["quarantine_file", "suspend_process"]},
    "auto": {"require_confidence": 0.95, "auto_actions": ["quarantine_file", "kill_process"]}
}

def compute_confidence(detection):
    """
    Compute confidence in [0.0, 1.0] based on detection fields.
    Heuristic:
      - yara_matches -> +0.6
      - clamav_match -> +0.9
      - anomaly_score (0..1) scaled to 0..0.4
      - entropy > 7.5 -> +0.15
      - pe_checks import_count < 3 -> +0.1
      - virustotal -> big boost (handled if present)
    """
    try:
        conf = 0.0
        if detection is None:
            return 0.0
        if detection.get("yara_matches"):
            conf += 0.6
        if detection.get("clamav_match"):
            conf += 0.9
        try:
            conf += min(0.4, float(detection.get("anomaly_score", 0.0)) * 0.4)
        except Exception:
            pass
        ent = detection.get("entropy")
        if ent is not None and ent > 7.5:
            conf += 0.15
        pe = detection.get("pe_checks") or {}
        if isinstance(pe, dict):
            if pe.get("import_count", 0) < 3:
                conf += 0.1
            if pe.get("overlay_size", 0) > 1024*50:
                conf += 0.1
        # If virustotal data exists and shows positives, boost more
        vt = detection.get("virustotal") if isinstance(detection.get("virustotal"), dict) else None
        if vt and vt.get("data"):
            conf = min(1.0, conf + 0.8)
        return max(0.0, min(1.0, conf))
    except Exception:
        return 0.0

def scan_and_report(file_path, yara_dir="yara_rules", use_clamav=False,
                    do_pe_checks=True, do_entropy=True, do_virustotal=False):
    """
    Wrapper that scans a file using detection.file_scan.scan_and_report if available,
    otherwise produces a minimal result.
    """
    out = {
        "timestamp": time.time(),
        "file_path": str(file_path),
        "yara_matches": [],
        "clamav_match": None,
        "anomaly_score": 0.0,
        "confidence": 0.0,
        "entropy": None,
        "pe_checks": None,
        "virustotal": None
    }
    try:
        if file_scan_and_report is not None:
            res = file_scan_and_report(file_path, yara_dir=yara_dir, use_clamav=use_clamav,
                                      do_pe_checks=do_pe_checks, do_entropy=do_entropy, do_virustotal=do_virustotal)
            # copy keys safely
            for k,v in res.items():
                out[k] = v
        else:
            # minimal fallback: compute file hash and entropy if possible
            try:
                import hashlib
                h = hashlib.sha256()
                with open(file_path,"rb") as f:
                    for chunk in iter(lambda: f.read(8192), b""):
                        h.update(chunk)
                out["file_hash"] = h.hexdigest()
            except Exception:
                out["file_hash_error"] = "unable_to_hash"
            if do_entropy:
                try:
                    def entropy(p):
                        import math
                        data = open(p,"rb").read(65536)
                        if not data:
                            return 0.0
                        freq = {}
                        for b in data:
                            freq[b] = freq.get(b,0) + 1
                        ent = 0.0
                        ln = len(data)
                        for c in freq.values():
                            p = c/ln
                            ent -= p * math.log2(p)
                        return ent
                    out["entropy"] = entropy(file_path)
                except Exception:
                    out["entropy_error"] = "entropy_failed"
        out["confidence"] = compute_confidence(out)
        # infer severity
        out["severity"] = "high" if out["confidence"] >= 0.8 else ("medium" if out["confidence"] >= 0.4 else "low")
        # store in DB if available
        try:
            if AlertsDB is not None:
                db = AlertsDB("db/events.db")
                db.insert_alert(out["severity"], "file_scan", f"Scanned file {os.path.basename(file_path)}", {"path": file_path}, out)
        except Exception:
            pass
        return out
    except Exception as e:
        return {"error": str(e), "trace": traceback.format_exc()}

def _load_policy(policy_name="semi_auto"):
    # in this simplified file, return default policies; user can replace with config file
    return DEFAULT_POLICIES.get(policy_name, DEFAULT_POLICIES["semi_auto"])

def perform_actions(alert, policy, dry_run=True):
    """
    Execute auto_actions from policy against alert dict.
    Supported action names: "quarantine_file", "kill_process", "suspend_process"
    """
    results = {"actions": [], "status": None}
    # require confidence threshold
    conf = float(alert.get("confidence", compute_confidence(alert)))
    required = float(policy.get("require_confidence", 0.9))
    if conf < required:
        results["status"] = "below_confidence_threshold"
        return results

    exe = alert.get("exe_path") or alert.get("file_path") or (alert.get("detection") or {}).get("file_path")
    pid = alert.get("pid") or (alert.get("detection") or {}).get("pid")

    for act in policy.get("auto_actions", []):
        if act == "quarantine_file" and exe:
            if quarantine_file is None:
                results["actions"].append({"action": act, "success": False, "error": "quarantine_not_available"})
            else:
                r = quarantine_file(exe, dry_run=dry_run)
                results["actions"].append(r)
        elif act == "suspend_process" and pid:
            if suspend_process is None:
                results["actions"].append({"action": act, "success": False, "error": "suspend_not_available"})
            else:
                r = suspend_process(pid, dry_run=dry_run)
                results["actions"].append(r)
        elif act == "kill_process" and pid:
            if kill_process is None:
                results["actions"].append({"action": act, "success": False, "error": "kill_not_available"})
            else:
                r = kill_process(pid, dry_run=dry_run)
                results["actions"].append(r)
        else:
            results["actions"].append({"action": act, "success": False, "error": "unsupported_or_missing_target"})
    results["status"] = "actions_executed"
    return results

def handle_detection_and_mitigate(detection, policy_name="semi_auto", dry_run=True):
    """
    Top-level handler the frontend expects.
    detection: dict with possibly keys: pid, file_path, yara_matches, anomaly_score, etc.
    """
    try:
        # normalize detection
        if detection is None:
            detection = {}
        if "confidence" not in detection:
            detection["confidence"] = compute_confidence(detection)
        if "severity" not in detection:
            detection["severity"] = "high" if detection["confidence"] >= 0.8 else ("medium" if detection["confidence"] >= 0.4 else "low")

        policy = _load_policy(policy_name)
        # perform actions according to policy
        res = perform_actions(detection, policy, dry_run=dry_run)

        # log action to DB if available and detection came from DB alert id
        try:
            if AlertsDB is not None:
                db = AlertsDB("db/events.db")
                # If detection contains 'alert_id' use it, else None
                aid = detection.get("alert_id")
                if aid:
                    db.insert_action(aid, "auto_mitigation", res)
        except Exception:
            pass

        return {"detection": detection, "result": res}
    except Exception as e:
        return {"error": str(e), "trace": traceback.format_exc()}
