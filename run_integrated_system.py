# run_integrated_system.py
import subprocess
import sys
import os

if __name__ == '__main__':
    print('Starting Flask backend...')
    os.execv(sys.executable, [sys.executable, 'app.py'])



# --- AUTOMATED MITIGATION INTEGRATION ---
# This block was added to call mitigation.perform_actions(...) when detections are produced.
# It expects detection results to be emitted as dicts with keys:
#   - 'yara_matches' (list)
#   - 'anomaly_score' (float 0..1)
#   - 'pid' (int) and/or 'exe_path' (str)
#   - 'proc_info' (dict)
# The code below defines `compute_confidence` and `handle_detection_and_mitigate` helper functions.
try:
    import yaml
    from mitigation.actions import perform_actions
    from pathlib import Path
except Exception as _e:
    # If imports fail, we will log but not crash.
    perform_actions = None
    yaml = None

def compute_confidence(detection):
    """
    Simple confidence estimator:
      - yara_matches present -> +0.6 (strong signal)
      - anomaly_score scaled to 0..0.4
      - presence of file hash or known IOC could be added later
    Returns float between 0 and 1.
    """
    try:
        conf = 0.0
        if detection.get("yara_matches"):
            conf += 0.6
        # anomaly_score expected 0..1; scale to 0..0.4
        conf += min(0.4, float(detection.get("anomaly_score", 0.0)) * 0.4)
        # clamp
        return max(0.0, min(1.0, conf))
    except Exception:
        return 0.0

def load_policy(policy_name="semi_auto"):
    # load policy from config/mitigation_policies.yml
    cfg_path = Path(__file__).parent.joinpath("config", "mitigation_policies.yml")
    if not cfg_path.exists():
        # try parent directory (if this file is in threat-main)
        cfg_path = Path(__file__).parent.parent.joinpath("config", "mitigation_policies.yml")
    try:
        with open(cfg_path, 'r') as fh:
            cfg = yaml.safe_load(fh)
            policies = cfg.get("policies", {})
            return policies.get(policy_name, {})
    except Exception:
        return {}

def handle_detection_and_mitigate(detection, policy_name="semi_auto", dry_run=True):
    """
    Called when a detection is produced. It computes confidence, loads policy, and calls perform_actions.
    """
    global perform_actions
    if perform_actions is None:
        print("[mitigation] perform_actions not available; skipping mitigation")
        return {"status":"skipped", "reason":"perform_actions_not_available"}

    conf = compute_confidence(detection)
    detection['confidence'] = conf
    # Ensure pid is int if available
    if 'pid' in detection:
        try:
            detection['pid'] = int(detection['pid'])
        except Exception:
            pass
    policy = load_policy(policy_name)
    # attach proc_info if not present
    detection.setdefault("proc_info", {})
    print(f"[mitigation] detection received. confidence={conf:.2f}. policy={policy_name}. dry_run={dry_run}")
    result = perform_actions(detection, policy, dry_run=dry_run)
    print(f"[mitigation] perform_actions result: {result}")
    return result

# End of automated mitigation integration
