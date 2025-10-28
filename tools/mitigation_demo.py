# demo: how to call perform_actions from detection output
from mitigation.actions import perform_actions
import yaml, json, os

# load a policy
cfg_path = os.path.join(os.path.dirname(__file__), "..", "config", "mitigation_policies.yml")
policy = {}
with open(cfg_path) as f:
    policy = yaml.safe_load(f).get("policies", {}).get("semi_auto", {})

# fake alert example
alert = {
    "timestamp": "2025-10-28T22:00:00Z",
    "pid": 99999,           # example PID (non-existent)
    "proc_info": {"name":"suspicious.exe", "exe":"/tmp/suspicious.exe"},
    "exe_path": "/tmp/suspicious.exe",
    "file_path": "/tmp/suspicious.exe",
    "yara_matches": ["10_packed_upx.yar:packed_upx"],
    "anomaly_score": 0.85,
    "confidence": 0.9
}

res = perform_actions(alert, policy, dry_run=True)
print(json.dumps(res, indent=2))
