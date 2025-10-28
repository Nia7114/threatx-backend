
import time, json, os, traceback
results = {"checks": {}, "timestamp": time.time()}
# 1) file existence checks
expected = ["integrated_mitigation.py", "run_all.py", "frontend/app.py", "frontend/templates/index.html", "detection/host_monitor.py", "detection/file_scan.py", "mitigation/actions.py", "db/events_db.py"]
for f in expected:
    results["checks"][f] = {"exists": os.path.exists(f)}
# 2) import checks
imports = {}
try:
    import integrated_mitigation as im
    imports["integrated_mitigation"] = True
except Exception as e:
    imports["integrated_mitigation"] = {"error": str(e), "trace": traceback.format_exc()}

try:
    from detection.host_monitor import HostMonitor
    imports["HostMonitor_import"] = True
except Exception as e:
    imports["HostMonitor_import"] = {"error": str(e), "trace": traceback.format_exc()}

try:
    # import Flask app but do not run server
    from frontend.app import app as flask_app
    imports["flask_app_import"] = True
except Exception as e:
    imports["flask_app_import"] = {"error": str(e), "trace": traceback.format_exc()}

try:
    from db.events_db import AlertsDB
    imports["AlertsDB"] = True
    # instantiate db and list alerts (may be empty)
    try:
        db = AlertsDB("db/events.db")
        alerts = db.list_alerts(limit=5)
        imports["AlertsDB_sample"] = {"ok": True, "sample_count": len(alerts)}
    except Exception as e:
        imports["AlertsDB_sample"] = {"error": str(e), "trace": traceback.format_exc()}
except Exception as e:
    imports["AlertsDB"] = {"error": str(e), "trace": traceback.format_exc()}

results["imports"] = imports

# 3) Start HostMonitor for a short time (2s) if import succeeded
monitor_test = {}
try:
    if imports.get("HostMonitor_import") is True:
        hm = HostMonitor(db_path="db/events.db")
        hm.start()
        time.sleep(2)
        running = hm.running
        hm.stop()
        monitor_test = {"started": True, "running_during_test": running}
    else:
        monitor_test = {"started": False, "reason": "HostMonitor not importable"}
except Exception as e:
    monitor_test = {"error": str(e), "trace": traceback.format_exc()}

results["monitor_test"] = monitor_test

# 4) Run a quick file scan on this file (integrated_mitigation.scan_and_report) if available
scan_test = {}
try:
    if imports.get("integrated_mitigation") is True:
        import integrated_mitigation as im
        # create a tiny benign file
        fp = "tools/_smoke_dummy.txt"
        os.makedirs(os.path.dirname(fp), exist_ok=True)
        with open(fp, "w") as f:
            f.write("hello-smoke-test\n")
        try:
            res = im.scan_and_report(fp, yara_dir="yara_rules", use_clamav=False, do_pe_checks=False, do_entropy=True, do_virustotal=False)
            scan_test = {"scanned": True, "result_keys": list(res.keys()), "confidence": res.get("confidence")}
        except Exception as e:
            scan_test = {"scanned": False, "error": str(e), "trace": traceback.format_exc()}
    else:
        scan_test = {"scanned": False, "reason": "integrated_mitigation not importable"}
except Exception as e:
    scan_test = {"error": str(e), "trace": traceback.format_exc()}

results["scan_test"] = scan_test

print(json.dumps(results, indent=2))
