
from flask import Flask, render_template, request, jsonify
from flask_cors import CORS
import os, tempfile, traceback, json, time

# Import scanning and mitigation functions
try:
    from integrated_mitigation import scan_and_report, handle_detection_and_mitigate
except Exception as e:
    scan_and_report = None
    handle_detection_and_mitigate = None

# Alerts DB
try:
    from db.events_db import AlertsDB
    alerts_db = AlertsDB(os.path.join("db", "events.db"))
except Exception as e:
    alerts_db = None

app = Flask(__name__)
CORS(app)

# Branding info endpoint for the frontend
@app.route('/api/info', methods=['GET'])
def api_info():
    return {"app": "ThreatX", "version": "0.1", "description": "ThreatX — integrated threat detection dashboard", "theme": "ThreatX-dark"}

from flask import current_app

# Monitor control endpoints
@app.route('/api/monitor/start', methods=['POST'])
def api_monitor_start():
    try:
        from detection.monitor_manager import start_monitor
        start_monitor()
        return jsonify({"status":"started"})
    except Exception as e:
        return jsonify({"error":"exception", "detail": str(e)}), 500

@app.route('/api/monitor/stop', methods=['POST'])
def api_monitor_stop():
    try:
        from detection.monitor_manager import stop_monitor
        stop_monitor()
        return jsonify({"status":"stopped"})
    except Exception as e:
        return jsonify({"error":"exception", "detail": str(e)}), 500

@app.route('/api/monitor/status', methods=['GET'])
def api_monitor_status():
    try:
        from detection.monitor_manager import monitor_status
        return jsonify({"status": monitor_status()})
    except Exception as e:
        return jsonify({"error":"exception", "detail": str(e)}), 500

# System stats: CPU, memory, top processes
@app.route('/api/system_stats', methods=['GET'])
def api_system_stats():
    try:
        import psutil, heapq, time
        stats = {}
        stats['cpu_percent'] = psutil.cpu_percent(interval=0.1)
        stats['virtual_memory'] = dict(psutil.virtual_memory()._asdict())
        # top processes by cpu
        procs = []
        for p in psutil.process_iter(['pid','name','cpu_percent','memory_info']):
            try:
                mem = p.info.get('memory_info').rss if p.info.get('memory_info') else 0
                procs.append({"pid": p.info.get('pid'), "name": p.info.get('name'), "cpu": p.info.get('cpu_percent'), "mem_rss": mem})
            except Exception:
                continue
        # sort by cpu desc
        procs_sorted = sorted(procs, key=lambda x: x.get('cpu') or 0, reverse=True)[:20]
        stats['top_procs'] = procs_sorted
        stats['timestamp'] = time.time()
        return jsonify(stats)
    except Exception as e:
        return jsonify({"error":"exception", "detail": str(e)}), 500

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/api/scan', methods=['POST'])
def api_scan():
    if 'file' not in request.files:
        return jsonify({"error":"no_file"}), 400
    f = request.files['file']
    tmpdir = tempfile.mkdtemp(prefix="scan_upload_")
    path = os.path.join(tmpdir, f.filename)
    f.save(path)
    try:
        if scan_and_report is None:
            return jsonify({"error":"scan_not_available", "detail":"integrated_mitigation.scan_and_report not importable"}), 500
        res = scan_and_report(path, yara_dir=os.path.join(os.getcwd(), "yara_rules"), use_clamav=False, do_pe_checks=True, do_entropy=True, do_virustotal=False)
        # store alert if severity > low based on confidence
        sev = "low"
        if res.get("confidence",0) > 0.8:
            sev = "high"
        elif res.get("confidence",0) > 0.4:
            sev = "medium"
        if alerts_db is not None:
            alerts_db.insert_alert(sev, "file_scan", f"Scanned uploaded file {f.filename}", {"path": path}, res)
        return jsonify(res)
    except Exception as e:
        return jsonify({"error":"exception", "detail": str(e), "trace": traceback.format_exc()}), 500

@app.route('/api/mitigate', methods=['POST'])
def api_mitigate():
    data = request.get_json() or {}
    dry = data.get("dry_run", True)
    policy = data.get("policy", "semi_auto")
    if data.get("file_path") and scan_and_report is not None:
        det = scan_and_report(data["file_path"], yara_dir=os.path.join(os.getcwd(), "yara_rules"), use_clamav=False, do_pe_checks=True, do_entropy=True, do_virustotal=False)
    else:
        det = data.get("detection", {})
    try:
        if handle_detection_and_mitigate is None:
            return jsonify({"error":"mitigation_not_available"}), 500
        res = handle_detection_and_mitigate(det, policy_name=policy, dry_run=dry)
        # if alerts_db available and alert id provided, record action
        alert_id = data.get("alert_id")
        if alerts_db is not None and alert_id:
            alerts_db.insert_action(alert_id, "mitigation", res)
        return jsonify(res)
    except Exception as e:
        return jsonify({"error":"exception", "detail": str(e), "trace": traceback.format_exc()}), 500

@app.route('/api/sample_scan', methods=['GET'])
def api_sample_scan():
    candidates = ["sample_malware.bin", "threat-main/evil_process.log", "threat-main/sample_report.txt"]
    for c in candidates:
        p = os.path.join(os.getcwd(), c)
        if os.path.exists(p):
            if scan_and_report is None:
                return jsonify({"error":"scan_not_available"}), 500
            res = scan_and_report(p, yara_dir=os.path.join(os.getcwd(), "yara_rules"), use_clamav=False, do_pe_checks=True, do_entropy=True, do_virustotal=False)
            # store alert
            sev = "low"
            if res.get("confidence",0) > 0.8:
                sev = "high"
            elif res.get("confidence",0) > 0.4:
                sev = "medium"
            if alerts_db is not None:
                alerts_db.insert_alert(sev, "sample_scan", f"Scanned sample {c}", {"path": p}, res)
            return jsonify(res)
    return jsonify({"error":"no_sample_found"}), 404

# New endpoint: list alerts
@app.route('/api/alerts', methods=['GET'])
def api_alerts():
    if alerts_db is None:
        return jsonify({"error":"alerts_db_not_available"}), 500
    limit = int(request.args.get("limit", 100))
    alerts = alerts_db.list_alerts(limit=limit)
    return jsonify({"alerts": alerts})

# New endpoint: perform action on alert (by id)
@app.route('/api/action', methods=['POST'])
def api_action():
    data = request.get_json() or {}
    alert_id = data.get("alert_id")
    action = data.get("action")  # e.g., "quarantine_file", "kill_process", "suspend_process"
    dry = data.get("dry_run", True)
    if not alert_id or not action:
        return jsonify({"error":"missing_parameters"}), 400
    if alerts_db is None:
        return jsonify({"error":"alerts_db_not_available"}), 500
    # fetch alert to get detection json
    alerts = alerts_db.list_alerts(limit=1)
    # find alert
    alert = None
    for a in alerts_db.list_alerts(limit=500):
        if a["id"] == int(alert_id):
            alert = a
            break
    if alert is None:
        return jsonify({"error":"alert_not_found"}), 404
    detection = alert.get("detection", {})
    # map action to policy invocation or direct call
    try:
        # simple mapping: for quarantine_file/kill_process/suspend_process call perform_actions with a tailored policy
        if handle_detection_and_mitigate is None:
            return jsonify({"error":"mitigation_not_available"}), 500
        # build policy dict for single-action
        policy = {"require_confidence": 0.0, "auto_actions": [action]}
        res = handle_detection_and_mitigate(detection, policy_name="semi_auto", dry_run=dry)
        # store action result
        alerts_db.insert_action(alert_id, action, res)
        return jsonify({"result": res})
    except Exception as e:
        return jsonify({"error":"exception", "detail": str(e), "trace": traceback.format_exc()}), 500


from flask import send_from_directory

@app.route('/static/<path:filename>')
def frontend_static(filename):
    # serve files from frontend/static directory
    return send_from_directory(os.path.join(os.getcwd(), "frontend", "static"), filename)

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080, debug=True)
