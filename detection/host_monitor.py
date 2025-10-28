
"""
Host monitor: watches CPU, per-process CPU, network connections, and filesystem changes (basic polling).
Generates alerts with severity: low, medium, high and stores them in the AlertsDB.
High severity optionally triggers mitigation via integrated_mitigation.handle_detection_and_mitigate
"""
import time, threading, os, json, psutil, traceback
from db.events_db import AlertsDB
from integrated_mitigation import handle_detection_and_mitigate, compute_confidence
from pathlib import Path

# Configuration thresholds
CPU_GLOBAL_HIGH = 85.0     # percent
CPU_PROC_HIGH = 60.0       # per-process percent
NET_CONN_HIGH = 200        # number of connections (example threshold)
FILE_SCAN_DIRS = ["./", "/tmp"]  # directories to scan for new executable files (polling)
POLL_INTERVAL = 5.0        # seconds

class HostMonitor:
    def __init__(self, db_path="db/events.db"):
        self.db = AlertsDB(db_path)
        self.seen_files = set()
        self.running = False
        self.thread = None

    def start(self):
        if self.running:
            return
        self.running = True
        self.thread = threading.Thread(target=self._run_loop, daemon=True)
        self.thread.start()

    def stop(self):
        self.running = False
        if self.thread:
            self.thread.join(timeout=2.0)

    def _run_loop(self):
        while self.running:
            try:
                self.check_global_cpu()
                self.check_process_cpu()
                self.check_network_stats()
                self.scan_new_files()
            except Exception as e:
                print("[hostmon] exception:", e, traceback.format_exc())
            time.sleep(POLL_INTERVAL)

    def check_global_cpu(self):
        try:
            cpu = psutil.cpu_percent(interval=0.5)
            if cpu >= CPU_GLOBAL_HIGH:
                summary = f"High system CPU usage: {cpu}%"
                details = {"cpu": cpu}
                severity = "high" if cpu > 95 else "medium"
                self._raise_alert(severity, "cpu_global", summary, details, {"cpu": cpu})
        except Exception as e:
            pass

    def check_process_cpu(self):
        try:
            for proc in psutil.process_iter(['pid','name','cpu_percent','exe','cmdline','username']):
                try:
                    cpu = proc.info.get('cpu_percent') or 0.0
                    if cpu is None:
                        continue
                    if cpu >= CPU_PROC_HIGH:
                        summary = f"High CPU process: {proc.info.get('name')} ({proc.info.get('pid')}): {cpu}%"
                        details = {"proc": proc.info}
                        sev = "high" if cpu > (CPU_PROC_HIGH * 1.5) else "medium"
                        detection = {"pid": proc.info.get('pid'), "proc_info": proc.info, "anomaly_score": cpu/100.0, "yara_matches": []}
                        self._raise_alert(sev, "cpu_process", summary, details, detection)
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue
        except Exception:
            pass

    def check_network_stats(self):
        try:
            conns = psutil.net_connections()
            total = len(conns)
            if total > NET_CONN_HIGH:
                summary = f"High number of network connections: {total}"
                details = {"connections": total}
                sev = "high" if total > (NET_CONN_HIGH * 2) else "medium"
                self._raise_alert(sev, "network_connections", summary, details, {"connections": total})
            # optionally, check per-process connection counts
            proc_conn_counts = {}
            for c in conns:
                if c.pid:
                    proc_conn_counts.setdefault(c.pid, 0)
                    proc_conn_counts[c.pid] += 1
            for pid, count in proc_conn_counts.items():
                if count > 50:
                    try:
                        p = psutil.Process(pid)
                        summary = f"Process {p.name()} (pid {pid}) has {count} connections"
                        details = {"pid": pid, "count": count}
                        sev = "medium" if count < 150 else "high"
                        detection = {"pid": pid, "proc_info": {"name": p.name(), "exe": p.exe() if p.exe() else ""}, "anomaly_score": min(1.0, count/200.0), "yara_matches": []}
                        self._raise_alert(sev, "network_proc", summary, details, detection)
                    except Exception:
                        continue
        except Exception:
            pass

    def scan_new_files(self):
        # naive polling: look for new executable-like files in configured dirs
        try:
            for d in FILE_SCAN_DIRS:
                if not os.path.exists(d):
                    continue
                for root, dirs, files in os.walk(d):
                    for fn in files:
                        fp = os.path.join(root, fn)
                        if fp in self.seen_files:
                            continue
                        # quick heuristics: executable perms or .exe/.dll/.sh/.ps1
                        try:
                            st = os.stat(fp)
                        except Exception:
                            continue
                        is_exec = False
                        if os.name == 'nt':
                            if fn.lower().endswith(('.exe', '.dll', '.bat', '.cmd', '.ps1')):
                                is_exec = True
                        else:
                            if st.st_mode & 0o111:
                                is_exec = True
                        if not is_exec:
                            self.seen_files.add(fp)
                            continue
                        # new exec-like file found
                        self.seen_files.add(fp)
                        summary = f"New executable-like file discovered: {fp}"
                        details = {"path": fp}
                        # build detection by scanning file (reuse integrated_mitigation.scan_and_report if available)
                        try:
                            from integrated_mitigation import scan_and_report
                            det = scan_and_report(fp, yara_dir=os.path.join(os.getcwd(),"yara_rules"), use_clamav=False, do_pe_checks=True, do_entropy=True, do_virustotal=False)
                        except Exception:
                            det = {"file_path": fp, "yara_matches": [], "confidence": 0.0}
                        sev = "high" if det.get("confidence",0) > 0.8 else ("medium" if det.get("confidence",0) > 0.4 else "low")
                        self._raise_alert(sev, "file_drop", summary, details, det)
        except Exception as e:
            pass

    def _raise_alert(self, severity, kind, summary, details, detection):
        # insert into DB and optionally trigger mitigation for high severity
        aid = self.db.insert_alert(severity, kind, summary, details, detection)
        print(f"[hostmon] alert inserted id={aid} severity={severity} kind={kind} summary={summary}")
        if severity == "high":
            # For high severity, trigger mitigation in dry-run first, then leave operator to decide
            try:
                res = handle_detection_and_mitigate(detection, policy_name="auto", dry_run=True)
                # store action as record
                self.db.insert_action(aid, "auto_mitigation_dryrun", res)
            except Exception as e:
                print("[hostmon] mitigation call failed:", e)
