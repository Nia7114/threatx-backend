
"""
Monitor manager: singleton access to HostMonitor so the frontend can start/stop/status it.
"""
from detection.host_monitor import HostMonitor
_monitor = None

def get_monitor(db_path="db/events.db"):
    global _monitor
    if _monitor is None:
        _monitor = HostMonitor(db_path=db_path)
    return _monitor

def start_monitor():
    m = get_monitor()
    m.start()
    return True

def stop_monitor():
    m = get_monitor()
    m.stop()
    return True

def monitor_status():
    m = get_monitor()
    return {"running": bool(m.running)}
