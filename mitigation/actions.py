"""
mitigation/actions.py — ThreatX mitigation actions (Windows/Linux friendly)

Functions:
  - kill_process(pid, dry_run=True)
  - suspend_process(pid, dry_run=True)
  - quarantine_file(path, dry_run=True)
Each returns a dict describing the outcome.
"""

import os
import shutil
import time
import traceback

# psutil is optional but recommended
try:
    import psutil
except Exception:
    psutil = None

QUARANTINE_DIR = os.path.join(os.getcwd(), "quarantine")
os.makedirs(QUARANTINE_DIR, exist_ok=True)

def _result(action, target, success, dry_run=False, error=None):
    r = {
        "action": action,
        "target": target,
        "success": bool(success),
        "dry_run": bool(dry_run),
        "timestamp": time.time()
    }
    if error is not None:
        r["error"] = str(error)
    return r

def kill_process(pid, dry_run=True):
    """Kill a process by PID. dry_run=True will simulate only."""
    try:
        pid = int(pid)
    except Exception as e:
        return _result("kill_process", str(pid), False, dry_run=dry_run, error=f"invalid_pid: {e}")

    if psutil is None:
        return _result("kill_process", pid, False, dry_run=dry_run, error="psutil_not_installed")

    try:
        proc = psutil.Process(pid)
        info = {"name": proc.name(), "exe": proc.exe() if proc.exe() else ""}
    except Exception as e:
        return _result("kill_process", pid, False, dry_run=dry_run, error=f"process_lookup_failed: {e}")

    if dry_run:
        return _result("kill_process", f"{info} (pid={pid})", True, dry_run=True)

    try:
        # try graceful terminate then kill if not exiting
        proc.terminate()
        try:
            proc.wait(timeout=4)
            return _result("kill_process", f"{info} (pid={pid})", True, dry_run=False)
        except psutil.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=4)
            return _result("kill_process", f"{info} (pid={pid})", True, dry_run=False)
    except Exception as e:
        return _result("kill_process", pid, False, dry_run=False, error=e)

def suspend_process(pid, dry_run=True):
    """Suspend a process (pause). dry_run=True will simulate only."""
    try:
        pid = int(pid)
    except Exception as e:
        return _result("suspend_process", str(pid), False, dry_run=dry_run, error=f"invalid_pid: {e}")

    if psutil is None:
        return _result("suspend_process", pid, False, dry_run=dry_run, error="psutil_not_installed")

    try:
        proc = psutil.Process(pid)
        info = {"name": proc.name(), "exe": proc.exe() if proc.exe() else ""}
    except Exception as e:
        return _result("suspend_process", pid, False, dry_run=dry_run, error=f"process_lookup_failed: {e}")

    if dry_run:
        return _result("suspend_process", f"{info} (pid={pid})", True, dry_run=True)

    try:
        proc.suspend()
        return _result("suspend_process", f"{info} (pid={pid})", True, dry_run=False)
    except Exception as e:
        return _result("suspend_process", pid, False, dry_run=False, error=e)

def quarantine_file(path, dry_run=True):
    """Move a file to the quarantine directory. dry_run=True simulates only."""
    if not path:
        return _result("quarantine_file", path, False, dry_run=dry_run, error="no_path")

    path = os.path.abspath(path)
    if not os.path.exists(path):
        return _result("quarantine_file", path, False, dry_run=dry_run, error="file_not_found")

    base = os.path.basename(path)
    ts = int(time.time())
    dest = os.path.join(QUARANTINE_DIR, f"{ts}_{base}")

    if dry_run:
        return _result("quarantine_file", f"{path} -> {dest}", True, dry_run=True)

    try:
        shutil.move(path, dest)
        return _result("quarantine_file", f"{path} -> {dest}", True, dry_run=False)
    except Exception as e:
        return _result("quarantine_file", path, False, dry_run=False, error=e)


# quick CLI test
if __name__ == "__main__":
    print("Quarantine dry-run:", quarantine_file(__file__, dry_run=True))
    if psutil:
        print("Current PID suspend dry-run:", suspend_process(os.getpid(), dry_run=True))
    else:
        print("psutil not available for process tests.")
