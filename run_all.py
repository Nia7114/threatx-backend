"""
ThreatX — Integrated Launcher
-----------------------------
This script starts:
  1. The HostMonitor (real-time threat & system monitor)
  2. The Flask frontend (ThreatX Dashboard)
"""

import threading
import time
import traceback
from detection.monitor_manager import start_monitor, stop_monitor
from frontend.app import app
from werkzeug.serving import make_server

# ------------------------------------------------------------
# Flask server thread
# ------------------------------------------------------------

class FlaskThread(threading.Thread):
    """Run the Flask app in a separate thread."""
    def __init__(self, host="0.0.0.0", port=8080):
        super().__init__(daemon=True)
        self.host = host
        self.port = port
        self.server = None

    def run(self):
        try:
            print(f"[ThreatX] Starting Flask frontend on http://{self.host}:{self.port}")
            self.server = make_server(self.host, self.port, app)
            self.server.serve_forever()
        except Exception as e:
            print(f"[ThreatX] ❌ Error starting frontend: {e}")
            traceback.print_exc()

    def stop(self):
        if self.server:
            self.server.shutdown()
            print("[ThreatX] Flask frontend stopped.")


# ------------------------------------------------------------
# Launcher
# ------------------------------------------------------------

if __name__ == "__main__":
    print("=======================================")
    print("🚀  Starting ThreatX Integrated System")
    print("=======================================")
    try:
        # Start HostMonitor
        start_monitor()
        print("[ThreatX] ✅ HostMonitor started successfully.")
    except Exception as e:
        print("[ThreatX] ⚠️  Could not start HostMonitor automatically:")
        traceback.print_exc()

    # Start Flask UI in separate thread
    try:
        flask_thread = FlaskThread()
        flask_thread.start()
        print("[ThreatX] 🧩 Frontend thread running.")
    except Exception as e:
        print("[ThreatX] ❌ Failed to start Flask frontend:")
        traceback.print_exc()
        exit(1)

    print("[ThreatX] System is live. Access the dashboard at: http://localhost:8080")
    print("Press Ctrl+C to stop ThreatX safely.\n")

    try:
        # Keep main thread alive until Ctrl+C
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n[ThreatX] Shutting down...")
        try:
            stop_monitor()
        except Exception:
            pass
        try:
            flask_thread.stop()
        except Exception:
            pass
        print("[ThreatX] 🔒 Shutdown complete. Goodbye.")
