"""Minimal HTTP server letting the backend trigger attack scripts on demand,
so the dashboard's Simulate page can run them without needing access to the
Docker socket (which would hand the backend host-level control over every
container -- a disproportionate privilege grant for a REST API that's also
reachable from the browser). Only runs the fixed, whitelisted scripts below;
never accepts an arbitrary path or command.
"""

from __future__ import annotations

import json
import subprocess
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SCRIPTS = {
    "port_scan": "/attack_scripts/port_scan.sh",
    "syn_flood": "/attack_scripts/syn_flood.sh",
    "dos_flood": "/attack_scripts/dos_flood.sh",
    "brute_force": "/attack_scripts/brute_force.sh",
}


class Handler(BaseHTTPRequestHandler):
    def do_POST(self) -> None:
        name = self.path.strip("/").removeprefix("run/")
        script = SCRIPTS.get(name)
        if script is None:
            self._respond(404, {"error": f"unknown attack {name!r}"})
            return

        try:
            result = subprocess.run(
                ["bash", script], capture_output=True, text=True, timeout=60
            )
            self._respond(
                200,
                {
                    "attack": name,
                    "returncode": result.returncode,
                    "stdout": result.stdout[-4000:],
                    "stderr": result.stderr[-2000:],
                },
            )
        except subprocess.TimeoutExpired:
            self._respond(504, {"error": f"{name} timed out after 60s"})

    def _respond(self, status: int, body: dict) -> None:
        payload = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, format: str, *args) -> None:
        pass  # keep container logs quiet; the backend/dashboard show results


if __name__ == "__main__":
    server = ThreadingHTTPServer(("0.0.0.0", 9000), Handler)
    server.serve_forever()
