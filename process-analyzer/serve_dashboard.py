"""Serve the dashboard locally for testing.

The dashboard loads its data with fetch(), so it must be opened over http,
not as a file:// page. Plain `python -m http.server` works on most systems,
but on some Windows machines the registry maps .css/.js to non-standard MIME
types (for example application/x-css) and the browser then ignores the
stylesheet. This script forces the standard types.

Usage:
    python serve_dashboard.py            # http://localhost:8000/dashboard/
    python serve_dashboard.py --port 9000
"""

import argparse
import functools
import http.server
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent


class DashboardHandler(http.server.SimpleHTTPRequestHandler):
    extensions_map = {
        **http.server.SimpleHTTPRequestHandler.extensions_map,
        ".html": "text/html; charset=utf-8",
        ".css": "text/css; charset=utf-8",
        ".js": "text/javascript; charset=utf-8",
        ".json": "application/json; charset=utf-8",
        ".png": "image/png",
    }

    def guess_type(self, path):
        # Look up our own map first so the Windows registry cannot override it.
        suffix = Path(str(path)).suffix.lower()
        if suffix in self.extensions_map:
            return self.extensions_map[suffix]
        return super().guess_type(path)


def main():
    parser = argparse.ArgumentParser(description="Serve the process-analyzer dashboard locally.")
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args()

    handler = functools.partial(DashboardHandler, directory=str(BASE_DIR))
    # Bind to localhost only: this is a local preview, not a public server.
    with http.server.ThreadingHTTPServer(("127.0.0.1", args.port), handler) as server:
        print(f"Dashboard: http://localhost:{args.port}/dashboard/  (Ctrl+C to stop)")
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
