from __future__ import annotations

import argparse
import os
import sys

from . import __version__


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="atlas-tui", description="Terminal interface for ATLAS CORE (authorized security assessments).")
    ap.add_argument("--api-url", default=os.environ.get("ATLAS_API_URL", "http://127.0.0.1:8000/api/v1"), help="ATLAS CORE API base URL (env ATLAS_API_URL)")
    ap.add_argument("--demo", action="store_true", help="run ATLAS CORE in-process on synthetic data (offline; nothing is contacted)")
    ap.add_argument("--version", action="version", version=f"atlas-tui {__version__}")
    a = ap.parse_args(argv)
    from .app import AtlasApp
    if a.demo:
        from . import demo
        try:
            transport, url, _ = demo.start()
        except RuntimeError as e:
            print(f"atlas-tui: {e}", file=sys.stderr)
            return 2
        AtlasApp(url, transport=transport, demo=True).run()
    else:
        AtlasApp(a.api_url).run()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
