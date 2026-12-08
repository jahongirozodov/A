"""ARKON launcher. Use --browser for a local browser, --native for NiceGUI."""
from __future__ import annotations

import argparse
import multiprocessing
import os
import socket
import sys
import threading
import webbrowser
from pathlib import Path

ROOT = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
sys.path.insert(0, str(ROOT / "backend"))


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def main():
    parser = argparse.ArgumentParser(description="ARKON Desktop — mahalliy audit dasturi")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--native", action="store_true", help="NiceGUI / WebView2 desktop oynasi")
    group.add_argument("--browser", action="store_true", help="Lokal brauzerda ochish")
    parser.add_argument("--no-open", action="store_true", help="Brauzerni avtomatik ochmaslik")
    parser.add_argument("--port", type=int, default=0, help="Faqat 127.0.0.1 dagi port; 0 — avtomatik")
    parser.add_argument("--data-dir", type=Path, help="Shifrlangan baza katalogi")
    parser.add_argument("--enforce-license", action="store_true", help="Tijorat rejimi: yangi audit uchun imzolangan litsenziya talab etiladi")
    args = parser.parse_args()
    if not 0 <= args.port <= 65535:
        parser.error("Port 0–65535 oralig‘ida bo‘lsin.")
    from arkon.api import create_app
    use_native = args.native or (os.name == "nt" and not args.browser)
    port = args.port or free_port()
    api = create_app(args.data_dir, ROOT, native=use_native, enforce_license=args.enforce_license)
    if use_native:
        try:
            from nicegui import app, ui
            import webview  # ensure native dependency is present before server starts
        except ImportError:
            api.state.arkon.close()
            print("Desktop kutubxonasi o‘rnatilmagan. requirements-native.txt ni o‘rnating yoki --browser bilan boshlang.", file=sys.stderr)
            return 2
        @ui.page("/")
        def desktop():
            ui.add_css("html,body,#q-app,.q-page,.q-page-container{margin:0!important;padding:0!important;width:100%;height:100%;overflow:hidden;background:#051126}.nicegui-content{padding:0!important;gap:0!important}")
            ui.element("iframe").props('src="/dashboard" title="ARKON Desktop" allowfullscreen').style("border:0;width:100vw;height:100vh;display:block")
        app.mount("/", api)
        # Mounted application lifespan is not run by ASGI; explicitly close it.
        app.on_shutdown(api.state.arkon.close)
        app.native.settings["ALLOW_DOWNLOADS"] = True
        app.native.window_args["min_size"] = (1000, 650)
        if os.name == "nt":
            app.native.start_args["gui"] = "edgechromium"
        ui.run(host="127.0.0.1", port=port, title="ARKON Desktop", native=True,
               window_size=(1500, 900), reload=False, show=False, on_air=False,
               tailwind=False, show_welcome_message=False)
        return 0
    import uvicorn
    url = f"http://127.0.0.1:{port}/"
    print(f"ARKON Desktop: {url}\nTo‘xtatish: Ctrl+C", flush=True)
    if not args.no_open:
        # No outbound connection: this only opens the loopback UI.
        timer = threading.Timer(.8, webbrowser.open, args=(url,))
        timer.daemon = True
        timer.start()
    uvicorn.run(api, host="127.0.0.1", port=port, access_log=False, log_level="warning")
    return 0


if __name__ == "__main__":
    multiprocessing.freeze_support()
    raise SystemExit(main())
