"""cyber/cve for the Mac: a window around the local engine and the right-click "Extract with cyber/cve" Service."""
import json
import logging
import sys
import threading
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import webview  # noqa: E402

from engine.exceptions import AppError  # noqa: E402
from desktop.core import Busy, Engine, data_dir, resources  # noqa: E402

logging.basicConfig(filename=data_dir() / "cyber-cve.log", level=logging.INFO,
                    format="%(asctime)s %(levelname)s %(name)s: %(message)s")
logger = logging.getLogger("cyber-cve")

window = None


def ui_dir() -> Path:
    bundled = resources() / "desktop" / "ui"
    return bundled if bundled.exists() else Path(__file__).resolve().parent / "ui"


class Api:
    """Called from the page (pywebview's JS bridge, no HTTP)."""

    def __init__(self, engine: Engine):
        self._engine = engine

    def status(self):
        return self._engine.status()

    def extract(self, text):
        try:
            return {"ok": True, "item": self._engine.extract(text)}
        except Busy as e:
            return {"ok": False, "busy": True, "error": str(e)}
        except AppError as e:
            return {"ok": False, "error": str(e)}
        except Exception as e:   # the model failing must not take the window down
            logger.exception("Extraction failed")
            return {"ok": False, "error": f"Extraction failed: {e}"}

    def recent(self):
        return self._engine.recent_list()

    def open(self, item_id):
        return self._engine.get(item_id)

    def clear(self):
        self._engine.clear()
        return True

    def clipboard(self):
        from AppKit import NSPasteboard, NSPasteboardTypeString
        return NSPasteboard.generalPasteboard().stringForType_(NSPasteboardTypeString) or ""

    def copy(self, text):
        from AppKit import NSPasteboard, NSPasteboardTypeString
        board = NSPasteboard.generalPasteboard()
        board.clearContents()
        board.setString_forType_(text, NSPasteboardTypeString)
        return True

    def save_pdf(self, item_id):
        item = self._engine.get(item_id)
        if not item:
            return {"ok": False, "error": "This result is no longer in Recent"}
        name = f"cyber-cve-{(item.get('cve_id') or item['id']).lower()}.pdf"
        path = window.create_file_dialog(webview.FileDialog.SAVE, save_filename=name, file_types=("PDF (*.pdf)",))
        if not path:
            return {"ok": False, "cancelled": True}
        path = path[0] if isinstance(path, (list, tuple)) else path
        Path(path).write_bytes(self._engine.pdf(item_id))
        return {"ok": True, "path": path}


def deliver(text: str):
    """Text from the right-click Service: bring the window up and run it."""
    if window is None:
        return
    window.restore()
    window.show()
    window.evaluate_js(f"window.fromService({json.dumps(text)})")


def register_service():
    """Make this process the provider of the Service declared in Info.plist (NSServices)."""
    import objc
    from AppKit import NSApplication, NSPasteboardTypeString, NSUpdateDynamicServices
    from Foundation import NSObject
    from PyObjCTools import AppHelper

    class ServiceProvider(NSObject):

        @objc.typedSelector(b"v@:@@o^@")
        def extractText_userData_error_(self, pboard, user_data, error):
            text = pboard.stringForType_(NSPasteboardTypeString)
            if not text:
                return None
            NSApplication.sharedApplication().activateIgnoringOtherApps_(True)
            threading.Thread(target=deliver, args=(str(text),), daemon=True).start()
            return None

    def install():
        provider = ServiceProvider.alloc().init()
        NSApplication.sharedApplication().setServicesProvider_(provider)
        NSUpdateDynamicServices()
        register_service.provider = provider   # keep it alive

    AppHelper.callAfter(install)


def started(engine: Engine):
    try:
        register_service()
    except Exception:
        logger.exception("The right-click Service is unavailable")
    try:
        engine.warm_up()
    except Exception as e:
        logger.exception("The model did not load")
        window.evaluate_js(f"window.modelFailed({json.dumps(str(e))})")
        return
    logger.info("Model ready")
    window.evaluate_js("window.modelReady()")


def main():
    global window
    engine = Engine()
    window = webview.create_window(
        "cyber/cve", url=(ui_dir() / "index.html").as_uri(), js_api=Api(engine),
        width=1180, height=760, min_size=(900, 600), background_color="#0a0a0a",
    )
    webview.start(started, (engine,), http_server=False, private_mode=True)


if __name__ == "__main__":
    main()
