"""Vulnerability feed orchestration + background scheduler."""

from __future__ import annotations

import logging
import threading
import time
from datetime import datetime, timezone
from typing import Callable, Optional

import httpx

from .. import __version__, config, db
from . import osv, signals

log = logging.getLogger(__name__)

ALL_SOURCES = ("osv", "kev", "epss", "nvd")


class SyncRunner:
    """Runs one sync at a time; the dashboard polls ``status()``."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.running = False
        self.log: list[str] = []
        self.started: Optional[str] = None
        self.finished: Optional[str] = None
        self.error: Optional[str] = None

    def _progress(self, msg: str) -> None:
        stamp = datetime.now().strftime("%H:%M:%S")
        self.log.append(f"{stamp}  {msg}")
        self.log = self.log[-200:]
        log.info(msg)

    def status(self) -> dict:
        return {"running": self.running, "log": self.log[-50:], "started": self.started,
                "finished": self.finished, "error": self.error,
                "sources": db.rows("SELECT * FROM sync_state ORDER BY source")}

    def run(self, sources: Optional[list[str]] = None, *, force_full: bool = False,
            nvd_since: Optional[str] = None, progress: Optional[Callable[[str], None]] = None) -> dict:
        if not self._lock.acquire(blocking=False):
            raise RuntimeError("a sync is already running")
        try:
            self.running, self.error = True, None
            self.started, self.finished = _now(), None
            self.log = []
            settings = config.sync_settings()
            wanted = sources or ["osv", "kev", "epss"] + (["nvd"] if settings["nvd_enabled"] else [])
            report: dict = {}

            def say(msg: str) -> None:
                self._progress(msg)
                if progress:
                    progress(msg)

            with httpx.Client(headers={"User-Agent": f"debunk/{__version__}"},
                              follow_redirects=True) as client:
                for src in wanted:
                    try:
                        if src == "osv":
                            report["osv"] = {eco: osv.sync_ecosystem(client, eco, say, force_full)
                                             for eco in settings["ecosystems"]}
                        elif src == "kev":
                            report["kev"] = signals.sync_kev(client, say)
                        elif src == "epss":
                            report["epss"] = signals.sync_epss(client, say)
                        elif src == "nvd":
                            report["nvd"] = signals.sync_nvd(client, say, settings["nvd_api_key"], nvd_since)
                    except Exception as e:  # keep going with the other feeds
                        self.error = f"{src}: {e}"
                        say(f"ERROR {src}: {e}")
                        _mark_error(src, str(e))
            say("sync finished")
            return report
        finally:
            self.running = False
            self.finished = _now()
            self._lock.release()

    def run_async(self, *args, **kwargs) -> None:
        if self.running:
            raise RuntimeError("a sync is already running")
        threading.Thread(target=self._safe_run, args=args, kwargs=kwargs, daemon=True).start()

    def _safe_run(self, *args, **kwargs) -> None:
        try:
            self.run(*args, **kwargs)
        except Exception as e:  # noqa: BLE001
            self.error = str(e)


runner = SyncRunner()


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _mark_error(source: str, err: str) -> None:
    with db.tx() as conn:
        conn.execute(
            "INSERT INTO sync_state(source, last_run, status, error) VALUES (?,?, 'error', ?) "
            "ON CONFLICT(source) DO UPDATE SET last_run=excluded.last_run, status='error', error=excluded.error",
            (source, _now(), err[:500]),
        )


def start_scheduler() -> None:
    """Re-sync every ``interval_hours`` while the dashboard is running."""

    def loop() -> None:
        time.sleep(5)
        while True:
            s = config.sync_settings()
            if s["auto_sync"] and not runner.running:
                last = db.one("SELECT MAX(last_success) AS t FROM sync_state")
                due = True
                if last and last.get("t"):
                    age = datetime.now(timezone.utc) - datetime.fromisoformat(last["t"].replace("Z", "+00:00"))
                    due = age.total_seconds() > s["interval_hours"] * 3600
                if due:
                    runner._safe_run()
            time.sleep(300)

    threading.Thread(target=loop, daemon=True, name="debunk-sync").start()
