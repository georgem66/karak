import asyncio
import threading
from collections.abc import Callable


class Supervisor:
    """Run 1 trusted lab callback outside the guard loop."""

    def __init__(self, local: Callable):
        self.local = local
        self.pending = None

    def submit(self, frame: dict, deliver: Callable) -> None:
        loop = asyncio.get_running_loop()
        self.pending = deliver

        def finish(choice):
            if self.pending is deliver:
                self.pending = None
                deliver(choice)

        def run():
            try:
                choice = self.local(frame)
            except Exception:
                choice = None
            try:
                loop.call_soon_threadsafe(finish, choice)
            except RuntimeError:
                return

        try:
            threading.Thread(target=run, daemon=True, name="guard-advice").start()
        except RuntimeError:
            finish(None)

    def close(self) -> None:
        self.pending = None
