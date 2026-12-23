import asyncio
import threading
from collections.abc import Callable


class Supervisor:
    """Run 1 trusted lab callback outside the guard loop."""

    def __init__(self, local: Callable, timeout: float):
        if type(timeout) not in (int, float) or not 0 < timeout <= 1:
            raise ValueError("invalid lab timeout")
        self.local = local
        self.timeout = timeout
        self.pending: asyncio.TimerHandle | None = None
        self.failed = False

    def submit(self, frame: dict, deliver: Callable) -> None:
        if self.pending is not None or self.failed:
            raise RuntimeError("worker unavailable")
        loop = asyncio.get_running_loop()
        deadline = loop.time() + self.timeout

        def finish(choice):
            if self.pending is timer:
                timer.cancel()
                self.pending = None
                if choice is None or loop.time() >= deadline:
                    self.failed = True
                    choice = None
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

        timer = loop.call_at(deadline, finish, None)
        self.pending = timer
        try:
            threading.Thread(target=run, daemon=True, name="guard-advice").start()
        except RuntimeError:
            finish(None)

    def close(self) -> None:
        self.failed = True
        if self.pending is not None:
            self.pending.cancel()
            self.pending = None
