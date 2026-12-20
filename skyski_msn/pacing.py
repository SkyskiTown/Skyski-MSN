"""Conservative scheduling for adapters; never retry an ambiguous delivery."""
import time


class PacedSender:
    """Call once per supervisor tick, without sleeping or blocking other work.

    Each platform gets its own instance. Adapters retain responsibility for
    claiming and recording delivery outcomes. A rate-limit response pauses
    subsequent sends, not the already finalized ambiguous delivery.
    """

    def __init__(self, adapter, *, interval=1.1, clock=time.monotonic):
        if not 0.1 <= interval <= 60:
            raise ValueError("invalid_send_interval")
        self.adapter = adapter
        self.interval = interval
        self.clock = clock
        self.next_at = clock()

    def step(self):
        if self.clock() < self.next_at:
            return False
        try:
            sent = self.adapter.send_one()
        except Exception as exc:
            delay = getattr(exc, "retry_after", 0)
            delay = delay if type(delay) is int and 0 <= delay <= 86400 else 0
            self.next_at = self.clock() + max(5, self.interval, delay)
            raise
        self.next_at = self.clock() + self.interval
        return sent
