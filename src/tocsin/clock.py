"""可注入时钟：领域逻辑不直接读系统时间，测试与演练可精确推进。"""

from __future__ import annotations

import time


class Clock:
    def now(self) -> float:
        return time.time()


class ManualClock(Clock):
    def __init__(self, start: float = 1_700_000_000.0) -> None:
        self._now = float(start)

    def now(self) -> float:
        return self._now

    def set(self, value: float) -> float:
        self._now = float(value)
        return self._now

    def advance(self, seconds: float) -> float:
        self._now += float(seconds)
        return self._now
