"""Runs heavy parsing and scanning off the event loop, with a limit on how much can queue up."""

from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable

from fastapi import HTTPException

MAX_WORKERS = 2
MAX_PENDING = 8

_pool = ThreadPoolExecutor(max_workers=MAX_WORKERS, thread_name_prefix="analysis")
_pending = 0


async def run_heavy(function: Callable[..., Any], *args: Any) -> Any:
    global _pending
    if _pending >= MAX_PENDING:
        raise HTTPException(status_code=503, detail="The server is busy. Please try again shortly.")
    _pending += 1
    try:
        return await asyncio.get_running_loop().run_in_executor(_pool, function, *args)
    finally:
        _pending -= 1
