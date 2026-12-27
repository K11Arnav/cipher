"""Deduplicate provider retries without saving messages or chat addresses."""

import hashlib
import os
import sqlite3
import time
from contextlib import closing, contextmanager
from pathlib import Path


class RetryDelivery(Exception):
    """Ask the provider to redeliver a transiently failed message."""


def required(name: str) -> str:
    value = os.getenv(name, "").strip()
    if not value:
        raise RuntimeError(f"Set {name} before starting this adapter")
    return value


class Receipts:
    def __init__(self):
        self.path = Path(os.getenv("CIPHER_CHAT_RECEIPTS") or "data/chat-receipts.db")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS receipts (key TEXT PRIMARY KEY, expires INTEGER, sent INTEGER)"
            )
            db.execute("CREATE INDEX IF NOT EXISTS by_expiry ON receipts(expires)")

    @contextmanager
    def claim(self, identity: str):
        key = hashlib.sha256(identity.encode()).hexdigest()
        now = int(time.time())
        # A short lease recovers a crashed worker. No transaction spans a network call.
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("DELETE FROM receipts WHERE expires <= ?", (now,))
            claimed = db.execute(
                "INSERT OR IGNORE INTO receipts VALUES (?, ?, 0)", (key, now + 90)
            ).rowcount
            if (
                not claimed
                and not db.execute("SELECT sent FROM receipts WHERE key=?", (key,)).fetchone()[0]
            ):
                raise RetryDelivery
        if not claimed:
            yield False
            return
        sent = False
        try:
            yield True
            sent = True
        finally:
            with closing(sqlite3.connect(self.path)) as db, db:
                if sent:
                    db.execute(
                        "UPDATE receipts SET sent=1, expires=? WHERE key=?", (now + 8 * 86400, key)
                    )
                else:
                    db.execute("DELETE FROM receipts WHERE key=?", (key,))
