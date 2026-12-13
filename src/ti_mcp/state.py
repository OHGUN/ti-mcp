import os
import sqlite3
import stat
from contextlib import closing, contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Callable

from pydantic import BaseModel, ValidationError

from .models import Kind, Source, SourceResult
from .providers import CREDENTIALS

# Window lengths are seconds. These are per-installation ceilings.
DEFAULT_BUDGETS: dict[Source, str] = {
    "crt.sh": "1/1",  # Conservative local cap: https://crt.sh/
    "internetdb": "10000/1",  # https://book.shodan.io/developer-apis/internetdb/
    "abuseipdb": "1000/86400",  # https://www.abuseipdb.com/pricing
    # https://www.levelblue.com/blogs/levelblue-blog/the-upgraded-alienvault-otx-api-ways-to-score-swag
    "otx": "10000/3600",
    # Conservative local caps: https://docs.urlscan.io/pages/api-rate-limits
    "urlscan": "5/60,100/86400",
    # https://docs.virustotal.com/reference/public-vs-premium-api
    "virustotal": "4/60,500/86400",
}
SCHEMA = """
CREATE TABLE IF NOT EXISTS cache (
    source TEXT NOT NULL,
    kind TEXT NOT NULL,
    value TEXT NOT NULL,
    result TEXT NOT NULL,
    fetched REAL NOT NULL,
    expires REAL NOT NULL,
    PRIMARY KEY (source, kind, value)
);
CREATE INDEX IF NOT EXISTS cache_expiration ON cache (expires);
CREATE TABLE IF NOT EXISTS budget (
    source TEXT NOT NULL,
    period INTEGER NOT NULL,
    window INTEGER NOT NULL,
    used INTEGER NOT NULL,
    PRIMARY KEY (source, period)
);
CREATE TABLE IF NOT EXISTS cooldown (
    source TEXT PRIMARY KEY,
    until REAL NOT NULL
);
"""


class SourceStatus(BaseModel):
    source: Source
    key_required: bool
    key_configured: bool
    remaining_budget: dict[str, int]
    cooldown_until: datetime | None
    cache_entries: int


def env_prefix(source: Source) -> str:
    return "TI_MCP_" + source.upper().replace(".", "_")


def budgets(source: Source) -> dict[int, int]:
    raw = os.getenv(f"{env_prefix(source)}_BUDGET", DEFAULT_BUDGETS[source])
    limits = {}
    for entry in raw.split(","):
        count, period = (int(part) for part in entry.split("/"))
        if (
            not (0 <= count <= 2**31 - 1 and 1 <= period <= 2**31 - 1)
            or period in limits
        ):
            raise ValueError("Invalid local budget")
        limits[period] = count
    return limits


def ttl(source: Source, status: str) -> int:
    defaults = (
        {"found": 21600, "not_found": 900}
        if source == "crt.sh"
        else {
            "found": 3600,
            "not_found": 300,
        }
    )
    seconds = int(
        os.getenv(f"{env_prefix(source)}_TTL_{status.upper()}", defaults[status])
    )
    if not 0 <= seconds <= 2**31 - 1:
        raise ValueError("Invalid cache TTL")
    return seconds


class LocalState:
    def __init__(self):
        cache_home = Path(os.getenv("XDG_CACHE_HOME") or Path.home() / ".cache")
        default = cache_home / "ti-mcp" / "state.sqlite3"
        self.path = Path(os.getenv("TI_MCP_CACHE_PATH") or default).expanduser()

    @contextmanager
    def connect(self, *, read_only: bool = False):
        if read_only:
            target = self.path.absolute().as_uri() + "?mode=ro"
        else:
            target = self.path
        with closing(sqlite3.connect(target, uri=read_only, timeout=2)) as db, db:
            if not read_only:
                db.execute("PRAGMA secure_delete = ON")
            yield db

    def prepare(self) -> None:
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd = os.open(
            self.path, os.O_CREAT | os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600
        )
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077:
                raise OSError("SQLite state must be a private regular file")
        finally:
            os.close(fd)
        with self.connect() as db:
            db.executescript(SCHEMA)

    def get(
        self,
        source: Source,
        kind: Kind,
        value: str,
        now: float,
        lifetimes: dict[str, int],
    ) -> SourceResult | None:
        with self.connect(read_only=True) as db:
            row = db.execute(
                "SELECT result, fetched FROM cache WHERE source=? AND kind=? AND value=? AND expires>?",
                (source, kind, value, now),
            ).fetchone()
        if row is None:
            return None
        try:
            result = SourceResult.model_validate_json(row[0])
        except ValidationError:
            return None
        if (
            result.source != source
            or result.status == "unavailable"
            or result.fetched_at is None
            or row[1] + lifetimes[result.status] <= now
        ):
            return None
        return result.model_copy(update={"cached": True})

    def put(
        self, kind: Kind, value: str, result: SourceResult, now: float, seconds: int
    ) -> None:
        with self.connect() as db:
            db.execute("DELETE FROM cache WHERE expires<=?", (now,))
            if not seconds:
                db.execute(
                    "DELETE FROM cache WHERE source=? AND kind=? AND value=? AND fetched<=?",
                    (result.source, kind, value, now),
                )
            else:
                db.execute(
                    """
                    INSERT INTO cache VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT (source, kind, value) DO UPDATE SET
                        result=excluded.result, fetched=excluded.fetched, expires=excluded.expires
                    WHERE excluded.fetched>=cache.fetched
                    """,
                    (
                        result.source,
                        kind,
                        value,
                        result.model_dump_json(),
                        now,
                        now + seconds,
                    ),
                )

    def cooldown(
        self, db: sqlite3.Connection, source: Source, now: float
    ) -> float | None:
        row = db.execute(
            "SELECT until FROM cooldown WHERE source=? AND until>?", (source, now)
        ).fetchone()
        return row[0] if row else None

    def set_cooldown(self, source: Source, until: float) -> None:
        with self.connect() as db:
            db.execute(
                """
                INSERT INTO cooldown VALUES (?, ?)
                ON CONFLICT (source) DO UPDATE SET until=max(cooldown.until, excluded.until)
                """,
                (source, until),
            )

    def used(
        self, db: sqlite3.Connection, source: Source, period: int, now: float
    ) -> int:
        row = db.execute(
            "SELECT used FROM budget WHERE source=? AND period=? AND window=?",
            (source, period, int(now) // period),
        ).fetchone()
        return row[0] if row else 0

    def reserve(
        self, source: Source, limits: dict[int, int], clock: Callable[[], float]
    ) -> str | None:
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            now = clock()
            if self.cooldown(db, source, now) is not None:
                return "rate_limited"
            used = {period: self.used(db, source, period, now) for period in limits}
            if any(used[period] >= limit for period, limit in limits.items()):
                return "local_budget_exhausted"
            db.executemany(
                """
                INSERT INTO budget VALUES (?, ?, ?, ?)
                ON CONFLICT (source, period) DO UPDATE SET window=excluded.window, used=excluded.used
                """,
                (
                    (source, period, int(now) // period, amount + 1)
                    for period, amount in used.items()
                ),
            )
        return None

    def describe(self, now: float) -> list[SourceStatus]:
        if self.path.exists():
            with self.connect(read_only=True) as db:
                return self._describe(now, db)
        return self._describe(now, None)

    def _describe(
        self, now: float, db: sqlite3.Connection | None
    ) -> list[SourceStatus]:
        result = []
        for source in DEFAULT_BUDGETS:
            credential = CREDENTIALS.get(source)
            until = self.cooldown(db, source, now) if db is not None else None
            count = 0
            if db is not None:
                count = db.execute(
                    "SELECT count(*) FROM cache WHERE source=? AND expires>?",
                    (source, now),
                ).fetchone()[0]
            result.append(
                SourceStatus(
                    source=source,
                    key_required=credential is not None,
                    key_configured=bool(
                        credential and os.getenv(credential[0], "").strip()
                    ),
                    cooldown_until=datetime.fromtimestamp(until, UTC)
                    if until
                    else None,
                    cache_entries=count,
                    remaining_budget={
                        str(period): max(
                            0,
                            limit
                            - (
                                self.used(db, source, period, now)
                                if db is not None
                                else 0
                            ),
                        )
                        for period, limit in budgets(source).items()
                    },
                )
            )
        return result

    def clear(self) -> None:
        if self.path.exists():
            with self.connect() as db:
                db.execute("DELETE FROM cache")
