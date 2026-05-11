"""SQLite persistence layer for ThreatLens."""

from __future__ import annotations

import json
import os
import sqlite3
from pathlib import Path
from typing import Optional

from threatlens.models import ThreatReport


def _default_db_path() -> Path:
    env = os.environ.get("THREATLENS_DB_PATH")
    if env:
        return Path(env)
    return Path.home() / ".threatlens" / "threatlens.db"


_SCHEMA = """\
PRAGMA journal_mode=WAL;

CREATE TABLE IF NOT EXISTS reports (
    id          TEXT PRIMARY KEY,
    title       TEXT NOT NULL,
    source      TEXT NOT NULL,
    timestamp   TEXT NOT NULL,
    severity    TEXT NOT NULL,
    category    TEXT NOT NULL,
    summary     TEXT,
    data        TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_reports_ts       ON reports(timestamp);
CREATE INDEX IF NOT EXISTS idx_reports_severity ON reports(severity);

CREATE TABLE IF NOT EXISTS ioc_index (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    report_id   TEXT NOT NULL REFERENCES reports(id),
    value_lower TEXT NOT NULL,
    ioc_type    TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ioc_value  ON ioc_index(value_lower);
CREATE INDEX IF NOT EXISTS idx_ioc_report ON ioc_index(report_id);

CREATE TABLE IF NOT EXISTS technique_index (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    report_id    TEXT NOT NULL REFERENCES reports(id),
    technique_id TEXT NOT NULL,
    tactic       TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_tech_id     ON technique_index(technique_id);
CREATE INDEX IF NOT EXISTS idx_tech_report ON technique_index(report_id);

CREATE TABLE IF NOT EXISTS actor_index (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    report_id   TEXT NOT NULL REFERENCES reports(id),
    name_lower  TEXT NOT NULL,
    name        TEXT NOT NULL,
    country     TEXT,
    motivation  TEXT,
    aliases     TEXT
);
CREATE INDEX IF NOT EXISTS idx_actor_name   ON actor_index(name_lower);
CREATE INDEX IF NOT EXISTS idx_actor_report ON actor_index(report_id);

CREATE TABLE IF NOT EXISTS correlations (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ioc_value   TEXT NOT NULL,
    ioc_type    TEXT NOT NULL,
    report_id   TEXT NOT NULL,
    first_seen  TEXT,
    last_seen   TEXT
);
CREATE INDEX IF NOT EXISTS idx_corr_value ON correlations(ioc_value);
"""


class ReportDB:
    """Thread-safe SQLite wrapper for ThreatReport persistence."""

    def __init__(self, db_path: str | Path | None = None):
        self.db_path = Path(db_path) if db_path else _default_db_path()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    # ── private helpers ─────────────────────────────────────────────────────

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.executescript(_SCHEMA)

    # ── write ────────────────────────────────────────────────────────────────

    def save(self, report: ThreatReport) -> None:
        """Persist a ThreatReport (upsert)."""
        ts = report.timestamp.isoformat()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO reports
                    (id, title, source, timestamp, severity, category, summary, data)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    report.id,
                    report.title,
                    report.source,
                    ts,
                    report.severity.value,
                    report.category.value,
                    report.summary,
                    report.model_dump_json(),
                ),
            )

            # Clear old index rows before re-inserting
            conn.execute("DELETE FROM ioc_index WHERE report_id = ?", (report.id,))
            conn.execute("DELETE FROM technique_index WHERE report_id = ?", (report.id,))
            conn.execute("DELETE FROM actor_index WHERE report_id = ?", (report.id,))
            conn.execute("DELETE FROM correlations WHERE report_id = ?", (report.id,))

            for ioc in report.iocs:
                conn.execute(
                    "INSERT INTO ioc_index (report_id, value_lower, ioc_type) VALUES (?, ?, ?)",
                    (report.id, ioc.value.lower(), ioc.ioc_type.value),
                )
                conn.execute(
                    """
                    INSERT INTO correlations (ioc_value, ioc_type, report_id, first_seen, last_seen)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (ioc.value.lower(), ioc.ioc_type.value, report.id, ts, ts),
                )

            for tech in report.attck_techniques:
                conn.execute(
                    "INSERT INTO technique_index (report_id, technique_id, tactic) VALUES (?, ?, ?)",
                    (report.id, tech.technique_id, tech.tactic),
                )

            for actor in report.threat_actors:
                conn.execute(
                    """
                    INSERT INTO actor_index
                        (report_id, name_lower, name, country, motivation, aliases)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        report.id,
                        actor.name.lower(),
                        actor.name,
                        actor.country or "",
                        actor.motivation or "",
                        json.dumps(actor.aliases),
                    ),
                )

        # Persist to actor_profiles / actor_reports via ThreatActorTracker
        if report.threat_actors:
            from threatlens.db.actor_tracker import ThreatActorTracker
            tracker = ThreatActorTracker(self)
            for actor in report.threat_actors:
                tracker.track_actor(actor, report.id)

    def save_report(self, report: ThreatReport) -> None:
        """Alias for save()."""
        self.save(report)

    # ── read ─────────────────────────────────────────────────────────────────

    def get(self, report_id: str) -> Optional[ThreatReport]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT data FROM reports WHERE id = ?", (report_id,)
            ).fetchone()
        if row is None:
            return None
        return ThreatReport.model_validate_json(row["data"])

    def get_report(self, report_id: str) -> Optional[ThreatReport]:
        """Alias for get()."""
        return self.get(report_id)

    def all(self, limit: int = 200, offset: int = 0) -> list[ThreatReport]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT data FROM reports ORDER BY timestamp DESC LIMIT ? OFFSET ?",
                (limit, offset),
            ).fetchall()
        return [ThreatReport.model_validate_json(r["data"]) for r in rows]

    def list_reports(
        self,
        limit: int = 20,
        offset: int = 0,
        severity: Optional[str] = None,
        category: Optional[str] = None,
    ) -> list[ThreatReport]:
        conditions: list[str] = []
        params: list = []
        if severity:
            conditions.append("severity = ?")
            params.append(severity)
        if category:
            conditions.append("category = ?")
            params.append(category)
        where = ("WHERE " + " AND ".join(conditions)) if conditions else ""
        params.extend([limit, offset])
        with self._connect() as conn:
            rows = conn.execute(
                f"SELECT data FROM reports {where} ORDER BY timestamp DESC LIMIT ? OFFSET ?",
                params,
            ).fetchall()
        return [ThreatReport.model_validate_json(r["data"]) for r in rows]

    def count(self) -> int:
        with self._connect() as conn:
            return conn.execute("SELECT COUNT(*) FROM reports").fetchone()[0]

    def delete_report(self, report_id: str) -> bool:
        with self._connect() as conn:
            conn.execute("DELETE FROM ioc_index WHERE report_id = ?", (report_id,))
            conn.execute("DELETE FROM technique_index WHERE report_id = ?", (report_id,))
            conn.execute("DELETE FROM actor_index WHERE report_id = ?", (report_id,))
            conn.execute("DELETE FROM correlations WHERE report_id = ?", (report_id,))
            cur = conn.execute("DELETE FROM reports WHERE id = ?", (report_id,))
        return cur.rowcount > 0

    # ── search ───────────────────────────────────────────────────────────────

    def search_iocs(self, query: str) -> list[str]:
        """Return report IDs where any IOC value contains *query*."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT DISTINCT report_id FROM ioc_index WHERE value_lower LIKE ?",
                (f"%{query.lower()}%",),
            ).fetchall()
        return [r["report_id"] for r in rows]

    def find_iocs(self, query: str) -> list[dict]:
        """Return detailed match dicts for IOCs matching *query* across all reports."""
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT ii.value_lower, ii.ioc_type, ii.report_id,
                       r.title, r.timestamp, r.severity
                FROM ioc_index ii
                JOIN reports r ON r.id = ii.report_id
                WHERE ii.value_lower LIKE ?
                ORDER BY r.timestamp DESC
                """,
                (f"%{query.lower()}%",),
            ).fetchall()
        return [
            {
                "value": r["value_lower"],
                "ioc_type": r["ioc_type"],
                "report_id": r["report_id"],
                "report_title": r["title"],
                "timestamp": r["timestamp"],
                "severity": r["severity"],
            }
            for r in rows
        ]

    def search_techniques(self, query: str) -> list[str]:
        """Return report IDs where technique_id or tactic contains *query*."""
        q = query.lower()
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT DISTINCT report_id FROM technique_index
                WHERE lower(technique_id) LIKE ? OR lower(tactic) LIKE ?
                """,
                (f"%{q}%", f"%{q}%"),
            ).fetchall()
        return [r["report_id"] for r in rows]

    # ── IOC cross-report correlation ─────────────────────────────────────────

    def ioc_correlation(self, min_reports: int = 2) -> list[dict]:
        """Return IOCs seen in >= min_reports reports, sorted by count desc."""
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT value_lower, ioc_type,
                       COUNT(DISTINCT report_id) AS report_count,
                       GROUP_CONCAT(DISTINCT report_id) AS report_ids
                FROM ioc_index
                GROUP BY value_lower, ioc_type
                HAVING report_count >= ?
                ORDER BY report_count DESC
                """,
                (min_reports,),
            ).fetchall()
        return [
            {
                "value": r["value_lower"],
                "ioc_type": r["ioc_type"],
                "count": r["report_count"],
                "report_ids": r["report_ids"].split(","),
            }
            for r in rows
        ]

    def get_ioc_history(self, ioc_value: str) -> list[dict]:
        """Timeline showing when this IOC appeared, in which reports."""
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT ii.value_lower, ii.ioc_type, ii.report_id,
                       r.title, r.source, r.timestamp, r.severity
                FROM ioc_index ii
                JOIN reports r ON r.id = ii.report_id
                WHERE ii.value_lower = ?
                ORDER BY r.timestamp ASC
                """,
                (ioc_value.lower(),),
            ).fetchall()
        return [
            {
                "ioc_value": r["value_lower"],
                "ioc_type": r["ioc_type"],
                "report_id": r["report_id"],
                "report_title": r["title"],
                "source": r["source"],
                "timestamp": r["timestamp"],
                "severity": r["severity"],
            }
            for r in rows
        ]

    # ── actor profiles ────────────────────────────────────────────────────────

    def all_actors(self) -> list[dict]:
        """Return aggregated actor profiles across all reports."""
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT name_lower, name, country, motivation, aliases,
                       GROUP_CONCAT(DISTINCT report_id) AS report_ids
                FROM actor_index
                GROUP BY name_lower
                ORDER BY COUNT(DISTINCT report_id) DESC
                """,
            ).fetchall()

        actors = []
        for row in rows:
            report_ids = row["report_ids"].split(",") if row["report_ids"] else []
            actors.append({
                "name": row["name"],
                "name_lower": row["name_lower"],
                "country": row["country"],
                "motivation": row["motivation"],
                "aliases": json.loads(row["aliases"] or "[]"),
                "report_ids": report_ids,
                "seen_count": len(report_ids),
            })
        return actors

    def get_actor_profile(self, name_lower: str) -> Optional[dict]:
        """Return a detailed actor profile with linked reports."""
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT ai.report_id, ai.name, ai.country, ai.motivation, ai.aliases,
                       r.title, r.source, r.severity, r.timestamp
                FROM actor_index ai
                JOIN reports r ON r.id = ai.report_id
                WHERE ai.name_lower = ?
                ORDER BY r.timestamp DESC
                """,
                (name_lower,),
            ).fetchall()

        if not rows:
            return None

        profile: dict = {
            "name": rows[0]["name"],
            "name_lower": name_lower,
            "country": rows[0]["country"] or "",
            "motivation": rows[0]["motivation"] or "",
            "aliases": [],
            "seen_in": [],
            "techniques": [],
            "iocs": [],
        }

        report_ids: list[str] = []
        all_aliases: set[str] = set()

        for row in rows:
            rid = row["report_id"]
            report_ids.append(rid)
            try:
                aliases = json.loads(row["aliases"] or "[]")
                all_aliases.update(aliases)
            except Exception:
                pass
            profile["seen_in"].append({
                "id": rid,
                "title": row["title"],
                "source": row["source"],
                "severity": row["severity"],
                "timestamp": row["timestamp"],
            })

        profile["aliases"] = sorted(all_aliases)

        if report_ids:
            placeholders = ",".join("?" * len(report_ids))
            with self._connect() as conn:
                tech_rows = conn.execute(
                    f"""
                    SELECT technique_id, tactic, COUNT(*) AS freq
                    FROM technique_index
                    WHERE report_id IN ({placeholders})
                    GROUP BY technique_id, tactic
                    ORDER BY freq DESC
                    """,
                    report_ids,
                ).fetchall()

                ioc_rows = conn.execute(
                    f"""
                    SELECT value_lower, ioc_type, COUNT(*) AS freq
                    FROM ioc_index
                    WHERE report_id IN ({placeholders})
                    GROUP BY value_lower, ioc_type
                    ORDER BY freq DESC
                    LIMIT 50
                    """,
                    report_ids,
                ).fetchall()

            profile["techniques"] = [
                {"technique_id": r["technique_id"], "tactic": r["tactic"], "freq": r["freq"]}
                for r in tech_rows
            ]
            profile["iocs"] = [
                {"value": r["value_lower"], "ioc_type": r["ioc_type"], "freq": r["freq"]}
                for r in ioc_rows
            ]

        return profile

    # ── stats ─────────────────────────────────────────────────────────────────

    def stats(self) -> dict:
        with self._connect() as conn:
            total_reports = conn.execute("SELECT COUNT(*) FROM reports").fetchone()[0]
            total_iocs = conn.execute("SELECT COUNT(*) FROM ioc_index").fetchone()[0]

            sev_rows = conn.execute(
                "SELECT severity, COUNT(*) AS c FROM reports GROUP BY severity"
            ).fetchall()
            cat_rows = conn.execute(
                "SELECT category, COUNT(*) AS c FROM reports GROUP BY category"
            ).fetchall()
            tech_rows = conn.execute(
                """
                SELECT technique_id, tactic, COUNT(*) AS c
                FROM technique_index GROUP BY technique_id
                ORDER BY c DESC LIMIT 10
                """
            ).fetchall()
            top_ioc_rows = conn.execute(
                """
                SELECT value_lower, ioc_type, COUNT(DISTINCT report_id) AS c
                FROM ioc_index
                GROUP BY value_lower, ioc_type
                ORDER BY c DESC LIMIT 10
                """
            ).fetchall()

        return {
            "total_reports": total_reports,
            "total_iocs": total_iocs,
            "severity_breakdown": {r["severity"]: r["c"] for r in sev_rows},
            "category_breakdown": {r["category"]: r["c"] for r in cat_rows},
            "top_techniques": [
                {"name": f"{r['technique_id']} — {r['tactic']}", "count": r["c"]}
                for r in tech_rows
            ],
            "top_iocs": [
                {"value": r["value_lower"], "ioc_type": r["ioc_type"], "count": r["c"]}
                for r in top_ioc_rows
            ],
        }

    def get_stats(self) -> dict:
        """Alias for stats()."""
        return self.stats()

    # ── lifecycle ─────────────────────────────────────────────────────────────

    def close(self) -> None:
        """No-op — connections are opened/closed per call. Kept for API compatibility."""
        pass


# Alias for spec compatibility
ThreatLensDB = ReportDB
