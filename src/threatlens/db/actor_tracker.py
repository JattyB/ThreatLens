"""Threat actor tracking and profiling engine.

Maintains persistent actor_profiles + actor_reports tables that survive
report deletions and support alias merging.
"""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from typing import TYPE_CHECKING

from threatlens.models import IOC, IOCType, ThreatActor

if TYPE_CHECKING:
    from threatlens.db.database import ReportDB

_SCHEMA = """\
CREATE TABLE IF NOT EXISTS actor_profiles (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    name         TEXT    UNIQUE NOT NULL,
    name_lower   TEXT    NOT NULL,
    aliases_json TEXT    DEFAULT '[]',
    motivation   TEXT    DEFAULT '',
    country      TEXT    DEFAULT '',
    first_seen   TEXT,
    last_seen    TEXT
);
CREATE INDEX IF NOT EXISTS idx_actor_profiles_name ON actor_profiles(name_lower);

CREATE TABLE IF NOT EXISTS actor_reports (
    actor_id  INTEGER NOT NULL REFERENCES actor_profiles(id) ON DELETE CASCADE,
    report_id TEXT    NOT NULL REFERENCES reports(id)        ON DELETE CASCADE,
    PRIMARY KEY (actor_id, report_id)
);
CREATE INDEX IF NOT EXISTS idx_actor_reports_report ON actor_reports(report_id);
"""


class ThreatActorTracker:
    """Tracks threat actors persistently across reports."""

    def __init__(self, db: "ReportDB"):
        self.db = db
        self._ensure_tables()

    # ── internal ─────────────────────────────────────────────────────────────

    def _conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db.db_path), check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON")
        return conn

    def _ensure_tables(self) -> None:
        with self._conn() as conn:
            conn.executescript(_SCHEMA)

    def _now(self) -> str:
        return datetime.now(timezone.utc).isoformat()

    def _find_profile_id(self, conn: sqlite3.Connection,
                         name: str, aliases: list[str]) -> int | None:
        """Return existing profile ID matching name or any alias, or None."""
        name_lower = name.lower().strip()
        row = conn.execute(
            "SELECT id FROM actor_profiles WHERE name_lower = ?", (name_lower,)
        ).fetchone()
        if row:
            return row["id"]

        # Search each alias against all existing names/aliases
        for alias in aliases:
            alias_lower = alias.lower().strip()
            if not alias_lower:
                continue
            row = conn.execute(
                "SELECT id FROM actor_profiles WHERE name_lower = ?", (alias_lower,)
            ).fetchone()
            if row:
                return row["id"]

            # Scan aliases_json columns for a match (SQLite JSON not available everywhere)
            rows = conn.execute(
                "SELECT id, aliases_json FROM actor_profiles"
            ).fetchall()
            for r in rows:
                try:
                    stored = json.loads(r["aliases_json"] or "[]")
                    if any(a.lower() == alias_lower for a in stored):
                        return r["id"]
                except Exception:
                    pass
        return None

    # ── public API ────────────────────────────────────────────────────────────

    def track_actor(self, actor: ThreatActor, report_id: str) -> None:
        """Add or update actor profile and link it to report_id."""
        now = self._now()
        name = actor.name.strip()
        if not name:
            return

        with self._conn() as conn:
            # Get report timestamp for first/last_seen
            ts_row = conn.execute(
                "SELECT timestamp FROM reports WHERE id = ?", (report_id,)
            ).fetchone()
            report_ts = ts_row["timestamp"] if ts_row else now

            profile_id = self._find_profile_id(conn, name, actor.aliases)

            if profile_id is None:
                # Create new profile
                conn.execute(
                    """
                    INSERT INTO actor_profiles
                        (name, name_lower, aliases_json, motivation, country, first_seen, last_seen)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        name,
                        name.lower(),
                        json.dumps(actor.aliases),
                        actor.motivation or "",
                        actor.country or "",
                        report_ts,
                        report_ts,
                    ),
                )
                profile_id = conn.execute(
                    "SELECT last_insert_rowid()"
                ).fetchone()[0]
            else:
                # Merge into existing profile
                existing = conn.execute(
                    "SELECT aliases_json, motivation, country, first_seen, last_seen "
                    "FROM actor_profiles WHERE id = ?",
                    (profile_id,),
                ).fetchone()

                # Merge aliases
                stored_aliases: list[str] = json.loads(existing["aliases_json"] or "[]")
                stored_lower   = {a.lower() for a in stored_aliases}
                for a in actor.aliases:
                    if a.lower() not in stored_lower:
                        stored_aliases.append(a)
                        stored_lower.add(a.lower())

                # Update fields only if currently empty
                motivation = existing["motivation"] or actor.motivation or ""
                country    = existing["country"]    or actor.country    or ""

                # Update last_seen if this report is newer
                last_seen = existing["last_seen"] or report_ts
                if report_ts > last_seen:
                    last_seen = report_ts

                first_seen = existing["first_seen"] or report_ts
                if report_ts < first_seen:
                    first_seen = report_ts

                conn.execute(
                    """
                    UPDATE actor_profiles
                    SET aliases_json = ?, motivation = ?, country = ?,
                        first_seen = ?, last_seen = ?
                    WHERE id = ?
                    """,
                    (json.dumps(stored_aliases), motivation, country,
                     first_seen, last_seen, profile_id),
                )

            # Link actor → report (idempotent)
            conn.execute(
                "INSERT OR IGNORE INTO actor_reports (actor_id, report_id) VALUES (?, ?)",
                (profile_id, report_id),
            )

    def get_actor_profile(self, actor_name: str) -> dict | None:
        """Return full actor profile dict, or None if not found."""
        name_lower = actor_name.lower().strip()
        with self._conn() as conn:
            row = conn.execute(
                "SELECT * FROM actor_profiles WHERE name_lower = ?", (name_lower,)
            ).fetchone()
            if row is None:
                # Try alias search
                all_profiles = conn.execute(
                    "SELECT * FROM actor_profiles"
                ).fetchall()
                for p in all_profiles:
                    try:
                        aliases = json.loads(p["aliases_json"] or "[]")
                        if any(a.lower() == name_lower for a in aliases):
                            row = p
                            break
                    except Exception:
                        pass
            if row is None:
                return None

            profile_id = row["id"]
            aliases    = json.loads(row["aliases_json"] or "[]")

            # Get all linked reports
            rpt_rows = conn.execute(
                """
                SELECT r.id, r.title, r.source, r.severity, r.timestamp
                FROM reports r
                JOIN actor_reports ar ON ar.report_id = r.id
                WHERE ar.actor_id = ?
                ORDER BY r.timestamp DESC
                """,
                (profile_id,),
            ).fetchall()

            report_ids  = [r["id"] for r in rpt_rows]
            seen_in     = [
                {
                    "id":        r["id"],
                    "title":     r["title"],
                    "source":    r["source"],
                    "severity":  r["severity"],
                    "timestamp": r["timestamp"],
                }
                for r in rpt_rows
            ]

            # Severity distribution
            sev_dist: dict[str, int] = {}
            for r in rpt_rows:
                s = r["severity"]
                sev_dist[s] = sev_dist.get(s, 0) + 1

            # Techniques from all linked reports
            techniques: list[dict] = []
            iocs:       list[dict] = []
            if report_ids:
                ph = ",".join("?" * len(report_ids))
                tech_rows = conn.execute(
                    f"""
                    SELECT technique_id, tactic, COUNT(*) AS freq
                    FROM technique_index
                    WHERE report_id IN ({ph})
                    GROUP BY technique_id, tactic
                    ORDER BY freq DESC
                    """,
                    report_ids,
                ).fetchall()
                techniques = [
                    {"technique_id": r["technique_id"],
                     "tactic": r["tactic"],
                     "freq": r["freq"]}
                    for r in tech_rows
                ]

                ioc_rows = conn.execute(
                    f"""
                    SELECT value_lower, ioc_type, COUNT(*) AS freq
                    FROM ioc_index
                    WHERE report_id IN ({ph})
                    GROUP BY value_lower, ioc_type
                    ORDER BY freq DESC
                    LIMIT 100
                    """,
                    report_ids,
                ).fetchall()
                iocs = [
                    {"value": r["value_lower"],
                     "ioc_type": r["ioc_type"],
                     "freq": r["freq"]}
                    for r in ioc_rows
                ]

                # Related actors: other actors that share reports
                related_rows = conn.execute(
                    f"""
                    SELECT ap.name, ap.name_lower,
                           COUNT(DISTINCT ar2.report_id) AS shared_count
                    FROM actor_reports ar2
                    JOIN actor_profiles ap ON ap.id = ar2.actor_id
                    WHERE ar2.report_id IN ({ph})
                      AND ar2.actor_id != ?
                    GROUP BY ap.id
                    ORDER BY shared_count DESC
                    LIMIT 10
                    """,
                    (*report_ids, profile_id),
                ).fetchall()
                related_actors = [
                    {"name": r["name"],
                     "name_lower": r["name_lower"],
                     "shared_count": r["shared_count"]}
                    for r in related_rows
                ]
            else:
                related_actors = []

        return {
            "id":                    profile_id,
            "name":                  row["name"],
            "name_lower":            row["name_lower"],
            "aliases":               aliases,
            "motivation":            row["motivation"] or "",
            "country":               row["country"]    or "",
            "first_seen":            row["first_seen"] or "",
            "last_seen":             row["last_seen"]  or "",
            "report_count":          len(report_ids),
            "seen_in":               seen_in,
            "techniques":            techniques,
            "iocs":                  iocs,
            "severity_distribution": sev_dist,
            "related_actors":        related_actors,
        }

    def list_actors(self, sort_by: str = "report_count") -> list[dict]:
        """List all tracked actors with summary stats."""
        order_map = {
            "report_count": "report_count DESC",
            "last_seen":    "ap.last_seen DESC",
            "name":         "ap.name ASC",
        }
        order_clause = order_map.get(sort_by, "report_count DESC")

        with self._conn() as conn:
            rows = conn.execute(
                f"""
                SELECT ap.id, ap.name, ap.name_lower, ap.aliases_json,
                       ap.motivation, ap.country, ap.first_seen, ap.last_seen,
                       COUNT(ar.report_id) AS report_count
                FROM actor_profiles ap
                LEFT JOIN actor_reports ar ON ar.actor_id = ap.id
                GROUP BY ap.id
                ORDER BY {order_clause}
                """
            ).fetchall()

            actors = []
            for row in rows:
                aliases    = json.loads(row["aliases_json"] or "[]")
                profile_id = row["id"]
                report_count = row["report_count"]

                # Get seen_in for template compatibility
                rpt_rows = conn.execute(
                    """
                    SELECT r.id, r.title, r.source, r.severity, r.timestamp
                    FROM reports r
                    JOIN actor_reports ar ON ar.report_id = r.id
                    WHERE ar.actor_id = ?
                    ORDER BY r.timestamp DESC
                    """,
                    (profile_id,),
                ).fetchall()
                seen_in = [
                    {"id": r["id"], "title": r["title"],
                     "source": r["source"], "severity": r["severity"],
                     "timestamp": r["timestamp"]}
                    for r in rpt_rows
                ]

                # Top technique
                top_tech = conn.execute(
                    """
                    SELECT technique_id
                    FROM technique_index ti
                    JOIN actor_reports ar ON ar.report_id = ti.report_id
                    WHERE ar.actor_id = ?
                    GROUP BY technique_id
                    ORDER BY COUNT(*) DESC
                    LIMIT 1
                    """,
                    (profile_id,),
                ).fetchone()

                # Severity distribution
                sev_rows = conn.execute(
                    """
                    SELECT r.severity, COUNT(*) AS c
                    FROM reports r
                    JOIN actor_reports ar ON ar.report_id = r.id
                    WHERE ar.actor_id = ?
                    GROUP BY r.severity
                    """,
                    (profile_id,),
                ).fetchall()
                sev_dist = {r["severity"]: r["c"] for r in sev_rows}

                actors.append({
                    "id":                    profile_id,
                    "name":                  row["name"],
                    "name_lower":            row["name_lower"],
                    "aliases":               aliases,
                    "motivation":            row["motivation"] or "",
                    "country":               row["country"]    or "",
                    "first_seen":            row["first_seen"] or "",
                    "last_seen":             row["last_seen"]  or "",
                    "report_count":          report_count,
                    "seen_in":               seen_in,
                    "top_technique":         top_tech["technique_id"] if top_tech else "",
                    "severity_distribution": sev_dist,
                })

        return actors

    def get_actor_timeline(self, actor_name: str) -> list[dict]:
        """Chronological list of reports mentioning this actor."""
        name_lower = actor_name.lower().strip()
        with self._conn() as conn:
            row = conn.execute(
                "SELECT id FROM actor_profiles WHERE name_lower = ?", (name_lower,)
            ).fetchone()
            if row is None:
                return []
            rows = conn.execute(
                """
                SELECT r.id, r.timestamp, r.severity, r.title
                FROM reports r
                JOIN actor_reports ar ON ar.report_id = r.id
                WHERE ar.actor_id = ?
                ORDER BY r.timestamp ASC
                """,
                (row["id"],),
            ).fetchall()
        return [
            {"report_id": r["id"], "timestamp": r["timestamp"],
             "severity": r["severity"], "title": r["title"]}
            for r in rows
        ]

    def get_actor_techniques(self, actor_name: str) -> dict[str, int]:
        """Aggregated ATT&CK techniques for this actor across all reports."""
        name_lower = actor_name.lower().strip()
        with self._conn() as conn:
            row = conn.execute(
                "SELECT id FROM actor_profiles WHERE name_lower = ?", (name_lower,)
            ).fetchone()
            if row is None:
                return {}
            rows = conn.execute(
                """
                SELECT ti.technique_id, ti.tactic, COUNT(*) AS freq
                FROM technique_index ti
                JOIN actor_reports ar ON ar.report_id = ti.report_id
                WHERE ar.actor_id = ?
                GROUP BY ti.technique_id, ti.tactic
                ORDER BY freq DESC
                """,
                (row["id"],),
            ).fetchall()
        return {
            f"{r['technique_id']} — {r['tactic']}": r["freq"]
            for r in rows
        }

    def get_actor_iocs(self, actor_name: str) -> list[IOC]:
        """All IOCs associated with this actor across all reports."""
        name_lower = actor_name.lower().strip()
        with self._conn() as conn:
            row = conn.execute(
                "SELECT id FROM actor_profiles WHERE name_lower = ?", (name_lower,)
            ).fetchone()
            if row is None:
                return []
            rows = conn.execute(
                """
                SELECT DISTINCT ii.value_lower, ii.ioc_type
                FROM ioc_index ii
                JOIN actor_reports ar ON ar.report_id = ii.report_id
                WHERE ar.actor_id = ?
                ORDER BY ii.ioc_type, ii.value_lower
                """,
                (row["id"],),
            ).fetchall()
        result = []
        for r in rows:
            try:
                result.append(IOC(
                    value=r["value_lower"],
                    ioc_type=IOCType(r["ioc_type"]),
                ))
            except Exception:
                pass
        return result

    def merge_actors(self, primary_name: str, alias_name: str) -> bool:
        """Merge alias actor into primary. Returns True on success."""
        with self._conn() as conn:
            primary = conn.execute(
                "SELECT id, aliases_json FROM actor_profiles WHERE name_lower = ?",
                (primary_name.lower(),),
            ).fetchone()
            alias = conn.execute(
                "SELECT id, name, aliases_json FROM actor_profiles WHERE name_lower = ?",
                (alias_name.lower(),),
            ).fetchone()

            if primary is None or alias is None:
                return False
            if primary["id"] == alias["id"]:
                return True  # same profile already

            # Merge aliases
            p_aliases = json.loads(primary["aliases_json"] or "[]")
            a_aliases = json.loads(alias["aliases_json"]   or "[]")
            p_lower   = {x.lower() for x in p_aliases}

            # Add alias name + all its aliases into primary
            if alias["name"].lower() not in p_lower:
                p_aliases.append(alias["name"])
                p_lower.add(alias["name"].lower())
            for a in a_aliases:
                if a.lower() not in p_lower:
                    p_aliases.append(a)
                    p_lower.add(a.lower())

            conn.execute(
                "UPDATE actor_profiles SET aliases_json = ? WHERE id = ?",
                (json.dumps(p_aliases), primary["id"]),
            )

            # Move actor_reports from alias → primary (ignore duplicates)
            conn.execute(
                """
                UPDATE OR IGNORE actor_reports
                SET actor_id = ?
                WHERE actor_id = ?
                """,
                (primary["id"], alias["id"]),
            )
            # Delete any remaining (duplicate) rows for alias
            conn.execute(
                "DELETE FROM actor_reports WHERE actor_id = ?", (alias["id"],)
            )
            # Delete alias profile
            conn.execute(
                "DELETE FROM actor_profiles WHERE id = ?", (alias["id"],)
            )
        return True
