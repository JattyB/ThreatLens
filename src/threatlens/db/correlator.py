"""Threat correlation engine — finds IOC overlaps between reports."""

from __future__ import annotations

from threatlens.db.database import ReportDB
from threatlens.models import CorrelationMatch, CorrelationResult, ThreatReport


class ThreatCorrelator:
    """Correlates a new report's IOCs against the database."""

    def __init__(self, db: ReportDB):
        self.db = db

    def correlate_report(self, report: ThreatReport) -> CorrelationResult:
        """Check new report's IOCs against DB; return matches seen in other reports."""
        if not report.iocs:
            return CorrelationResult(total_correlated=0)

        ioc_values = [ioc.value.lower() for ioc in report.iocs]
        placeholders = ",".join("?" * len(ioc_values))

        import sqlite3
        conn = sqlite3.connect(str(self.db.db_path), check_same_thread=False)
        conn.row_factory = sqlite3.Row
        try:
            rows = conn.execute(
                f"""
                SELECT ii.value_lower, ii.ioc_type,
                       COUNT(DISTINCT ii.report_id) AS seen_count,
                       GROUP_CONCAT(DISTINCT ii.report_id) AS report_ids,
                       MIN(r.timestamp) AS first_seen,
                       MAX(r.timestamp) AS last_seen
                FROM ioc_index ii
                JOIN reports r ON r.id = ii.report_id
                WHERE ii.value_lower IN ({placeholders})
                  AND ii.report_id != ?
                GROUP BY ii.value_lower, ii.ioc_type
                ORDER BY seen_count DESC
                """,
                (*ioc_values, report.id),
            ).fetchall()
        finally:
            conn.close()

        correlations = [
            CorrelationMatch(
                ioc_value=r["value_lower"],
                ioc_type=r["ioc_type"],
                seen_count=r["seen_count"],
                first_seen=r["first_seen"],
                last_seen=r["last_seen"],
                related_report_ids=r["report_ids"].split(",") if r["report_ids"] else [],
            )
            for r in rows
        ]
        return CorrelationResult(
            total_correlated=len(correlations),
            correlations=correlations,
        )

    def get_related_reports(self, report_id: str) -> list[dict]:
        """Return reports sharing IOCs with report_id, sorted by shared IOC count."""
        import sqlite3
        conn = sqlite3.connect(str(self.db.db_path), check_same_thread=False)
        conn.row_factory = sqlite3.Row
        try:
            rows = conn.execute(
                """
                SELECT other.report_id,
                       r.title,
                       r.source,
                       r.severity,
                       r.timestamp,
                       COUNT(*) AS shared_iocs,
                       GROUP_CONCAT(other.value_lower) AS shared_values
                FROM ioc_index mine
                JOIN ioc_index other ON other.value_lower = mine.value_lower
                                    AND other.report_id != mine.report_id
                JOIN reports r ON r.id = other.report_id
                WHERE mine.report_id = ?
                GROUP BY other.report_id
                ORDER BY shared_iocs DESC
                """,
                (report_id,),
            ).fetchall()
        finally:
            conn.close()

        return [
            {
                "report_id": r["report_id"],
                "title": r["title"],
                "source": r["source"],
                "severity": r["severity"],
                "timestamp": r["timestamp"],
                "shared_iocs": r["shared_iocs"],
                "shared_values": r["shared_values"].split(",") if r["shared_values"] else [],
            }
            for r in rows
        ]

    def get_campaign_clusters(self) -> list[dict]:
        """Groups of reports sharing 3+ IOCs — likely the same campaign."""
        import sqlite3
        conn = sqlite3.connect(str(self.db.db_path), check_same_thread=False)
        conn.row_factory = sqlite3.Row
        try:
            rows = conn.execute(
                """
                SELECT a.report_id AS report_a,
                       b.report_id AS report_b,
                       COUNT(*) AS shared_iocs,
                       GROUP_CONCAT(a.value_lower) AS shared_values
                FROM ioc_index a
                JOIN ioc_index b ON b.value_lower = a.value_lower
                                 AND b.report_id > a.report_id
                GROUP BY a.report_id, b.report_id
                HAVING shared_iocs >= 3
                ORDER BY shared_iocs DESC
                """
            ).fetchall()
        finally:
            conn.close()

        clusters: list[dict] = []
        seen_pairs: set[tuple] = set()

        for r in rows:
            pair = (r["report_a"], r["report_b"])
            if pair in seen_pairs:
                continue
            seen_pairs.add(pair)
            clusters.append({
                "reports": [r["report_a"], r["report_b"]],
                "shared_iocs": r["shared_iocs"],
                "shared_values": r["shared_values"].split(",") if r["shared_values"] else [],
            })

        return clusters
