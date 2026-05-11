"""Integration tests for SQLite persistence layer.

Testing concepts:
- Setup/teardown with temporary databases (fixtures)
- CRUD operation testing
- Data integrity: save and retrieve must produce identical data
"""

import pytest
from threatlens.models import Severity


class TestDatabaseCRUD:

    def test_save_and_retrieve_report(self, temp_db, sample_report):
        temp_db.save_report(sample_report)
        retrieved = temp_db.get_report(sample_report.id)
        assert retrieved is not None
        assert retrieved.id == sample_report.id
        assert retrieved.title == sample_report.title
        assert retrieved.severity == sample_report.severity

    def test_iocs_persisted(self, temp_db, sample_report):
        temp_db.save_report(sample_report)
        retrieved = temp_db.get_report(sample_report.id)
        assert len(retrieved.iocs) == len(sample_report.iocs)

    def test_list_reports(self, temp_db, sample_report):
        temp_db.save_report(sample_report)
        reports = temp_db.list_reports()
        assert len(reports) >= 1
        assert any(r.id == sample_report.id for r in reports)

    def test_delete_report(self, temp_db, sample_report):
        temp_db.save_report(sample_report)
        result = temp_db.delete_report(sample_report.id)
        assert result is True
        assert temp_db.get_report(sample_report.id) is None

    def test_delete_nonexistent(self, temp_db):
        result = temp_db.delete_report("nonexistent_id")
        assert result is False

    def test_search_iocs(self, temp_db, sample_report):
        temp_db.save_report(sample_report)
        results = temp_db.search_iocs("198.51.100")
        assert len(results) >= 1

    def test_stats(self, temp_db, sample_report):
        temp_db.save_report(sample_report)
        stats = temp_db.get_stats()
        assert stats["total_reports"] >= 1
        assert stats["total_iocs"] >= 1
