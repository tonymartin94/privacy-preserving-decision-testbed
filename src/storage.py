import sqlite3
from typing import Optional, Iterable, Tuple, Any, Dict, List

SCHEMA = """
PRAGMA journal_mode=WAL;

CREATE TABLE IF NOT EXISTS Decisions (
  decision_id TEXT PRIMARY KEY,
  proof_id TEXT NOT NULL,
  subject_id TEXT NOT NULL,
  predicate_id TEXT NOT NULL,
  policy_version TEXT NOT NULL,
  decision TEXT NOT NULL,
  decided_at_ms INTEGER NOT NULL,
  proof_commitment TEXT NOT NULL,
  decision_hmac TEXT NOT NULL,
  proof_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS AuditFindings (
  finding_id TEXT PRIMARY KEY,
  decision_id TEXT NOT NULL,
  status TEXT NOT NULL,
  reason TEXT NOT NULL,
  audited_at_ms INTEGER NOT NULL,
  details_json TEXT
);
"""

class Storage:
    def __init__(self, db_path: str):
        self.db_path = db_path
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn

    def _init_db(self) -> None:
        conn = self._connect()
        try:
            conn.executescript(SCHEMA)
            conn.commit()
        finally:
            conn.close()

    def insert_decision(
        self,
        decision_row: Tuple[str, str, str, str, str, str, int, str, str, str],
    ) -> None:
        conn = self._connect()
        try:
            conn.execute(
                """
                INSERT INTO Decisions
                (decision_id, proof_id, subject_id, predicate_id, policy_version, decision,
                 decided_at_ms, proof_commitment, decision_hmac, proof_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                decision_row,
            )
            conn.commit()
        finally:
            conn.close()

    def list_decisions(self) -> List[Tuple[Any, ...]]:
        conn = self._connect()
        try:
            cur = conn.execute(
                """
                SELECT decision_id, proof_id, subject_id, predicate_id, policy_version,
                       decision, decided_at_ms, proof_commitment, decision_hmac, proof_json
                FROM Decisions
                ORDER BY decided_at_ms ASC
                """
            )
            return cur.fetchall()
        finally:
            conn.close()

    def get_decision(self, decision_id: str) -> Optional[Tuple[Any, ...]]:
        conn = self._connect()
        try:
            cur = conn.execute(
                """
                SELECT decision_id, proof_id, subject_id, predicate_id, policy_version,
                       decision, decided_at_ms, proof_commitment, decision_hmac, proof_json
                FROM Decisions
                WHERE decision_id = ?
                """,
                (decision_id,),
            )
            return cur.fetchone()
        finally:
            conn.close()

    def insert_finding(
        self,
        finding_row: Tuple[str, str, str, str, int, Optional[str]],
    ) -> None:
        conn = self._connect()
        try:
            conn.execute(
                """
                INSERT INTO AuditFindings
                (finding_id, decision_id, status, reason, audited_at_ms, details_json)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                finding_row,
            )
            conn.commit()
        finally:
            conn.close()

    def list_findings(self) -> List[Tuple[Any, ...]]:
        conn = self._connect()
        try:
            cur = conn.execute(
                """
                SELECT finding_id, decision_id, status, reason, audited_at_ms, details_json
                FROM AuditFindings
                ORDER BY audited_at_ms ASC
                """
            )
            return cur.fetchall()
        finally:
            conn.close()
