"""One command: loads the CSV files into mailguard.db. Safe to run again."""
import csv, sqlite3
from contextlib import closing
from pathlib import Path

ROOT = Path(__file__).parent
DB = ROOT / "mailguard.db"
SCHEMA = """
CREATE TABLE IF NOT EXISTS email_samples(
  id INTEGER PRIMARY KEY, subject TEXT NOT NULL, body TEXT NOT NULL,
  label TEXT NOT NULL CHECK(label IN ('safe','spam','phishing')));
CREATE TABLE IF NOT EXISTS scan_history(
  id INTEGER PRIMARY KEY, subject TEXT, preview TEXT, prediction TEXT NOT NULL,
  risk_level TEXT NOT NULL, confidence REAL, reasons TEXT, urls TEXT, created_at TEXT NOT NULL);
"""

def load(con, table, file):
    with open(ROOT / "data" / file, newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    cols = list(rows[0])
    sql = f"INSERT OR REPLACE INTO {table} ({','.join(cols)}) VALUES ({','.join('?' * len(cols))})"
    con.executemany(sql, [[r[c] for c in cols] for r in rows])
    print(f"{table}: {len(rows)} rows loaded")

if __name__ == "__main__":
    with closing(sqlite3.connect(DB)) as con, con:
        con.executescript(SCHEMA)
        load(con, "email_samples", "emails.csv")
        load(con, "scan_history", "scan_history.csv")
    print(f"Done: {DB}")
