"""Delete events, alerts, incidents and their work. Keeps users, rules, indicators, models and audit log."""

import sqlite3
from datetime import datetime

from sqlalchemy import delete

import app.models  # noqa: F401
from app.db.base import Base
from app.db.database import SessionLocal

KEEP = {"users", "detection_rules", "threat_indicators", "ml_model_metadata", "audit_logs"}
doomed = [t for t in reversed(Base.metadata.sorted_tables) if t.name not in KEEP]

print("Will empty:", ", ".join(t.name for t in doomed))
if input("Type YES to continue: ") != "YES":
    raise SystemExit("Nothing changed.")

backup = f"threatlens_backup_{datetime.now():%Y%m%d_%H%M%S}.db"
source, target = sqlite3.connect("threatlens.db"), sqlite3.connect(backup)
source.backup(target)
source.close()
target.close()
print("Backup saved to", backup)

with SessionLocal() as db:
    for table in doomed:
        print(f"  {table.name}: {db.execute(delete(table)).rowcount} rows deleted")
    db.commit()