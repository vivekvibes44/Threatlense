from sqlalchemy import text

from app.db.database import create_db_engine


def test_sqlite_engine_enables_foreign_keys_and_wal(tmp_path):
    engine = create_db_engine(f"sqlite:///{(tmp_path / 'test.db').as_posix()}")

    with engine.connect() as connection:
        assert connection.execute(text("PRAGMA foreign_keys")).scalar() == 1
        assert connection.execute(text("PRAGMA journal_mode")).scalar() == "wal"

    engine.dispose()