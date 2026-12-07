import pytest
from sqlalchemy.orm import Session

import app.models  # noqa: F401  (registers all tables on Base.metadata)
from app.db.base import Base
from app.db.database import create_db_engine


@pytest.fixture
def db_session(tmp_path):
    """A session on a fresh temporary SQLite database with all tables created."""
    engine = create_db_engine(f"sqlite:///{(tmp_path / 'test.db').as_posix()}")
    Base.metadata.create_all(engine)
    with Session(engine, expire_on_commit=False) as session:
        yield session
    engine.dispose()