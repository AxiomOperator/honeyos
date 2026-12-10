"""File-backed test app for concurrency tests.

The shared ``app`` fixture uses in-memory SQLite, which Flask-SQLAlchemy
serves from a single connection shared by every thread -- not safe to use
from several threads at once.  Concurrency tests build their own app on a
temporary database file so each thread gets its own connection, as in
production.
"""

import contextlib

from models import db
from tests.conftest import TestConfig, _create_test_app


@contextlib.contextmanager
def file_backed_app(tmp_path):
    uri = f"sqlite:///{(tmp_path / 'concurrency.db').as_posix()}"

    class FileConfig(TestConfig):
        SQLALCHEMY_DATABASE_URI = uri
        DATABASE_URL = uri
        SQLALCHEMY_ENGINE_OPTIONS = {"connect_args": {"timeout": 30}}

    application = _create_test_app(FileConfig)
    with application.app_context():
        db.create_all()
        db.session.execute(db.text("PRAGMA journal_mode=WAL"))
        db.session.commit()
    try:
        yield application
    finally:
        with application.app_context():
            db.session.remove()
            db.engine.dispose()
