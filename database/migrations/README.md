# Database schema and migrations

The schema is **not** managed by the SQL files in this folder.

- **Source of truth:** the SQLAlchemy models in `backend/models/__init__.py`.
  On startup, `db.create_all()` creates any missing tables and their
  indexes.
- **Upgrades to existing databases:** `_run_migrations()` in `backend/app.py`.
  `create_all()` never alters a table that already exists, so new columns and
  any indexes added to existing tables are applied there, idempotently
  (`ALTER TABLE ... ADD COLUMN` after a `PRAGMA table_info` check,
  `CREATE INDEX IF NOT EXISTS`). `backend/tests/test_migrations.py` covers it.

To change the schema, edit the model. If existing databases need the change,
also add a step to `_run_migrations()` and a test.

`001_initial_schema.sql` is kept for history only. Nothing runs it, and it
does not match the current schema.
