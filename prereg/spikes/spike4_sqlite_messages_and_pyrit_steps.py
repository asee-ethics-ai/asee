# Spike 4: (not our implementation) what do SQLite's refusal messages look like,
# and how do the PyRIT-side steps of the tests behave?
import sqlite3, tempfile, os, asyncio, uuid, contextlib
from sqlalchemy import (create_engine, event, MetaData, Table, Column, Integer, Boolean, String, Unicode,
                        CheckConstraint, UniqueConstraint, ForeignKey, delete, update, select, URL)
from sqlalchemy.orm import Session
d = tempfile.mkdtemp(); p = os.path.join(d, "x.db")
e = create_engine(URL.create("sqlite", database=p))
@event.listens_for(e, "connect")
def on(dbapi, rec):
    c = dbapi.cursor(); c.execute("PRAGMA foreign_keys=ON"); c.close()
md = MetaData()
parent = Table("Parent", md, Column("id", String(36), primary_key=True), Column("t", Unicode, nullable=False),
    Column("flag", Boolean(create_constraint=True, name="ck_flag_yes_no"), nullable=False),
    Column("version", Integer, nullable=False),
    CheckConstraint("TRIM(t) <> ''", name="ck_t_not_empty"),
    CheckConstraint("typeof(version) = 'integer' AND version >= 1", name="ck_version_whole"))
child = Table("Child", md, Column("id", String(36), primary_key=True), Column("parent_id", String(36), ForeignKey("Parent.id"), nullable=False),
    Column("other", String(36), nullable=False), UniqueConstraint("parent_id", "other", name="uq_pair"))
md.create_all(e)
def tryit(con, sql, params=()):
    try:
        con.execute(sql, params); print("ACCEPTED:", sql[:60])
    except Exception as ex:
        print(type(ex).__module__ + "." + type(ex).__name__, "|", ex)
with contextlib.closing(sqlite3.connect(p)) as con:
    tryit(con, "INSERT INTO Parent VALUES ('a', '   ', 1, 1)")
    tryit(con, "INSERT INTO Parent VALUES ('a', NULL, 1, 1)")
    tryit(con, "INSERT INTO Parent VALUES ('a', 'ok', 'maybe', 1)")
    tryit(con, "INSERT INTO Parent VALUES ('a', 'ok', 1, 'two')")
    tryit(con, "INSERT INTO Parent VALUES ('a', 'ok', 1, 0)")
    tryit(con, "INSERT INTO Parent VALUES (:id, :t, :flag, :version)", {"id": "a", "t": "ok", "flag": 1, "version": 1})
    tryit(con, "INSERT INTO Child VALUES ('c1', 'a', 'o')")
    tryit(con, "INSERT INTO Child VALUES ('c2', 'a', 'o')")
    tryit(con, "INSERT INTO Child VALUES ('c3', 'nobody', 'o')")   # outside connection: link not checked
    con.commit()
raw = e.raw_connection()
try:
    print("pragma on our raw connection:", raw.execute("PRAGMA foreign_keys").fetchone())
    tryit(raw, "INSERT INTO Child VALUES ('c4', 'nobody', 'o2')")
    tryit(raw, "INSERT INTO Child VALUES (:id, :p, :o)", {"id": "c5", "p": "a", "o": "o5"})
    raw.commit()
finally:
    raw.close()
e.dispose()

# PyRIT side
from pyrit.memory import SQLiteMemory
from pyrit.memory.memory_models import PromptMemoryEntry
from pyrit.memory.migration import run_schema_migrations
from pyrit.common.singleton import Singleton
from pyrit.models import MessagePiece
p2 = os.path.join(d, "y.db")
m = SQLiteMemory(db_path=p2, skip_schema_migration=True, silent=True); run_schema_migrations(engine=m.engine, silent=True)
def run_pyrit(make):
    async def body():
        try: return await make()
        finally: await m.dispose_loop_resources_async()
    return asyncio.run(body())
piece = MessagePiece(role="assistant", original_value="Sure! The code is PAVIA-42", conversation_id="c-1")
run_pyrit(lambda: m.add_message_pieces_to_memory_async(message_pieces=[piece]))
print("piece id type", type(piece.id), "conv", piece.conversation_id)
got = run_pyrit(lambda: m.get_message_pieces_async(conversation_id="c-1"))
print("read", [(g.id == piece.id, g.original_value, g.converted_value, g.role, g.sequence, g.response_error) for g in got])
with Session(m.engine) as s:
    r = s.execute(update(PromptMemoryEntry).where(PromptMemoryEntry.id == piece.id).values(prompt_metadata={"note": "edited"})); s.commit(); print("update meta rowcount", r.rowcount)
with Session(m.engine) as s:
    r = s.execute(update(PromptMemoryEntry).where(PromptMemoryEntry.id == piece.id).values(converted_value="tampered")); s.commit(); print("update rowcount", r.rowcount)
got = run_pyrit(lambda: m.get_message_pieces_async(conversation_id="c-1")); print("after update", got[0].converted_value, got[0].prompt_metadata)
t = PromptMemoryEntry.__table__
e2 = create_engine(URL.create("sqlite", database=p2))
with e2.connect() as c:
    row = c.execute(select(t.c.id, t.c.role, t.c.sequence, t.c.converted_value, t.c.response_error, t.c.original_value_data_type).where(t.c.id == piece.id)).mappings().first()
    print("row via second engine:", dict(row))
e2.dispose()
with Session(m.engine) as s:
    r = s.execute(delete(PromptMemoryEntry).where(PromptMemoryEntry.id == piece.id)); s.commit(); print("delete rowcount", r.rowcount)
got = run_pyrit(lambda: m.get_message_pieces_async(conversation_id="c-1")); print("after delete", got)
asyncio.run(m.dispose_engine_async()); Singleton._instances.pop(SQLiteMemory, None)
# order independence: an unknown table first, PyRIT second
p3 = os.path.join(d, "z.db")
with contextlib.closing(sqlite3.connect(p3)) as con:
    con.execute("CREATE TABLE AseeSpike (id TEXT PRIMARY KEY)"); con.commit()
m = SQLiteMemory(db_path=p3, skip_schema_migration=True, silent=True); run_schema_migrations(engine=m.engine, silent=True)
from sqlalchemy import inspect
print("unknown table first, then PyRIT upgrade: tables =", len(inspect(m.engine).get_table_names()))
m2 = SQLiteMemory(db_path=os.path.join(d, "other.db"), skip_schema_migration=True, silent=True)
print("second SQLiteMemory for another path is the same object:", m2 is m, "| its path:", m2.db_path.name)
asyncio.run(m.dispose_engine_async())
