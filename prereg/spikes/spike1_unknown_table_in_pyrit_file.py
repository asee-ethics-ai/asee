# Spike: how does plain PyRIT 1.2.1 react to an unknown table in its SQLite file?
import sys, time, warnings, tempfile, os, asyncio, traceback
t0 = time.time()
from pyrit.memory import SQLiteMemory
from pyrit.common.singleton import Singleton
from pyrit.models import MessagePiece
from sqlalchemy import text, inspect
print("import secs", round(time.time() - t0, 1))

d = tempfile.mkdtemp()
path = os.path.join(d, "pyrit.db")

def fresh():
    Singleton._instances.pop(SQLiteMemory, None)

t0 = time.time()
m = SQLiteMemory(db_path=path, silent=True)
print("open secs", round(time.time() - t0, 1))
print("tables", len(inspect(m.engine).get_table_names()))
with m.engine.connect() as c:
    print("fk pragma on pyrit engine:", c.exec_driver_sql("PRAGMA foreign_keys").scalar())
    print("sqlite version:", c.exec_driver_sql("select sqlite_version()").scalar())
piece = MessagePiece(role="user", original_value="hello", conversation_id="conv-1")
async def add():
    await m.add_message_pieces_to_memory_async(message_pieces=[piece])
    got = await m.get_message_pieces_async(conversation_id="conv-1")
    print("got", [(str(p.id), p.original_value) for p in got])
    await m.dispose_engine_async()
asyncio.run(add())

# add an unknown table with raw SQL
import sqlite3
con = sqlite3.connect(path); con.execute("CREATE TABLE AseeSpike (id TEXT PRIMARY KEY)"); con.execute("INSERT INTO AseeSpike VALUES ('x')"); con.commit(); con.close()

fresh()
try:
    m2 = SQLiteMemory(db_path=path, silent=True)
    print("REOPEN OK with unknown table")
except Exception as e:
    print("REOPEN FAILED:", type(e).__module__, type(e).__name__, str(e)[:500])
fresh()
try:
    m3 = SQLiteMemory(db_path=path, silent=True, skip_schema_migration=True)
    print("REOPEN with skip_schema_migration OK")
    async def rd():
        got = await m3.get_message_pieces_async(conversation_id="conv-1")
        print("got", [(str(p.id), p.original_value) for p in got])
        await m3.dispose_engine_async()
    asyncio.run(rd())
except Exception as e:
    traceback.print_exc()
con = sqlite3.connect(path); print("spike rows", con.execute("select * from AseeSpike").fetchall()); con.close()
