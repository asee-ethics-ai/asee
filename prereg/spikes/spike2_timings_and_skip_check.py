# Spike 2: timings, and the "skip the check, run the upgrade ourselves" way of opening.
import time, tempfile, os, asyncio, shutil, sqlite3
t0 = time.time()
from pyrit.memory import SQLiteMemory, CentralMemory
from pyrit.memory.migration import run_schema_migrations
from pyrit.common.singleton import Singleton
from pyrit.models import MessagePiece
from sqlalchemy import create_engine, inspect
print("import secs", round(time.time() - t0, 1))
d = tempfile.mkdtemp()

def forget():
    Singleton._instances.pop(SQLiteMemory, None)

for i in range(2):
    path = os.path.join(d, f"p{i}.db")
    t0 = time.time(); m = SQLiteMemory(db_path=path, silent=True); print("fresh open secs", round(time.time() - t0, 2))
    asyncio.run(m.dispose_engine_async()); forget()
    t0 = time.time(); m = SQLiteMemory(db_path=path, silent=True); print("re-open secs", round(time.time() - t0, 2))
    asyncio.run(m.dispose_engine_async()); forget()
    t0 = time.time(); m = SQLiteMemory(db_path=path, silent=True, skip_schema_migration=True); print("re-open skip secs", round(time.time() - t0, 2))
    t0 = time.time(); run_schema_migrations(engine=m.engine, silent=True); print("upgrade-only secs (at head)", round(time.time() - t0, 2))
    asyncio.run(m.dispose_engine_async()); forget()

# fresh file: skip + run upgrade ourselves
path = os.path.join(d, "q.db")
t0 = time.time()
m = SQLiteMemory(db_path=path, silent=True, skip_schema_migration=True)
run_schema_migrations(engine=m.engine, silent=True)
print("fresh via skip+upgrade secs", round(time.time() - t0, 2), "tables", len(inspect(m.engine).get_table_names()))
con = sqlite3.connect(path); con.execute("CREATE TABLE AseeSpike (id TEXT PRIMARY KEY)"); con.commit(); con.close()
t0 = time.time(); run_schema_migrations(engine=m.engine, silent=True); print("upgrade with unknown table present: OK", round(time.time() - t0, 2))
async def use():
    piece = MessagePiece(role="user", original_value="hello", conversation_id="conv-1")
    await m.add_message_pieces_to_memory_async(message_pieces=[piece])
    got = await m.get_message_pieces_async(conversation_id="conv-1")
    print("got", [p.original_value for p in got])
    await m.dispose_engine_async()
asyncio.run(use())
print("db_path attr:", repr(m.db_path), "central:", CentralMemory._memory_instance)
# copy a migrated file: does a copy open fine?
forget()
shutil.copy(path, os.path.join(d, "copy.db"))
m = SQLiteMemory(db_path=os.path.join(d, "copy.db"), silent=True, skip_schema_migration=True)
async def use2():
    got = await m.get_message_pieces_async(conversation_id="conv-1")
    print("copy got", [p.original_value for p in got])
    await m.dispose_engine_async()
asyncio.run(use2())
