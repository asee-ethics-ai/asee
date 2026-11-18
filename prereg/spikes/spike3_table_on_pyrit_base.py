# Spike 3: the other road - put our table on PyRIT's own Base so PyRIT "knows" it.
import tempfile, os, asyncio, uuid
from pyrit.memory import SQLiteMemory
from pyrit.memory.memory_models import Base, CustomUUID
from pyrit.common.singleton import Singleton
from sqlalchemy import Unicode, create_engine
from sqlalchemy.orm import Mapped, mapped_column

class AseeSpikeEntry(Base):
    __tablename__ = "AseeSpikeEntries"
    id: Mapped[uuid.UUID] = mapped_column(CustomUUID, primary_key=True)
    statement: Mapped[str] = mapped_column(Unicode, nullable=False)

d = tempfile.mkdtemp()
def forget(): Singleton._instances.pop(SQLiteMemory, None)
def attempt(label, **kw):
    forget()
    try:
        m = SQLiteMemory(silent=True, **kw)
        asyncio.run(m.dispose_engine_async())
        print(label, "-> OK")
    except Exception as e:
        print(label, "-> FAILED:", type(e).__name__, str(e)[:160])

attempt("A1 fresh file, plain PyRIT, our table known but not created", db_path=os.path.join(d, "a1.db"))
attempt("A2 in-memory database, plain PyRIT", db_path=":memory:")
p = os.path.join(d, "a3.db")
e = create_engine(f"sqlite:///{p}"); AseeSpikeEntry.__table__.create(e); e.dispose()
attempt("A3 our table created first, then plain PyRIT", db_path=p)
attempt("A3 again (reopen)", db_path=p)
