import sqlite3

conn = sqlite3.connect("models/downloaded models/chroma_rag_db/chroma.sqlite3")
cur = conn.cursor()
tables = [t[0] for t in cur.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
print("Tables in chroma.sqlite3:", tables)

for t in tables:
    count = cur.execute(f"SELECT count(*) FROM {t}").fetchone()[0]
    print(f"Table {t}: {count} rows")
    if count > 0 and t in ("collections", "segments", "embeddings", "embedding_metadata", "embeddings_queue"):
        rows = cur.execute(f"SELECT * FROM {t} LIMIT 3").fetchall()
        print(f"  Sample from {t}:", rows)

conn.close()

