from db import get_conn

SQL = """
CREATE TABLE IF NOT EXISTS reports (
    id SERIAL PRIMARY KEY,
    report_date DATE UNIQUE NOT NULL,
    title TEXT,
    summary TEXT,
    pdf BYTEA,
    stats JSONB,
    agents JSONB,
    created_at TIMESTAMP DEFAULT NOW()
);
"""

conn = get_conn()
cur = conn.cursor()
cur.execute(SQL)
conn.commit()
cur.close()
conn.close()
print("レポート保存用のテーブルを作成しました")
