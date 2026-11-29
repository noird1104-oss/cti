from db import get_conn

SQL = """
CREATE TABLE IF NOT EXISTS notify_settings (
    id INT PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    levels TEXT[] NOT NULL DEFAULT ARRAY['high'],
    watch_keywords TEXT[] NOT NULL DEFAULT '{}',
    exclude_keywords TEXT[] NOT NULL DEFAULT '{}',
    max_per_run INT NOT NULL DEFAULT 5,
    lookback_hours INT NOT NULL DEFAULT 24,
    updated_at TIMESTAMP DEFAULT NOW()
);
INSERT INTO notify_settings (id) VALUES (1) ON CONFLICT (id) DO NOTHING;
"""

conn = get_conn()
cur = conn.cursor()
cur.execute(SQL)
conn.commit()
cur.close()
conn.close()
print("通知設定のテーブルを作成しました")
