from db import get_conn

SQL = """
ALTER TABLE articles
    ADD COLUMN IF NOT EXISTS category TEXT,
    ADD COLUMN IF NOT EXISTS tags TEXT[],
    ADD COLUMN IF NOT EXISTS tagged_at TIMESTAMP;

CREATE INDEX IF NOT EXISTS idx_articles_tags ON articles USING GIN (tags);
CREATE INDEX IF NOT EXISTS idx_articles_created ON articles (created_at);

CREATE TABLE IF NOT EXISTS deleted_urls (
    url TEXT PRIMARY KEY,
    deleted_at TIMESTAMP DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS retention_settings (
    id INT PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    retention_days INT NOT NULL DEFAULT 60 CHECK (retention_days >= 7),
    high_retention_days INT NOT NULL DEFAULT 180 CHECK (high_retention_days >= 7),
    last_run_at TIMESTAMP,
    last_result TEXT
);
INSERT INTO retention_settings (id) VALUES (1) ON CONFLICT (id) DO NOTHING;
"""

conn = get_conn()
cur = conn.cursor()
cur.execute(SQL)
conn.commit()
cur.close()
conn.close()
print("タグと保持期間用の設定を追加しました")
