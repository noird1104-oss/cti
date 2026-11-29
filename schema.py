from db import get_conn

SQL = """
CREATE TABLE IF NOT EXISTS articles (
    id SERIAL PRIMARY KEY,
    source_type TEXT,
    source_name TEXT,
    title TEXT,
    url TEXT UNIQUE,
    published TEXT,
    summary TEXT,
    created_at TIMESTAMP DEFAULT NOW(),
    title_ja TEXT,
    summary_ja TEXT,
    ai_info JSONB,
    ai_extracted_at TIMESTAMP,
    notified_at TIMESTAMP
);

CREATE TABLE IF NOT EXISTS feeds (
    id SERIAL PRIMARY KEY,
    name TEXT NOT NULL,
    url TEXT UNIQUE NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMP DEFAULT NOW(),
    last_fetched_at TIMESTAMP,
    last_status TEXT
);
"""

SEED = [
    ("The Hacker News", "https://feeds.feedburner.com/TheHackersNews"),
    ("JPCERT/CC", "https://www.jpcert.or.jp/rss/jpcert.rdf"),
    ("CISA", "https://www.cisa.gov/cybersecurity-advisories/all.xml"),
]

conn = get_conn()
cur = conn.cursor()
cur.execute(SQL)
cur.executemany(
    "INSERT INTO feeds (name, url) VALUES (%s, %s) ON CONFLICT (url) DO NOTHING",
    SEED,
)
conn.commit()
cur.close()
conn.close()
print("テーブルを作成しました(情報源の初期データも登録しました)")
