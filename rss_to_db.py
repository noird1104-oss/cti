import feedparser
import requests

from db import get_conn

HEADERS = {"User-Agent": "Mozilla/5.0 (compatible; cti-rss-bot/1.0)"}
MAX_BYTES = 5_000_000

conn = get_conn()
cur = conn.cursor()
cur.execute("SELECT id, name, url FROM feeds WHERE enabled ORDER BY id")
feeds = cur.fetchall()
print(f"取得対象の情報源: {len(feeds)}件")

total_new = 0
for feed_id, name, url in feeds:
    try:
        r = requests.get(url, headers=HEADERS, timeout=20)
        r.raise_for_status()
        if len(r.content) > MAX_BYTES:
            raise ValueError("ファイルが大きすぎます")
        parsed = feedparser.parse(r.content)
        if not parsed.entries:
            raise ValueError("記事を読み取れませんでした")
        new = 0
        for e in parsed.entries:
            link = e.get("link")
            if not link:
                continue
            cur.execute(
                """
                INSERT INTO articles (source_type, source_name, title, url, published, summary)
                SELECT %s, %s, %s, %s, %s, %s
                WHERE NOT EXISTS (SELECT 1 FROM deleted_urls WHERE url = %s)
                ON CONFLICT (url) DO NOTHING
                """,
                ("rss", name, e.get("title"), link, e.get("published"), e.get("summary"), link),
            )
            new += cur.rowcount
        status = f"OK: {len(parsed.entries)}件取得 / 新規{new}件"
        total_new += new
    except Exception as ex:
        conn.rollback()
        status = f"エラー: {str(ex)[:150]}"
    cur.execute(
        "UPDATE feeds SET last_fetched_at = NOW(), last_status = %s WHERE id = %s",
        (status, feed_id),
    )
    conn.commit()
    print(f"- {name}: {status}")

cur.close()
conn.close()
print(f"新しく保存した記事: {total_new}件")
