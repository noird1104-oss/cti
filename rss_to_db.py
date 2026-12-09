from concurrent.futures import ThreadPoolExecutor, as_completed

import feedparser
import requests

from db import get_conn

HEADERS = {"User-Agent": "Mozilla/5.0 (compatible; cti-rss-bot/1.0)"}
MAX_BYTES = 5_000_000
WORKERS = 8           # 同時に取得する数
TOTAL_TIMEOUT = 240   # 全体の待ち時間の上限(秒)


def fetch(feed):
    """1つの情報源を取得して、(ID, 名前, 記事のリスト, エラー文) を返す(データベースは使わない)"""
    feed_id, name, url = feed
    try:
        r = requests.get(url, headers=HEADERS, timeout=(5, 15), stream=True)
        r.raise_for_status()
        buf = b""
        for chunk in r.iter_content(65536):
            buf += chunk
            if len(buf) > MAX_BYTES:
                raise ValueError("ファイルが大きすぎます")
        parsed = feedparser.parse(buf)
        if not parsed.entries:
            raise ValueError("記事を読み取れませんでした")
        entries = [(e.get("link"), e.get("title"), e.get("published"), e.get("summary"))
                   for e in parsed.entries if e.get("link")]
        return feed_id, name, entries, ""
    except Exception as ex:
        return feed_id, name, None, f"エラー: {str(ex)[:150]}"


# 1. 情報源の一覧を読んで、すぐに接続を閉じる(取得の待ち時間に、接続が切れないように)
conn = get_conn()
cur = conn.cursor()
cur.execute("SELECT id, name, url FROM feeds WHERE enabled ORDER BY id")
feeds = cur.fetchall()
cur.close()
conn.close()
print(f"取得対象の情報源: {len(feeds)}件")

# 2. 並列で取得する
results = {}
pool = ThreadPoolExecutor(max_workers=WORKERS)
futures = [pool.submit(fetch, f) for f in feeds]
try:
    for fut in as_completed(futures, timeout=TOTAL_TIMEOUT):
        res = fut.result()
        results[res[0]] = res
except Exception:
    print("時間切れになった情報源があります")
pool.shutdown(wait=False, cancel_futures=True)

# 3. 新しい接続で、まとめて保存する
conn = get_conn()
cur = conn.cursor()
total_new = 0
for feed_id, name, url in feeds:
    res = results.get(feed_id)
    if res is None:
        status = "エラー: 時間切れ"
    elif res[2] is None:
        status = res[3]
    else:
        try:
            new = 0
            for link, title, published, summary in res[2]:
                cur.execute(
                    """
                    INSERT INTO articles (source_type, source_name, title, url, published, summary)
                    SELECT %s, %s, %s, %s, %s, %s
                    WHERE NOT EXISTS (SELECT 1 FROM deleted_urls WHERE url = %s)
                    ON CONFLICT (url) DO NOTHING
                    """,
                    ("rss", name, title, link, published, summary, link),
                )
                new += cur.rowcount
            status = f"OK: {len(res[2])}件取得 / 新規{new}件"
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
