import sys

from db import get_conn

DRY = "--dry-run" in sys.argv      # 削除せず、件数だけ表示
FORCE = "--force" in sys.argv      # 1日1回の制限と安全装置を無視

COND = """(
    (COALESCE(ai_info->>'importance','') <> 'high'
        AND created_at < NOW() - make_interval(days => %(d)s))
    OR (ai_info->>'importance' = 'high'
        AND created_at < NOW() - make_interval(days => %(h)s))
)"""

conn = get_conn()
cur = conn.cursor()
cur.execute(
    "SELECT enabled, retention_days, high_retention_days FROM retention_settings WHERE id = 1"
)
row = cur.fetchone()
if not row:
    print("設定がありません。schema_v3.py を実行してください")
    sys.exit(1)
enabled, d, h = row
h = max(h, d)

if not enabled and not FORCE and not DRY:
    print("自動削除は無効に設定されています")
    sys.exit(0)

if not DRY and not FORCE:
    cur.execute(
        "SELECT last_run_at IS NOT NULL AND last_run_at > NOW() - INTERVAL '20 hours' "
        "FROM retention_settings WHERE id = 1"
    )
    if cur.fetchone()[0]:
        print("直近20時間以内に実行済みのため、今回はスキップします")
        sys.exit(0)

params = {"d": d, "h": h}
cur.execute("SELECT COUNT(*) FROM articles")
total = cur.fetchone()[0]
cur.execute(f"SELECT COUNT(*) FROM articles WHERE {COND}", params)
n = cur.fetchone()[0]
print(f"保存中: {total}件 / 削除対象: {n}件(通常{d}日・重要{h}日より古い記事)")

if DRY:
    print("(--dry-run のため、削除していません)")
    sys.exit(0)

if n > 50 and total > 0 and n / total > 0.8 and not FORCE:
    msg = f"安全装置で中止: 全体の80%超({n}/{total}件)が対象でした"
    print(msg)
    cur.execute("UPDATE retention_settings SET last_run_at = NOW(), last_result = %s WHERE id = 1", (msg,))
    conn.commit()
    sys.exit(0)

# 削除する記事のURLを控えてから消す(RSSから再登録されるのを防ぐ)
cur.execute(
    f"INSERT INTO deleted_urls (url) SELECT url FROM articles "
    f"WHERE url IS NOT NULL AND {COND} ON CONFLICT DO NOTHING",
    params,
)
cur.execute(f"DELETE FROM articles WHERE {COND}", params)
deleted = cur.rowcount
cur.execute("DELETE FROM deleted_urls WHERE deleted_at < NOW() - INTERVAL '400 days'")
result = f"{deleted}件を削除(通常{d}日・重要{h}日)"
cur.execute("UPDATE retention_settings SET last_run_at = NOW(), last_result = %s WHERE id = 1", (result,))
conn.commit()
cur.close()
conn.close()
print(result)
