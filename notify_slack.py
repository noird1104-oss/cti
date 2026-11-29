import os
import sys
import time

import requests

from db import get_conn
from notify_rules import find_matches, load_settings

WEBHOOK = os.environ.get("SLACK_WEBHOOK_URL")
DRY = "--dry-run" in sys.argv
LABEL = {"high": "🔴 重要", "medium": "🟡 注意", "low": "⚪ 参考"}


def esc(text):
    # Slackの特殊記号を無害化(記事の文章で @channel などが発動しないように)
    return str(text or "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def safe_url(url):
    return str(url or "").replace(" ", "%20").replace("|", "%7C").replace(">", "%3E")


def post(text):
    r = requests.post(WEBHOOK, json={"text": text}, timeout=15)
    r.raise_for_status()


def build(row, watch):
    _id, title, url, source, summary, info, hay, imp, _notified = row
    info = info if isinstance(info, dict) else {}
    hits = [k for k in watch if k.lower() in (hay or "").lower()]
    lines = [f"{LABEL.get(imp, '⚪ 参考')} <{safe_url(url)}|{esc(title)}>", f"_{esc(source)}_"]
    if hits:
        lines.append("👁 ウォッチ一致: " + ", ".join(esc(h) for h in hits[:5]))
    if summary:
        lines.append(esc(summary))
    if info.get("vuln_summary"):
        lines.append("脆弱性: " + esc(info["vuln_summary"]))
    if info.get("cves"):
        lines.append("CVE: " + ", ".join(esc(c) for c in info["cves"][:5]))
    if info.get("threat_actors"):
        lines.append("脅威アクター: " + ", ".join(esc(a) for a in info["threat_actors"][:5]))
    if info.get("affected_products"):
        lines.append("影響製品: " + " / ".join(esc(p) for p in info["affected_products"][:5]))
    return "\n".join(lines)


if not WEBHOOK and not DRY:
    print("SLACK_WEBHOOK_URL が設定されていません")
    sys.exit(1)

if "--test" in sys.argv:
    post("✅ CTI通知のテストです。このメッセージが見えれば設定は成功です。")
    print("テスト送信しました")
    sys.exit(0)

conn = get_conn()
settings = load_settings(conn)

if not settings["enabled"]:
    print("通知は無効に設定されています(画面の「Slack通知の設定」で変更できます)")
    sys.exit(0)

rows = find_matches(conn, settings, only_unnotified=True, limit=settings["max_per_run"])
print(f"通知対象: {len(rows)}件")

if DRY:
    for r in rows:
        print(f"- id={r[0]} [{r[7]}] {r[1]}")
    print("(--dry-run のため、送信していません)")
    sys.exit(0)

cur = conn.cursor()
sent = 0
for row in rows:
    try:
        post(build(row, settings["watch_keywords"]))
        cur.execute("UPDATE articles SET notified_at = NOW() WHERE id = %s", (row[0],))
        conn.commit()
        sent += 1
        print(f"送信 id={row[0]}")
    except Exception as e:
        conn.rollback()
        print(f"送信失敗 id={row[0]}: {e}")
        break          # 失敗した分は、次回の実行でやり直されます
    time.sleep(1.5)

cur.close()
conn.close()
print(f"完了: {sent}件を通知しました")
