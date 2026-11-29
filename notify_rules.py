import re

DEFAULTS = {
    "enabled": True,
    "levels": ["high"],
    "watch_keywords": [],
    "exclude_keywords": [],
    "max_per_run": 5,
    "lookback_hours": 24,
}

# キーワード検索の対象(タイトル、日本語要約、AI抽出の値)
HAY = """(COALESCE(title,'') || ' ' || COALESCE(title_ja,'') || ' '
  || COALESCE(summary_ja,'') || ' ' || COALESCE(ai_info->>'vuln_summary','') || ' '
  || COALESCE(ai_info->>'cves','') || ' ' || COALESCE(ai_info->>'threat_actors','') || ' '
  || COALESCE(ai_info->>'malware','') || ' ' || COALESCE(ai_info->>'affected_products','') || ' '
  || COALESCE(ai_info->'iocs'->>'domains',''))"""


def parse_keywords(text):
    items = []
    for part in re.split(r"[\n,、]+", text or ""):
        k = part.strip()[:50]
        if k and k.lower() not in [i.lower() for i in items]:
            items.append(k)
    return items[:30]


def like_patterns(words):
    out = []
    for w in words:
        w = w.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        out.append(f"%{w}%")
    return out


def load_settings(conn):
    cur = conn.cursor()
    cur.execute(
        "SELECT enabled, levels, watch_keywords, exclude_keywords, "
        "max_per_run, lookback_hours FROM notify_settings WHERE id = 1"
    )
    row = cur.fetchone()
    cur.close()
    if not row:
        return dict(DEFAULTS)
    return {
        "enabled": row[0],
        "levels": list(row[1] or []),
        "watch_keywords": list(row[2] or []),
        "exclude_keywords": list(row[3] or []),
        "max_per_run": int(row[4]),
        "lookback_hours": int(row[5]),
    }


def find_matches(conn, s, only_unnotified=True, limit=20, newest_first=False):
    extra = "AND notified_at IS NULL" if only_unnotified else ""
    order = "DESC" if newest_first else "ASC"
    sql = f"""
        SELECT id, COALESCE(title_ja, title), url, source_name, summary_ja, ai_info,
               {HAY} AS hay, ai_info->>'importance' AS imp, notified_at
        FROM articles
        WHERE ai_extracted_at IS NOT NULL
          {extra}
          AND created_at > NOW() - make_interval(hours => %s)
          AND (ai_info->>'importance' = ANY(%s::text[])
               OR {HAY} ILIKE ANY(%s::text[]))
          AND NOT ({HAY} ILIKE ANY(%s::text[]))
        ORDER BY id {order}
        LIMIT %s
    """
    params = (
        int(s["lookback_hours"]),
        list(s["levels"]),
        like_patterns(s["watch_keywords"]),
        like_patterns(s["exclude_keywords"]),
        int(limit),
    )
    cur = conn.cursor()
    cur.execute(sql, params)
    rows = cur.fetchall()
    cur.close()
    return rows
