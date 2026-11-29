import streamlit as st

from db import get_conn
from notify_rules import find_matches, load_settings, parse_keywords

st.set_page_config(page_title="Slack通知の設定", layout="wide")
st.title("Slack通知の設定")
st.caption("変更は保存後、次の自動実行(最大30分後)から反映されます。")

flash = st.session_state.pop("flash", None)
if flash:
    st.success(flash)

conn = get_conn()
saved = load_settings(conn)
conn.close()

LEVELS = {"high": "🔴 重要(high)", "medium": "🟡 注意(medium)", "low": "⚪ 参考(low)"}

enabled = st.toggle("Slack通知を有効にする", value=saved["enabled"])
levels = st.multiselect(
    "この重要度の記事を通知する",
    options=list(LEVELS),
    default=[x for x in saved["levels"] if x in LEVELS],
    format_func=lambda k: LEVELS[k],
)

c1, c2 = st.columns(2)
watch_text = c1.text_area(
    "ウォッチキーワード(重要度に関係なく通知)",
    value="\n".join(saved["watch_keywords"]),
    height=150,
    help="1行に1つ。例: Fortinet / Cisco / Windows / CVE-2026 / Lazarus",
)
exclude_text = c2.text_area(
    "除外キーワード(含む記事は通知しない)",
    value="\n".join(saved["exclude_keywords"]),
    height=150,
    help="1行に1つ。例: webinar / sponsored / 無料セミナー",
)

c3, c4 = st.columns(2)
max_per_run = c3.number_input(
    "1回の実行で送る最大件数", min_value=1, max_value=20, value=int(saved["max_per_run"])
)
lookback = c4.number_input(
    "何時間以内に取り込んだ記事を対象にするか",
    min_value=1, max_value=168, value=int(saved["lookback_hours"]),
)

current = {
    "enabled": enabled,
    "levels": levels,
    "watch_keywords": parse_keywords(watch_text),
    "exclude_keywords": parse_keywords(exclude_text),
    "max_per_run": int(max_per_run),
    "lookback_hours": int(lookback),
}

if not levels and not current["watch_keywords"]:
    st.warning("重要度もウォッチキーワードも空なので、何も通知されません。")

if st.button("設定を保存", type="primary"):
    conn = get_conn()
    cur = conn.cursor()
    cur.execute(
        """
        INSERT INTO notify_settings
            (id, enabled, levels, watch_keywords, exclude_keywords,
             max_per_run, lookback_hours, updated_at)
        VALUES (1, %s, %s, %s, %s, %s, %s, NOW())
        ON CONFLICT (id) DO UPDATE SET
            enabled = EXCLUDED.enabled,
            levels = EXCLUDED.levels,
            watch_keywords = EXCLUDED.watch_keywords,
            exclude_keywords = EXCLUDED.exclude_keywords,
            max_per_run = EXCLUDED.max_per_run,
            lookback_hours = EXCLUDED.lookback_hours,
            updated_at = NOW()
        """,
        (
            current["enabled"], current["levels"], current["watch_keywords"],
            current["exclude_keywords"], current["max_per_run"], current["lookback_hours"],
        ),
    )
    conn.commit()
    cur.close()
    conn.close()
    st.session_state["flash"] = "保存しました。次の自動実行から反映されます。"
    st.rerun()

# ---- プレビュー ----
st.divider()
st.subheader("プレビュー(送信はしません)")
st.caption("いま画面で選んでいる条件(未保存でも)で、直近の記事のうち、該当するものを表示します。")

conn = get_conn()
rows = find_matches(conn, current, only_unnotified=False, limit=50, newest_first=True)
conn.close()

st.metric(f"直近{current['lookback_hours']}時間で、該当する記事", f"{len(rows)}件(最大50件表示)")

BADGE = {"high": "🔴", "medium": "🟡", "low": "⚪"}
for r in rows:
    _id, title, url, source, _s, _info, hay, imp, notified = r
    hits = [k for k in current["watch_keywords"] if k.lower() in (hay or "").lower()]
    with st.container(border=True):
        st.markdown(f"{BADGE.get(imp, '⚪')} **[{title}]({url})**")
        tags = [source]
        if hits:
            tags.append("ウォッチ一致: " + ", ".join(hits))
        if notified:
            tags.append("通知済み")
        st.caption(" ・ ".join(tags))
