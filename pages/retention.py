import streamlit as st

from db import get_conn

st.set_page_config(page_title="データ保持", layout="wide")
st.title("データ保持(古い記事の自動削除)")
st.caption("設定した日数より古い記事を、1日1回、自動で削除します。**削除は元に戻せません。**")

flash = st.session_state.pop("flash", None)
if flash:
    st.success(flash)

COND = """(
    (COALESCE(ai_info->>'importance','') <> 'high'
        AND created_at < NOW() - make_interval(days => %(d)s))
    OR (ai_info->>'importance' = 'high'
        AND created_at < NOW() - make_interval(days => %(h)s))
)"""

conn = get_conn()
cur = conn.cursor()
cur.execute(
    "SELECT enabled, retention_days, high_retention_days, last_run_at, last_result "
    "FROM retention_settings WHERE id = 1"
)
row = cur.fetchone()
if not row:
    st.error("設定テーブルが見つかりません。schema_v3.py を実行してください。")
    st.stop()
enabled, days, high_days, last_run, last_result = row

enabled_new = st.toggle("古い記事を自動削除する", value=enabled)
c1, c2 = st.columns(2)
days_new = c1.number_input("通常の記事を残す日数", min_value=7, max_value=3650,
                           value=int(days), step=1)
high_new = c2.number_input("重要(high)の記事を残す日数", min_value=7, max_value=3650,
                           value=int(high_days), step=1)
effective_high = max(int(high_new), int(days_new))
if int(high_new) < int(days_new):
    st.warning("重要記事の日数は、通常以上にする必要があります。保存時に、通常と同じ日数にそろえます。")

if st.button("設定を保存", type="primary"):
    cur.execute(
        "UPDATE retention_settings SET enabled = %s, retention_days = %s, "
        "high_retention_days = %s WHERE id = 1",
        (enabled_new, int(days_new), effective_high),
    )
    conn.commit()
    cur.close()
    conn.close()
    st.session_state["flash"] = "保存しました。次回の自動実行から反映されます。"
    st.rerun()

st.divider()
st.subheader("現在の状況(画面の入力値で試算)")
params = {"d": int(days_new), "h": effective_high}
cur.execute("SELECT COUNT(*), MIN(created_at) FROM articles")
total, oldest = cur.fetchone()
cur.execute(f"SELECT COUNT(*) FROM articles WHERE {COND}", params)
would_delete = cur.fetchone()[0]
cur.execute(
    "SELECT pg_size_pretty(pg_database_size(current_database())), "
    "pg_size_pretty(pg_total_relation_size('articles'))"
)
db_size, tbl_size = cur.fetchone()
cur.close()
conn.close()

m1, m2, m3, m4 = st.columns(4)
m1.metric("保存中の記事", total)
m2.metric("次回の削除対象", would_delete)
m3.metric("最古の記事", oldest.strftime("%Y-%m-%d") if oldest else "-")
m4.metric("データベース全体の容量", db_size)
st.caption(f"記事テーブルの容量: {tbl_size}。Neonの無料枠は容量1GBが目安です(条件は変わることがあります)。")

if last_run:
    st.info(f"前回の実行(UTC): {last_run:%Y-%m-%d %H:%M} ・ {last_result}")
else:
    st.info("まだ自動削除は実行されていません。")
