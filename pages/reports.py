import streamlit as st

from db import get_conn

st.set_page_config(page_title="日次レポート", layout="wide")
st.title("日次 脅威インテリジェンスレポート")
st.caption("レポートは、作成から約14日で自動的に削除されます。")

conn = get_conn()
cur = conn.cursor()
cur.execute(
    "SELECT report_date, summary, stats, agents, created_at, octet_length(pdf) "
    "FROM reports ORDER BY report_date DESC LIMIT 90"
)
rows = cur.fetchall()
if not rows:
    st.info("まだレポートがありません。GitHubのActionsで「daily-report」を実行すると、作成されます。")
    st.stop()

sel = st.selectbox("日付", [r[0] for r in rows], format_func=lambda d: f"{d:%Y-%m-%d}")
date, summary, stats, agents, created, size = next(r for r in rows if r[0] == sel)
stats = stats or {}

c1, c2, c3, c4 = st.columns(4)
c1.metric("収集した記事", stats.get("candidates", "-"))
c2.metric("取り上げた記事", stats.get("selected", "-"))
c3.metric("KEV掲載の脆弱性", stats.get("kev_count", "-"))
c4.metric("CVSS 9.0以上", stats.get("critical_count", "-"))

st.subheader("サマリー")
st.write(summary or "(なし)")

cur.execute("SELECT pdf FROM reports WHERE report_date = %s", (sel,))
pdf = bytes(cur.fetchone()[0])
cur.close()
conn.close()

st.download_button("PDFをダウンロード", data=pdf, file_name=f"cti_report_{sel}.pdf",
                   mime="application/pdf", type="primary")
st.caption(f"作成: {created:%Y-%m-%d %H:%M}(UTC) ・ サイズ: {size // 1024}KB ・ 使用したAI: "
           + (" / ".join(f"{r}: " + "・".join(f"{n}({c})" for n, c in d.items()) for r, d in (agents or {}).items()) or "-"))
