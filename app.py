import json
from collections import Counter

import pandas as pd
import streamlit as st

from db import get_conn
from taxonomy import CATEGORIES, CATEGORY_ICON, TAGS

st.set_page_config(page_title="脅威インテリジェンス", layout="wide")
st.title("インテリジェンス")


@st.cache_data(ttl=300)
def load_articles():
    conn = get_conn()
    df = pd.read_sql(
        "SELECT id, source_name, title, title_ja, url, published, summary, summary_ja, "
        "ai_info, category, tags, created_at "
        "FROM articles ORDER BY created_at DESC, id DESC",
        conn,
    )
    conn.close()
    return df


df = load_articles()
df["info"] = df["ai_info"].apply(lambda x: x if isinstance(x, dict) else {})
df["tag_list"] = df["tags"].apply(lambda x: list(x) if isinstance(x, (list, tuple)) else [])
df["cves"] = df["info"].apply(lambda d: d.get("cves", []))
df["importance"] = df["info"].apply(lambda d: d.get("importance", ""))
df["info_text"] = df["info"].apply(lambda d: json.dumps(d, ensure_ascii=False))
df["tags_text"] = df["tag_list"].apply(" ".join)
df["cat_text"] = df["category"].apply(lambda x: x if isinstance(x, str) else "")

c1, c2, c3, c4 = st.columns(4)
c1.metric("保存済み記事", len(df))
c2.metric("重要(high)", int((df["importance"] == "high").sum()))
c3.metric("CVEを含む記事", int((df["cves"].str.len() > 0).sum()))
c4.metric("タグ付け済み", f"{(df['cat_text'] != '').mean() * 100:.0f}%" if len(df) else "0%")

cat_counts = Counter(c for c in df["cat_text"] if c)
tag_counts = Counter(t for lst in df["tag_list"] for t in lst)

keyword = st.text_input("キーワード検索(タイトル・要約・CVE・タグ・IOC)")
f1, f2, f3 = st.columns([1.3, 2.4, 1])
cat_sel = f1.selectbox(
    "カテゴリ",
    ["すべて"] + CATEGORIES,
    format_func=lambda c: c if c == "すべて"
    else f"{CATEGORY_ICON.get(c, '')} {c}({cat_counts.get(c, 0)})",
)
tag_sel = f2.multiselect("タグ", TAGS, format_func=lambda t: f"{t}({tag_counts.get(t, 0)})")
sources = ["すべて"] + sorted(df["source_name"].dropna().unique().tolist())
src_sel = f3.selectbox("情報源", sources)

o1, o2, _ = st.columns([1, 1, 3])
tag_any = o1.checkbox("タグはいずれか一致", help="オフ: 選んだタグをすべて含む記事だけ")
only_high = o2.checkbox("重要(high)のみ")

f = df
if cat_sel != "すべて":
    f = f[f["cat_text"] == cat_sel]
if tag_sel:
    want = set(tag_sel)
    if tag_any:
        f = f[f["tag_list"].apply(lambda lst: bool(want & set(lst)))]
    else:
        f = f[f["tag_list"].apply(lambda lst: want <= set(lst))]
if src_sel != "すべて":
    f = f[f["source_name"] == src_sel]
if only_high:
    f = f[f["importance"] == "high"]
if keyword:
    mask = pd.Series(False, index=f.index)
    for col in ["title", "title_ja", "summary", "summary_ja", "info_text", "tags_text"]:
        mask = mask | f[col].str.contains(keyword, case=False, na=False, regex=False)
    f = f[mask]

st.caption(f"{len(f)}件が該当(新しい順に最大50件を表示)")

LABEL = {"high": "🔴 重要", "medium": "🟡 注意", "low": ""}

for _, row in f.head(50).iterrows():
    info = row["info"]
    with st.container(border=True):
        title = row["title_ja"] if pd.notna(row["title_ja"]) else row["title"]
        icon = CATEGORY_ICON.get(row["cat_text"], "")
        st.markdown(f"{LABEL.get(row['importance'], '')} {icon} **[{title}]({row['url']})**")
        meta = [row["source_name"], row["published"]]
        st.caption(" ・ ".join(str(m) for m in meta if isinstance(m, str) and m))

        chips = []
        if row["cat_text"]:
            chips.append(f"**{row['cat_text']}**")
        chips += [f"`{t}`" for t in row["tag_list"]]
        if chips:
            st.markdown(" ".join(chips))

        if pd.notna(row["summary_ja"]):
            st.write(row["summary_ja"])
        if info.get("vuln_summary"):
            st.info("脆弱性概要: " + info["vuln_summary"])
        if info.get("cves"):
            scores = {c["cve"]: c["score"] for c in info.get("cvss", [])}
            st.markdown("CVE: " + " ".join(
                f"`{c}`" + (f"(CVSS {scores[c]})" if c in scores else "")
                for c in info["cves"]))
        if info.get("threat_actors"):
            st.markdown("脅威アクター: " + " ".join(f"`{a}`" for a in info["threat_actors"]))
        if info.get("malware"):
            st.markdown("マルウェア: " + " ".join(f"`{m}`" for m in info["malware"]))
        if info.get("affected_products"):
            st.markdown("影響製品: " + " / ".join(info["affected_products"]))
        iocs = info.get("iocs", {})
        if any(iocs.get(k) for k in ["ips", "domains", "urls", "hashes"]):
            with st.expander("IOC"):
                for k, name in [("ips", "IP"), ("domains", "ドメイン"),
                                ("urls", "URL"), ("hashes", "ハッシュ")]:
                    if iocs.get(k):
                        st.markdown(f"**{name}**")
                        st.code("\n".join(iocs[k]), language=None)
