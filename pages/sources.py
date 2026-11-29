import ipaddress
import socket
from urllib.parse import urlparse

import feedparser
import pandas as pd
import requests
import streamlit as st

from db import get_conn

st.set_page_config(page_title="情報源の管理", layout="wide")
st.title("情報源の管理")
st.caption("RSS/AtomのURLを登録すると、次回の自動実行(30分ごと)から記事が取り込まれます。")

HEADERS = {"User-Agent": "Mozilla/5.0 (compatible; cti-rss-bot/1.0)"}
MAX_FEEDS = 50

flash = st.session_state.pop("flash", None)
if flash:
    st.success(flash)


def check_url(url):
    if len(url) > 2000:
        return "URLが長すぎます"
    p = urlparse(url)
    if p.scheme not in ("http", "https") or not p.hostname:
        return "http:// または https:// で始まるURLを入力してください"
    try:
        for info in socket.getaddrinfo(p.hostname, None):
            if not ipaddress.ip_address(info[4][0]).is_global:
                return "社内・ローカルのアドレスは登録できません"
    except (socket.gaierror, ValueError):
        return "ホスト名を確認できませんでした。URLを見直してください"
    return None


def test_feed(url):
    r = requests.get(url, headers=HEADERS, timeout=10)
    r.raise_for_status()
    if len(r.content) > 5_000_000:
        raise ValueError("ファイルが大きすぎます(5MB超)")
    parsed = feedparser.parse(r.content)
    if not parsed.entries:
        raise ValueError("RSS/Atomの記事を読み取れませんでした。フィードのURLか確認してください")
    return parsed.feed.get("title", ""), len(parsed.entries)


# ---- 追加フォーム ----
st.subheader("情報源を追加")
with st.form("add_feed"):
    url = st.text_input("RSS/AtomのURL", placeholder="https://example.com/feed")
    name = st.text_input("表示名(空欄なら、サイトのタイトルを使います)")
    submitted = st.form_submit_button("確認して追加")

if submitted:
    url = url.strip()
    err = check_url(url)
    if err:
        st.error(err)
    else:
        try:
            site_title, n = test_feed(url)
        except Exception as e:
            st.error(f"取得に失敗しました: {str(e)[:200]}")
        else:
            label = (name.strip() or site_title or urlparse(url).hostname)[:100]
            conn = get_conn()
            cur = conn.cursor()
            cur.execute("SELECT COUNT(*) FROM feeds")
            if cur.fetchone()[0] >= MAX_FEEDS:
                st.error(f"登録できるのは最大{MAX_FEEDS}件です。不要なものを削除してください")
            else:
                cur.execute(
                    "INSERT INTO feeds (name, url) VALUES (%s, %s) "
                    "ON CONFLICT (url) DO NOTHING",
                    (label, url),
                )
                conn.commit()
                if cur.rowcount:
                    st.success(f"追加しました: {label}(記事{n}件を確認)")
                else:
                    st.warning("このURLは、すでに登録されています")
            cur.close()
            conn.close()

# ---- 登録済みの一覧 ----
st.subheader("登録済みの情報源")
conn = get_conn()
df = pd.read_sql(
    "SELECT id, name, url, enabled, last_fetched_at, last_status "
    "FROM feeds ORDER BY id",
    conn,
)
conn.close()
df["delete"] = False

edited = st.data_editor(
    df,
    hide_index=True,
    key="feeds_editor",
    disabled=["id", "url", "last_fetched_at", "last_status"],
    column_config={
        "id": "ID",
        "name": "表示名",
        "url": "URL",
        "enabled": "有効",
        "last_fetched_at": "最終取得",
        "last_status": "取得結果",
        "delete": "削除",
    },
)
st.caption("「有効」を外すと取得を止めます。「削除」にチェックして保存すると、情報源を消します"
           "(すでに保存済みの記事は残ります)。")

if st.button("変更を保存"):
    conn = get_conn()
    cur = conn.cursor()
    for _, r in edited.iterrows():
        if bool(r["delete"]):
            cur.execute("DELETE FROM feeds WHERE id = %s", (int(r["id"]),))
        else:
            new_name = r["name"] if isinstance(r["name"], str) and r["name"].strip() else None
            cur.execute(
                "UPDATE feeds SET name = COALESCE(%s, name), enabled = %s WHERE id = %s",
                (new_name[:100] if new_name else None, bool(r["enabled"]), int(r["id"])),
            )
    conn.commit()
    cur.close()
    conn.close()
    st.session_state["flash"] = "保存しました"
    st.rerun()
