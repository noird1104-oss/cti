import io
import os
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import cm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (CondPageBreak, KeepTogether, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle)

NAVY, TEAL, SLATE, LIGHT = colors.HexColor("#163A57"), colors.HexColor("#0E7C86"), colors.HexColor("#4A6A85"), colors.HexColor("#EDF2F6")
RED, ORANGE, AMBER, GREEN = "#C62828", "#E4572E", "#B7791F", "#2E7D32"
SEV_COLOR = {"CRITICAL": RED, "HIGH": ORANGE, "MEDIUM": AMBER, "LOW": GREEN}
FONT_CANDIDATES = [
    ("/usr/share/fonts/opentype/ipafont-gothic/ipag.ttf", "/usr/share/fonts/opentype/ipafont-gothic/ipagp.ttf"),
    ("/usr/share/fonts/truetype/fonts-japanese-gothic.ttf", "/usr/share/fonts/truetype/fonts-japanese-gothic.ttf"),
]
PAGE_W = A4[0] - 3.2 * cm
esc = escape


def register_fonts():
    mono_path = os.environ.get("REPORT_FONT")
    for mono, prop in ([(mono_path, mono_path)] if mono_path else []) + FONT_CANDIDATES:
        if mono and os.path.exists(mono) and os.path.exists(prop):
            pdfmetrics.registerFont(TTFont("JP", mono))
            pdfmetrics.registerFont(TTFont("JPP", prop))
            pdfmetrics.registerFontFamily("JPP", normal="JPP", bold="JPP", italic="JPP", boldItalic="JPP")
            pdfmetrics.registerFontFamily("JP", normal="JP", bold="JP", italic="JP", boldItalic="JP")
            return
    raise RuntimeError("日本語フォントが見つかりません。sudo apt install -y fonts-ipafont-gothic を実行してください")


def style(name, **kw):
    base = dict(fontName="JPP", fontSize=9.5, leading=14, wordWrap="CJK", alignment=TA_LEFT, textColor=colors.HexColor("#13222F"))
    base.update(kw)
    return ParagraphStyle(name, **base)


def link(url):
    u = esc((url or "").replace('"', "%22"))
    return f'<link href="{u}" color="#0B5CAD">{u}</link>'


def refs_html(refs, urls):
    return "<br/>".join(f"[{s}] {link(urls[s])}" for s in refs if s in urls)


def defang(kind, v):
    if kind == "hashes":
        return v
    if v.lower().startswith("http"):
        v = "hxxp" + v[4:]
    return v.replace(".", "[.]")


def build_pdf(rep):
    register_fonts()
    S = {
        "body": style("body"), "small": style("small", fontSize=8, leading=11.5, textColor=SLATE),
        "tiny": style("tiny", fontSize=7, leading=10, textColor=SLATE),
        "h1": style("h1", fontSize=12.5, leading=16, textColor=colors.white),
        "h2": style("h2", fontSize=10.5, leading=14.5, textColor=TEAL),
        "title": style("title", fontSize=19, leading=24, textColor=colors.white),
        "tlp": style("tlp", fontSize=12, leading=15, textColor=colors.white),
        "intro": style("intro", fontSize=8, leading=11.5, textColor=SLATE, keepWithNext=1),
        "sub": style("sub", fontSize=9, leading=13, textColor=colors.HexColor("#DCE6EE")),
        "mono": style("mono", fontName="JP", fontSize=8, leading=11),
        "cell": style("cell", fontSize=8, leading=11.5),
        "h3": style("h3", fontSize=9.5, leading=14, spaceBefore=4),
        "bul": style("bul", leftIndent=10, firstLineIndent=-10, spaceBefore=2),
        "badge": style("badge", fontSize=9, leading=13, alignment=TA_CENTER),
    }
    urls = {s["sid"]: s["url"] for s in rep["sources"]}
    story = []

    def section(title):
        t = Table([[Paragraph(esc(title), S["h1"])]], colWidths=[PAGE_W])
        t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), NAVY), ("LEFTPADDING", (0, 0), (-1, -1), 8),
                               ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 5)]))
        t.keepWithNext = True
        gap = Spacer(1, 6)
        gap.keepWithNext = True
        story.extend([CondPageBreak(5.5 * cm), Spacer(1, 10), t, gap])

    def P(text, key="body"):
        return Paragraph(text, S[key])

    # ---- タイトル ----
    head = Table([[[P("日次 脅威インテリジェンスレポート", "title"),
                    P(f"{esc(rep['date'])} ・ 対象期間: {esc(rep['period'])}", "sub")],
                   P("TLP:CLEAR", "tlp")]], colWidths=[PAGE_W - 3.4 * cm, 3.4 * cm])
    head.setStyle(TableStyle([("BACKGROUND", (0, 0), (0, 0), NAVY), ("BACKGROUND", (1, 0), (1, 0), colors.black),
                              ("VALIGN", (0, 0), (-1, -1), "MIDDLE"), ("LEFTPADDING", (0, 0), (-1, -1), 10),
                              ("TOPPADDING", (0, 0), (-1, -1), 10), ("BOTTOMPADDING", (0, 0), (-1, -1), 10)]))
    story.append(head)
    story.append(Spacer(1, 4))
    story.append(P("公開情報のみを元に、AIが自動で作成したレポートです。内容は必ず参照元の一次情報で確認してください。", "small"))

    # ---- 1 サマリー ----
    section("1. エグゼクティブサマリー")
    box = Table([[P(esc(rep["summary"]) or "本日は要約を作成できませんでした。")]], colWidths=[PAGE_W])
    box.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), LIGHT), ("LINEBEFORE", (0, 0), (0, -1), 3, TEAL),
                             ("LEFTPADDING", (0, 0), (-1, -1), 10), ("RIGHTPADDING", (0, 0), (-1, -1), 10),
                             ("TOPPADDING", (0, 0), (-1, -1), 7), ("BOTTOMPADDING", (0, 0), (-1, -1), 8)]))
    story.append(box)
    if rep.get("outlook"):
        story.append(P("今後の注意: " + esc(rep["outlook"]), "small"))

    # ---- 2 ニュース ----
    section("2. セキュリティニュース トピック")
    if not rep["news"]:
        story.append(P("対象期間に、取り上げる記事がありませんでした。"))
    SLOT = {"report": ("レポート<br/>Information", "#0E7C86"), "incident": ("インシデント", "#B3261E"),
            "vuln": ("脆弱性", "#6A4C93"), "other": ("注目トピック", "#4A6A85")}
    BLOCKS = {"overview": ("概要", "#163A57", "#EAF1F7"), "risks": ("考慮すべきリスク", "#D9480F", "#FFF3E8"),
              "recommendations": ("体制整備の示唆", "#2E7D32", "#EAF6EC")}

    def block(key, flows):
        title, color, bg = BLOCKS[key]
        t = Table([[[P(f'<font color="{color}">{title}</font>', "h3")] + flows]], colWidths=[PAGE_W])
        t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), colors.HexColor(bg)), ("LINEBEFORE", (0, 0), (0, -1), 3, colors.HexColor(color)),
                               ("LEFTPADDING", (0, 0), (-1, -1), 10), ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                               ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 6)]))
        return t

    for n in rep["news"]:
        label, color = SLOT.get(n.get("slot"), SLOT["other"])
        mark = '<font color="%s">【重要】</font>' % RED if n.get("importance") == "high" else ""
        meta = " ・ ".join(x for x in [n.get("category") or "", ", ".join(n.get("tags") or []), n.get("source") or ""] if x)
        note = "" if n.get("fulltext") else "(本文を取得できなかったため、概要のみで作成)"
        title_cell = [P(f"{mark}{esc(n['headline'])}", "h2")]
        if n.get("facts"):
            title_cell.append(P(esc(n["facts"]), "small"))
        title_cell.append(P(esc(meta), "small"))
        head = Table([[P(f'<font color="#FFFFFF">{label}</font>', "badge"), title_cell]], colWidths=[3.2 * cm, PAGE_W - 3.2 * cm])
        head.setStyle(TableStyle([("BACKGROUND", (0, 0), (0, 0), colors.HexColor(color)), ("BACKGROUND", (1, 0), (1, 0), LIGHT),
                                  ("VALIGN", (0, 0), (-1, -1), "MIDDLE"), ("LEFTPADDING", (0, 0), (-1, -1), 8),
                                  ("TOPPADDING", (0, 0), (-1, -1), 6), ("BOTTOMPADDING", (0, 0), (-1, -1), 6)]))
        overview = [P(esc(n["overview"]))] + [P("・" + esc(t), "bul") for t in n.get("key_points") or []]
        story.append(KeepTogether([head, Spacer(1, 3), block("overview", overview)]))
        for key in ("risks", "recommendations"):
            items = n.get(key) or []
            if items:
                story.append(Spacer(1, 3))
                story.append(block(key, [P("・" + esc(t), "bul") for t in items]))
        if not n.get("detail", True):
            story.append(P("(詳細な分析を作成できなかったため、概要のみを表示しています)", "tiny"))
        story.append(Spacer(1, 3))
        story.append(P(f"出典 [{n['sid']}] {link(n['url'])} {esc(note)}", "tiny"))
        story.append(Spacer(1, 14))

    # ---- 3 対策 ----
    section("3. 最新のセキュリティ対策")
    groups = [("urgent", "緊急(24時間以内に確認)"), ("short_term", "短期(1週間以内)"), ("ongoing", "継続的な取り組み")]
    shown = False
    for key, label in groups:
        items = rep["mitigation"].get(key) or []
        if not items:
            continue
        shown = True
        story.append(P(label, "h2"))
        for it in items:
            story.append(KeepTogether([P("・" + esc(it["action"])), P(esc(it["why"]), "small"),
                                       P(refs_html(it["refs"], urls), "tiny"), Spacer(1, 3)]))
    if not shown:
        story.append(P("本日は、対策を整理できませんでした。"))

    # ---- 4 IOC ----
    section("4. IOC情報トピック")
    story.append(P("IOCは誤ってアクセスしないよう無害化して表示しています(例: example[.]com、hxxp)。"
                   "ブロックや検索に使う前に、必ず参照元で正しい値を確認してください。", "intro"))
    _g = Spacer(1, 4)
    _g.keepWithNext = True
    story.append(_g)
    if not rep["iocs"]:
        story.append(P("本日、記事の本文から確認できたIOCはありませんでした。"))
    kinds = [("ips", "IPアドレス"), ("domains", "ドメイン"), ("urls", "URL"), ("hashes", "ハッシュ")]
    for it in rep["iocs"]:
        rows = []
        for k, label in kinds:
            for v in it["iocs"].get(k, [])[:8]:
                rows.append([P(label, "cell"), Paragraph(esc(defang(k, v)), S["mono"])])
        if not rows:
            continue
        t = Table(rows, colWidths=[2.6 * cm, PAGE_W - 2.6 * cm])
        t.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#C9D4DD")), ("BACKGROUND", (0, 0), (0, -1), LIGHT),
                               ("VALIGN", (0, 0), (-1, -1), "TOP"), ("TOPPADDING", (0, 0), (-1, -1), 2), ("BOTTOMPADDING", (0, 0), (-1, -1), 2)]))
        head_block = [P(f"[{it['sid']}] {esc(it['headline'])}", "h2")]
        if it.get("ioc_context"):
            head_block.append(P(esc(it["ioc_context"]), "small"))
        story.append(KeepTogether(head_block + [t, Spacer(1, 3), P(f"出典 [{it['sid']}] {link(it['url'])}", "tiny"), Spacer(1, 8)]))

    # ---- 5 脆弱性 ----
    section("5. 脆弱性情報一覧(CVE・CVSS・KEV)")
    st = rep["stats"]
    story.append(P(f"掲載 {len(rep['vulns'])}件 ・ KEV掲載 {st.get('kev_count', 0)}件 ・ CVSS 9.0以上 {st.get('critical_count', 0)}件 ・ "
                   f"直近7日にKEVへ追加された脆弱性 {st.get('kev_new_7d', 0)}件。KEV掲載、CVSSの高い順に並べています。", "intro"))
    _g = Spacer(1, 4)
    _g.keepWithNext = True
    story.append(_g)
    if not rep["vulns"]:
        story.append(P("対象期間に、取り上げる脆弱性はありませんでした。"))
    else:
        rows = [[P("CVE", "cell"), P("概要・参照元", "cell"), P("CVSS", "cell"), P("EPSS", "cell"), P("KEV", "cell")]]
        for v in rep["vulns"]:
            cv = v.get("cvss")
            cvss = (f'<font color="{SEV_COLOR.get(cv["severity"], "#13222F")}">{cv["score"]:.1f}<br/>{esc(cv["severity"])}</font><br/>'
                    f'<font size="6.5">v{esc(cv["version"])}</font>') if cv else "未評価"
            ep = v.get("epss")
            epss = f"{ep['epss'] * 100:.1f}%" if ep else "-"
            kv = v.get("kev")
            if kv:
                kev = (f'<font color="{RED}">掲載</font><br/><font size="6.5">追加 {esc(kv["dateAdded"])}<br/>期限 {esc(kv["dueDate"])}'
                       + ("<br/>ランサム悪用あり" if kv.get("ransomware") else "") + "</font>")
            else:
                kev = "未掲載"
            lines = []
            if v.get("product"):
                lines.append(esc(v["product"]))
            lines.append(esc(v.get("desc_ja") or v.get("name") or ""))
            small = "<br/>".join([f"NVD {link(v['nvd_url'])}"] + [f"[{s}] {link(urls[s])}" for s in v["refs"] if s in urls])
            rows.append([Paragraph(esc(v["cve"]), S["mono"]), Paragraph("<br/>".join(lines) + f'<br/><font size="6.5" color="#4A6A85">{small}</font>', S["cell"]),
                         Paragraph(cvss, S["cell"]), Paragraph(epss, S["cell"]), Paragraph(kev, S["cell"])])
        t = Table(rows, colWidths=[3.1 * cm, PAGE_W - 3.1 * cm - 2.0 * cm - 1.6 * cm - 3.0 * cm, 2.0 * cm, 1.6 * cm, 3.0 * cm], repeatRows=1)
        t.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#C9D4DD")), ("BACKGROUND", (0, 0), (-1, 0), LIGHT),
                               ("VALIGN", (0, 0), (-1, -1), "TOP"), ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3)]))
        story.append(t)

    # ---- 6 統計 ----
    section("6. 本日の動向(統計)")
    cats = " ・ ".join(f"{k} {v}件" for k, v in st.get("categories", {}).items()) or "-"
    story.append(P(f"収集した記事: {st.get('candidates', 0)}件 ・ レポートに取り上げた記事: {st.get('selected', 0)}件 ・ 本文を取得できた記事: {st.get('fulltext', 0)}件"))
    story.append(P(f"カテゴリ別: {esc(cats)}", "small"))
    story.append(P("言及された脅威アクター: " + (esc(" ・ ".join(f"{k}({v})" for k, v in st.get("actors", []))) or "-"), "small"))
    story.append(P("言及されたマルウェア: " + (esc(" ・ ".join(f"{k}({v})" for k, v in st.get("malware", []))) or "-"), "small"))

    # ---- 7 AIコメント ----
    section("7. AIコメント")
    story.append(P("3つのAIエージェント(分析官・対策担当・編集長)が、本日のトピックについて会話した内容です。"
                   "AIによる意見であり、事実の確認は参照元で行ってください。", "intro"))
    _g = Spacer(1, 4)
    _g.keepWithNext = True
    story.append(_g)
    comment = rep.get("comment") or []
    if not comment:
        story.append(P("本日は、AIコメントを作成できませんでした。"))
    else:
        who = {"editor": "#163A57", "analyst": "#0E7C86", "mitigation": "#B7410E"}
        rows = [[P(f'<font color="{who.get(c["role"], "#163A57")}">{esc(c["speaker"])}</font>', "h3"), P(esc(c["text"]))] for c in comment]
        t = Table(rows, colWidths=[2.4 * cm, PAGE_W - 2.4 * cm])
        t.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP"), ("LINEBELOW", (0, 0), (-1, -2), 0.3, colors.HexColor("#C9D4DD")),
                               ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 5)]))
        story.append(t)

    # ---- 7 参照元 ----
    section("8. 参照元一覧")
    for s in rep["sources"]:
        note = "" if s.get("fulltext") else (" (脆弱性の参照元)" if s.get("kind") == "ref" else " (概要のみ)")
        story.append(KeepTogether([P(f"[{s['sid']}] {esc(s['title'])}{esc(note)}", "small"),
                                   P(f"{esc(s.get('source') or '')} ・ {esc(str(s.get('published') or ''))} ・ {link(s['url'])}", "tiny"), Spacer(1, 3)]))
    story.append(P(f"その他の参照元: CISA KEVカタログ {link('https://www.cisa.gov/known-exploited-vulnerabilities-catalog')} ・ "
                   f"NVD {link('https://nvd.nist.gov/')} ・ EPSS(FIRST) {link('https://www.first.org/epss/')}", "tiny"))

    # ---- 8 注記 ----
    section("9. 作成方法と注意事項")
    agents = " / ".join(f"{role}: " + "・".join(f"{n}({c}回)" for n, c in d.items()) for role, d in rep["agents"].items()) or "-"
    story.append(P("・要約・分類・対策案は、無料のAIが自動で作成しており、誤りを含む場合があります。対応の判断は必ず一次情報で確認してください。", "small"))
    story.append(P("・IOCとCVE番号は、記事本文に書かれていたものだけを掲載しています(プログラムで照合)。URLは、収集した記事のものだけを掲載しています。", "small"))
    story.append(P("・対策のうち【一般】とあるものは、記事ではなく一般的な推奨事項です。", "small"))
    story.append(P("・本文から数値を引用した記述は、記事の数値と照合し、確認できなかった記述は除外しています。", "small"))
    story.append(P("・「体制整備の示唆」には、記事に書かれていない一般的な推奨事項が含まれることがあります。", "small"))
    story.append(P(f"・使用したAI(役割: AI名): {esc(agents)}", "small"))
    story.append(P("・This product uses data from the NVD API but is not endorsed or certified by the NVD. EPSS data: FIRST.org. KEV: CISA.", "tiny"))

    def deco(canvas, doc):
        canvas.saveState()
        canvas.setFont("JPP", 7.5)
        canvas.setFillColor(SLATE)
        canvas.drawString(1.6 * cm, 1.0 * cm, f"TLP:CLEAR ・ 日次脅威インテリジェンスレポート {rep['date']}")
        canvas.drawRightString(A4[0] - 1.6 * cm, 1.0 * cm, f"{doc.page} ページ")
        canvas.restoreState()

    buf = io.BytesIO()
    SimpleDocTemplate(buf, pagesize=A4, leftMargin=1.6 * cm, rightMargin=1.6 * cm, topMargin=1.5 * cm, bottomMargin=1.8 * cm,
                      title=f"日次脅威インテリジェンスレポート {rep['date']}", author="CTI").build(story, onFirstPage=deco, onLaterPages=deco)
    return buf.getvalue()
