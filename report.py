"""PDF report export (reportlab)."""
from datetime import datetime
import io

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

VCOL = {"malicious": colors.HexColor("#c0392b"), "suspicious": colors.HexColor("#d68910"), "clean-ish": colors.HexColor("#1e8449")}


def esc(s):
    return str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _tbl(rows, widths, header=True):
    t = Table(rows, colWidths=widths, repeatRows=1 if header else 0)
    st = [("FONTSIZE", (0, 0), (-1, -1), 8), ("GRID", (0, 0), (-1, -1), 0.25, colors.grey),
          ("VALIGN", (0, 0), (-1, -1), "TOP")]
    if header:
        st += [("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1b2a41")), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white)]
    t.setStyle(TableStyle(st))
    return t


def build_pdf(payload: dict) -> bytes:
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=15 * mm, rightMargin=15 * mm, topMargin=15 * mm, bottomMargin=15 * mm,
                            title="MalScope Report")
    ss = getSampleStyleSheet()
    small = ParagraphStyle("small", parent=ss["BodyText"], fontSize=8, leading=10)
    story = [Paragraph("MalScope - Malware Audit & Reversing Report", ss["Title"]),
             Paragraph(f"Generated {datetime.now():%Y-%m-%d %H:%M} (Static Analysis Only)", small), Spacer(1, 8)]

    files = payload.get("files", [])
    urls = payload.get("urls", [])
    graph = payload.get("graph")
    ag = payload.get("agent_stats")

    story.append(Paragraph("Executive summary", ss["Heading2"]))
    story.append(_tbl([["Item type", "Count", "Malicious", "Suspicious"],
                       ["Files / source", len(files), sum(f.get("verdict") == "malicious" for f in files), sum(f.get("verdict") == "suspicious" for f in files)],
                       ["URLs", len(urls), sum(u.get("verdict") == "malicious" for u in urls), sum(u.get("verdict") == "suspicious" for u in urls)]],
                      [50 * mm, 30 * mm, 35 * mm, 35 * mm]))

    if ag and ag.get("total"):
        story += [Spacer(1, 8), Paragraph("Labelling agent corpus", ss["Heading3"]),
                  Paragraph(f"Total labelled: {ag['total']:,} / {ag['target']:,} ({ag['progress_pct']}%) | "
                            f"By label: {esc(ag.get('by_label', {}))} | By kind: {esc(ag.get('by_kind', {}))}", small)]
        if ag.get("truth_matrix"):
            story.append(Paragraph(f"Truth matrix: {esc(ag['truth_matrix'])}", small))

    for f in files:
        story += [Spacer(1, 10), Paragraph(f"File: {esc(f['name'])}", ss["Heading3"])]
        v = f.get("verdict", "clean-ish")
        story.append(Paragraph(f"Verdict: <b><font color='{VCOL.get(v, colors.black).hexval()}'>{esc(v.upper())}</font></b> "
                               f"(score {f['score']}/100) | Type: {esc(f['type'])} | Size: {f['size']} B | Entropy: {f['entropy']}", small))
        h = f.get("hashes", {})
        story.append(Paragraph(f"MD5 {h.get('md5', '-')}<br/>SHA1 {h.get('sha1', '-')}<br/>SHA256 {h.get('sha256', '-')}", small))
        if f.get("findings"):
            rows = [["Rule", "Sev", "Description", "Match"]] + [[x["id"], x["severity"], Paragraph(esc(x["description"]), small), Paragraph(esc(x["match"][:60]), small)] for x in f["findings"]]
            story += [Spacer(1, 4), _tbl(rows, [30 * mm, 12 * mm, 70 * mm, 68 * mm])]
        if f.get("decoded_blobs"):
            rows = [["Encoding", "Hits", "Decoded preview"]] + [[d["encoding"], ", ".join(d["rule_hits"]) or "-", Paragraph(esc(d["decoded"][:100]), small)] for d in f["decoded_blobs"][:10]]
            story += [Spacer(1, 4), _tbl(rows, [25 * mm, 40 * mm, 115 * mm])]
        if f.get("pe"):
            pe = f["pe"]
            rows = [["Section", "Raw size", "Entropy", "X", "W"]] + [[s["name"], s["raw_size"], s["entropy"], "Y" if s["executable"] else "", "Y" if s["writable"] else ""] for s in pe["sections"]]
            story += [Spacer(1, 4), Paragraph(f"PE {pe['machine']} | DLL: {pe['is_dll']} | Entry: {pe.get('entry_point', '-')} | Compile: {esc(pe.get('compile_time_utc', '-'))}", small), _tbl(rows, [40 * mm, 30 * mm, 30 * mm, 15 * mm, 15 * mm])]
            if pe.get("suspicious_imports"):
                imp_rows = [["API Category", "Imported Functions"]] + [[cat, Paragraph(esc(", ".join(apis[:12])), small)] for cat, apis in pe["suspicious_imports"].items()]
                story += [Spacer(1, 4), _tbl(imp_rows, [45 * mm, 135 * mm])]
        if f.get("elf"):
            elf = f["elf"]
            rows = [["Section", "Raw size", "Entropy", "X", "W"]] + [[s["name"], s["raw_size"], s["entropy"], "Y" if s["executable"] else "", "Y" if s["writable"] else ""] for s in elf["sections"][:20]]
            story += [Spacer(1, 4), Paragraph(f"{elf['class']} {elf['machine']} ({elf['endian']}) | {elf['type']} | Entry: {elf['entry_point']} | Stripped: {elf['stripped']}", small), _tbl(rows, [40 * mm, 30 * mm, 30 * mm, 15 * mm, 15 * mm])]
        if f.get("members"):
            rows = [["Archive member", "Score", "Verdict"]] + [[Paragraph(esc(m["name"]), small), m["score"], m["verdict"]] for m in f["members"][:60]]
            story += [Spacer(1, 4), _tbl(rows, [110 * mm, 20 * mm, 40 * mm])]
        ioc = f.get("iocs", {})
        if any(ioc.values()):
            story.append(Paragraph("IOCs: " + esc("; ".join(f"{k}: {', '.join(v[:8])}" for k, v in ioc.items() if v)), small))

    if urls:
        story += [PageBreak(), Paragraph("URL inspection (batch)", ss["Heading2"])]
        rows = [["URL", "Verdict", "Score", "HTTP / TLS", "IPs", "Flags"]]
        for u in urls:
            http_s = str(u.get("http", {}).get("status", u.get("error", "-")))[:28]
            tls_s = u.get("tls", {}).get("issuer", "")
            if tls_s:
                http_s += f" / {tls_s[:22]}"
            rows.append([Paragraph(esc(u["url"][:90]), small), u["verdict"], u["score"], Paragraph(esc(http_s), small),
                         Paragraph(esc(", ".join(u.get("dns", {}).get("ips", [])[:3])), small), Paragraph(esc("; ".join(u["flags"][:4])), small)])
        story.append(_tbl(rows, [52 * mm, 18 * mm, 11 * mm, 28 * mm, 28 * mm, 43 * mm]))

    if graph and graph.get("nodes"):
        story += [Spacer(1, 10), Paragraph("Infrastructure graph (VTGraph)", ss["Heading2"]),
                  Paragraph(f"{len(graph['nodes'])} nodes, {len(graph['edges'])} edges. Shared infrastructure: {esc(', '.join(graph.get('shared_infra', [])) or 'none')}", small)]
        rows = [["Source", "Relation", "Target"]] + [[Paragraph(esc(e["source"][:60]), small), e.get("rel", ""), Paragraph(esc(e["target"][:60]), small)] for e in graph["edges"][:150]]
        story += [Spacer(1, 4), _tbl(rows, [70 * mm, 30 * mm, 70 * mm])]

    doc.build(story)
    return buf.getvalue()
