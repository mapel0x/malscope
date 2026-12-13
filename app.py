"""MalScope - local malware audit & reversing web tool.

Run:  python app.py      ->  http://127.0.0.1:5000   (binds to localhost only)
"""
import io
import hmac
import os

from flask import Flask, Response, jsonify, render_template, request, send_file

import agent
import analyzers
import report

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 64 * 1024 * 1024
ALLOW_PRIVATE = os.environ.get("MALSCOPE_ALLOW_PRIVATE") == "1"
REQUIRE_AUTH = os.environ.get("MALSCOPE_REQUIRE_AUTH") == "1"
ACCESS_USERNAME = os.environ.get("MALSCOPE_ACCESS_USERNAME", "")
ACCESS_PASSWORD = os.environ.get("MALSCOPE_ACCESS_PASSWORD", "")


@app.before_request
def require_access_auth():
    if not REQUIRE_AUTH or request.path == "/healthz":
        return None
    if not ACCESS_USERNAME or not ACCESS_PASSWORD:
        return "Hosting authentication is not configured", 503

    auth = request.authorization
    if (auth and hmac.compare_digest(auth.username or "", ACCESS_USERNAME)
            and hmac.compare_digest(auth.password or "", ACCESS_PASSWORD)):
        return None
    return Response(
        "Authentication required", 401,
        {"WWW-Authenticate": 'Basic realm="MalScope"'},
    )


@app.get("/healthz")
def healthz():
    return jsonify(status="ok")


@app.get("/")
def index():
    return render_template("index.html")


# 2. URL inspection - batch mode
@app.post("/api/urls")
def api_urls():
    data = request.get_json(force=True)
    urls = data.get("urls", [])
    if isinstance(urls, str):
        urls = urls.splitlines()
    if not urls:
        return jsonify(error="no urls"), 400
    if len(urls) > 200:
        return jsonify(error="max 200 URLs per batch"), 400
    results = analyzers.inspect_urls(urls, ALLOW_PRIVATE)
    return jsonify(results=results, graph=analyzers.build_graph(results))


# 3. VT-graph style exploration
@app.post("/api/graph")
def api_graph():
    results = request.get_json(force=True).get("results", [])
    return jsonify(analyzers.build_graph(results))


# 4. Source / file deep scan: dropped files and/or file URLs
@app.post("/api/scan")
def api_scan():
    out = []
    for f in request.files.getlist("files"):
        out.append(analyzers.deep_scan(f.read(), f.filename))
    for u in request.form.get("file_urls", "").splitlines():
        u = u.strip()
        if not u:
            continue
        try:
            body, _ = analyzers.fetch_bytes(u, ALLOW_PRIVATE)
            out.append(analyzers.deep_scan(body, u))
        except Exception as e:
            out.append({"name": u, "error": str(e), "verdict": "error", "score": 0, "findings": [], "hashes": {}, "type": "-", "size": 0, "entropy": 0})
    return jsonify(results=out)


# 5. PDF export
@app.post("/api/report")
def api_report():
    payload = request.get_json(force=True) or {}
    if payload.get("include_agent", True) and "agent_stats" not in payload:
        try:
            payload["agent_stats"] = agent.AGENT.stats()
        except Exception:
            pass
    pdf = report.build_pdf(payload)
    return send_file(io.BytesIO(pdf), mimetype="application/pdf", as_attachment=True, download_name="malscope-report.pdf")


# 7. Labelling agent
@app.get("/api/agent")
def agent_stats():
    return jsonify(agent.AGENT.stats())


@app.get("/api/agent/sample")
def agent_sample():
    return jsonify(items=agent.sample_items(
        label=request.args.get("label", ""),
        kind=request.args.get("kind", ""),
        q=request.args.get("q", ""),
        limit=request.args.get("limit", 40),
    ))


@app.post("/api/agent/<action>")
def agent_ctl(action):
    if action == "start":
        agent.AGENT.start()
    elif action == "stop":
        agent.AGENT.stop()
    elif action == "submit":
        vals = request.get_json(force=True).get("values", [])
        n = sum(agent.AGENT.submit(v, "manual") for v in vals)
        return jsonify(queued=n)
    elif action == "load":
        body = request.get_json(force=True)
        path = body.get("path", "")
        if not os.path.isfile(path):
            return jsonify(error="file not found"), 404
        return jsonify(queued=agent.load_list(path, truth=body.get("truth") or None))
    else:
        return jsonify(error="unknown action"), 404
    return jsonify(agent.AGENT.stats())


# 8. Deep & Dark OSINT collection without APIs
@app.get("/api/osint/status")
def osint_status():
    return jsonify(tor=agent.tor_status())


@app.get("/api/osint/dorks")
def osint_dorks():
    res = agent.build_dorks(request.args.get("topic", "malware"))
    return jsonify(dorks=res["flat"], categories=res["categories"])


@app.post("/api/osint/scrape")
def osint_scrape():
    body = request.get_json(force=True) or {}
    urls = body.get("urls", [])[:20]
    depth = body.get("depth", 0)
    max_pages = body.get("max_pages", 5)
    respect_robots = body.get("respect_robots", True)
    results = [
        agent.scrape_source(u, depth=depth, max_pages=max_pages, respect_robots=respect_robots)
        for u in urls
    ]
    return jsonify(results=results, tor=agent.tor_status())


@app.get("/api/export")
def export_labels():
    label = request.args.get("label", "").strip()
    def stream():
        con = agent.db()
        yield "kind,value,label,score,tags,source,truth\n"
        if label:
            cur = con.execute("SELECT kind,value,label,score,tags,source,truth FROM items WHERE label=? ORDER BY id", (label,))
        else:
            cur = con.execute("SELECT kind,value,label,score,tags,source,truth FROM items ORDER BY id")
        while True:
            rows = cur.fetchmany(5000)
            if not rows:
                break
            lines = []
            for r in rows:
                lines.append(",".join('"%s"' % ("" if c is None else str(c)).replace('"', '""') for c in r))
            yield "\n".join(lines) + "\n"

    return Response(
        stream(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=labels.csv"},
    )


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
