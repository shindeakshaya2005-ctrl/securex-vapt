import sqlite3
from datetime import datetime
from flask import Flask, render_template, request, redirect, url_for, send_file
from scanner import run_passive_scan
from report import generate_pdf_report

app = Flask(__name__)
DB_PATH = "scans.db"


def init_db():
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target_url TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER NOT NULL,
                category TEXT,
                title TEXT,
                severity TEXT,
                cvss REAL,
                evidence TEXT,
                remediation TEXT,
                FOREIGN KEY (scan_id) REFERENCES scans(id)
            )
        """)


@app.route("/", methods=["GET"])
def index():
    selected_id = request.args.get("scan_id", type=int)
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        scans = conn.execute("SELECT * FROM scans ORDER BY id DESC").fetchall()

        current_scan = None
        findings = []
        if scans:
            if selected_id:
                current_scan = conn.execute("SELECT * FROM scans WHERE id = ?", (selected_id,)).fetchone()
            if not current_scan:
                current_scan = scans[0]
            findings = conn.execute(
                "SELECT * FROM findings WHERE scan_id = ? ORDER BY cvss DESC",
                (current_scan["id"],)
            ).fetchall()

    return render_template("index.html", scans=scans, current_scan=current_scan, findings=findings)


@app.route("/scan", methods=["POST"])
def start_scan():
    target_url = request.form.get("target_url", "").strip()
    authorized = request.form.get("authorized")

    if not target_url or not authorized:
        return redirect(url_for("index"))

    results = run_passive_scan(target_url)
    created_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    with sqlite3.connect(DB_PATH) as conn:
        cur = conn.execute(
            "INSERT INTO scans (target_url, created_at) VALUES (?, ?)",
            (target_url, created_at)
        )
        scan_id = cur.lastrowid
        conn.executemany(
            """INSERT INTO findings (scan_id, category, title, severity, cvss, evidence, remediation)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            [
                (scan_id, f["category"], f["title"], f["severity"], f["cvss"], f["evidence"], f["remediation"])
                for f in results
            ]
        )

    return redirect(url_for("index", scan_id=scan_id))


@app.route("/report/<int:scan_id>")
def download_report(scan_id):
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        scan = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
        if not scan:
            return "Scan not found", 404
        findings = conn.execute(
            "SELECT * FROM findings WHERE scan_id = ? ORDER BY cvss DESC",
            (scan_id,)
        ).fetchall()

    pdf_buffer = generate_pdf_report(dict(scan), [dict(f) for f in findings])
    return send_file(
        pdf_buffer,
        as_attachment=True,
        download_name=f"vapt_report_{scan_id}.pdf",
        mimetype="application/pdf"
    )


if __name__ == "__main__":
    init_db()
    app.run(debug=True)