#!/usr/bin/env python3
"""
SRINATH CYBER SCAN — Web Dashboard
"""

import os
import json
import threading
import datetime
import argparse
from flask import Flask, render_template, request, jsonify, send_from_directory
from flask_socketio import SocketIO, emit
from scanner import SrinathCyberScanner, ScanResult

app = Flask(__name__)
app.config["SECRET_KEY"] = "srinath_cyber_scan_2024"
socketio = SocketIO(app, cors_allowed_origins="*", async_mode="threading")

scan_state = {
    "running": False,
    "result": None,
    "scanner": None,
    "logs": [],
    "progress": 0,
    "phase": "Ready",
}

def emit_log(ts, level, msg):
    entry = {"ts": ts, "level": level, "msg": msg}
    scan_state["logs"].append(entry)
    socketio.emit("log", entry)

def emit_progress(pct, phase):
    scan_state["progress"] = pct
    scan_state["phase"] = phase
    socketio.emit("progress", {"pct": pct, "phase": phase})

def emit_port(port, state):
    socketio.emit("port_found", {"port": port, "state": state})

def emit_service(svc):
    socketio.emit("service_found", {
        "port": svc.port, "service": svc.service,
        "product": svc.product, "version": svc.version,
        "description": svc.description, "banner": svc.banner[:150]
    })

def emit_vuln(v):
    socketio.emit("vuln_found", {
        "cve_id": v.cve_id, "cvss": v.cvss_score,
        "severity": v.severity, "service": v.service,
        "port": v.port, "description": v.description,
        "exploitable": v.exploitable,
        "references": v.references[:1]
    })

@app.route("/")
def index():
    return render_template("dashboard.html")

@app.route("/api/scan/start", methods=["POST"])
def start_scan():
    if scan_state["running"]:
        return jsonify({"error": "Scan already running"}), 400
    data = request.json or {}
    target = data.get("target", "").strip()
    if not target:
        return jsonify({"error": "No target specified"}), 400

    config = {
        "target":  target,
        "ports":   data.get("ports", ""),
        "profile": data.get("profile", "quick"),
        "threads": int(data.get("threads", 200)),
        "timeout": float(data.get("timeout", 1.0)),
    }
    scan_state["running"]  = True
    scan_state["logs"]     = []
    scan_state["result"]   = None
    scan_state["progress"] = 0
    scan_state["phase"]    = "Starting..."

    def run_scan():
        scanner = SrinathCyberScanner(config)
        scan_state["scanner"]        = scanner
        scanner.on_log               = emit_log
        scanner.on_progress          = emit_progress
        scanner.on_port_found        = emit_port
        scanner.on_service_found     = emit_service
        scanner.on_vuln_found        = emit_vuln
        try:
            result = scanner.scan()
            scan_state["result"]  = result
            scan_state["running"] = False
            ts    = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
            fname = f"srinath_{result.ip}_{ts}.json"
            os.makedirs("reports", exist_ok=True)
            save_json(result, os.path.join("reports", fname))
            socketio.emit("scan_complete", {
                "open_ports": len(result.open_ports),
                "services":   len(result.services),
                "vulns":      len(result.vulnerabilities),
                "risk_score": result.risk_score,
                "duration":   result.scan_duration,
                "report_file": fname
            })
        except Exception as e:
            scan_state["running"] = False
            socketio.emit("scan_error", {"error": str(e)})

    threading.Thread(target=run_scan, daemon=True).start()
    return jsonify({"status": "started"})

@app.route("/api/scan/stop", methods=["POST"])
def stop_scan():
    if scan_state.get("scanner"):
        scan_state["scanner"].stop()
    scan_state["running"] = False
    return jsonify({"status": "stopped"})

@app.route("/api/scan/result", methods=["GET"])
def get_result():
    result = scan_state.get("result")
    if not result:
        return jsonify({"error": "No result available"}), 404
    return jsonify(result_to_dict(result))

@app.route("/api/reports", methods=["GET"])
def list_reports():
    os.makedirs("reports", exist_ok=True)
    files = [f for f in os.listdir("reports") if f.endswith((".json", ".txt", ".csv"))]
    return jsonify(sorted(files, reverse=True))

@app.route("/api/reports/<filename>", methods=["GET"])
def download_report(filename):
    return send_from_directory("reports", filename, as_attachment=True)

@app.route("/api/export/<fmt>", methods=["GET"])
def export(fmt):
    result = scan_state.get("result")
    if not result:
        return jsonify({"error": "No result"}), 404
    ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    os.makedirs("reports", exist_ok=True)
    if fmt == "json":
        path = f"reports/srinath_{result.ip}_{ts}.json"
        save_json(result, path)
    elif fmt == "csv":
        path = f"reports/srinath_{result.ip}_{ts}.csv"
        save_csv(result, path)
    elif fmt == "txt":
        path = f"reports/srinath_{result.ip}_{ts}.txt"
        save_txt(result, path)
    else:
        return jsonify({"error": "Invalid format"}), 400
    return send_from_directory("reports", os.path.basename(path), as_attachment=True)

def result_to_dict(r: ScanResult):
    return {
        "target": r.target, "ip": r.ip, "hostname": r.hostname,
        "os": r.os_detection, "scan_time": r.scan_time,
        "duration": r.scan_duration, "profile": r.scan_profile,
        "risk_score": r.risk_score,
        "open_ports": r.open_ports,
        "closed_ports": r.closed_ports,
        "filtered_ports": r.filtered_ports[:20],
        "services": [
            {"port": s.port, "service": s.service, "product": s.product,
             "version": s.version, "description": s.description, "banner": s.banner[:200]}
            for s in r.services
        ],
        "vulnerabilities": [
            {"cve_id": v.cve_id, "cvss": v.cvss_score, "severity": v.severity,
             "service": v.service, "port": v.port, "description": v.description,
             "exploitable": v.exploitable, "references": v.references[:1]}
            for v in r.vulnerabilities
        ]
    }

def save_json(result, path):
    with open(path, "w") as f:
        json.dump(result_to_dict(result), f, indent=2)

def save_csv(result, path):
    import csv
    with open(path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["PORT","SERVICE","PRODUCT","VERSION","CVE","CVSS","SEVERITY","EXPLOITABLE"])
        for s in result.services:
            vulns = [v for v in result.vulnerabilities if v.port == s.port]
            if vulns:
                for v in vulns:
                    w.writerow([s.port, s.service, s.product, s.version,
                                v.cve_id, v.cvss_score, v.severity, v.exploitable])
            else:
                w.writerow([s.port, s.service, s.product, s.version, "", "", "CLEAN", ""])

def save_txt(result, path):
    lines = [
        "=" * 60,
        "  SRINATH CYBER SCAN — REPORT",
        "=" * 60,
        f"Target    : {result.target}",
        f"IP        : {result.ip}",
        f"OS        : {result.os_detection}",
        f"Scan Time : {result.scan_time}",
        f"Duration  : {result.scan_duration}s",
        f"Risk Score: {result.risk_score}/100",
        "", "─" * 60, "OPEN PORTS",
        ", ".join(str(p) for p in result.open_ports),
        "", "─" * 60, "SERVICES",
    ]
    for s in result.services:
        lines.append(f"  {s.port}/tcp  {s.service:<15} {s.product}")
    lines += ["", "─" * 60, "VULNERABILITIES"]
    for v in sorted(result.vulnerabilities, key=lambda x: x.cvss_score, reverse=True):
        lines.append(f"\n{v.cve_id} [{v.severity}] CVSS:{v.cvss_score}")
        lines.append(f"  Port: {v.port}/{v.service}")
        lines.append(f"  Desc: {v.description}")
    lines += ["", "=" * 60, "END OF REPORT", "=" * 60]
    with open(path, "w") as f:
        f.write("\n".join(lines))

@socketio.on("connect")
def on_connect():
    emit("status", {
        "running":  scan_state["running"],
        "progress": scan_state["progress"],
        "phase":    scan_state["phase"],
        "logs":     scan_state["logs"][-50:]
    })

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=5000)
    args = parser.parse_args()
    print("\n  ╔══════════════════════════════════════╗")
    print(f"  ║  SRINATH CYBER SCAN — Dashboard      ║")
    print(f"  ║  http://127.0.0.1:{args.port}               ║")
    print(f"  ╚══════════════════════════════════════╝\n")
    socketio.run(app, host=args.host, port=args.port, debug=False)
