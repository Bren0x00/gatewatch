import json
import queue
import logging
import platform
from datetime import datetime
from flask import Flask, render_template, jsonify, request, Response, stream_with_context
from flask_cors import CORS

logger = logging.getLogger(__name__)

event_queue = queue.Queue(maxsize=200)

import os
template_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "templates")
app = Flask(__name__, template_folder=template_dir)
CORS(app)

_blocklist = None
_packet_filter  = None
_stats     = {
    "total_alerts":  0,
    "port_scans":    0,
    "syn_floods":    0,
    "icmp_floods":   0,
    "started_at":    datetime.now().isoformat(),
}


def init_web(blocklist, packet_filter):
    global _blocklist, _packet_filter
    _blocklist = blocklist
    _packet_filter  = packet_filter


def push_event(event_type: str, data: dict):
    global _stats
    _stats["total_alerts"] += 1
    if event_type == "PORT_SCAN":  _stats["port_scans"]  += 1
    if event_type == "SYN_FLOOD":  _stats["syn_floods"]  += 1
    if event_type == "ICMP_FLOOD": _stats["icmp_floods"] += 1

    event = {
        "type":      event_type,
        "data":      data,
        "timestamp": datetime.now().strftime("%H:%M:%S"),
    }
    try:
        event_queue.put_nowait(event)
    except queue.Full:
        event_queue.get_nowait()
        event_queue.put_nowait(event)


# ─────────────────────────────────────────────
# Rotas
# ─────────────────────────────────────────────

@app.route("/")
def index():
    return render_template("dashboard.html")


@app.route("/api/stats")
def api_stats():
    stats = dict(_stats)
    stats["total_blocked"] = len(_blocklist.blocked) if _blocklist else 0
    stats["feed_blocked"]  = _blocklist.feed_count if _blocklist else 0
    stats["uptime"]        = _get_uptime()
    return jsonify(stats)


@app.route("/api/blocked")
def api_blocked():
    if not _blocklist:
        return jsonify([])
    return jsonify(_blocklist.get_blocked_list())


@app.route("/api/block", methods=["POST"])
def api_block():
    data = request.get_json()
    ip   = (data.get("ip") or "").strip()
    if not ip:
        return jsonify({"success": False, "error": "IP não informado"}), 400
    import ipaddress
    try:
        ipaddress.ip_network(ip, strict=False)
    except Exception:
        return jsonify({"success": False, "error": "IP inválido"}), 400

    if _blocklist:
        _blocklist.block_local(ip, reason="manual")
        push_event("MANUAL_BLOCK", {"ip": ip})
        return jsonify({"success": True, "ip": ip})
    return jsonify({"success": False, "error": "Sistema não iniciado"}), 500


@app.route("/api/unblock", methods=["POST"])
def api_unblock():
    data = request.get_json()
    ip   = (data.get("ip") or "").strip()
    if not ip:
        return jsonify({"success": False, "error": "IP não informado"}), 400
    if _blocklist:
        _blocklist.unblock(ip)
        push_event("UNBLOCK", {"ip": ip})
        return jsonify({"success": True, "ip": ip})
    return jsonify({"success": False, "error": "Sistema não iniciado"}), 500


@app.route("/api/stream")
def api_stream():
    def generate():
        while True:
            try:
                event = event_queue.get(timeout=25)
                yield f"data: {json.dumps(event)}\n\n"
            except queue.Empty:
                yield 'data: {"type":"heartbeat"}\n\n'
    return Response(
        stream_with_context(generate()),
        mimetype="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"}
    )


# ─────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────

def _get_uptime() -> str:
    started = datetime.fromisoformat(_stats["started_at"])
    delta   = datetime.now() - started
    h = int(delta.total_seconds() // 3600)
    m = int((delta.total_seconds() % 3600) // 60)
    s = int(delta.total_seconds() % 60)
    return f"{h:02d}:{m:02d}:{s:02d}"


def start_server(host="0.0.0.0", port=5000, debug=False):
    from threading import Thread
    Thread(
        target=lambda: app.run(host=host, port=port, debug=debug, use_reloader=False, threaded=True),
        daemon=True
    ).start()
    logger.info(f"Dashboard em http://localhost:{port}")