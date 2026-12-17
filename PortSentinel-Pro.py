import os
import sys
import secrets
from flask import Flask, jsonify, render_template, request, abort
import psutil
import socket
import time
import ctypes
import threading

# ── Paths ──────────────────────────────────────────────────────────────────
if getattr(sys, 'frozen', False):
    base_path = sys._MEIPASS
else:
    base_path = os.path.abspath(".")

template_folder = os.path.join(base_path, "templates")
static_folder   = os.path.join(base_path, "static")

app = Flask(__name__, template_folder=template_folder, static_folder=static_folder)

# ── CSRF token semplice (generato una volta a sessione) ────────────────────
CSRF_TOKEN = secrets.token_hex(32)

# ── Classifica processo ────────────────────────────────────────────────────
def classify_process_type(path):
    if not path or path == "-":
        return "-"
    try:
        path_lower = path.lower()
        if 'windows\\system32' in path_lower or \
           'windows\\syswow64' in path_lower or \
           'program files' in path_lower:
            return "System Service"
        return "User Application"
    except Exception:
        return "-"

# ── Descrizione file (FIX: struttura corretta di GetFileVersionInfo) ───────
def get_file_description(path):
    if not path or path == "-":
        return "-"
    try:
        import win32api
        info = win32api.GetFileVersionInfo(path, '\\StringFileInfo')
        # info è un dict con chiavi tipo '040904b0'
        for lang_cp, string_info in info.items():
            desc = string_info.get('FileDescription', '')
            if desc:
                return desc
        return "-"
    except Exception:
        return "-"

# ── Uptime processo ────────────────────────────────────────────────────────
def format_uptime(create_time_epoch):
    try:
        uptime = time.time() - create_time_epoch
        if uptime < 0:
            return "-"
        mins, secs = divmod(int(uptime), 60)
        hours, mins = divmod(mins, 60)
        days, hours = divmod(hours, 24)
        if days:
            return f"{days}d {hours}h"
        elif hours:
            return f"{hours}h {mins}m"
        else:
            return f"{mins}m {secs}s"
    except Exception:
        return "-"

# ── Raccolta connessioni ───────────────────────────────────────────────────
def get_connections():
    try:
        conns = psutil.net_connections(kind='inet')
    except psutil.AccessDenied:
        return []

    seen   = set()
    result = []

    for conn in conns:
        key = (conn.pid, conn.type, conn.laddr, conn.raddr, conn.status)
        if key in seen:
            continue
        seen.add(key)

        pid         = conn.pid or -1
        name        = "-"
        exe         = "-"
        tipo        = "-"
        description = "-"
        parent_pid  = "-"
        uptime      = "-"
        user        = "-"

        if pid != -1:
            try:
                proc   = psutil.Process(pid)
                name   = proc.name()
                user   = proc.username()
                uptime = format_uptime(proc.create_time())
                try:
                    parent     = proc.parent()
                    parent_pid = parent.pid if parent else "-"
                except Exception:
                    parent_pid = "-"
                try:
                    exe         = proc.exe()
                    tipo        = classify_process_type(exe)
                    description = get_file_description(exe)
                except (psutil.AccessDenied, Exception):
                    exe         = "-"
                    tipo        = "-"
                    description = "-"
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                name = "N/A"

        proto  = "TCP" if conn.type == socket.SOCK_STREAM else "UDP"
        laddr  = str(conn.laddr.port) if conn.laddr else "-"
        raddr  = f"{conn.raddr.ip}:{conn.raddr.port}" if conn.raddr else "-"
        status = conn.status if conn.status else "-"

        result.append({
            "parent_pid":     parent_pid,
            "pid":            pid,
            "process":        name,
            "uptime":         uptime,
            "user":           user,
            "description":    tipo,
            "exe_path":       exe,
            "protocol":       proto,
            "local_address":  laddr,
            "remote_address": raddr,
            "status":         status,
            "killable":       True
        })

    result.sort(key=lambda x: (x['process'].lower(), x['pid']))
    return result

# ── Routes ─────────────────────────────────────────────────────────────────
@app.route('/')
def index():
    return render_template('index.html', csrf_token=CSRF_TOKEN)

@app.route('/connections')
def connections():
    return jsonify(get_connections())

@app.route('/kill/<int:pid>', methods=['POST'])
def kill_process(pid):
    # Validazione PID
    if pid <= 0:
        return jsonify({"status": "error", "message": "PID non valido."}), 400

    # Verifica CSRF token
    token = request.headers.get('X-CSRF-Token', '')
    if not secrets.compare_digest(token, CSRF_TOKEN):
        abort(403)

    # Blocca PID di sistema critici (PID 0, 4 su Windows sono System/Idle)
    PROTECTED_PIDS = {0, 4}
    if pid in PROTECTED_PIDS:
        return jsonify({"status": "error", "message": f"PID {pid} è un processo di sistema protetto."}), 403

    try:
        proc = psutil.Process(pid)
        proc_name = proc.name()
        proc.terminate()
        return jsonify({"status": "success", "message": f"Processo '{proc_name}' (PID {pid}) terminato."})
    except psutil.NoSuchProcess:
        return jsonify({"status": "error", "message": f"PID {pid} non trovato (già terminato?)."}), 404
    except psutil.AccessDenied:
        return jsonify({"status": "error", "message": f"Accesso negato per PID {pid}. Eseguire come Amministratore."}), 403
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500
        
@app.route('/shutdown', methods=['POST'])
def shutdown():
    token = request.headers.get('X-CSRF-Token', '')
    if not secrets.compare_digest(token, CSRF_TOKEN):
        abort(403)
    def stop():
        time.sleep(0.5)
        os.kill(os.getpid(), 9)
    threading.Thread(target=stop, daemon=True).start()
    return jsonify({"status": "success", "message": "Server in chiusura..."})

# ── Entry point ────────────────────────────────────────────────────────────
if __name__ == '__main__':
    import webbrowser
    # Sopprimi output Flask/Werkzeug quando si gira come exe windowless
    if getattr(sys, 'frozen', False):
        sys.stdout = open(os.devnull, 'w')
        sys.stderr = open(os.devnull, 'w')
    import logging
    log = logging.getLogger('werkzeug')
    log.setLevel(logging.ERROR)
    webbrowser.open("http://127.0.0.1:5000")
    app.run(host='127.0.0.1', port=5000, debug=False)
