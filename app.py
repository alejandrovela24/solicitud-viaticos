from flask import Flask, render_template, request, jsonify, session, redirect
import json
import smtplib
import ssl
import os
import threading
import webbrowser
import secrets
from functools import wraps
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from datetime import datetime

app = Flask(__name__)
# Nueva clave aleatoria en cada arranque: todas las sesiones se invalidan al reiniciar
app.secret_key = os.urandom(32)
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Strict'

SESSION_MAX_HOURS = 8   # sesion expira tras 8 horas aunque el browser siga abierto

BASE_DIR    = os.path.dirname(os.path.abspath(__file__))
CONFIG_FILE = os.path.join(BASE_DIR, 'config.json')
SENT_DIR    = os.path.join(BASE_DIR, 'sent')
SENT_LOG    = os.path.join(SENT_DIR, 'log.json')
os.makedirs(SENT_DIR, exist_ok=True)

DEFAULT_CONFIG = {
    "smtp": {
        "server":   "smtp.telconet.ec",
        "port":     465,
        "security": "ssl"
        # username y password NUNCA se guardan en disco
    },
    "sender": {
        "name": ""
        # email viene siempre de la sesion activa
    },
    "recipients": {
        "jefatura_list": [],
        "cc_fixed":      []
    },
    "expense_items": [
        {"name": "HOSPEDAJE", "unit_value": 25, "has_pax": True,  "auto_calc": True},
        {"name": "DESAYUNO",  "unit_value": 5,  "has_pax": True,  "auto_calc": True},
        {"name": "ALMUERZO",  "unit_value": 5,  "has_pax": True,  "auto_calc": True},
        {"name": "MERIENDA",  "unit_value": 15, "has_pax": True,  "auto_calc": True},
        {"name": "PEAJES",    "unit_value": 1,  "has_pax": False, "auto_calc": False}
    ]
}

# ============================================================
# SESIONES EN MEMORIA — credenciales nunca tocan el disco
# ============================================================
_sessions      = {}          # { sid: {username, password} }
_sessions_lock = threading.Lock()

def _sess_create(username: str, password: str) -> str:
    sid = secrets.token_urlsafe(32)
    with _sessions_lock:
        _sessions[sid] = {
            'username':   username,
            'password':   password,
            'created_at': datetime.now()
        }
    return sid

def _sess_get(sid: str):
    with _sessions_lock:
        return _sessions.get(sid)

def _sess_destroy(sid: str):
    with _sessions_lock:
        _sessions.pop(sid, None)

def get_auth():
    """Devuelve {username, password} de la sesion activa, o None si no existe o expiró."""
    sid = session.get('sid')
    if not sid:
        return None
    data = _sess_get(sid)
    if not data:
        return None
    # Verificar expiración por tiempo
    age = (datetime.now() - data['created_at']).total_seconds() / 3600
    if age > SESSION_MAX_HOURS:
        _sess_destroy(sid)
        session.clear()
        return None
    return data

def require_auth(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not get_auth():
            if request.is_json:
                return jsonify({'ok': False, 'msg': 'Sesion expirada. Vuelva a iniciar sesion.', 'redirect': '/'}), 401
            return redirect('/')
        return f(*args, **kwargs)
    return decorated


# ============================================================
# CONFIG (sin credenciales)
# ============================================================
def load_config():
    if os.path.exists(CONFIG_FILE):
        try:
            with open(CONFIG_FILE, 'r', encoding='utf-8') as f:
                stored = json.load(f)
            cfg = json.loads(json.dumps(DEFAULT_CONFIG))
            cfg.update(stored)
            # Eliminar credenciales si alguien las coló manualmente
            cfg['smtp'].pop('username', None)
            cfg['smtp'].pop('password', None)
            return cfg
        except Exception:
            pass
    return json.loads(json.dumps(DEFAULT_CONFIG))


def save_config(cfg):
    # Nunca persistir credenciales
    safe = json.loads(json.dumps(cfg))
    safe['smtp'].pop('username', None)
    safe['smtp'].pop('password', None)
    safe['sender'].pop('email', None)
    with open(CONFIG_FILE, 'w', encoding='utf-8') as f:
        json.dump(safe, f, ensure_ascii=False, indent=2)


# ============================================================
# SMTP (inyecta credenciales de sesion en tiempo de ejecucion)
# ============================================================
def get_smtp_conn(server, port, security, username, password):
    if security == 'ssl':
        ctx  = ssl.create_default_context()
        conn = smtplib.SMTP_SSL(server, port, context=ctx, timeout=15)
    else:
        conn = smtplib.SMTP(server, port, timeout=15)
        if security == 'starttls':
            conn.ehlo()
            conn.starttls()
            conn.ehlo()
    conn.login(username, password)
    return conn


def get_smtp_conn_from_cfg(cfg, auth):
    return get_smtp_conn(
        cfg['smtp']['server'],
        int(cfg['smtp']['port']),
        cfg['smtp'].get('security', 'starttls'),
        auth['username'],
        auth['password']
    )


# ============================================================
# RUTAS — AUTH
# ============================================================
@app.route('/')
def index():
    if not get_auth():
        cfg = load_config()
        smtp_ok = bool(cfg['smtp'].get('server'))
        return render_template('login.html', smtp_configured=smtp_ok)
    return render_template('index.html')


@app.route('/login', methods=['POST'])
def login():
    data     = request.get_json()
    username = data.get('username', '').strip()
    password = data.get('password', '')

    if not username or not password:
        return jsonify({'ok': False, 'msg': 'Ingrese correo y contraseña'})

    cfg = load_config()
    if not cfg['smtp'].get('server'):
        return jsonify({'ok': False, 'msg': 'El servidor SMTP no está configurado todavía'})

    try:
        conn = get_smtp_conn(
            cfg['smtp']['server'],
            int(cfg['smtp']['port']),
            cfg['smtp'].get('security', 'starttls'),
            username,
            password
        )
        conn.quit()
    except smtplib.SMTPAuthenticationError:
        return jsonify({'ok': False, 'msg': 'Credenciales incorrectas'})
    except smtplib.SMTPConnectError:
        return jsonify({'ok': False, 'msg': 'No se pudo conectar al servidor SMTP'})
    except Exception as e:
        return jsonify({'ok': False, 'msg': f'Error SMTP: {str(e)}'})

    sid = _sess_create(username, password)
    session['sid'] = sid
    session.permanent = False
    return jsonify({'ok': True, 'username': username})


@app.route('/logout', methods=['POST'])
def logout():
    sid = session.get('sid')
    if sid:
        _sess_destroy(sid)
    session.clear()
    return jsonify({'ok': True})


# ============================================================
# RUTAS — SETUP SMTP (sin auth, solo server/port/security)
# ============================================================
@app.route('/api/smtp-status', methods=['GET'])
def smtp_status():
    cfg = load_config()
    return jsonify({'configured': bool(cfg['smtp'].get('server'))})


@app.route('/api/setup-smtp', methods=['POST'])
def setup_smtp():
    """Guarda solo server/port/security — sin credenciales. No requiere sesion."""
    data = request.get_json()
    cfg  = load_config()
    cfg['smtp']['server']   = data.get('server', '').strip()
    cfg['smtp']['port']     = int(data.get('port', 587))
    cfg['smtp']['security'] = data.get('security', 'starttls')
    save_config(cfg)
    return jsonify({'ok': True, 'msg': 'Configuracion SMTP guardada'})


# ============================================================
# RUTAS — API (requieren sesion)
# ============================================================
@app.route('/api/config', methods=['GET'])
@require_auth
def api_get_config():
    auth = get_auth()
    cfg  = load_config()
    # Devolver config sin credenciales; agregar email de sesion para display
    cfg['session_username'] = auth['username']
    return jsonify(cfg)


@app.route('/api/config', methods=['POST'])
@require_auth
def api_save_config():
    data = request.get_json()
    cfg  = load_config()

    # SMTP: solo server/port/security (nunca username/password)
    cfg['smtp']['server']   = data['smtp']['server'].strip()
    cfg['smtp']['port']     = int(data['smtp']['port'])
    cfg['smtp']['security'] = data['smtp'].get('security', 'starttls')

    # Remitente: solo nombre display; email viene de la sesion
    cfg['sender']['name'] = data['sender']['name'].strip()

    cfg['recipients'] = {
        'jefatura_list': data['recipients'].get('jefatura_list', []),
        'cc_fixed':      data['recipients'].get('cc_fixed', [])
    }
    if 'expense_items' in data:
        cfg['expense_items'] = data['expense_items']

    save_config(cfg)
    return jsonify({'ok': True, 'msg': 'Configuración guardada correctamente'})


@app.route('/api/test-smtp', methods=['POST'])
@require_auth
def api_test_smtp():
    auth = get_auth()
    cfg  = load_config()
    try:
        conn = get_smtp_conn_from_cfg(cfg, auth)
        conn.quit()
        return jsonify({'ok': True, 'msg': f'Conexión SMTP exitosa como {auth["username"]}'})
    except Exception as e:
        return jsonify({'ok': False, 'msg': str(e)})


@app.route('/api/send', methods=['POST'])
@require_auth
def api_send():
    auth = get_auth()
    data = request.get_json()
    cfg  = load_config()

    if not cfg['smtp'].get('server'):
        return jsonify({'ok': False, 'msg': 'Configure el servidor SMTP primero'})

    try:
        to_email = data['to_email'].strip()
        subject  = data['subject'].strip()

        sender_name  = cfg['sender'].get('name') or auth['username']
        sender_email = auth['username']

        html_body = build_email_html(data, sender_name, sender_email)

        msg = MIMEMultipart('alternative')
        msg['Subject'] = subject
        msg['From']    = f"{sender_name} <{sender_email}>"
        msg['To']      = to_email

        cc_list = cfg['recipients'].get('cc_fixed', [])
        if cc_list:
            msg['Cc'] = ', '.join(cc_list)

        msg.attach(MIMEText(html_body, 'html', 'utf-8'))

        recipients = [to_email] + cc_list
        conn = get_smtp_conn_from_cfg(cfg, auth)
        conn.sendmail(sender_email, recipients, msg.as_string())
        conn.quit()

        # Guardar prueba de envio
        filename = _record_sent(html_body, data, sender_email)

        cc_info = f' (CC: {len(cc_list)})' if cc_list else ''
        return jsonify({'ok': True, 'msg': f'Correo enviado a {to_email}{cc_info}', 'filename': filename})

    except Exception as e:
        return jsonify({'ok': False, 'msg': str(e)})


# ============================================================
# HISTORIAL DE ENVIOS
# ============================================================
def _load_log() -> list:
    if os.path.exists(SENT_LOG):
        try:
            with open(SENT_LOG, 'r', encoding='utf-8') as f:
                return json.load(f)
        except Exception:
            pass
    return []


def _save_log(entries: list):
    with open(SENT_LOG, 'w', encoding='utf-8') as f:
        json.dump(entries, f, ensure_ascii=False, indent=2)


def _record_sent(html: str, data: dict, sender_email: str) -> str:
    """Guarda el HTML y agrega entrada al log. Devuelve el nombre del archivo."""
    ts       = datetime.now()
    ts_str   = ts.strftime('%Y%m%d_%H%M%S')
    filename = f"{ts_str}.html"
    filepath = os.path.join(SENT_DIR, filename)

    with open(filepath, 'w', encoding='utf-8') as f:
        f.write(html)

    travelers = [t['name'] for t in data.get('travelers', [])]
    total = sum(
        float(td.get('value', 0) or 0)
        for exp in data.get('expenses', [])
        for td in exp.get('traveler_data', [])
    )

    entry = {
        'id':          ts_str,
        'timestamp':   ts.strftime('%d/%m/%Y %H:%M:%S'),
        'sent_by':     sender_email,
        'to_email':    data.get('to_email', ''),
        'to_name':     f"{data.get('to_title','')} {data.get('to_name','')}".strip(),
        'subject':     data.get('subject', ''),
        'destination': data.get('destination', ''),
        'departure':   data.get('departure_date', ''),
        'return_date': data.get('arrival_date', ''),
        'travelers':   travelers,
        'total':       round(total, 2),
        'filename':    filename
    }

    log = _load_log()
    log.insert(0, entry)   # mas reciente primero
    _save_log(log)
    return filename


@app.route('/api/sent', methods=['GET'])
@require_auth
def api_sent_list():
    return jsonify(_load_log())


@app.route('/api/sent-folder', methods=['POST'])
@require_auth
def api_open_sent_folder():
    import subprocess
    subprocess.Popen(['explorer', SENT_DIR])
    return jsonify({'ok': True})


@app.route('/api/sent/<filename>', methods=['GET'])
@require_auth
def api_sent_file(filename):
    # Validar que el nombre no tenga path traversal
    safe = os.path.basename(filename)
    if not safe.endswith('.html'):
        return ('Not found', 404)
    filepath = os.path.join(SENT_DIR, safe)
    if not os.path.exists(filepath):
        return ('Not found', 404)
    with open(filepath, 'r', encoding='utf-8') as f:
        content = f.read()
    from flask import Response
    return Response(content, mimetype='text/html')


# ============================================================
# CONSTRUCCION DEL EMAIL
# ============================================================
def get_greeting():
    h = datetime.now().hour
    if h < 12: return "días"
    if h < 19: return "tardes"
    return "noches"


def build_email_html(data, sender_name, sender_email):
    travelers = data['travelers']
    expenses  = data['expenses']

    names = [t['name'] for t in travelers]
    if len(names) == 1:
        names_str = names[0]
    elif len(names) == 2:
        names_str = f"{names[0]} y {names[1]}"
    else:
        names_str = ', '.join(names[:-1]) + ' y ' + names[-1]

    to_title = data.get('to_title', '').strip()
    to_name  = data['to_name'].strip()
    greeting_name = f"{to_title} {to_name}".strip() if to_title else to_name
    plural   = len(travelers) > 1

    dest     = data['destination']
    topic    = data['topic']
    dep_date = data['departure_date']
    dep_time = data['departure_time']
    arr_date = data['arrival_date']
    arr_time = data['arrival_time']

    th_travelers = ''.join(
        f'<th colspan="3" style="background:#1a3a6b;color:white;padding:8px 12px;'
        f'border:1px solid #7a9ac0;text-align:center;font-size:12px;">'
        f'{t["name"].upper()}</th>'
        for t in travelers
    )
    th_sub = ''.join(
        f'<th style="background:#d0daea;color:#333;padding:6px 10px;'
        f'border:1px solid #bbb;font-size:11px;text-align:center;">{col}</th>'
        for _ in travelers for col in ['CANTIDAD', 'Pax', 'VALOR']
    )

    rows   = ''
    totals = [0.0] * len(travelers)
    for exp in expenses:
        rows += '<tr>'
        rows += (f'<td style="border:1px solid #ccc;padding:6px 10px;font-weight:700;">'
                 f'{exp["name"]}</td>')
        rows += (f'<td style="border:1px solid #ccc;padding:6px 10px;text-align:center;">'
                 f'{exp["unit_value"]}</td>')
        for i, _ in enumerate(travelers):
            td  = exp['traveler_data'][i] if i < len(exp['traveler_data']) else {}
            val = float(td.get('value', 0) or 0)
            totals[i] += val
            rows += f'<td style="border:1px solid #ccc;padding:6px 10px;text-align:center;">{td.get("qty",0)}</td>'
            rows += f'<td style="border:1px solid #ccc;padding:6px 10px;text-align:center;">{td.get("pax","N/A")}</td>'
            rows += (f'<td style="border:1px solid #ccc;padding:6px 10px;text-align:center;'
                     f'font-weight:600;color:#1a3a6b;">{val:.2f}</td>')
        rows += '</tr>'

    total_cells = ''.join(
        f'<td colspan="3" style="border:1px solid #ccc;padding:8px 10px;text-align:center;'
        f'font-weight:700;font-size:14px;background:#e8f0fb;">{t:.2f}</td>'
        for t in totals
    )

    return f"""<!DOCTYPE html>
<html><head><meta charset="utf-8"></head>
<body style="font-family:Arial,sans-serif;font-size:13px;color:#222;max-width:960px;margin:0 auto;padding:20px;">
  <p>Estimado/a {greeting_name},</p>
  <p>Buenas {get_greeting()}, por favor su gentil ayuda autorizando los vi&aacute;ticos para
  <strong>{names_str}</strong>, instructor{"es" if plural else ""} de TelcoU que
  viajar&aacute;{"n" if plural else ""} a las <strong>{dest}</strong> a rendir la capacitaci&oacute;n de
  &ldquo;<em>{topic}</em>&rdquo;, sin m&aacute;s que a&ntilde;adir doy gracias por su gentil atenci&oacute;n.</p>
  <p>Su ayuda acreditando los vi&aacute;ticos solicitados a la cuenta de <strong>{names_str}</strong></p>
  <hr style="border:none;border-top:1px solid #ddd;margin:18px 0;">
  <p style="line-height:1.8;">
    <strong>TEMA A TRATAR EN LAS {dest.upper()}:</strong><br>
    <strong>{topic.upper()}</strong><br>
    SALIDA: {dep_date} en el horario de {dep_time}<br>
    LLEGADA: {arr_date} en el horario de {arr_time}
  </p>
  <table style="border-collapse:collapse;margin-top:20px;">
    <thead>
      <tr>
        <th rowspan="2" style="background:#1a3a6b;color:white;padding:8px 12px;border:1px solid #7a9ac0;white-space:nowrap;">DETALLE</th>
        <th rowspan="2" style="background:#1a3a6b;color:white;padding:8px 12px;border:1px solid #7a9ac0;white-space:nowrap;">VALOR<br>UNITARIO</th>
        {th_travelers}
      </tr>
      <tr>{th_sub}</tr>
    </thead>
    <tbody>
      {rows}
      <tr>
        <td colspan="2" style="border:1px solid #ccc;padding:8px 10px;text-align:right;font-weight:700;">TOTAL</td>
        {total_cells}
      </tr>
    </tbody>
  </table>
  <br>
  <p>Atentamente,<br>
  <strong>{sender_name}</strong><br>
  <span style="color:#555;">{sender_email}</span></p>
</body></html>"""


# ============================================================
# ARRANQUE
# ============================================================
def _open_browser():
    import time
    time.sleep(1.5)
    webbrowser.open('http://127.0.0.1:5000')


def _purge_credentials_from_disk():
    """Elimina credenciales del config.json si quedaron de versiones anteriores."""
    if not os.path.exists(CONFIG_FILE):
        return
    try:
        with open(CONFIG_FILE, 'r', encoding='utf-8') as f:
            cfg = json.load(f)
        dirty = False
        for field in ('username', 'password'):
            if field in cfg.get('smtp', {}):
                cfg['smtp'].pop(field)
                dirty = True
        if 'email' in cfg.get('sender', {}):
            cfg['sender'].pop('email')
            dirty = True
        if dirty:
            with open(CONFIG_FILE, 'w', encoding='utf-8') as f:
                json.dump(cfg, f, ensure_ascii=False, indent=2)
            print("  [SEGURIDAD] Credenciales antiguas eliminadas de config.json")
    except Exception:
        pass


if __name__ == '__main__':
    _purge_credentials_from_disk()
    threading.Thread(target=_open_browser, daemon=True).start()
    print("=" * 50)
    print("  Envio de Viaticos - TelcoNet")
    print("  http://127.0.0.1:5000")
    print("  Credenciales: solo en memoria (nunca en disco)")
    print("  Presione Ctrl+C para detener")
    print("=" * 50)
    app.run(debug=False, host='127.0.0.1', port=5000)
