import hmac
import ipaddress
import json
import os
import re
import secrets
import shutil
import socket
import sqlite3
import subprocess
import threading
import time
from datetime import datetime, timedelta
from functools import wraps
from io import BytesIO
from urllib.parse import urlparse

import requests
import urllib3
from dotenv import load_dotenv
from flask import Flask, abort, jsonify, redirect, render_template, request, send_file, session, url_for
from werkzeug.middleware.proxy_fix import ProxyFix

from vpn_manager import vpn_manager

# Загрузка переменных окружения из .env
load_dotenv()

# Загрузка конфигурации
CONFIG_PATH = os.getenv("OPENVPN_WEB_CONFIG", "/app/data/config.json")
config = {
    "auth_mode": "central",  # "central" или "standalone"
    "standalone_admin_user": "admin",
    "standalone_admin_password": "admin123",
    "secret_key": "default-secret-key-32-chars-long-please-change",
    "central_auth_url": "http://127.0.0.1:5001",
    "node_api_token": "default-token",
    "node_name": socket.gethostname(),
    "bind_host": "0.0.0.0",
    "bind_port": 5000,
    "verify_ssl": True,
    # Настройки Wintun и dev-node
    "dev_node_enabled": True,
    "dev_node_name": os.getenv("DEV_NODE_NAME", os.getenv("DEV_NODE_PREFIX", "VPN-ADAPTER")),
    "dev_node_prefix": os.getenv("DEV_NODE_NAME", os.getenv("DEV_NODE_PREFIX", "VPN-ADAPTER")),
    "dev_node_mode": "common",
    "configs_dir": os.getenv("CONFIGS_DIR", "./data/configs"),
    # Настройки ролей администраторов ноды
    "admin_users": [],
    "admin_group": "",
    # Защищенные инфраструктурные клиенты и IP (доступны для изменения/отзыва только admin)
    "protected_clients": [
        "itsg-office",
        "itsg-zabbix",
        "itsg-dockers",
        "itsg-nginx-internal",
        "itsg-nginx-external",
        "itsg-netbird-sso",
    ],
    "protected_ips": ["10.127.8.2", "10.127.8.3", "10.127.8.63"],
}

if os.path.exists(CONFIG_PATH):
    try:
        with open(CONFIG_PATH, "r", encoding="utf-8") as f:
            file_config = json.load(f)
            if isinstance(file_config, dict):
                if "bind_port" in file_config:
                    file_config["bind_port"] = int(file_config["bind_port"])
                if "verify_ssl" in file_config and isinstance(file_config["verify_ssl"], str):
                    file_config["verify_ssl"] = file_config["verify_ssl"].lower() == "true"
                config.update(file_config)
    except Exception as e:
        print(f"Error loading config: {e}")

# Поддержка переменных окружения (Docker/Systemd/.env)
if os.getenv("AUTH_MODE"):
    config["auth_mode"] = os.getenv("AUTH_MODE").lower().strip()
if os.getenv("STANDALONE_ADMIN_USER"):
    config["standalone_admin_user"] = os.getenv("STANDALONE_ADMIN_USER").strip()
if os.getenv("STANDALONE_ADMIN_PASSWORD"):
    config["standalone_admin_password"] = os.getenv("STANDALONE_ADMIN_PASSWORD")
if os.getenv("SECRET_KEY"):
    config["secret_key"] = os.getenv("SECRET_KEY")
if os.getenv("CENTRAL_AUTH_URL"):
    config["central_auth_url"] = os.getenv("CENTRAL_AUTH_URL")
if os.getenv("NODE_API_TOKEN"):
    config["node_api_token"] = os.getenv("NODE_API_TOKEN")
if os.getenv("NODE_NAME"):
    config["node_name"] = os.getenv("NODE_NAME")
if os.getenv("BIND_HOST"):
    config["bind_host"] = os.getenv("BIND_HOST")
if os.getenv("BIND_PORT"):
    config["bind_port"] = int(os.getenv("BIND_PORT"))
if os.getenv("VERIFY_SSL"):
    config["verify_ssl"] = os.getenv("VERIFY_SSL").lower() == "true"

if not config.get("verify_ssl", True):
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

if "dev_node_enabled" not in config:
    config["dev_node_enabled"] = True
if "dev_node_name" not in config:
    config["dev_node_name"] = "client"
if "dev_node_prefix" not in config:
    config["dev_node_prefix"] = config["dev_node_name"]
if "dev_node_mode" not in config:
    config["dev_node_mode"] = "common"
if os.getenv("CONFIGS_DIR"):
    config["configs_dir"] = os.getenv("CONFIGS_DIR")

# Список администраторов ноды из .env
admin_users_raw = os.getenv("ADMIN_USERS") or os.getenv("OPENVPN_ADMIN_USERS") or ""
if admin_users_raw:
    config["admin_users"] = [u.strip().lower() for u in admin_users_raw.split(",") if u.strip()]
elif isinstance(config.get("admin_users"), str):
    config["admin_users"] = [u.strip().lower() for u in config["admin_users"].split(",") if u.strip()]
elif isinstance(config.get("admin_users"), list):
    config["admin_users"] = [str(u).strip().lower() for u in config["admin_users"] if str(u).strip()]

if os.getenv("ADMIN_GROUP"):
    config["admin_group"] = os.getenv("ADMIN_GROUP").strip()
elif os.getenv("OPENVPN_ADMIN_GROUP"):
    config["admin_group"] = os.getenv("OPENVPN_ADMIN_GROUP").strip()

protected_clients_raw = os.getenv("PROTECTED_CLIENTS") or ""
if protected_clients_raw:
    config["protected_clients"] = [c.strip().lower() for c in protected_clients_raw.split(",") if c.strip()]
else:
    config["protected_clients"] = [str(c).strip().lower() for c in config.get("protected_clients", []) if str(c).strip()]

protected_ips_raw = os.getenv("PROTECTED_IPS") or ""
if protected_ips_raw:
    config["protected_ips"] = [ip.strip() for ip in protected_ips_raw.split(",") if ip.strip()]
else:
    config["protected_ips"] = [str(ip).strip() for ip in config.get("protected_ips", []) if str(ip).strip()]

# Автогенерация secret_key при первом старте
if config.get("secret_key") == "default-secret-key-32-chars-long-please-change" or not config.get("secret_key"):
    config["secret_key"] = secrets.token_hex(32)
    try:
        cfg_dir = os.path.dirname(CONFIG_PATH)
        if cfg_dir:
            os.makedirs(cfg_dir, exist_ok=True)
        with open(CONFIG_PATH, "w", encoding="utf-8") as f:
            json.dump(config, f, indent=2)
        try:
            os.chmod(CONFIG_PATH, 0o600)
        except OSError:
            pass
        print(f"AUTO-CONFIG: Generated secure random secret_key and saved to {CONFIG_PATH}")
    except Exception as e:
        print(f"Error saving auto-generated secret key: {e}")

if config.get("node_api_token") == "default-token" and config.get("auth_mode") == "central":
    print("*" * 60)
    print("WARNING: Node is using default 'node_api_token' with Central Auth!")
    print("Please set a secure shared token in config.json that matches the Auth Server.")
    print("*" * 60)

NODE_NAME = config["node_name"]
SESSION_LIFETIME_HOURS = max(1, int(os.getenv("SESSION_LIFETIME_HOURS", "12")))
TRUST_PROXY = str(os.getenv("TRUST_PROXY", "true")).lower() in ["true", "1", "yes"]

app = Flask(__name__)
app.secret_key = config["secret_key"]
app.config["PREFERRED_URL_SCHEME"] = os.getenv("PREFERRED_URL_SCHEME", "https")
if TRUST_PROXY:
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_port=1, x_prefix=1)

app.config.update(
    SESSION_COOKIE_NAME=os.getenv("SESSION_COOKIE_NAME", "vpn_session"),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=str(os.getenv("SESSION_COOKIE_SECURE", "false")).lower() == "true",
    PERMANENT_SESSION_LIFETIME=timedelta(hours=SESSION_LIFETIME_HOURS),
    MAX_CONTENT_LENGTH=int(os.getenv("MAX_CONTENT_LENGTH", 2 * 1024 * 1024)),
)


def get_csrf_token():
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_hex(32)
        session["csrf_token"] = token
    return token


@app.context_processor
def inject_security_context():
    return {"csrf_token": get_csrf_token()}


def get_json_dict():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return None
    return data


def get_str_field(data, key, default="", max_len=256):
    if key not in data or data.get(key) is None:
        return default
    val = data.get(key)
    if not isinstance(val, str):
        return None
    if len(val) > max_len:
        return None
    return val


@app.before_request
def enforce_csrf_and_origin():
    if request.method not in ("POST", "PUT", "PATCH", "DELETE"):
        return None

    origin = request.headers.get("Origin")
    if origin:
        parsed = urlparse(origin)
        if parsed.netloc and parsed.netloc.lower() != request.host.lower():
            return jsonify({"error": "Forbidden: invalid request origin"}), 403
    else:
        referer = request.headers.get("Referer")
        if referer:
            parsed = urlparse(referer)
            if parsed.netloc and parsed.netloc.lower() != request.host.lower():
                return jsonify({"error": "Forbidden: invalid request referer"}), 403

    expected_token = session.get("csrf_token")
    provided_token = request.headers.get("X-CSRF-Token", "")
    if not expected_token or not isinstance(provided_token, str) or not hmac.compare_digest(provided_token, expected_token):
        return jsonify({"error": "Forbidden: invalid or missing CSRF token"}), 403
    return None


@app.after_request
def add_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline'; "
        "font-src 'self'; "
        "img-src 'self' data:; "
        "object-src 'none'; "
        "base-uri 'self'; "
        "frame-ancestors 'none';"
    )
    return response


# Универсальный middleware для поддержки подпутей (subpath)
class SubpathMiddleware(object):
    def __init__(self, app, prefix=""):
        self.app = app
        self.prefix = prefix

    def __call__(self, environ, start_response):
        raw_script_name = environ.get("HTTP_X_SCRIPT_NAME", self.prefix) if TRUST_PROXY else self.prefix
        if raw_script_name and re.match(r"^/[a-zA-Z0-9/_-]{1,64}$", raw_script_name):
            script_name = raw_script_name.rstrip("/")
            environ["SCRIPT_NAME"] = script_name
            path_info = environ.get("PATH_INFO", "")
            if path_info.startswith(script_name):
                environ["PATH_INFO"] = path_info[len(script_name):]
        return self.app(environ, start_response)


app.wsgi_app = SubpathMiddleware(app.wsgi_app, prefix="")

EASY_RSA_DIR = os.getenv("EASY_RSA_DIR", "/app/data/easy-rsa")
OUTPUT_DIR = os.getenv("OUTPUT_DIR", "/app/data/clients")
CONFIGS_DIR = os.getenv("CONFIGS_DIR", config.get("configs_dir", "/app/data/clients"))
CLIENT_COMMON = os.getenv("CLIENT_COMMON", "/app/data/server/client-common.txt")
INDEX_FILE = os.getenv("INDEX_FILE", f"{EASY_RSA_DIR}/pki/index.txt")
OPENVPN_SERVICE = os.getenv("OPENVPN_SERVICE", "openvpn")

NODE_DB = os.getenv("DATABASE_PATH", "/app/data/node.db")

CCD_DIR = os.getenv("CCD_DIR", "/app/data/server/ccd")
SERVER_CONF = os.getenv("SERVER_CONF", "/app/data/server/server.conf")
IPP_FILE = os.getenv("IPP_FILE", "/app/data/server/ipp.txt")
STATUS_LOG = os.getenv("STATUS_LOG", "/app/data/openvpn-status.log")

EASYRSA_LOCK = threading.Lock()

RESERVED_CLIENT_NAMES = {
    "server",
    "ca",
    "default",
    "crl",
    "dh",
    "ta",
    "tc",
    "client",
    "index",
    "serial",
}


def get_db_connection():
    conn = sqlite3.connect(NODE_DB, timeout=10.0)
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA busy_timeout=5000;")
    conn.row_factory = sqlite3.Row
    return conn


# Инициализация базы данных
def init_db():
    db_dir = os.path.dirname(NODE_DB)
    if db_dir:
        os.makedirs(db_dir, exist_ok=True)
    os.makedirs(CONFIGS_DIR, exist_ok=True)
    os.makedirs(OUTPUT_DIR, exist_ok=True)
    if CCD_DIR:
        os.makedirs(CCD_DIR, exist_ok=True)

    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS client_activity (
            common_name TEXT PRIMARY KEY,
            last_seen TIMESTAMP
        )
    """)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            username TEXT NOT NULL,
            action TEXT NOT NULL,
            details TEXT
        )
    """)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS rate_limits (
            rate_key TEXT NOT NULL,
            attempt_time REAL NOT NULL
        )
    """)
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_vpn_rate ON rate_limits (rate_key, attempt_time)")
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS vpn_clients_meta (
            client_name TEXT PRIMARY KEY,
            ip_address TEXT,
            created_by TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            platform TEXT DEFAULT 'windows',
            dev_node TEXT,
            status TEXT DEFAULT 'Active'
        )
    """)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            role TEXT NOT NULL DEFAULT 'operator',
            display_name TEXT,
            auth_source TEXT NOT NULL DEFAULT 'central',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            last_login TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)
    conn.commit()

    # Миграция схемы для таблицы users при обновлении
    try:
        cursor.execute("PRAGMA table_info(users)")
        cols = {row[1] for row in cursor.fetchall()}
        if "display_name" not in cols:
            cursor.execute("ALTER TABLE users ADD COLUMN display_name TEXT")
        if "auth_source" not in cols:
            cursor.execute("ALTER TABLE users ADD COLUMN auth_source TEXT NOT NULL DEFAULT 'central'")
        if "last_login" not in cols:
            cursor.execute("ALTER TABLE users ADD COLUMN last_login TIMESTAMP DEFAULT CURRENT_TIMESTAMP")
        conn.commit()
    except Exception as e:
        print(f"User schema migration warning: {e}")

    conn.close()


init_db()


def sanitize_username(raw_user):
    if not isinstance(raw_user, str) or not raw_user:
        return None
    u = raw_user.strip()
    if not re.match(r"^[a-zA-Z0-9_.@-]{2,64}$", u):
        return None
    return u


def validate_client_name(raw_name):
    """
    Строгая валидация имени клиентского сертификата (Common Name):
    - Должно начинаться с буквы или цифры (защита от CLI-опций Easy-RSA с ведущего '-')
    - Только [a-zA-Z0-9_-], длина 1..64
    - Запрещены зарезервированные имена (server, ca, DEFAULT и др.)
    """
    if not isinstance(raw_name, str):
        return None, "Некорректный формат имени клиента"
    name = raw_name.strip()
    if not name:
        return None, "Имя клиента не может быть пустым"
    if not re.match(r"^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$", name):
        return None, "Имя клиента должно начинаться с буквы или цифры и содержать только латиницу, цифры, '_' и '-' (до 64 символов)"
    if name.lower() in RESERVED_CLIENT_NAMES:
        return None, f"Имя «{name}» зарезервировано системой и не может использоваться"
    return name, None


def validate_server_host(host):
    if not isinstance(host, str):
        return None, "Некорректный формат адреса сервера"
    host = host.strip()
    if not host or len(host) > 253:
        return None, "Адрес сервера (IP или домен) должен содержать от 1 до 253 символов"
    if any(ch in host for ch in ("\r", "\n", " ", "\t", '"', "'", ";", "#")):
        return None, "Адрес сервера содержит недопустимые символы"
    try:
        ipaddress.ip_address(host)
        return host, None
    except ValueError:
        pass
    if not re.match(r"^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$", host):
        return None, "Адрес сервера должен быть корректным IP-адресом или доменным именем"
    return host, None


def validate_dev_node_name(name):
    if not isinstance(name, str):
        return None, "Некорректный формат имени адаптера dev-node"
    name = name.strip()
    if not name:
        return None, "Имя адаптера dev-node не может быть пустым"
    if not re.match(r"^[a-zA-Z0-9][a-zA-Z0-9 _-]{0,63}$", name):
        return None, "Имя адаптера dev-node может содержать только латиницу, цифры, пробел, '_' и '-' (до 64 символов)"
    return name, None


def is_protected_client(client_name, ip_address=None):
    if client_name and client_name.lower() in set(config.get("protected_clients", [])):
        return True
    if ip_address and str(ip_address).strip() in set(config.get("protected_ips", [])):
        return True
    return False


# Синхронизация и кеширование пользователей ноды
def sync_node_user(username, central_role="operator", display_name=None, auth_source="central"):
    if not username:
        return "operator"
    clean_user = username.strip()
    short_login = clean_user.split("@")[0].split("\\")[-1].strip().lower()

    admin_users_all = set()
    for u in config.get("admin_users", []):
        u_clean = u.strip().lower()
        if u_clean:
            admin_users_all.add(u_clean)
            if "@" in u_clean:
                admin_users_all.add(u_clean.split("@")[0])
            elif "\\" in u_clean:
                admin_users_all.add(u_clean.split("\\")[-1])

    is_explicit_admin = clean_user.lower() in admin_users_all or short_login in admin_users_all
    disp_name = display_name or clean_user

    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        # Ищем строго в рамках того же auth_source, чтобы не перезаписать standalone-аккаунт
        cursor.execute(
            "SELECT id, username, role, display_name FROM users WHERE auth_source = ? AND LOWER(username) IN (?, ?)",
            (auth_source, clean_user.lower(), short_login),
        )
        existing = cursor.fetchone()
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        if not existing:
            initial_role = "admin" if (is_explicit_admin or central_role == "admin") else "operator"
            # Избегаем UNIQUE-конфликта с другим auth_source
            cursor.execute("SELECT id, auth_source FROM users WHERE LOWER(username) = ?", (clean_user.lower(),))
            collision = cursor.fetchone()
            target_username = f"{clean_user}@{auth_source}" if collision else clean_user
            cursor.execute(
                "INSERT INTO users (username, role, display_name, auth_source, last_login) VALUES (?, ?, ?, ?, ?)",
                (target_username, initial_role, disp_name, auth_source, now_str),
            )
            conn.commit()
            effective_role = initial_role
        else:
            effective_role = existing["role"]
            if is_explicit_admin:
                effective_role = "admin"
            cursor.execute(
                "UPDATE users SET role = ?, display_name = ?, last_login = ? WHERE id = ?",
                (effective_role, disp_name or existing["display_name"], now_str, existing["id"]),
            )
            conn.commit()
        conn.close()
        return effective_role
    except Exception as e:
        print(f"Error syncing node user: {e}")
        return "admin" if (is_explicit_admin or central_role == "admin") else "operator"


# Логирование действий пользователей (Audit Log)
def log_action(username, action, details=""):
    safe_user = re.sub(r"[^\w.@ -]", "", str(username or "unknown"))[:64] or "unknown"
    safe_details = str(details or "")[:500]
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute(
            "INSERT INTO audit_logs (username, action, details) VALUES (?, ?, ?)",
            (safe_user, action, safe_details),
        )
        cursor.execute("""
            DELETE FROM audit_logs
            WHERE id NOT IN (
                SELECT id FROM audit_logs
                ORDER BY id DESC
                LIMIT 1000
            )
        """)
        conn.commit()
        conn.close()
    except Exception as e:
        print(f"Error logging action: {e}")


# Ограничитель попыток входа
LOGIN_MAX_ATTEMPTS = 10
LOGIN_WINDOW_SECONDS = 300


def login_rate_limited(keys):
    if isinstance(keys, str):
        keys = [keys]
    now = time.time()
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("DELETE FROM rate_limits WHERE attempt_time < ?", (now - LOGIN_WINDOW_SECONDS,))
        limited = False
        for key in keys:
            if not key:
                continue
            cursor.execute(
                "SELECT COUNT(*) FROM rate_limits WHERE rate_key = ? AND attempt_time >= ?",
                (key, now - LOGIN_WINDOW_SECONDS),
            )
            if cursor.fetchone()[0] >= LOGIN_MAX_ATTEMPTS:
                limited = True
                break
        conn.commit()
        conn.close()
        return limited
    except Exception as e:
        print(f"Rate limit check error: {e}")
        return False


def register_failed_login(keys):
    if isinstance(keys, str):
        keys = [keys]
    now = time.time()
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        for key in keys:
            if key:
                cursor.execute("INSERT INTO rate_limits (rate_key, attempt_time) VALUES (?, ?)", (key, now))
        conn.commit()
        conn.close()
    except Exception as e:
        print(f"Register failed login error: {e}")


def clear_rate_limit(keys):
    if isinstance(keys, str):
        keys = [keys]
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        for key in keys:
            if key:
                cursor.execute("DELETE FROM rate_limits WHERE rate_key = ?", (key,))
        conn.commit()
        conn.close()
    except Exception as e:
        print(f"Clear rate limit error: {e}")


def _refresh_session_from_db():
    """
    Перепроверяет актуальную запись и роль пользователя в node.db на каждом запросе.
    Предотвращает сохранение прав admin после понижения роли или удаления записи.
    """
    if not session.get("logged_in"):
        return False
    username = session.get("username")
    auth_mode = session.get("auth_mode", "central")
    if not username:
        session.clear()
        return False
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute(
            "SELECT id, username, role, display_name FROM users WHERE LOWER(username) = LOWER(?) AND auth_source = ?",
            (username, auth_mode),
        )
        user = cursor.fetchone()
        conn.close()
        if not user:
            session.clear()
            return False
        session["role"] = user["role"]
        session["display_name"] = user["display_name"] or user["username"]
        return True
    except Exception as e:
        print(f"Session refresh error: {e}")
        return False


def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not _refresh_session_from_db():
            if request.is_json or request.path.startswith("/api/"):
                return jsonify({"error": "Unauthorized"}), 401
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return decorated_function


def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not _refresh_session_from_db():
            if request.is_json or request.path.startswith("/api/"):
                return jsonify({"error": "Unauthorized"}), 401
            return redirect(url_for("login"))
        if session.get("role") != "admin":
            if request.is_json or request.path.startswith("/api/"):
                return jsonify({"error": "Forbidden: Требуются права Администратора"}), 403
            abort(403)
        return f(*args, **kwargs)
    return decorated_function


def parse_openvpn_server_subnet():
    if os.path.exists(SERVER_CONF):
        try:
            with open(SERVER_CONF, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if line.startswith("server ") and not line.startswith("#"):
                        parts = line.split()
                        if len(parts) >= 3:
                            return parts[1], parts[2]
        except Exception as e:
            print(f"Error parsing server.conf subnet: {e}")
    return "10.8.0.0", "255.255.255.0"


def get_subnet_hosts():
    subnet_ip, netmask = parse_openvpn_server_subnet()
    try:
        network = ipaddress.IPv4Network(f"{subnet_ip}/{netmask}", strict=False)
        hosts = list(network.hosts())
        if len(hosts) > 1:
            return [str(ip) for ip in hosts[1:]]
        return [str(ip) for ip in hosts]
    except Exception as e:
        print(f"Error generating IP list from subnet: {e}")
    return [f"10.8.0.{i}" for i in range(2, 255)]


def get_static_ip_map():
    ip_map = {}
    if os.path.exists(IPP_FILE):
        try:
            with open(IPP_FILE, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if line:
                        parts = line.split(",")
                        if len(parts) >= 2:
                            ip_map[parts[0].lower()] = parts[1]
        except Exception as e:
            print(f"Error reading ipp.txt: {e}")

    if CCD_DIR and os.path.exists(CCD_DIR):
        try:
            for name in os.listdir(CCD_DIR):
                file_path = os.path.join(CCD_DIR, name)
                if os.path.isfile(file_path):
                    with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                        content = f.read()
                    match = re.search(r"ifconfig-push\s+([\d\.]+)\s+", content)
                    if match:
                        ip_map[name.lower()] = match.group(1)
        except Exception as e:
            print(f"Error reading CCD directory: {e}")

    return ip_map


def get_client_index_status(client_name):
    """
    Возвращает статус клиентского сертификата по index.txt:
    'Active', 'Revoked' или None (если сертификат не найден или это 'server').
    """
    if not client_name or client_name.lower() in RESERVED_CLIENT_NAMES:
        return None
    if not os.path.exists(INDEX_FILE):
        return None
    target_lower = client_name.lower()
    latest_status = None
    try:
        with open(INDEX_FILE, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                parts = line.split("\t")
                if len(parts) < 3:
                    continue
                status = parts[0]
                cn_part = next((p for p in parts if "CN=" in p), None)
                if not cn_part:
                    continue
                name = cn_part.split("CN=")[-1].strip()
                if name.lower() == target_lower:
                    if status == "V":
                        latest_status = "Active"
                    elif status == "R" and latest_status != "Active":
                        latest_status = "Revoked"
    except Exception as e:
        print(f"Error reading index.txt: {e}")
    return latest_status


def sync_existing_clients_meta():
    try:
        if not os.path.exists(INDEX_FILE):
            return
        dev_node_default = config.get("dev_node_name", config.get("dev_node_prefix", "VPN-ADAPTER"))
        conn = get_db_connection()
        cursor = conn.cursor()

        cursor.execute("""
            UPDATE vpn_clients_meta
            SET dev_node = ?
            WHERE (dev_node IS NULL OR dev_node = '' OR dev_node = '—')
              AND (platform IS NULL OR platform = 'windows')
        """, (dev_node_default,))

        with open(INDEX_FILE, "r", encoding="utf-8", errors="ignore") as f:
            lines = f.readlines()
        ip_map = get_static_ip_map()

        for line in lines:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split("\t")
            if len(parts) < 3:
                continue
            status = parts[0]
            cn_part = next((p for p in parts if "CN=" in p), None)
            if not cn_part:
                continue
            name = cn_part.split("CN=")[-1].strip()
            if name.lower() in RESERVED_CLIENT_NAMES:
                continue

            client_status = "Active" if status == "V" else "Revoked"
            client_ip = ip_map.get(name.lower()) or "Dynamic"
            created_at = parts[1] if len(parts) > 1 else ""

            cursor.execute("""
                INSERT OR IGNORE INTO vpn_clients_meta (client_name, ip_address, created_by, created_at, platform, dev_node, status)
                VALUES (?, ?, 'system', ?, 'windows', ?, ?)
            """, (name, client_ip, created_at, dev_node_default, client_status))

        conn.commit()
        conn.close()
    except Exception as e:
        print(f"Error syncing existing clients meta: {e}")


try:
    sync_existing_clients_meta()
except Exception as e:
    print(f"Sync meta warning: {e}")


def find_free_ip():
    assigned_ips = set(get_static_ip_map().values())
    protected_ips = set(config.get("protected_ips", []))
    reserved = assigned_ips | protected_ips
    for ip in get_subnet_hosts():
        if ip not in reserved:
            return ip
    return None


def validate_client_ip(ip_str, exclude_client_name=None):
    if not ip_str:
        return True, None
    if not isinstance(ip_str, str):
        return False, "Некорректный формат IP-адреса"

    ip_str = ip_str.strip()
    if ip_str.lower() in ["dynamic", "—", "-", ""]:
        return True, None

    try:
        ip_obj = ipaddress.IPv4Address(ip_str)
    except ValueError:
        return False, f"«{ip_str}» не является корректным IPv4-адресом"

    subnet_ip, netmask = parse_openvpn_server_subnet()
    try:
        network = ipaddress.IPv4Network(f"{subnet_ip}/{netmask}", strict=False)
    except Exception as e:
        return False, f"Ошибка определения подсети OpenVPN: {e}"

    if ip_obj not in network:
        return False, f"IP-адрес {ip_str} выходит за пределы подсети VPN ({subnet_ip}/{netmask})"
    if ip_obj == network.network_address:
        return False, f"IP-адрес {ip_str} является адресом сети (network address)"
    if ip_obj == network.broadcast_address:
        return False, f"IP-адрес {ip_str} является широковещательным адресом сети (broadcast)"

    server_ip = network.network_address + 1
    if ip_obj == server_ip:
        return False, f"IP-адрес {ip_str} зарезервирован за сервером (шлюзом OpenVPN)"

    static_map = get_static_ip_map()
    for cn, assigned_ip in static_map.items():
        if exclude_client_name and cn.lower() == exclude_client_name.lower():
            continue
        if assigned_ip == str(ip_obj):
            return False, f"IP-адрес {ip_str} уже закреплен в CCD за клиентом «{cn}»"

    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT client_name, ip_address FROM vpn_clients_meta WHERE status = 'Active'")
        for row in cursor.fetchall():
            c_name = row["client_name"]
            if exclude_client_name and c_name.lower() == exclude_client_name.lower():
                continue
            if row["ip_address"] == str(ip_obj):
                conn.close()
                return False, f"IP-адрес {ip_str} уже выдан активному клиенту «{c_name}»"
        conn.close()
    except Exception as e:
        print(f"Error checking ip conflict in db: {e}")

    return True, None


def get_online_clients():
    try:
        mgmt_clients = vpn_manager.get_online_clients_from_mgmt()
        if mgmt_clients is not None:
            return mgmt_clients
    except Exception as e:
        print(f"Management socket query error: {e}")

    online_users = set()
    paths = [
        STATUS_LOG,
        "/app/data/openvpn-status.log",
        "/run/openvpn-server/status-server.log",
        "/var/log/openvpn/openvpn-status.log",
    ]
    status_log_path = next((p for p in paths if p and os.path.exists(p)), None)
    if not status_log_path:
        return online_users

    try:
        with open(status_log_path, "r", errors="ignore") as f:
            for line in f:
                line = line.strip()
                if line.startswith("CLIENT_LIST,"):
                    parts = line.split(",")
                    if len(parts) > 2:
                        cn = parts[1].strip()
                        if cn and cn != "Common Name" and cn != "UNDEF":
                            online_users.add(cn.lower())
    except Exception as e:
        print(f"Error parsing status log: {e}")
    return online_users


def sanitize_name(name):
    return re.sub(r"[^a-zA-Z0-9_-]", "_", str(name or ""))


# Динамическая сборка клиентского .ovpn на лету (On-The-Fly)
def build_client_ovpn_content(client_name):
    valid_name, err = validate_client_name(client_name)
    if err or not valid_name:
        return None
    if get_client_index_status(valid_name) != "Active":
        return None

    client_name = valid_name

    # 1. Шаблон клиента
    common = ""
    if os.path.exists(CLIENT_COMMON):
        try:
            with open(CLIENT_COMMON, "r", encoding="utf-8") as f:
                common = f.read().strip()
        except Exception as e:
            print(f"Error reading CLIENT_COMMON: {e}")

    if not common:
        cfg = get_server_config()
        common = (
            "client\n"
            "dev tun\n"
            f"proto {cfg.get('proto', 'udp')}\n"
            f"remote {cfg.get('server_host', '127.0.0.1')} {cfg.get('port', 1194)}\n"
            "resolv-retry infinite\n"
            "nobind\n"
            "persist-key\n"
            "persist-tun\n"
            "remote-cert-tls server\n"
            "auth SHA512\n"
            "verb 3"
        )

    # 2. Сертификат CA
    ca = ""
    ca_candidates = [
        f"{EASY_RSA_DIR}/pki/ca.crt",
        os.path.join(os.path.dirname(SERVER_CONF), "ca.crt"),
        "/app/data/server/ca.crt",
        "/etc/openvpn/server/ca.crt",
    ]
    for c in ca_candidates:
        if os.path.exists(c):
            with open(c, "r", encoding="utf-8") as f:
                ca = f.read().strip()
            break

    # 3. Сертификат клиента
    cert = ""
    cert_path = os.path.join(EASY_RSA_DIR, "pki", "issued", f"{client_name}.crt")
    if os.path.exists(cert_path):
        with open(cert_path, "r", encoding="utf-8") as f:
            cert_content = f.read()
            idx = cert_content.find("-----BEGIN CERTIFICATE-----")
            if idx != -1:
                cert = cert_content[idx:].strip()

    # 4. Приватный ключ клиента
    key = ""
    key_path = os.path.join(EASY_RSA_DIR, "pki", "private", f"{client_name}.key")
    if os.path.exists(key_path):
        with open(key_path, "r", encoding="utf-8") as f:
            key = f.read().strip()

    # 5. Ключ tls-crypt / ta.key
    tc = ""
    tc_candidates = [
        os.path.join(os.path.dirname(SERVER_CONF), "tc.key"),
        os.path.join(os.path.dirname(SERVER_CONF), "ta.key"),
        f"{EASY_RSA_DIR}/tc.key",
        "/app/data/server/tc.key",
        "/app/data/tc.key",
        "/etc/openvpn/server/tc.key",
    ]
    for tc_cand in tc_candidates:
        if os.path.exists(tc_cand):
            with open(tc_cand, "r", encoding="utf-8") as f:
                tc_content = f.read()
                idx = tc_content.find("-----BEGIN OpenVPN Static key")
                tc = tc_content[idx:].strip() if idx != -1 else tc_content.strip()
            break

    if not ca or not cert or not key:
        return None

    # 6. Читаем метаданные клиента
    platform = "windows"
    dev_node = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT platform, dev_node FROM vpn_clients_meta WHERE client_name = ?", (client_name,))
        row = cursor.fetchone()
        if row:
            platform = row["platform"] or "windows"
            dev_node = row["dev_node"]
        conn.close()
    except Exception as e:
        print(f"Error fetching client meta: {e}")

    # 7. Директивы платформы (с защитой от CRLF/кавычек в dev-node)
    platform_directives = []
    dev_node_enabled = config.get("dev_node_enabled", True)
    default_dev_node = config.get("dev_node_name", "VPN-ADAPTER")

    if platform == "windows":
        platform_directives.append("# Windows Wintun driver and tunnel interface isolation")
        platform_directives.append("windows-driver wintun")
        if dev_node_enabled:
            target_dev = dev_node if dev_node and dev_node != "—" else default_dev_node
            if target_dev and target_dev != "none":
                valid_dev, _ = validate_dev_node_name(target_dev)
                if valid_dev:
                    platform_directives.append(f'dev-node "{valid_dev}"')
    elif platform == "linux":
        platform_directives.append("# Linux / macOS native client configuration")

    directives_str = "\n".join(platform_directives)
    if directives_str:
        directives_str += "\n"

    ovpn_content = (
        f"{common}\n"
        f"{directives_str}"
        f"<ca>\n{ca}\n</ca>\n"
        f"<cert>\n{cert}\n</cert>\n"
        f"<key>\n{key}\n</key>\n"
    )
    if tc:
        ovpn_content += f"<tls-crypt>\n{tc}\n</tls-crypt>\n"

    return ovpn_content


def generate_ovpn(client_name, platform="windows", dev_node=None):
    return bool(build_client_ovpn_content(client_name))


# ----------------- Управление конфигурацией OpenVPN сервера -----------------

def get_server_config():
    subnet_def, mask_def = parse_openvpn_server_subnet()
    cfg = {
        "server_host": "",
        "port": 1194,
        "proto": "udp",
        "subnet": subnet_def,
        "netmask": mask_def,
        "push_routes": [],
        "push_dns": [],
        "redirect_gateway": False,
        "client_to_client": False,
        "route_nopull": False,
        "dev_node_enabled": config.get("dev_node_enabled", True),
        "dev_node_name": config.get("dev_node_name", "VPN-ADAPTER"),
    }

    if os.path.exists(CLIENT_COMMON):
        try:
            with open(CLIENT_COMMON, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if line.startswith("remote ") and not line.startswith("#"):
                        parts = line.split()
                        if len(parts) >= 2:
                            cfg["server_host"] = parts[1]
                        if len(parts) >= 3 and parts[2].isdigit():
                            cfg["port"] = int(parts[2])
                    elif line.startswith("proto ") and not line.startswith("#"):
                        parts = line.split()
                        if len(parts) >= 2:
                            cfg["proto"] = parts[1].lower()
        except Exception as e:
            print(f"Error reading client-common.txt: {e}")

    if not cfg["server_host"]:
        cfg["server_host"] = os.getenv("PUBLIC_IP") or socket.gethostname()

    if os.path.exists(SERVER_CONF):
        try:
            with open(SERVER_CONF, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("#") or line.startswith(";"):
                        continue
                    if line.startswith("port ") and len(line.split()) >= 2 and line.split()[1].isdigit():
                        cfg["port"] = int(line.split()[1])
                    elif line.startswith("proto ") and len(line.split()) >= 2:
                        cfg["proto"] = line.split()[1].lower()
                    elif line.startswith("server "):
                        parts = line.split()
                        if len(parts) >= 3:
                            cfg["subnet"] = parts[1]
                            cfg["netmask"] = parts[2]
                    elif "push" in line:
                        if "route-nopull" in line:
                            cfg["route_nopull"] = True
                        elif "route " in line:
                            m = re.search(r"route\s+([\d\.]+)\s+([\d\.]+)", line)
                            if m:
                                net, mask = m.group(1), m.group(2)
                                try:
                                    cidr = ipaddress.IPv4Network(f"{net}/{mask}", strict=False)
                                    cfg["push_routes"].append(str(cidr))
                                except Exception:
                                    cfg["push_routes"].append(f"{net}/{mask}")
                        elif "dhcp-option DNS" in line:
                            m = re.search(r"dhcp-option\s+DNS\s+([\d\.]+)", line)
                            if m:
                                cfg["push_dns"].append(m.group(1))
                        elif "redirect-gateway" in line:
                            cfg["redirect_gateway"] = True
                    elif line == "client-to-client":
                        cfg["client_to_client"] = True
        except Exception as e:
            print(f"Error reading server.conf: {e}")

    return cfg


def save_server_config(new_cfg):
    if not isinstance(new_cfg, dict):
        return False, "Некорректный формат конфигурации"

    host, host_err = validate_server_host(new_cfg.get("server_host", ""))
    if host_err:
        return False, host_err

    try:
        port = int(new_cfg.get("port", 1194))
    except (ValueError, TypeError):
        return False, "Порт должен быть числом"
    if port < 1 or port > 65535:
        return False, "Порт должен быть в диапазоне 1-65535"

    proto_raw = new_cfg.get("proto", "udp")
    if not isinstance(proto_raw, str):
        return False, "Некорректный протокол"
    proto = proto_raw.lower().strip()
    if proto not in ["udp", "tcp"]:
        return False, "Протокол должен быть UDP или TCP"

    subnet_raw = new_cfg.get("subnet", "10.8.0.0")
    netmask_raw = new_cfg.get("netmask", "255.255.255.0")
    if not isinstance(subnet_raw, str) or not isinstance(netmask_raw, str):
        return False, "Подсеть и маска должны быть строками"
    subnet = subnet_raw.strip()
    netmask = netmask_raw.strip()
    try:
        net_obj = ipaddress.IPv4Network(f"{subnet}/{netmask}", strict=False)
        subnet = str(net_obj.network_address)
        netmask = str(net_obj.netmask)
    except Exception:
        return False, "Некорректная подсеть или маска сети"

    # Валидация push-маршрутов
    valid_routes = []
    raw_routes = new_cfg.get("push_routes", [])
    if isinstance(raw_routes, str):
        raw_routes = [r.strip() for r in raw_routes.split(",") if r.strip()]
    elif not isinstance(raw_routes, list):
        return False, "Некорректный список маршрутов"

    for r in raw_routes:
        if not isinstance(r, str):
            return False, "Маршрут должен быть строкой"
        r = r.strip()
        if not r:
            continue
        try:
            if "/" in r:
                r_net = ipaddress.IPv4Network(r, strict=False)
                valid_routes.append(f"{r_net.network_address} {r_net.netmask}")
            else:
                parts = r.split()
                if len(parts) == 2:
                    r_net = ipaddress.IPv4Network(f"{parts[0]}/{parts[1]}", strict=False)
                    valid_routes.append(f"{r_net.network_address} {r_net.netmask}")
                else:
                    return False, f"Недопустимый формат маршрута: «{r}». Используйте CIDR (например: 192.168.1.0/24)"
        except Exception:
            return False, f"Недопустимый маршрут сети: «{r}». Используйте формат 192.168.1.0/24"

    # Валидация DNS
    valid_dns = []
    raw_dns = new_cfg.get("push_dns", [])
    if isinstance(raw_dns, str):
        raw_dns = [d.strip() for d in raw_dns.split(",") if d.strip()]
    elif not isinstance(raw_dns, list):
        return False, "Некорректный список DNS"

    for d in raw_dns:
        if not isinstance(d, str):
            return False, "DNS-адрес должен быть строкой"
        d = d.strip()
        if not d:
            continue
        try:
            valid_dns.append(str(ipaddress.IPv4Address(d)))
        except Exception:
            return False, f"Недопустимый IP-адрес DNS: «{d}»"

    redirect_gw = bool(new_cfg.get("redirect_gateway", False))
    c2c = bool(new_cfg.get("client_to_client", False))
    route_nopull = bool(new_cfg.get("route_nopull", False))
    dev_node_en = bool(new_cfg.get("dev_node_enabled", True))

    dev_node_raw = new_cfg.get("dev_node_name", "VPN-ADAPTER")
    if dev_node_en:
        dev_node_val, dev_err = validate_dev_node_name(dev_node_raw)
        if dev_err:
            return False, dev_err
    else:
        dev_node_val = config.get("dev_node_name", "VPN-ADAPTER")

    with EASYRSA_LOCK:
        server_dir = os.path.dirname(SERVER_CONF)
        if server_dir:
            os.makedirs(server_dir, exist_ok=True)
        if os.path.exists(SERVER_CONF):
            try:
                shutil.copy(SERVER_CONF, f"{SERVER_CONF}.bak")
            except Exception as e:
                print(f"Warning: could not backup server.conf: {e}")

        server_lines = [
            f"port {port}",
            f"proto {proto}",
            "dev tun",
            "ca ca.crt",
            "cert server.crt",
            "key server.key",
            "dh dh.pem",
            "auth SHA512",
            "tls-crypt tc.key",
            "topology subnet",
            f"server {subnet} {netmask}",
            "client-config-dir ccd",
            "ifconfig-pool-persist ipp.txt",
            "keepalive 10 120",
            "persist-key",
            "persist-tun",
            "verb 3",
            "crl-verify crl.pem",
            "status /app/data/openvpn-status.log 5",
            "status-version 2",
            "management /run/openvpn.sock unix",
        ]
        if proto == "udp":
            server_lines.append("explicit-exit-notify")
        if c2c:
            server_lines.append("client-to-client")
        if route_nopull:
            server_lines.append('push "route-nopull"')
        if redirect_gw:
            server_lines.append('push "redirect-gateway def1"')
        for r in valid_routes:
            server_lines.append(f'push "route {r}"')
        for d in valid_dns:
            server_lines.append(f'push "dhcp-option DNS {d}"')

        with open(SERVER_CONF, "w", encoding="utf-8") as f:
            f.write("\n".join(server_lines) + "\n")

        client_lines = [
            "client",
            "dev tun",
            f"proto {proto}",
            f"remote {host} {port}",
            "resolv-retry infinite",
            "nobind",
            "persist-key",
            "persist-tun",
            "remote-cert-tls server",
            "auth SHA512",
            "verb 3",
        ]
        with open(CLIENT_COMMON, "w", encoding="utf-8") as f:
            f.write("\n".join(client_lines) + "\n")

        config["dev_node_enabled"] = dev_node_en
        config["dev_node_name"] = dev_node_val
        config["dev_node_prefix"] = dev_node_val
        try:
            with open(CONFIG_PATH, "w", encoding="utf-8") as f:
                json.dump(config, f, indent=2)
        except Exception as e:
            print(f"Error saving config.json: {e}")

        vpn_manager.restart_service()

    return True, None


def get_clients():
    clients = []
    if not os.path.exists(INDEX_FILE):
        return clients

    online_set = get_online_clients()

    last_seen_map = {}
    meta_map = {}
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        if online_set:
            now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            for cn in online_set:
                cursor.execute("""
                    INSERT INTO client_activity (common_name, last_seen)
                    VALUES (?, ?)
                    ON CONFLICT(common_name) DO UPDATE SET last_seen=excluded.last_seen
                """, (cn, now_str))
            conn.commit()

        cursor.execute("SELECT common_name, last_seen FROM client_activity")
        for row in cursor.fetchall():
            last_seen_map[row["common_name"].lower()] = row["last_seen"]

        cursor.execute("SELECT client_name, ip_address, created_by, created_at, platform, dev_node, status FROM vpn_clients_meta")
        for row in cursor.fetchall():
            meta_map[row["client_name"].lower()] = dict(row)
        conn.close()
    except Exception as e:
        print(f"Error updating client activity: {e}")

    ip_map = get_static_ip_map()

    with open(INDEX_FILE, "r", encoding="utf-8", errors="ignore") as f:
        lines = f.readlines()

    for line in lines:
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split("\t")
        if len(parts) < 3:
            continue
        status = parts[0]
        cn_part = next((p for p in parts if "CN=" in p), None)
        if not cn_part:
            continue
        name = cn_part.split("CN=")[-1].strip()
        if name.lower() in RESERVED_CLIENT_NAMES:
            continue

        cn_lower = name.lower()
        is_online = cn_lower in online_set if status == "V" else False
        last_seen_val = "online" if is_online else last_seen_map.get(cn_lower, None)

        ip_address = ip_map.get(cn_lower)
        meta = meta_map.get(cn_lower, {})
        client_platform = meta.get("platform") or "windows"
        dev_node_val = meta.get("dev_node")
        if not dev_node_val or dev_node_val == "—":
            if client_platform == "windows":
                dev_node_val = config.get("dev_node_name", config.get("dev_node_prefix", "VPN-ADAPTER"))
            else:
                dev_node_val = "—"

        effective_ip = ip_address or meta.get("ip_address") or "Dynamic"
        clients.append({
            "name": name,
            "status": "Active" if status == "V" else "Revoked",
            "online": is_online,
            "last_seen": last_seen_val,
            "ip": effective_ip,
            "created_by": meta.get("created_by") or "system",
            "created_at": meta.get("created_at") or (parts[1] if len(parts) > 1 else ""),
            "platform": client_platform,
            "dev_node": dev_node_val,
            "protected": is_protected_client(name, effective_ip),
        })
    return clients


# Главный маршрут
@app.route("/")
@login_required
def index():
    subnet_ip, netmask = parse_openvpn_server_subnet()
    dev_node_name = config.get("dev_node_name", config.get("dev_node_prefix", "VPN-ADAPTER"))
    return render_template(
        "index.html",
        node_name=NODE_NAME,
        auth_mode=config.get("auth_mode", "central"),
        subnet=f"{subnet_ip}/{netmask}",
        dev_node_prefix=dev_node_name,
        dev_node_name=dev_node_name,
        dev_node_enabled=config.get("dev_node_enabled", True),
        user_role=session.get("role", "operator"),
        current_username=session.get("username", ""),
    )


# Вход в систему
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        data = get_json_dict()
        if data is None:
            return jsonify({"error": "Некорректный формат запроса"}), 400

        raw_user = get_str_field(data, "username", default="", max_len=128)
        password = get_str_field(data, "password", default="", max_len=256)

        username = sanitize_username(raw_user)
        if not username or not password:
            return jsonify({"error": "Заполните все поля корректными данными"}), 400

        rate_keys = [f"ip:{request.remote_addr}", f"user:{username.lower()}"]
        if login_rate_limited(rate_keys):
            return jsonify({"error": "Слишком много неудачных попыток входа. Попробуйте через 5 минут."}), 429

        auth_mode = config.get("auth_mode", "central")

        # 1. Автономный режим (standalone) с timing-safe сравнением
        if auth_mode == "standalone":
            admin_user = config.get("standalone_admin_user", "admin")
            admin_pass = config.get("standalone_admin_password", "admin123")
            if hmac.compare_digest(username, admin_user) and hmac.compare_digest(password, admin_pass):
                clear_rate_limit(rate_keys)
                effective_role = sync_node_user(username, "admin", "Локальный Администратор", "standalone")
                session.clear()
                session.permanent = True
                session["csrf_token"] = secrets.token_hex(32)
                session["logged_in"] = True
                session["username"] = username
                session["role"] = effective_role
                session["display_name"] = "Локальный Администратор"
                session["auth_mode"] = "standalone"
                log_action(username, "LOGIN", f"Успешный автономный вход ({effective_role})")
                return jsonify({"success": True})
            else:
                register_failed_login(rate_keys)
                log_action(username, "LOGIN_FAILED", "Неверный логин или пароль (Standalone)")
                return jsonify({"error": "Неверный логин или пароль"}), 401

        # 2. Централизованный режим (centralized-auth)
        central_url = f"{config['central_auth_url'].rstrip('/')}/api/auth/verify"
        try:
            resp = requests.post(
                central_url,
                json={"username": username, "password": password},
                headers={"X-Node-Token": config["node_api_token"]},
                timeout=5,
                verify=config.get("verify_ssl", True),
            )
            if resp.status_code == 200:
                res_data = resp.json()
                if res_data.get("success"):
                    clear_rate_limit(rate_keys)
                    c_role = res_data.get("role", "operator")
                    disp_name = res_data.get("display_name") or res_data.get("full_name") or username
                    verified_user = res_data.get("username", username)
                    effective_role = sync_node_user(verified_user, c_role, disp_name, "central")
                    session.clear()
                    session.permanent = True
                    session["csrf_token"] = secrets.token_hex(32)
                    session["logged_in"] = True
                    session["username"] = verified_user
                    session["role"] = effective_role
                    session["display_name"] = disp_name
                    session["auth_mode"] = "central"
                    session["last_verified"] = time.time()
                    log_action(verified_user, "LOGIN", f"Успешный вход через Central Auth ({effective_role})")
                    return jsonify({"success": True})

            error_msg = "Неверный логин или пароль"
            if resp.status_code == 403:
                error_msg = "Доступ запрещен политикой групп безопасности"
            elif resp.status_code == 429:
                error_msg = "Слишком много неудачных попыток входа. Попробуйте позже."
            register_failed_login(rate_keys)
            log_action(username, "LOGIN_FAILED", f"Неудачная попытка входа ({resp.status_code})")
            return jsonify({"error": error_msg}), resp.status_code if resp.status_code in (401, 403, 429) else 401
        except requests.exceptions.RequestException as e:
            print(f"Central auth connection error: {e}")
            return jsonify({"error": "Центральный сервер авторизации недоступен"}), 503

    return render_template("login.html", node_name=NODE_NAME, auth_mode=config.get("auth_mode", "central"))


# Выход из системы
@app.route("/logout", methods=["POST"])
def logout():
    username = session.get("username", "unknown")
    if session.get("logged_in"):
        log_action(username, "LOGOUT", "Выход из системы")
    session.clear()
    return jsonify({"success": True})


# API VPN Ноды
@app.route("/api/clients", methods=["GET"])
@login_required
def api_get_clients():
    return jsonify(get_clients())


@app.route("/api/clients", methods=["POST"])
@login_required
def api_create_client():
    data = get_json_dict()
    if data is None:
        return jsonify({"error": "Некорректный формат запроса"}), 400

    raw_name = get_str_field(data, "name", default="", max_len=128)
    platform_raw = get_str_field(data, "platform", default="windows", max_len=32)
    custom_dev_node = get_str_field(data, "dev_node", default="", max_len=64)
    custom_ip = get_str_field(data, "ip", default="", max_len=64)
    dev_node_mode = get_str_field(data, "dev_node_mode", default="common", max_len=32)

    if any(v is None for v in (raw_name, platform_raw, custom_dev_node, custom_ip, dev_node_mode)):
        return jsonify({"error": "Некорректные типы параметров запроса"}), 400

    client_name, name_err = validate_client_name(raw_name)
    if name_err:
        return jsonify({"error": name_err}), 400

    platform = platform_raw.lower().strip()
    if platform not in ("windows", "linux"):
        platform = "windows"

    custom_ip = custom_ip.strip()
    # Ручное назначение статического IP разрешено только администратору (защита от захвата привилегированных IP)
    if custom_ip and session.get("role") != "admin":
        return jsonify({"error": "Forbidden: Ручное назначение статического IP доступно только администратору"}), 403

    assigned_dev_node = None
    if platform == "windows":
        if dev_node_mode == "none":
            assigned_dev_node = None
        elif dev_node_mode == "custom" and custom_dev_node.strip():
            valid_dev, dev_err = validate_dev_node_name(custom_dev_node)
            if dev_err:
                return jsonify({"error": dev_err}), 400
            assigned_dev_node = valid_dev
        elif dev_node_mode == "individual":
            prefix = config.get("dev_node_name", config.get("dev_node_prefix", "VPN-ADAPTER"))
            assigned_dev_node = f"{prefix}_{client_name}"[:64]
        else:
            assigned_dev_node = config.get("dev_node_name", config.get("dev_node_prefix", "VPN-ADAPTER"))

    with EASYRSA_LOCK:
        if get_client_index_status(client_name) == "Active":
            log_action(session.get("username"), "CREATE_CLIENT_FAILED", f"Клиент {client_name} уже существует")
            return jsonify({"error": f"Активный клиент {client_name} уже существует"}), 400

        subnet_ip, netmask = parse_openvpn_server_subnet()
        if custom_ip:
            is_valid, err_msg = validate_client_ip(custom_ip)
            if not is_valid:
                log_action(session.get("username"), "CREATE_CLIENT_FAILED", f"Ошибка IP: {err_msg}")
                return jsonify({"error": err_msg}), 400
            ip_to_assign = custom_ip
        else:
            ip_to_assign = find_free_ip()

        try:
            subprocess.run(
                ["./easyrsa", "--batch", "--days=3650", "build-client-full", client_name, "nopass"],
                cwd=EASY_RSA_DIR,
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )

            if CCD_DIR and ip_to_assign:
                try:
                    os.makedirs(CCD_DIR, exist_ok=True)
                    ccd_file = os.path.join(CCD_DIR, client_name)
                    with open(ccd_file, "w", encoding="utf-8") as f:
                        f.write(f"ifconfig-push {ip_to_assign} {netmask}\n")
                except Exception as e:
                    print(f"CCD ERROR: Failed to write config for {client_name}: {e}")

            if generate_ovpn(client_name, platform=platform, dev_node=assigned_dev_node):
                try:
                    conn = get_db_connection()
                    cursor = conn.cursor()
                    cursor.execute("""
                        INSERT OR REPLACE INTO vpn_clients_meta
                        (client_name, ip_address, created_by, created_at, platform, dev_node, status)
                        VALUES (?, ?, ?, ?, ?, ?, 'Active')
                    """, (
                        client_name,
                        ip_to_assign or "Dynamic",
                        session.get("username", "admin"),
                        datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                        platform,
                        assigned_dev_node or "—",
                    ))
                    conn.commit()
                    conn.close()
                except Exception as e:
                    print(f"DB Error saving client meta: {e}")

                log_action(session.get("username"), "CREATE_CLIENT", f"Выпущен клиент: {client_name} ({platform}, IP: {ip_to_assign or 'Dynamic'})")
                return jsonify({
                    "success": True,
                    "client": client_name,
                    "ip": ip_to_assign,
                    "platform": platform,
                    "dev_node": assigned_dev_node,
                })
            else:
                log_action(session.get("username"), "CREATE_CLIENT_FAILED", f"Ошибка сборки .ovpn для {client_name}")
                return jsonify({"error": "Ошибка при сборке .ovpn файла"}), 500
        except subprocess.CalledProcessError:
            log_action(session.get("username"), "CREATE_CLIENT_FAILED", f"Ошибка Easy-RSA для {client_name}")
            return jsonify({"error": "Ошибка выполнения Easy-RSA"}), 500


@app.route("/api/clients/update", methods=["POST"])
@app.route("/api/clients/rebuild", methods=["POST"])
@login_required
def api_rebuild_client():
    data = get_json_dict()
    if data is None:
        return jsonify({"error": "Некорректный формат запроса"}), 400

    raw_name = get_str_field(data, "name", default="", max_len=128)
    client_name, name_err = validate_client_name(raw_name)
    if name_err:
        return jsonify({"error": name_err}), 400

    # Проверяем реальное существование активного сертификата в index.txt
    if get_client_index_status(client_name) != "Active":
        return jsonify({"error": "Активный клиентский сертификат не найден"}), 404

    dev_node_default = config.get("dev_node_name", config.get("dev_node_prefix", "VPN-ADAPTER"))
    platform = "windows"
    dev_node = dev_node_default
    current_ip = get_static_ip_map().get(client_name.lower())

    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT platform, dev_node, ip_address FROM vpn_clients_meta WHERE client_name = ?", (client_name,))
        row = cursor.fetchone()
        if row:
            platform = row["platform"] or "windows"
            dev_node = row["dev_node"] if row["dev_node"] and row["dev_node"] != "—" else dev_node_default
            current_ip = current_ip or row["ip_address"]
        conn.close()
    except Exception as e:
        print(f"Error fetching client meta for rebuild: {e}")

    is_admin = session.get("role") == "admin"

    # Защита инфраструктурных клиентов от изменений оператором
    if is_protected_client(client_name, current_ip) and not is_admin:
        return jsonify({"error": "Forbidden: Изменение параметров защищенного узла доступно только администратору"}), 403

    if "platform" in data:
        plat_raw = get_str_field(data, "platform", default="windows", max_len=32)
        if plat_raw is None:
            return jsonify({"error": "Некорректная платформа"}), 400
        platform = plat_raw.lower().strip()
        if platform not in ("windows", "linux"):
            platform = "windows"

    if "dev_node" in data:
        req_dev_raw = get_str_field(data, "dev_node", default="", max_len=64)
        if req_dev_raw is None:
            return jsonify({"error": "Некорректный формат dev-node"}), 400
        req_dev_node = req_dev_raw.strip()
        if req_dev_node.lower() in ("none", "откл", "disable"):
            dev_node = None
        elif req_dev_node:
            valid_dev, dev_err = validate_dev_node_name(req_dev_node)
            if dev_err:
                return jsonify({"error": dev_err}), 400
            dev_node = valid_dev
        else:
            dev_node = dev_node_default if platform == "windows" else None

    if "ip" in data:
        new_ip_raw = get_str_field(data, "ip", default="", max_len=64)
        if new_ip_raw is None:
            return jsonify({"error": "Некорректный формат IP"}), 400
        new_ip = new_ip_raw.strip()
        normalized_current = "" if (not current_ip or str(current_ip).lower() == "dynamic") else str(current_ip).strip()
        normalized_new = "" if (not new_ip or new_ip.lower() == "dynamic") else new_ip

        if normalized_new != normalized_current:
            if not is_admin:
                return jsonify({"error": "Forbidden: Изменение статического IP (CCD) доступно только администратору"}), 403
            if normalized_new:
                is_valid, err_msg = validate_client_ip(normalized_new, exclude_client_name=client_name)
                if not is_valid:
                    log_action(session.get("username"), "REBUILD_CLIENT_FAILED", f"Ошибка IP для {client_name}: {err_msg}")
                    return jsonify({"error": err_msg}), 400
                current_ip = normalized_new
                if CCD_DIR:
                    try:
                        os.makedirs(CCD_DIR, exist_ok=True)
                        ccd_file = os.path.join(CCD_DIR, client_name)
                        _, netmask = parse_openvpn_server_subnet()
                        with open(ccd_file, "w", encoding="utf-8") as f:
                            f.write(f"ifconfig-push {current_ip} {netmask}\n")
                    except Exception as e:
                        print(f"CCD save error: {e}")
            else:
                current_ip = "Dynamic"
                if CCD_DIR:
                    ccd_file = os.path.join(CCD_DIR, client_name)
                    if os.path.exists(ccd_file):
                        try:
                            os.remove(ccd_file)
                        except Exception as e:
                            print(f"CCD delete error: {e}")

    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("""
            INSERT INTO vpn_clients_meta (client_name, ip_address, platform, dev_node, status)
            VALUES (?, ?, ?, ?, 'Active')
            ON CONFLICT(client_name) DO UPDATE SET
                ip_address = coalesce(?, ip_address),
                platform = excluded.platform,
                dev_node = excluded.dev_node
        """, (client_name, current_ip, platform, dev_node or "—", current_ip))
        conn.commit()
        conn.close()
    except Exception as e:
        print(f"DB update error: {e}")

    log_action(session.get("username"), "UPDATE_CLIENT", f"Обновлены параметры клиента {client_name} (Wintun: {dev_node or 'none'}, IP: {current_ip or 'Dynamic'})")
    return jsonify({
        "success": True,
        "client": client_name,
        "platform": platform,
        "dev_node": dev_node or "—",
        "ip": current_ip or "Dynamic",
    })


@app.route("/api/clients/revoke", methods=["POST"])
@login_required
def api_revoke_client():
    data = get_json_dict()
    if data is None:
        return jsonify({"error": "Некорректный формат запроса"}), 400

    raw_name = get_str_field(data, "name", default="", max_len=128)
    client_name, name_err = validate_client_name(raw_name)
    if name_err:
        return jsonify({"error": name_err}), 400

    if get_client_index_status(client_name) != "Active":
        return jsonify({"error": "Активный клиентский сертификат не найден"}), 404

    current_ip = get_static_ip_map().get(client_name.lower())
    if is_protected_client(client_name, current_ip) and session.get("role") != "admin":
        return jsonify({"error": "Forbidden: Отзыв защищенного инфраструктурного узла доступен только администратору"}), 403

    with EASYRSA_LOCK:
        try:
            subprocess.run(["./easyrsa", "--batch", "revoke", client_name], cwd=EASY_RSA_DIR, check=True)
            subprocess.run(["./easyrsa", "--batch", "--days=3650", "gen-crl"], cwd=EASY_RSA_DIR, check=True)

            crl_target = os.path.join(os.path.dirname(SERVER_CONF), "crl.pem")
            if os.path.exists(f"{EASY_RSA_DIR}/pki/crl.pem"):
                shutil.copy(f"{EASY_RSA_DIR}/pki/crl.pem", crl_target)
                try:
                    shutil.chown(crl_target, user="nobody", group="nogroup")
                except Exception:
                    pass

            vpn_manager.reload_crl()
            vpn_manager.kill_client(client_name)

            for folder, ext in [("reqs", "req"), ("private", "key")]:
                file_path = os.path.join(EASY_RSA_DIR, "pki", folder, f"{client_name}.{ext}")
                if os.path.exists(file_path):
                    os.remove(file_path)

            if CCD_DIR:
                ccd_file = os.path.join(CCD_DIR, client_name)
                if os.path.exists(ccd_file):
                    try:
                        os.remove(ccd_file)
                    except Exception as e:
                        print(f"CCD ERROR: Failed to delete config for revoked client {client_name}: {e}")

            try:
                conn = get_db_connection()
                cursor = conn.cursor()
                cursor.execute("UPDATE vpn_clients_meta SET status = 'Revoked' WHERE client_name = ?", (client_name,))
                conn.commit()
                conn.close()
            except Exception as e:
                print(f"DB Error updating revoked status: {e}")

            log_action(session.get("username"), "REVOKE_CLIENT", f"Отозван клиент: {client_name}")
            return jsonify({"success": True})
        except subprocess.CalledProcessError as e:
            print(f"Subprocess error during revoke: {e}")
            log_action(session.get("username"), "REVOKE_CLIENT_FAILED", f"Ошибка отзыва клиента: {client_name}")
            return jsonify({"error": "Не удалось отозвать сертификат"}), 500


@app.route("/api/clients/download/<string:client_name>", methods=["GET"])
@login_required
def download_config(client_name):
    valid_name, name_err = validate_client_name(client_name)
    if name_err or not valid_name:
        abort(400)

    current_ip = get_static_ip_map().get(valid_name.lower())
    if is_protected_client(valid_name, current_ip) and session.get("role") != "admin":
        abort(403)

    ovpn_content = build_client_ovpn_content(valid_name)
    if not ovpn_content:
        abort(404)

    log_action(session.get("username"), "DOWNLOAD_CONFIG", f"Скачан динамический .ovpn клиента: {valid_name}")
    bio = BytesIO(ovpn_content.encode("utf-8"))
    return send_file(bio, as_attachment=True, download_name=f"{valid_name}.ovpn", mimetype="application/x-openvpn-profile")


# ----------------- API Управления конфигурацией сервера (Admin only) -----------------

@app.route("/api/server/config", methods=["GET"])
@admin_required
def api_get_server_config():
    try:
        cfg = get_server_config()
        online_clients = list(get_online_clients())
        cfg["online_count"] = len(online_clients)
        return jsonify({"success": True, "config": cfg})
    except Exception as e:
        print(f"Error getting server config: {e}")
        return jsonify({"success": False, "error": "Внутренняя ошибка сервера"}), 500


@app.route("/api/server/config", methods=["POST"])
@admin_required
def api_save_server_config():
    data = get_json_dict()
    if data is None:
        return jsonify({"error": "Некорректный формат запроса"}), 400

    ok, err = save_server_config(data)
    if not ok:
        return jsonify({"error": err or "Ошибка сохранения настроек"}), 400

    log_action(session.get("username"), "UPDATE_SERVER_CONFIG", "Обновлена конфигурация сервера OpenVPN")
    return jsonify({"success": True, "message": "Конфигурация сервера успешно сохранена и OpenVPN перезапущен"})


# ----------------- API Управления пользователями ноды (Admin only) -----------------

@app.route("/api/users", methods=["GET"])
@admin_required
def api_get_users():
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT id, username, role, display_name, auth_source, created_at, last_login FROM users ORDER BY id ASC")
        users = [dict(row) for row in cursor.fetchall()]
        conn.close()
        return jsonify(users)
    except Exception as e:
        print(f"Error listing users: {e}")
        return jsonify({"error": "Внутренняя ошибка сервера"}), 500


@app.route("/api/users/update-role/<int:user_id>", methods=["POST"])
@admin_required
def api_update_user_role(user_id):
    data = get_json_dict()
    if data is None:
        return jsonify({"error": "Некорректный формат запроса"}), 400

    new_role_raw = get_str_field(data, "role", default="", max_len=32)
    if new_role_raw is None:
        return jsonify({"error": "Некорректная роль"}), 400
    new_role = new_role_raw.strip()
    if new_role not in ("admin", "operator"):
        return jsonify({"error": "Неверная роль (доступны: admin, operator)"}), 400

    current_user = session.get("username", "")
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT id, username, role FROM users WHERE id = ?", (user_id,))
        user = cursor.fetchone()
        if not user:
            conn.close()
            return jsonify({"error": "Пользователь не найден"}), 404
        if user["username"].lower() == current_user.lower():
            conn.close()
            return jsonify({"error": "Вы не можете изменить роль самому себе"}), 400

        cursor.execute("UPDATE users SET role = ? WHERE id = ?", (new_role, user_id))
        conn.commit()
        conn.close()
        log_action(current_user, "UPDATE_USER_ROLE", f"Изменена роль для {user['username']}: {new_role}")
        return jsonify({"success": True})
    except Exception as e:
        print(f"Error updating role: {e}")
        return jsonify({"error": "Внутренняя ошибка сервера"}), 500


@app.route("/api/service/status", methods=["GET"])
@login_required
def service_status():
    is_active = vpn_manager.is_active()
    return jsonify({"status": "active" if is_active else "failed"})


@app.route("/api/service/restart", methods=["POST"])
@admin_required
def service_restart():
    try:
        success = vpn_manager.restart_service()
        if success:
            log_action(session.get("username"), "RESTART_SERVICE", "Перезапуск службы OpenVPN (Supervisor)")
            return jsonify({"success": True})
        log_action(session.get("username"), "RESTART_SERVICE_FAILED", "Ошибка перезапуска службы OpenVPN")
        return jsonify({"error": "Не удалось перезапустить службу"}), 500
    except Exception as e:
        print(f"Service restart error: {e}")
        log_action(session.get("username"), "RESTART_SERVICE_FAILED", "Внутренняя ошибка перезапуска")
        return jsonify({"error": "Не удалось перезапустить службу"}), 500


@app.route("/api/settings", methods=["GET"])
@login_required
def api_get_settings():
    subnet_ip, netmask = parse_openvpn_server_subnet()
    free_ip = find_free_ip()
    return jsonify({
        "node_name": NODE_NAME,
        "auth_mode": config.get("auth_mode", "central"),
        "subnet": f"{subnet_ip}/{netmask}",
        "next_free_ip": free_ip,
        "dev_node_enabled": config.get("dev_node_enabled", True),
        "dev_node_name": config.get("dev_node_name", config.get("dev_node_prefix", "VPN-ADAPTER")),
        "dev_node_prefix": config.get("dev_node_name", config.get("dev_node_prefix", "VPN-ADAPTER")),
        "dev_node_mode": config.get("dev_node_mode", "common"),
    })


@app.route("/api/audit", methods=["GET"])
@login_required
def api_get_audit():
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        if session.get("role") == "admin":
            cursor.execute("SELECT timestamp, username, action, details FROM audit_logs ORDER BY id DESC LIMIT 50")
        else:
            cursor.execute(
                "SELECT timestamp, username, action, details FROM audit_logs WHERE LOWER(username) = LOWER(?) ORDER BY id DESC LIMIT 50",
                (session.get("username", ""),),
            )
        logs = [dict(row) for row in cursor.fetchall()]
        conn.close()
        return jsonify(logs)
    except Exception as e:
        print(f"Error getting audit logs: {e}")
        return jsonify({"error": "Внутренняя ошибка сервера"}), 500


if __name__ == "__main__":
    init_db()
    try:
        from waitress import serve
        print(f"[WSGI] Starting production multi-threaded Waitress server on {config['bind_host']}:{config['bind_port']}...")
        serve(app, host=config["bind_host"], port=config["bind_port"], threads=8)
    except ImportError:
        app.run(host=config["bind_host"], port=config["bind_port"], debug=False)
