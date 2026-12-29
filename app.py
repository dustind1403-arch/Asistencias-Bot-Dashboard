
import os
import secrets
import base64
import hashlib
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo
from urllib.parse import urlencode

import requests
from cryptography.fernet import Fernet, InvalidToken
import psycopg
from psycopg.rows import dict_row
from flask import (
    Flask,
    redirect,
    render_template_string,
    request,
    session,
    url_for,
)

# ==========================================================
# CONFIGURACIÓN
# ==========================================================

app = Flask(__name__)

app.secret_key = os.getenv("SECRET_KEY")

if not app.secret_key:
    raise RuntimeError("Falta configurar SECRET_KEY en las variables de entorno.")

DATABASE_URL = os.getenv("DATABASE_URL")

DISCORD_CLIENT_ID = os.getenv("DISCORD_CLIENT_ID")
DISCORD_CLIENT_SECRET = os.getenv("DISCORD_CLIENT_SECRET")
DISCORD_REDIRECT_URI = os.getenv("DISCORD_REDIRECT_URI")
DISCORD_BOT_TOKEN = os.getenv("DISCORD_BOT_TOKEN")

COOKIE_SECURE = os.getenv("COOKIE_SECURE", "false").lower() == "true"

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=COOKIE_SECURE,
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=timedelta(days=30),
    SESSION_REFRESH_EACH_REQUEST=False,
)

DISCORD_API = "https://discord.com/api/v10"
TIMEZONE = ZoneInfo("America/Bogota")

# Las sesiones OAuth se guardan cifradas en Neon.
AUTH_SESSION_TABLE = "dashboard_auth_sessions"


def auth_db_connect():
    """Conexión de escritura limitada a la tabla de sesiones del Dashboard."""
    if not DATABASE_URL:
        raise RuntimeError("DATABASE_URL no está configurada.")
    return psycopg.connect(
        DATABASE_URL,
        connect_timeout=10,
        row_factory=dict_row,
    )


def encryption_fernet():
    """Deriva una clave Fernet estable de SECRET_KEY sin añadir otra variable."""
    key = base64.urlsafe_b64encode(
        hashlib.sha256(app.secret_key.encode("utf-8")).digest()
    )
    return Fernet(key)


def encrypt_secret(value):
    return encryption_fernet().encrypt(value.encode("utf-8")).decode("ascii")


def decrypt_secret(value):
    return encryption_fernet().decrypt(value.encode("ascii")).decode("utf-8")


def ensure_auth_table():
    """Crea la tabla de sesiones si todavía no existe."""
    conn = auth_db_connect()
    try:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS dashboard_auth_sessions (
                auth_id TEXT PRIMARY KEY,
                discord_user_id TEXT,
                access_token TEXT NOT NULL,
                refresh_token TEXT NOT NULL,
                expires_at TIMESTAMPTZ NOT NULL,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            )
            """
        )
        conn.commit()
    finally:
        conn.close()


def save_auth_session(auth_id, user_id, access_token, refresh_token, expires_in):
    expires_at = datetime.now(timezone.utc) + timedelta(
        seconds=max(int(expires_in or 3600), 60)
    )
    conn = auth_db_connect()
    try:
        conn.execute(
            """
            INSERT INTO dashboard_auth_sessions
                (auth_id, discord_user_id, access_token, refresh_token, expires_at)
            VALUES (%s, %s, %s, %s, %s)
            ON CONFLICT (auth_id) DO UPDATE SET
                discord_user_id = EXCLUDED.discord_user_id,
                access_token = EXCLUDED.access_token,
                refresh_token = EXCLUDED.refresh_token,
                expires_at = EXCLUDED.expires_at,
                updated_at = NOW()
            """,
            (
                auth_id,
                str(user_id or ""),
                encrypt_secret(access_token),
                encrypt_secret(refresh_token),
                expires_at,
            ),
        )
        conn.commit()
    finally:
        conn.close()


def delete_auth_session(auth_id):
    if not auth_id:
        return
    conn = auth_db_connect()
    try:
        conn.execute(
            "DELETE FROM dashboard_auth_sessions WHERE auth_id = %s",
            (auth_id,),
        )
        conn.commit()
    finally:
        conn.close()


# ==========================================================
# COMPROBACIONES
# ==========================================================

def check_configuration():
    required = {
        "DATABASE_URL": DATABASE_URL,
        "DISCORD_CLIENT_ID": DISCORD_CLIENT_ID,
        "DISCORD_CLIENT_SECRET": DISCORD_CLIENT_SECRET,
        "DISCORD_REDIRECT_URI": DISCORD_REDIRECT_URI,
        "DISCORD_BOT_TOKEN": DISCORD_BOT_TOKEN,
    }

    missing = [name for name, value in required.items() if not value]

    if missing:
        raise RuntimeError(
            "Faltan variables de entorno: " + ", ".join(missing)
        )


def db_connect():
    if not DATABASE_URL:
        raise RuntimeError("DATABASE_URL no está configurada.")

    conn = psycopg.connect(
        DATABASE_URL,
        connect_timeout=10,
        row_factory=dict_row,
    )

    # El Dashboard solamente puede leer datos.
    conn.execute("SET TRANSACTION READ ONLY")

    return conn


def discord_headers(token):
    return {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
    }


def get_oauth_token():
    """Obtiene o renueva el token OAuth persistido en Neon."""
    auth_id = session.get("auth_id")
    if not auth_id:
        return None

    conn = auth_db_connect()
    try:
        row = conn.execute(
            """
            SELECT access_token, refresh_token, expires_at
            FROM dashboard_auth_sessions
            WHERE auth_id = %s
            """,
            (auth_id,),
        ).fetchone()
    finally:
        conn.close()

    if not row:
        session.clear()
        return None

    try:
        access_token = decrypt_secret(row["access_token"])
        refresh_token = decrypt_secret(row["refresh_token"])
    except (InvalidToken, ValueError, TypeError):
        app.logger.exception("No se pudieron descifrar las credenciales de una sesión.")
        delete_auth_session(auth_id)
        session.clear()
        return None

    expires_at = row["expires_at"]
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)

    # Renueva un poco antes del vencimiento para evitar fallos durante una petición.
    if expires_at <= datetime.now(timezone.utc) + timedelta(minutes=2):
        try:
            response = requests.post(
                f"{DISCORD_API}/oauth2/token",
                data={
                    "client_id": DISCORD_CLIENT_ID,
                    "client_secret": DISCORD_CLIENT_SECRET,
                    "grant_type": "refresh_token",
                    "refresh_token": refresh_token,
                },
                headers={"Content-Type": "application/x-www-form-urlencoded"},
                timeout=15,
            )

            if response.status_code != 200:
                app.logger.warning(
                    "Discord no pudo renovar la sesión OAuth. HTTP=%s",
                    response.status_code,
                )
                delete_auth_session(auth_id)
                session.clear()
                return None

            token_data = response.json()
            access_token = token_data.get("access_token")
            refresh_token = token_data.get("refresh_token", refresh_token)

            if not access_token:
                delete_auth_session(auth_id)
                session.clear()
                return None

            save_auth_session(
                auth_id,
                "",
                access_token,
                refresh_token,
                token_data.get("expires_in", 3600),
            )

        except requests.RequestException:
            app.logger.exception("Error renovando la sesión con Discord.")
            # Si el token aún no ha vencido, permite continuar temporalmente.
            if expires_at <= datetime.now(timezone.utc):
                return None

    return access_token


def get_discord_user():
    token = get_oauth_token()

    if not token:
        app.logger.warning("No se encontró el token OAuth de la sesión.")
        return None

    try:
        response = requests.get(
            f"{DISCORD_API}/users/@me",
            headers=discord_headers(token),
            timeout=15,
        )

        if response.status_code != 200:
            app.logger.error(
                "Discord /users/@me respondió HTTP %s",
                response.status_code,
            )
            return None

        return response.json()

    except requests.RequestException:
        app.logger.exception("Error conectando con Discord al consultar el usuario.")
        return None


# ==========================================================
# SERVIDORES DEL USUARIO Y PRESENCIA DEL BOT
# ==========================================================

def bot_is_in_guild(guild_id):
    """
    Comprueba que el bot actual esté instalado en el servidor.
    """

    try:
        response = requests.get(
            f"{DISCORD_API}/guilds/{guild_id}",
            headers={
                "Authorization": f"Bot {DISCORD_BOT_TOKEN}"
            },
            timeout=15,
        )

        if response.status_code != 200:
            app.logger.warning(
                "Comprobación del bot fallida. Servidor=%s HTTP=%s",
                guild_id,
                response.status_code,
            )

        return response.status_code == 200

    except requests.RequestException:
        app.logger.exception(
            "Error de conexión comprobando el servidor %s",
            guild_id,
        )
        return False


def get_available_guilds():
    """
    Devuelve únicamente servidores donde:
    1. El usuario es dueño o administrador.
    2. El bot está instalado.
    """

    token = get_oauth_token()

    if not token:
        app.logger.warning("No se encontró el token OAuth para consultar servidores.")
        return []

    try:
        response = requests.get(
            f"{DISCORD_API}/users/@me/guilds",
            headers=discord_headers(token),
            timeout=15,
        )

        if response.status_code != 200:
            app.logger.error(
                "Discord /users/@me/guilds respondió HTTP %s",
                response.status_code,
            )
            return []

        user_guilds = response.json()

        app.logger.info(
            "Discord devolvió %s servidores para el usuario.",
            len(user_guilds),
        )

        available = []
        admin_count = 0

        for guild in user_guilds:
            is_owner = guild.get("owner", False)

            try:
                permissions = int(guild.get("permissions", "0"))
            except (ValueError, TypeError):
                permissions = 0

            is_admin = bool(permissions & 0x8)

            if not (is_owner or is_admin):
                continue

            admin_count += 1
            guild_id = str(guild.get("id", ""))

            if not guild_id:
                continue

            if bot_is_in_guild(guild_id):
                available.append({
                    "id": guild_id,
                    "name": guild.get("name", "Servidor sin nombre"),
                    "icon": guild.get("icon"),
                })

        app.logger.info(
            "Servidores administrables: %s. "
            "Servidores disponibles con el bot: %s.",
            admin_count,
            len(available),
        )

        return available

    except (requests.RequestException, ValueError):
        app.logger.exception("Error obteniendo los servidores de Discord.")
        return []


def get_authorized_guild(guild_id):
    """
    Comprueba nuevamente los permisos y que el bot siga instalado.
    """

    guilds = get_available_guilds()

    for guild in guilds:
        if guild["id"] == str(guild_id):
            return guild

    return None


# ==========================================================
# CONSULTAS DE NEON
# ==========================================================

def get_dashboard_data(guild_id):
    """
    Todas las consultas están filtradas por guild_id.
    El Dashboard solamente consulta información.
    """

    data = {
        "total_asistencias": 0,
        "total_ausencias": 0,
        "total_justificaciones": 0,
        "ranking": [],
        "ultimas_asistencias": [],
        "ultimas_ausencias": [],
        "justificaciones": [],
        "error": None,
    }

    conn = None

    try:
        conn = db_connect()

        row = conn.execute(
            """
            SELECT COUNT(*) AS total
            FROM asistencias
            WHERE guild_id = %s
            """,
            (int(guild_id),),
        ).fetchone()

        data["total_asistencias"] = row["total"]

        row = conn.execute(
            """
            SELECT COUNT(*) AS total
            FROM ausencias
            WHERE guild_id = %s
            """,
            (int(guild_id),),
        ).fetchone()

        data["total_ausencias"] = row["total"]

        row = conn.execute(
            """
            SELECT COUNT(*) AS total
            FROM justificaciones
            WHERE guild_id = %s
            """,
            (int(guild_id),),
        ).fetchone()

        data["total_justificaciones"] = row["total"]

        data["ranking"] = conn.execute(
            """
            SELECT
                user_id,
                nombre,
                COUNT(*) AS total
            FROM asistencias
            WHERE guild_id = %s
            GROUP BY user_id, nombre
            ORDER BY total DESC, nombre ASC
            LIMIT 10
            """,
            (int(guild_id),),
        ).fetchall()

        data["ultimas_asistencias"] = conn.execute(
            """
            SELECT
                fecha,
                nombre,
                hora
            FROM asistencias
            WHERE guild_id = %s
            ORDER BY fecha DESC, hora DESC
            LIMIT 15
            """,
            (int(guild_id),),
        ).fetchall()

        data["ultimas_ausencias"] = conn.execute(
            """
            SELECT
                fecha,
                nombre,
                motivo
            FROM ausencias
            WHERE guild_id = %s
            ORDER BY fecha DESC
            LIMIT 15
            """,
            (int(guild_id),),
        ).fetchall()

        data["justificaciones"] = conn.execute(
            """
            SELECT
                fecha,
                nombre,
                motivo,
                estado,
                creado_en
            FROM justificaciones
            WHERE guild_id = %s
            ORDER BY creado_en DESC
            LIMIT 15
            """,
            (int(guild_id),),
        ).fetchall()

    except Exception:
        app.logger.exception("Error consultando Neon")
        data["error"] = "No se pudieron consultar los datos."

    finally:
        if conn:
            conn.close()

    return data


# ==========================================================
# DISEÑO DEL DASHBOARD
# ==========================================================

BASE_HTML = """
<!DOCTYPE html>
<html lang="es">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">

    <title>Asistencias Bot Dashboard</title>

    <style>
        * {
            box-sizing: border-box;
        }

        body {
            margin: 0;
            background: #0b1020;
            color: #f1f5f9;
            font-family: Arial, sans-serif;
        }

        header {
            padding: 22px 6%;
            background: #111a30;
            border-bottom: 1px solid #26334e;
            display: flex;
            justify-content: space-between;
            align-items: center;
            flex-wrap: wrap;
            gap: 15px;
        }

        .brand {
            font-size: 21px;
            font-weight: bold;
        }

        .brand span {
            color: #60a5fa;
        }

        main {
            max-width: 1250px;
            margin: 35px auto;
            padding: 0 20px;
        }

        h1 {
            margin-bottom: 8px;
        }

        .muted {
            color: #94a3b8;
        }

        .grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
            gap: 18px;
            margin: 28px 0;
        }

        .card {
            background: #151f35;
            border: 1px solid #283751;
            border-radius: 14px;
            padding: 22px;
        }

        .number {
            font-size: 34px;
            font-weight: bold;
            margin-top: 12px;
        }

        .section {
            margin-top: 28px;
        }

        table {
            width: 100%;
            border-collapse: collapse;
            min-width: 550px;
        }

        th, td {
            padding: 13px;
            text-align: left;
            border-bottom: 1px solid #29364e;
        }

        th {
            color: #93c5fd;
        }

        .table-wrap {
            overflow-x: auto;
        }

        .button {
            display: inline-block;
            padding: 12px 18px;
            background: #2563eb;
            color: white;
            border: none;
            border-radius: 9px;
            text-decoration: none;
            cursor: pointer;
            font-weight: bold;
        }

        .button:hover {
            background: #1d4ed8;
        }

        .secondary {
            background: #263751;
        }

        .server-list {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(230px, 1fr));
            gap: 16px;
            margin-top: 25px;
        }

        .server {
            background: #151f35;
            border: 1px solid #293751;
            padding: 20px;
            border-radius: 13px;
        }

        .server h3 {
            margin-top: 0;
        }

        .error {
            background: #451d2a;
            border: 1px solid #9f3651;
            color: #fecdd3;
            padding: 14px;
            border-radius: 10px;
            margin: 20px 0;
            overflow-wrap: anywhere;
        }

        .success {
            color: #86efac;
        }

        footer {
            text-align: center;
            padding: 35px;
            color: #64748b;
        }

        @media (max-width: 600px) {
            header {
                padding: 18px;
            }

            main {
                margin-top: 22px;
            }
        }
    </style>
</head>

<body>

<header>
    <div class="brand">ASISTENCIAS <span>BOT</span></div>

    {% if user %}
        <div>
            <span class="muted">{{ user.username }}</span>
            &nbsp;
            <a class="button secondary" href="{{ url_for('logout') }}">
                Cerrar sesión
            </a>
        </div>
    {% endif %}
</header>

<main>
    {{ content|safe }}
</main>

<footer>
    Asistencias Bot Dashboard · Conectado a Neon · Solo lectura
</footer>

</body>
</html>
"""


def page(content, user=None, **context):
    html = render_template_string(
        content,
        user=user,
        **context,
    )

    return render_template_string(
        BASE_HTML,
        content=html,
        user=user,
    )


# ==========================================================
# INICIO
# ==========================================================

@app.route("/")
def index():
    ensure_auth_table()
    token = get_oauth_token()

    if not token:
        return page(
            """
            <div style="text-align:center; padding:70px 10px;">
                <h1>Asistencias Bot Dashboard</h1>

                <p class="muted">
                    Administra y consulta las asistencias de tus comunidades.
                </p>

                <br>

                <a class="button" href="{{ url_for('login') }}">
                    Iniciar sesión con Discord
                </a>
            </div>
            """
        )

    user = get_discord_user()

    if not user:
        session.clear()

        return redirect(url_for("index"))

    guilds = get_available_guilds()

    return page(
        """
        <h1>Mis servidores</h1>

        <p class="muted">
            Selecciona un servidor para consultar su información.
            Solo aparecen servidores donde tienes permisos y el bot está instalado.
        </p>

        {% if not guilds %}
            <div class="card">
                <h3>No encontramos servidores disponibles</h3>

                <p class="muted">
                    No se encontraron servidores que cumplan los requisitos.
                    Revisa los registros de Render para conocer el motivo.
                </p>
            </div>
        {% endif %}

        <div class="server-list">
            {% for guild in guilds %}
                <div class="server">
                    <h3>{{ guild.name }}</h3>

                    <p class="muted">Servidor conectado</p>

                    <a class="button"
                       href="{{ url_for('dashboard', guild_id=guild.id) }}">
                        Abrir Dashboard
                    </a>
                </div>
            {% endfor %}
        </div>
        """,
        user=user,
        guilds=guilds,
    )


# ==========================================================
# DASHBOARD DE UN SERVIDOR
# ==========================================================

@app.route("/guild/<guild_id>")
def dashboard(guild_id):
    ensure_auth_table()
    token = get_oauth_token()

    if not token:
        return redirect(url_for("login"))

    user = get_discord_user()

    if not user:
        session.clear()
        return redirect(url_for("index"))

    guild = get_authorized_guild(guild_id)

    if not guild:
        return page(
            """
            <div class="error">
                No tienes permiso para consultar este servidor
                o el bot ya no está instalado.
            </div>

            <a class="button" href="{{ url_for('index') }}">
                Volver a mis servidores
            </a>
            """,
            user=user,
        ), 403

    data = get_dashboard_data(guild_id)

    return page(
        """
        <a class="button secondary" href="{{ url_for('index') }}">
            ← Mis servidores
        </a>

        <h1 style="margin-top:28px;">{{ guild.name }}</h1>

        <p class="muted">
            Panel de estadísticas de este servidor.
        </p>

        {% if data.error %}
            <div class="error">
                {{ data.error }}
            </div>
        {% endif %}

        <div class="grid">
            <div class="card">
                <div class="muted">Asistencias registradas</div>
                <div class="number">{{ data.total_asistencias }}</div>
            </div>

            <div class="card">
                <div class="muted">Ausencias registradas</div>
                <div class="number">{{ data.total_ausencias }}</div>
            </div>

            <div class="card">
                <div class="muted">Justificaciones</div>
                <div class="number">{{ data.total_justificaciones }}</div>
            </div>
        </div>

        <div class="section card">
            <h2>Ranking de asistencia</h2>

            {% if data.ranking %}
                <div class="table-wrap">
                    <table>
                        <thead>
                            <tr>
                                <th>Posición</th>
                                <th>Usuario</th>
                                <th>Asistencias</th>
                            </tr>
                        </thead>

                        <tbody>
                            {% for item in data.ranking %}
                                <tr>
                                    <td>{{ loop.index }}</td>
                                    <td>{{ item.nombre }}</td>
                                    <td>{{ item.total }}</td>
                                </tr>
                            {% endfor %}
                        </tbody>
                    </table>
                </div>
            {% else %}
                <p class="muted">Todavía no hay asistencias.</p>
            {% endif %}
        </div>

        <div class="section card">
            <h2>Últimas asistencias</h2>

            {% if data.ultimas_asistencias %}
                <div class="table-wrap">
                    <table>
                        <thead>
                            <tr>
                                <th>Fecha</th>
                                <th>Usuario</th>
                                <th>Hora</th>
                            </tr>
                        </thead>

                        <tbody>
                            {% for item in data.ultimas_asistencias %}
                                <tr>
                                    <td>{{ item.fecha }}</td>
                                    <td>{{ item.nombre }}</td>
                                    <td>{{ item.hora }}</td>
                                </tr>
                            {% endfor %}
                        </tbody>
                    </table>
                </div>
            {% else %}
                <p class="muted">No hay asistencias registradas.</p>
            {% endif %}
        </div>

        <div class="section card">
            <h2>Últimas ausencias</h2>

            {% if data.ultimas_ausencias %}
                <div class="table-wrap">
                    <table>
                        <thead>
                            <tr>
                                <th>Fecha</th>
                                <th>Usuario</th>
                                <th>Motivo</th>
                            </tr>
                        </thead>

                        <tbody>
                            {% for item in data.ultimas_ausencias %}
                                <tr>
                                    <td>{{ item.fecha }}</td>
                                    <td>{{ item.nombre }}</td>
                                    <td>{{ item.motivo or 'Sin motivo' }}</td>
                                </tr>
                            {% endfor %}
                        </tbody>
                    </table>
                </div>
            {% else %}
                <p class="muted">No hay ausencias registradas.</p>
            {% endif %}
        </div>

        <div class="section card">
            <h2>Justificaciones recientes</h2>

            {% if data.justificaciones %}
                <div class="table-wrap">
                    <table>
                        <thead>
                            <tr>
                                <th>Fecha</th>
                                <th>Usuario</th>
                                <th>Motivo</th>
                                <th>Estado</th>
                            </tr>
                        </thead>

                        <tbody>
                            {% for item in data.justificaciones %}
                                <tr>
                                    <td>{{ item.fecha }}</td>
                                    <td>{{ item.nombre }}</td>
                                    <td>{{ item.motivo }}</td>
                                    <td>{{ item.estado }}</td>
                                </tr>
                            {% endfor %}
                        </tbody>
                    </table>
                </div>
            {% else %}
                <p class="muted">No hay justificaciones registradas.</p>
            {% endif %}
        </div>
        """,
        user=user,
        guild=guild,
        data=data,
    )


# ==========================================================
# LOGIN CON DISCORD
# ==========================================================

@app.route("/login")
def login():
    check_configuration()

    state = secrets.token_urlsafe(32)
    session["oauth_state"] = state

    params = {
        "client_id": DISCORD_CLIENT_ID,
        "redirect_uri": DISCORD_REDIRECT_URI,
        "response_type": "code",
        "scope": "identify guilds",
        "state": state,
    }

    discord_url = (
        f"{DISCORD_API}/oauth2/authorize?"
        + urlencode(params)
    )

    return redirect(discord_url)


# ==========================================================
# CALLBACK DE DISCORD
# ==========================================================

@app.route("/auth/callback")
def callback():
    check_configuration()

    received_state = request.args.get("state")
    expected_state = session.pop("oauth_state", None)

    if not expected_state or received_state != expected_state:
        return "Error de seguridad: estado OAuth no válido.", 400

    code = request.args.get("code")

    if not code:
        return "Discord no devolvió un código de autorización.", 400

    try:
        response = requests.post(
            f"{DISCORD_API}/oauth2/token",
            data={
                "client_id": DISCORD_CLIENT_ID,
                "client_secret": DISCORD_CLIENT_SECRET,
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": DISCORD_REDIRECT_URI,
            },
            headers={
                "Content-Type": "application/x-www-form-urlencoded"
            },
            timeout=15,
        )

        if response.status_code != 200:
            app.logger.error(
                "Discord OAuth respondió HTTP %s",
                response.status_code,
            )
            return "No se pudo completar el inicio de sesión con Discord.", 400

        token_data = response.json()
        access_token = token_data.get("access_token")

        if not access_token:
            return "Discord no devolvió un token de acceso.", 400

        refresh_token = token_data.get("refresh_token")
        if not refresh_token:
            app.logger.error("Discord no devolvió refresh_token; revisa el flujo OAuth.")
            return "Discord no permitió crear una sesión persistente. Inténtalo de nuevo.", 400

        auth_id = secrets.token_urlsafe(32)
        user_response = requests.get(
            f"{DISCORD_API}/users/@me",
            headers=discord_headers(access_token),
            timeout=15,
        )
        discord_user_id = (
            user_response.json().get("id")
            if user_response.status_code == 200
            else ""
        )

        ensure_auth_table()
        save_auth_session(
            auth_id,
            discord_user_id,
            access_token,
            refresh_token,
            token_data.get("expires_in", 3600),
        )

        session.clear()
        session["auth_id"] = auth_id
        session.permanent = True

        return redirect(url_for("index"))

    except requests.RequestException:
        app.logger.exception("No se pudo conectar con Discord.")
        return "No se pudo conectar con Discord. Inténtalo nuevamente.", 502


# ==========================================================
# CERRAR SESIÓN
# ==========================================================

@app.route("/logout")
def logout():
    auth_id = session.get("auth_id")
    if auth_id:
        try:
            delete_auth_session(auth_id)
        except Exception:
            app.logger.exception("No se pudo eliminar la sesión persistida.")

    session.clear()

    return redirect(url_for("index"))


# ==========================================================
# ESTADO DEL SERVICIO
# ==========================================================

@app.route("/health")
def health():
    return {
        "status": "ok",
        "service": "Asistencias Bot Dashboard",
    }


# ==========================================================
# INICIAR APLICACIÓN
# ==========================================================

if __name__ == "__main__":
    port = int(os.getenv("PORT", "5000"))

    app.run(
        host="0.0.0.0",
        port=port,
        debug=False,
    )
