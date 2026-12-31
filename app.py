
import os
import secrets
import time
import base64
import hashlib
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo
from urllib.parse import urlencode

import requests
from concurrent.futures import ThreadPoolExecutor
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

COOKIE_SECURE = os.getenv("COOKIE_SECURE", "true").lower() == "true"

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
_AUTH_TABLE_READY = False
_GUILD_CACHE = {}
_GUILD_CACHE_TTL = 30
_AUTH_TOKEN_CACHE = {}
_AUTH_TOKEN_CACHE_TTL = 20
_USER_CACHE = {}
_USER_CACHE_TTL = 30

BOT_COMMANDS = [
    {
        "name": "configurar",
        "category": "Configuración",
        "description": "Configura el canal de asistencia, el canal del resumen diario y el rol Staff que se mencionará.",
        "usage": "/configurar canal_asistencia:#canal canal_resumen:#canal rol_jugadores:@Staff",
        "permission": "Solo administradores"
    },
    {
        "name": "estado",
        "category": "Configuración",
        "description": "Muestra el diagnóstico y la configuración actual del bot: canales, rol, turno, confirmados y horario.",
        "usage": "/estado",
        "permission": "Solo administradores"
    },
    {
        "name": "abrir",
        "category": "Asistencia",
        "description": "Publica el panel de asistencia en el canal donde ejecutas el comando.",
        "usage": "/abrir",
        "permission": "Solo administradores"
    },
    {
        "name": "cerrar",
        "category": "Asistencia",
        "description": "Cierra la asistencia actual y envía el resumen diario al canal configurado.",
        "usage": "/cerrar",
        "permission": "Solo administradores"
    },
    {
        "name": "restablecer_dia",
        "category": "Asistencia",
        "description": "Reinicia los registros de asistencia, cancelaciones, ausencias y justificaciones del día y publica una nueva lista.",
        "usage": "/restablecer_dia",
        "permission": "Solo administradores · Acción que borra los registros del día"
    },
    {
        "name": "ver_lista",
        "category": "Asistencia",
        "description": "Muestra quiénes han marcado asistencia hoy y a qué hora.",
        "usage": "/ver_lista",
        "permission": "Miembros con rol Staff y administradores"
    },
    {
        "name": "perfil",
        "category": "Asistencia",
        "description": "Consulta las estadísticas de asistencia, ausencias y justificaciones de un miembro. Si omites el miembro, muestra tu propio perfil.",
        "usage": "/perfil [miembro]",
        "permission": "Staff y administradores · Consultar a otra persona requiere ser administrador"
    },
    {
        "name": "ranking",
        "category": "Asistencia",
        "description": "Muestra el ranking de las 15 personas con más asistencias durante el mes actual.",
        "usage": "/ranking",
        "permission": "Miembros con rol Staff y administradores"
    },
    {
        "name": "ausencia",
        "category": "Gestión del Staff",
        "description": "Registra una ausencia de un miembro que tenga el rol Staff, con motivo y fecha opcional.",
        "usage": "/ausencia miembro:@usuario motivo:... [fecha:AAAA-MM-DD]",
        "permission": "Solo administradores"
    },
    {
        "name": "justificar",
        "category": "Gestión del Staff",
        "description": "Envía una justificación para una ausencia que ya esté registrada a tu nombre.",
        "usage": "/justificar fecha:AAAA-MM-DD motivo:...",
        "permission": "Miembros con rol Staff"
    },
    {
        "name": "revisar_justificacion",
        "category": "Gestión del Staff",
        "description": "Aprueba o rechaza la justificación enviada por un miembro para una fecha concreta.",
        "usage": "/revisar_justificacion miembro:@usuario fecha:AAAA-MM-DD decision:Aprobar|Rechazar",
        "permission": "Solo administradores"
    },
    {
        "name": "auditoria_staff",
        "category": "Gestión del Staff",
        "description": "Consulta las últimas acciones administrativas registradas por el sistema.",
        "usage": "/auditoria_staff",
        "permission": "Solo administradores"
    },
    {
        "name": "panel_staff",
        "category": "Gestión del Staff",
        "description": "Abre el panel privado con estadísticas, asistencias de hoy, ranking, justificaciones y auditoría.",
        "usage": "/panel_staff",
        "permission": "Solo administradores"
    },
    {
        "name": "horario_asistencia",
        "category": "Configuración",
        "description": "Personaliza la hora diaria de apertura y cierre de asistencia según la zona horaria del servidor.",
        "usage": "/horario_asistencia hora_apertura:08:00 hora_cierre:20:00",
        "permission": "Solo administradores"
    },
    {
        "name": "ficha_staff",
        "category": "Gestión del Staff",
        "description": "Consulta una ficha resumida con asistencias, ausencias, justificaciones y última asistencia. Puedes consultar tu ficha o, como administrador, la de otra persona.",
        "usage": "/ficha_staff [miembro:@usuario]",
        "permission": "Staff y administradores"
    },
    {
        "name": "inactividad_staff",
        "category": "Gestión del Staff",
        "description": "Muestra miembros con registros históricos que llevan el número indicado de días sin asistencia.",
        "usage": "/inactividad_staff [dias:7]",
        "permission": "Solo administradores"
    },
    {
        "name": "evaluar_staff",
        "category": "Gestión del Staff",
        "description": "Genera un resumen objetivo de asistencias, ausencias y justificaciones de un miembro durante los últimos 30 días.",
        "usage": "/evaluar_staff miembro:@usuario",
        "permission": "Solo administradores"
    },
    {
        "name": "solicitud_staff",
        "category": "Gestión del Staff",
        "description": "Permite enviar una solicitud privada a la administración por permiso, cambio de horario, problema o cualquier otro asunto.",
        "usage": "/solicitud_staff tipo:... detalle:...",
        "permission": "Miembros con rol Staff"
    },
    {
        "name": "solicitudes_staff",
        "category": "Gestión del Staff",
        "description": "Muestra las solicitudes pendientes enviadas por miembros del Staff.",
        "usage": "/solicitudes_staff",
        "permission": "Solo administradores"
    },
    {
        "name": "resolver_solicitud",
        "category": "Gestión del Staff",
        "description": "Aprueba o rechaza una solicitud pendiente y envía la respuesta por mensaje privado al solicitante.",
        "usage": "/resolver_solicitud solicitud_id:... decision:Aprobar|Rechazar [respuesta:...]",
        "permission": "Solo administradores"
    },
    {
        "name": "anuncio",
        "category": "Comunidad",
        "description": "Publica un comunicado con título, mensaje, canal, rol opcional e imagen opcional.",
        "usage": "/anuncio titulo:... mensaje:... canal:#canal [mencionar_rol:@rol] [imagen_url:URL]",
        "permission": "Solo administradores"
    }
]


def auth_db_connect():
    """Conexión de escritura limitada a la tabla de sesiones del Dashboard."""
    if not DATABASE_URL:
        raise RuntimeError("DATABASE_URL no está configurada.")
    conn = psycopg.connect(
        DATABASE_URL,
        connect_timeout=10,
        application_name="asistencias_dashboard_auth",
        row_factory=dict_row,
    )
    # SET LOCAL funciona con PgBouncer y limita cada transacción de escritura.
    conn.execute("SET LOCAL statement_timeout = '15s'")
    return conn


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
    """Crea la tabla una sola vez por proceso para evitar DDL en cada visita."""
    global _AUTH_TABLE_READY
    if _AUTH_TABLE_READY:
        return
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
        _AUTH_TABLE_READY = True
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
                discord_user_id = COALESCE(NULLIF(EXCLUDED.discord_user_id, ''), dashboard_auth_sessions.discord_user_id),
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
        application_name="asistencias_dashboard",
        row_factory=dict_row,
    )

    # La transacción se marca primero como solo lectura y luego se limita.
    conn.execute("SET TRANSACTION READ ONLY")
    conn.execute("SET LOCAL statement_timeout = '20s'")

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

    now = time.monotonic()
    cached_token = _AUTH_TOKEN_CACHE.get(auth_id)
    if cached_token and now - cached_token["saved_at"] < _AUTH_TOKEN_CACHE_TTL:
        if cached_token["expires_at"] > datetime.now(timezone.utc) + timedelta(minutes=2):
            return cached_token["access_token"]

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
        _AUTH_TOKEN_CACHE.pop(auth_id, None)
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

            expires_at = datetime.now(timezone.utc) + timedelta(
                seconds=max(int(token_data.get("expires_in", 3600) or 3600), 60)
            )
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

    _AUTH_TOKEN_CACHE[auth_id] = {
        "access_token": access_token,
        "expires_at": expires_at,
        "saved_at": time.monotonic(),
    }
    return access_token


def get_discord_user(token=None):
    auth_id = session.get("auth_id")
    token = token or get_oauth_token()

    if not token:
        app.logger.warning("No se encontró el token OAuth de la sesión.")
        return None

    cached_user = _USER_CACHE.get(auth_id) if auth_id else None
    if cached_user and cached_user["token"] == token and time.monotonic() - cached_user["saved_at"] < _USER_CACHE_TTL:
        return cached_user["user"]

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

        user_data = response.json()
        if auth_id:
            _USER_CACHE[auth_id] = {
                "token": token,
                "user": user_data,
                "saved_at": time.monotonic(),
            }
        return user_data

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


def get_available_guilds(token=None):
    """Devuelve servidores permitidos; reutiliza el resultado durante 30 segundos."""
    auth_id = session.get("auth_id")
    now = time.monotonic()
    cached = _GUILD_CACHE.get(auth_id) if auth_id else None
    if cached and now - cached["saved_at"] < _GUILD_CACHE_TTL:
        return cached["guilds"]

    token = token or get_oauth_token()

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

        administrables = []
        admin_count = 0

        for guild in user_guilds:
            is_owner = guild.get("owner", False)
            try:
                permissions = int(guild.get("permissions", "0"))
            except (ValueError, TypeError):
                permissions = 0

            if not (is_owner or bool(permissions & 0x8)):
                continue

            admin_count += 1
            guild_id = str(guild.get("id", ""))
            if guild_id:
                administrables.append(guild)

        # Las comprobaciones de presencia del bot son independientes: ejecutarlas
        # en paralelo evita esperar una petición HTTP completa por cada servidor.
        with ThreadPoolExecutor(max_workers=min(8, max(1, len(administrables)))) as executor:
            presencia = list(executor.map(
                bot_is_in_guild,
                [str(guild["id"]) for guild in administrables]
            ))

        available = [
            {
                "id": str(guild["id"]),
                "name": guild.get("name", "Servidor sin nombre"),
                "icon": guild.get("icon"),
                "installed": instalado,
            }
            for guild, instalado in zip(administrables, presencia)
        ]

        app.logger.info(
            "Servidores administrables: %s. "
            "Servidores disponibles con el bot: %s.",
            admin_count,
            len(available),
        )

        if auth_id:
            _GUILD_CACHE[auth_id] = {"saved_at": time.monotonic(), "guilds": available}
        return available

    except (requests.RequestException, ValueError):
        app.logger.exception("Error obteniendo los servidores de Discord.")
        return []


def get_authorized_guild(guild_id, token=None):
    """
    Comprueba nuevamente los permisos y que el bot siga instalado.
    """

    guilds = get_available_guilds(token)

    for guild in guilds:
        if guild["id"] == str(guild_id):
            return guild

    return None


# ==========================================================
# CONSULTAS DE NEON
# ==========================================================

def get_dashboard_data(guild_id):
    """
    Consulta únicamente los registros del servidor autorizado e incluye
    los registros archivados al restablecer un día.
    """
    data = {
        "total_asistencias": 0,
        "total_ausencias": 0,
        "total_justificaciones": 0,
        "ranking": [],
        "ultimas_asistencias": [],
        "ultimas_ausencias": [],
        "justificaciones": [],
        "attendance_trend": [],
        "asistencias_ultimos_7": 0,
        "asistencias_7_anteriores": 0,
        "error": None,
    }

    conn = None
    try:
        conn = db_connect()
        gid = int(guild_id)

        totals = conn.execute(
            """
            SELECT
                (SELECT COUNT(*) FROM asistencias WHERE guild_id = %s)
                  + (SELECT COUNT(*) FROM archivo_asistencias WHERE guild_id = %s) AS asistencias,
                (SELECT COUNT(*) FROM ausencias WHERE guild_id = %s)
                  + (SELECT COUNT(*) FROM archivo_ausencias WHERE guild_id = %s) AS ausencias,
                (SELECT COUNT(*) FROM justificaciones WHERE guild_id = %s)
                  + (SELECT COUNT(*) FROM archivo_justificaciones WHERE guild_id = %s) AS justificaciones
            """,
            (gid, gid, gid, gid, gid, gid),
        ).fetchone()

        data["total_asistencias"] = totals["asistencias"]
        data["total_ausencias"] = totals["ausencias"]
        data["total_justificaciones"] = totals["justificaciones"]

        timezone_row = conn.execute(
            "SELECT zona_horaria FROM servidores WHERE guild_id = %s",
            (gid,),
        ).fetchone()
        timezone_name = timezone_row["zona_horaria"] if timezone_row and timezone_row["zona_horaria"] else "America/Bogota"
        try:
            today = datetime.now(ZoneInfo(timezone_name)).date()
        except Exception:
            app.logger.warning("Zona horaria inválida para el servidor %s; se usará America/Bogota.", gid)
            today = datetime.now(ZoneInfo("America/Bogota")).date()

        data["attendance_trend"] = conn.execute(
            """
            WITH registros AS (
                SELECT fecha, user_id FROM asistencias WHERE guild_id = %s
                UNION ALL
                SELECT fecha, user_id FROM archivo_asistencias WHERE guild_id = %s
            )
            SELECT dia::date AS fecha, COUNT(r.user_id)::int AS total
            FROM generate_series(
                %s::date - INTERVAL '13 days',
                %s::date,
                INTERVAL '1 day'
            ) AS dia
            LEFT JOIN registros r ON r.fecha = dia::date::text
            GROUP BY dia
            ORDER BY dia
            """,
            (gid, gid, today.isoformat(), today.isoformat()),
        ).fetchall()

        max_daily = max((int(item["total"] or 0) for item in data["attendance_trend"]), default=0)
        for item in data["attendance_trend"]:
            item["barra"] = round((int(item["total"] or 0) / max_daily) * 100) if max_daily else 0
            item["fecha_corta"] = item["fecha"].strftime("%d/%m")

        data["asistencias_ultimos_7"] = sum(
            int(item["total"] or 0) for item in data["attendance_trend"][-7:]
        )
        data["asistencias_7_anteriores"] = sum(
            int(item["total"] or 0) for item in data["attendance_trend"][:7]
        )

        data["ranking"] = conn.execute(
            """
            WITH registros AS (
                SELECT user_id, nombre FROM asistencias WHERE guild_id = %s
                UNION ALL
                SELECT user_id, nombre FROM archivo_asistencias WHERE guild_id = %s
            )
            SELECT user_id, nombre, COUNT(*) AS total
            FROM registros
            GROUP BY user_id, nombre
            ORDER BY total DESC, nombre ASC
            LIMIT 10
            """,
            (gid, gid),
        ).fetchall()

        data["ultimas_asistencias"] = conn.execute(
            """
            SELECT fecha, nombre, hora FROM (
                SELECT fecha, nombre, hora FROM asistencias WHERE guild_id = %s
                UNION ALL
                SELECT fecha, nombre, hora FROM archivo_asistencias WHERE guild_id = %s
            ) registros
            ORDER BY fecha DESC, hora DESC
            LIMIT 15
            """,
            (gid, gid),
        ).fetchall()

        data["ultimas_ausencias"] = conn.execute(
            """
            SELECT fecha, nombre, motivo FROM (
                SELECT fecha, nombre, motivo FROM ausencias WHERE guild_id = %s
                UNION ALL
                SELECT fecha, nombre, motivo FROM archivo_ausencias WHERE guild_id = %s
            ) registros
            ORDER BY fecha DESC
            LIMIT 15
            """,
            (gid, gid),
        ).fetchall()

        data["justificaciones"] = conn.execute(
            """
            SELECT fecha, nombre, motivo, estado, creado_en FROM (
                SELECT fecha, nombre, motivo, estado, creado_en
                FROM justificaciones WHERE guild_id = %s
                UNION ALL
                SELECT fecha, nombre, motivo, estado, creado_en
                FROM archivo_justificaciones WHERE guild_id = %s
            ) registros
            ORDER BY creado_en DESC
            LIMIT 15
            """,
            (gid, gid),
        ).fetchall()

    except Exception:
        app.logger.exception("Error consultando Neon")
        data["error"] = "No se pudieron consultar los datos."
    finally:
        if conn:
            conn.close()

    return data


def get_history_data(guild_id):
    """Obtiene registros actuales y archivados, siempre aislados por servidor."""
    data = {"asistencias": [], "ausencias": [], "justificaciones": [], "error": None}
    conn = None
    try:
        conn = db_connect()
        gid = (int(guild_id), int(guild_id))
        data["asistencias"] = conn.execute(
            """
            SELECT fecha, nombre, hora FROM (
                SELECT fecha, nombre, hora FROM asistencias WHERE guild_id = %s
                UNION ALL
                SELECT fecha, nombre, hora FROM archivo_asistencias WHERE guild_id = %s
            ) registros
            ORDER BY fecha DESC, hora DESC
            """,
            gid,
        ).fetchall()
        data["ausencias"] = conn.execute(
            """
            SELECT fecha, nombre, motivo FROM (
                SELECT fecha, nombre, motivo FROM ausencias WHERE guild_id = %s
                UNION ALL
                SELECT fecha, nombre, motivo FROM archivo_ausencias WHERE guild_id = %s
            ) registros
            ORDER BY fecha DESC
            """,
            gid,
        ).fetchall()
        data["justificaciones"] = conn.execute(
            """
            SELECT fecha, nombre, motivo, estado, creado_en FROM (
                SELECT fecha, nombre, motivo, estado, creado_en
                FROM justificaciones WHERE guild_id = %s
                UNION ALL
                SELECT fecha, nombre, motivo, estado, creado_en
                FROM archivo_justificaciones WHERE guild_id = %s
            ) registros
            ORDER BY creado_en DESC
            """,
            gid,
        ).fetchall()
    except Exception:
        app.logger.exception("Error consultando el historial de Neon")
        data["error"] = "No se pudo cargar el historial. Inténtalo de nuevo."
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
    <meta name="description" content="Asistencias Bot: administra la asistencia de tu equipo, consulta registros e historial y gestiona tu servidor de Discord desde un solo panel.">
    <meta name="theme-color" content="#0b0d12">
    <link rel="icon" type="image/png" sizes="96x96" href="{{ url_for('static', filename='favicon.png') }}">
    <link rel="apple-touch-icon" href="{{ url_for('static', filename='favicon.png') }}">

    <title>Asistencias Bot | Panel de control</title>

    <style>
        :root {
            color-scheme: dark;
            --bg: #0b0d12;
            --surface: #141821;
            --surface-2: #1b202b;
            --border: #2b303b;
            --text: #f5f5f5;
            --muted: #9ca3af;
            --yellow: #facc15;
            --yellow-hover: #eab308;
            --yellow-soft: rgba(250, 204, 21, .12);
        }

        * { box-sizing: border-box; }

        html { scroll-behavior: smooth; }

        body {
            margin: 0;
            min-height: 100vh;
            background:
                radial-gradient(ellipse at 15% -10%, rgba(250, 204, 21, .10), transparent 34%),
                radial-gradient(ellipse at 100% 0%, rgba(250, 204, 21, .05), transparent 28%),
                var(--bg);
            color: var(--text);
            font-family: Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
            line-height: 1.6;
        }

        header {
            position: sticky;
            top: 0;
            z-index: 20;
            padding: 17px max(5%, calc((100% - 1320px) / 2));
            background: rgba(15, 18, 25, .88);
            border-bottom: 1px solid rgba(250, 204, 21, .20);
            backdrop-filter: blur(16px);
            display: flex;
            justify-content: space-between;
            align-items: center;
            flex-wrap: wrap;
            gap: 14px;
        }

        .brand {
            display: flex;
            align-items: center;
            gap: 7px;
            font-size: 19px;
            letter-spacing: 1.3px;
            font-weight: 900;
        }

        .brand span { color: var(--yellow); }

        main {
            width: min(1600px, calc(100% - 40px));
            margin: 42px auto 64px;
            padding: 0;
            min-height: calc(100vh - 190px);
        }

        h1, h2, h3 { color: #fff; line-height: 1.2; letter-spacing: -.025em; }
        h1 { margin: 0 0 10px; font-size: clamp(27px, 4vw, 38px); }
        h2 { font-size: 23px; margin-top: 0; }
        h3 { font-size: 18px; }
        p { line-height: 1.7; }
        a { color: var(--yellow); }

        .muted { color: var(--muted); }

        .grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
            gap: 18px;
            margin: 30px 0;
        }

        .card, .server {
            position: relative;
            overflow: hidden;
            background: linear-gradient(145deg, rgba(27, 32, 43, .98), rgba(19, 23, 32, .98));
            border: 1px solid var(--border);
            border-radius: 17px;
            padding: 23px;
            box-shadow: 0 12px 35px rgba(0, 0, 0, .18);
            transition: transform .2s ease, border-color .2s ease, box-shadow .2s ease;
        }

        .card:hover, .server:hover {
            transform: translateY(-3px);
            border-color: rgba(250, 204, 21, .48);
            box-shadow: 0 16px 38px rgba(0, 0, 0, .25);
        }

        .number {
            color: var(--yellow);
            font-size: clamp(30px, 4vw, 38px);
            font-weight: 850;
            margin-top: 10px;
            letter-spacing: -1px;
        }

        .section { margin-top: 30px; }

        table {
            width: 100%;
            border-collapse: separate;
            border-spacing: 0;
            min-width: 550px;
        }

        th, td {
            padding: 15px 16px;
            text-align: left;
            border-bottom: 1px solid var(--border);
        }

        th {
            color: var(--yellow);
            background: rgba(250, 204, 21, .07);
            font-size: 12px;
            text-transform: uppercase;
            letter-spacing: .08em;
        }

        th:first-child { border-top-left-radius: 9px; }
        th:last-child { border-top-right-radius: 9px; }
        tbody tr { transition: background .15s ease; }
        tbody tr:hover { background: rgba(250, 204, 21, .045); }
        tbody tr:last-child td { border-bottom: 0; }

        .table-wrap {
            overflow-x: auto;
            border: 1px solid var(--border);
            border-radius: 12px;
        }

        .button {
            display: inline-flex;
            align-items: center;
            justify-content: center;
            gap: 8px;
            padding: 11px 18px;
            background: var(--yellow);
            color: #171717;
            border: 1px solid var(--yellow);
            border-radius: 10px;
            text-decoration: none;
            cursor: pointer;
            font-weight: 800;
            font-size: 14px;
            transition: transform .18s ease, background .18s ease, box-shadow .18s ease;
            box-shadow: 0 5px 18px rgba(250, 204, 21, .13);
        }

        .button:hover {
            background: var(--yellow-hover);
            color: #111;
            transform: translateY(-1px);
            box-shadow: 0 8px 22px rgba(250, 204, 21, .2);
        }

        .button.secondary {
            background: var(--surface-2);
            color: var(--text);
            border-color: var(--border);
            box-shadow: none;
        }

        .button.secondary:hover {
            border-color: var(--yellow);
            color: var(--yellow);
            background: var(--yellow-soft);
        }

        .server-list {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
            gap: 18px;
            margin-top: 28px;
        }

        .server {
            padding: 24px;
            border-top: 2px solid rgba(250, 204, 21, .65);
        }

        .server h3 { margin: 0 0 8px; }

        .dashboard-layout {
            display: grid;
            grid-template-columns: 248px minmax(0, 1fr);
            gap: 24px;
            align-items: start;
        }

        .command-sidebar {
            position: sticky;
            top: 92px;
            max-height: calc(100vh - 112px);
            overflow-y: auto;
            padding: 18px 13px;
            background: rgba(20, 24, 33, .92);
            border: 1px solid var(--border);
            border-radius: 16px;
        }

        .sidebar-title {
            padding: 0 10px 12px;
            color: var(--yellow);
            font-size: 12px;
            font-weight: 900;
            letter-spacing: .12em;
            text-transform: uppercase;
        }

        .sidebar-home, .command-link {
            display: block;
            padding: 9px 11px;
            margin: 3px 0;
            color: #d1d5db;
            border-radius: 9px;
            text-decoration: none;
            font-size: 13px;
            transition: background .15s ease, color .15s ease;
        }

        .sidebar-home { color: var(--yellow); font-weight: 800; margin-bottom: 10px; }
        .sidebar-home:hover, .command-link:hover, .command-link.active { background: var(--yellow-soft); color: var(--yellow); }
        .sidebar-category {
            padding: 13px 10px 5px;
            color: #737b89;
            font-size: 10px;
            font-weight: 900;
            letter-spacing: .1em;
            text-transform: uppercase;
        }
        .command-link span { color: var(--yellow); margin-right: 5px; }
        .dashboard-layout { grid-template-columns: 248px minmax(0, 1fr); align-items: start; }
        .command-detail-backdrop { position: fixed; inset: 0; z-index: 9999; display: flex; align-items: flex-start; justify-content: center; padding: 12vh 20px 30px; background: rgba(0,0,0,.68); overflow-y: auto; }
        .command-detail-backdrop[hidden] { display: none; }
        .command-detail-panel { position: relative; width: min(560px, 100%); max-height: 76vh; overflow-y: auto; padding: 26px; background: #171b25; border: 1px solid rgba(250, 204, 21, .5); border-radius: 18px; box-shadow: 0 22px 70px rgba(0,0,0,.55); }
        .detail-close { position: absolute; top: 12px; right: 14px; width: 36px; height: 36px; border: 0; border-radius: 9px; background: rgba(255,255,255,.08); color: white; font-size: 25px; cursor: pointer; }
        .detail-close:hover { background: var(--yellow-soft); color: var(--yellow); }
        .detail-topline, .detail-label { color: var(--yellow); font-size: 10px; font-weight: 900; letter-spacing: .12em; margin: 0 0 10px; }
        .detail-label { margin-top: 22px; }
        .command-detail-panel h2 { margin: 0 42px 12px 0; overflow-wrap: anywhere; }
        .command-detail-panel p { font-size: 13px; line-height: 1.6; }
        body.command-modal-open { overflow: hidden; }
        .dashboard-main { min-width: 0; width: 100%; }
        .dashboard-main > h1 { margin-top: 26px; }
        .dashboard-main > .grid { grid-template-columns: repeat(3, minmax(0, 1fr)); }
        .overview-grid {
            display: grid;
            grid-template-columns: repeat(2, minmax(0, 1fr));
            gap: 22px;
            align-items: stretch;
            margin-top: 24px;
        }
        .overview-grid > .section { min-width: 0; margin-top: 0; }
        .overview-grid .card { height: 100%; }
        .dashboard-main .table-wrap { width: 100%; }
        .dashboard-main .command-docs { margin-top: 24px; }
        @media (max-width: 1050px) {
            .overview-grid { grid-template-columns: 1fr; }
        }
        @media (max-width: 850px) {
            .dashboard-layout { grid-template-columns: 1fr; }
            .dashboard-main > .grid { grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); }
        }
        @media (max-width: 600px) { .command-detail-backdrop { padding: 8vh 12px 20px; } .command-detail-panel { padding: 22px 18px; max-height: 82vh; } }
        .history-day { margin-top: 20px; padding-top: 16px; border-top: 1px solid var(--border); }
        .history-day h3 { margin: 0 0 12px; color: var(--yellow); font-size: 15px; }
        .command-docs { margin-top: 30px; }
        .command-docs-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(230px, 1fr)); gap: 14px; }
        .command-card { scroll-margin-top: 100px; padding: 18px; background: var(--surface-2); border: 1px solid var(--border); border-radius: 13px; }
        .command-card h3 { margin: 0 0 8px; color: var(--yellow); }
        .command-card p { margin: 8px 0; font-size: 13px; }
        .command-usage { display: block; padding: 9px 10px; margin-top: 10px; background: #0b0d12; border-radius: 8px; color: #facc15; font-size: 12px; overflow-wrap: anywhere; }
        .command-permission { color: var(--muted); font-size: 12px; }

        @media (max-width: 850px) {
            .dashboard-layout { grid-template-columns: 1fr; }
            .command-sidebar { position: static; max-height: none; }
            .command-sidebar nav { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 2px; }
        }

        .error {
            background: rgba(127, 29, 29, .22);
            border: 1px solid rgba(248, 113, 113, .45);
            color: #fecaca;
            padding: 15px 17px;
            border-radius: 12px;
            margin: 20px 0;
            overflow-wrap: anywhere;
        }

        .success { color: #86efac; }

        footer {
            text-align: center;
            padding: 28px 20px;
            color: #737b89;
            border-top: 1px solid rgba(255, 255, 255, .06);
            font-size: 13px;
        }

        :focus-visible {
            outline: 3px solid rgba(250, 204, 21, .7);
            outline-offset: 3px;
        }

        @media (max-width: 600px) {
            header { padding: 15px 18px; }
            .brand { font-size: 16px; }
            main { width: min(100% - 28px, 1600px); margin: 28px auto 44px; }
            .overview-grid { gap: 14px; }
            .card, .server { padding: 19px; border-radius: 14px; }
            .grid, .server-list { gap: 13px; }
            th, td { padding: 12px; }
        }

        @media (prefers-reduced-motion: reduce) {
            *, *::before, *::after {
                scroll-behavior: auto !important;
                transition-duration: .01ms !important;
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
    {% if guild %}
        <div class="dashboard-layout">
            <aside class="command-sidebar" aria-label="Navegación de comandos">
                <div class="sidebar-title">Menú del servidor</div>
                <a class="sidebar-home" href="{{ url_for('dashboard', guild_id=guild.id) }}">⌂ Resumen general</a>
                <a class="sidebar-home" href="{{ url_for('history', guild_id=guild.id) }}">▤ Historial</a>
                <nav>
                    {% set current_category = namespace(value='') %}
                    {% for command in commands %}
                        {% if command.category != current_category.value %}
                            {% set current_category.value = command.category %}
                            <div class="sidebar-category">{{ command.category }}</div>
                        {% endif %}
                        <a class="command-link" href="#comando-{{ command.name }}" data-command-name="/{{ command.name }}" data-command-description="{{ command.description|e }}" data-command-usage="{{ command.usage|e }}" data-command-permission="{{ command.permission|e }}"><span>/</span>{{ command.name }}</a>
                    {% endfor %}
                </nav>
            </aside>
            <div class="command-detail-backdrop" id="command-detail-backdrop" hidden>
                <section class="command-detail-panel" id="command-detail-panel" role="dialog" aria-modal="true" aria-labelledby="detail-command-name" aria-live="polite">
                    <button type="button" class="detail-close" id="detail-close" aria-label="Cerrar">×</button>
                    <div class="detail-topline">AYUDA DEL COMANDO</div>
                    <h2 id="detail-command-name">Comando</h2>
                    <p id="detail-command-description"></p>
                    <div class="detail-label">CÓMO SE USA</div>
                    <code id="detail-command-usage" class="command-usage"></code>
                    <div class="detail-label">PERMISOS</div>
                    <p id="detail-command-permission" class="command-permission"></p>
                </section>
            </div>
            <section class="dashboard-main">{{ content|safe }}</section>
        </div>
    {% else %}
        {{ content|safe }}
    {% endif %}
</main>

<footer>
    Asistencias Bot Dashboard · Conectado a Neon · Solo lectura
</footer>

<script>
(function () {
    const backdrop = document.getElementById('command-detail-backdrop');
    if (!backdrop) return;
    const name = document.getElementById('detail-command-name');
    const description = document.getElementById('detail-command-description');
    const usage = document.getElementById('detail-command-usage');
    const permission = document.getElementById('detail-command-permission');
    const close = document.getElementById('detail-close');
    function closePanel() { backdrop.hidden = true; document.body.classList.remove('command-modal-open'); }
    document.querySelectorAll('.command-link').forEach(function (link) {
        link.addEventListener('click', function (event) {
            event.preventDefault();
            name.textContent = link.dataset.commandName || 'Comando';
            description.textContent = link.dataset.commandDescription || 'Sin descripción disponible.';
            usage.textContent = link.dataset.commandUsage || 'Sin ejemplo disponible.';
            permission.textContent = link.dataset.commandPermission || 'Permisos no especificados.';
            backdrop.hidden = false;
            document.body.classList.add('command-modal-open');
            document.querySelectorAll('.command-link').forEach(function (item) { item.classList.remove('active'); });
            link.classList.add('active');
            close.focus();
        });
    });
    close.addEventListener('click', closePanel);
    backdrop.addEventListener('click', function (event) { if (event.target === backdrop) closePanel(); });
    document.addEventListener('keydown', function (event) { if (event.key === 'Escape' && !backdrop.hidden) closePanel(); });
})();
</script>
</body>
</html>
"""


def page(content, user=None, **context):
    html = render_template_string(
        content,
        user=user,
        commands=BOT_COMMANDS,
        **context,
    )

    return render_template_string(
        BASE_HTML,
        content=html,
        user=user,
        guild=context.get("guild"),
        commands=BOT_COMMANDS,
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

    user = get_discord_user(token)

    if not user:
        session.clear()
        return redirect(url_for("index"))

    guilds = get_available_guilds()

    return page(
        """
        <h1>Mis servidores</h1>

        <p class="muted">
            Selecciona un servidor para consultar su información.
            Aparecen los servidores donde tienes permisos de administración. Puedes abrir el panel o añadir el bot.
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

                    {% if guild.installed %}
                        <p class="muted">Bot instalado</p>
                        <a class="button"
                           href="{{ url_for('dashboard', guild_id=guild.id) }}">
                            Abrir Dashboard
                        </a>
                    {% else %}
                        <p class="muted">El bot todavía no está instalado</p>
                        <a class="button"
                           href="{{ url_for('add_bot', guild_id=guild.id) }}">
                            Añadir bot a este servidor
                        </a>
                    {% endif %}
                </div>
            {% endfor %}
        </div>
        """,
        user=user,
        guilds=guilds,
    )


# ==========================================================
# AÑADIR EL BOT A UN SERVIDOR
# ==========================================================

@app.route("/add-bot/<guild_id>")
def add_bot(guild_id):
    ensure_auth_table()
    token = get_oauth_token()
    if not token:
        return redirect(url_for("login"))

    # La lista se obtiene de Discord y solo incluye servidores en los que
    # el usuario es propietario o tiene permiso de Administrador.
    guild = next(
        (item for item in get_available_guilds(token) if item["id"] == str(guild_id)),
        None,
    )
    if not guild:
        return page(
            "<div class='error'>No tienes permisos de administración en ese servidor.</div>"
            "<a class='button secondary' href='{{ url_for('index') }}'>Volver a mis servidores</a>",
            user=get_discord_user(token),
        ), 403

    if guild.get("installed"):
        return redirect(url_for("dashboard", guild_id=guild_id))

    # Confirma que el Client ID y el token del bot pertenecen a la misma aplicación.
    try:
        bot_identity = requests.get(
            f"{DISCORD_API}/users/@me",
            headers={"Authorization": f"Bot {DISCORD_BOT_TOKEN}"},
            timeout=15,
        )
        if bot_identity.status_code != 200:
            app.logger.error(
                "No se pudo validar la identidad del bot antes de instalarlo. HTTP=%s",
                bot_identity.status_code,
            )
            return page(
                "<div class='error'>No se pudo verificar la aplicación del bot. "
                "Revisa la configuración del bot en Render.</div>"
                "<a class='button secondary' href='{{ url_for('index') }}'>Volver</a>",
                user=get_discord_user(token),
            ), 502

        bot_id = str(bot_identity.json().get("id", ""))
        if not bot_id or bot_id != str(DISCORD_CLIENT_ID):
            app.logger.error(
                "La aplicación del dashboard no coincide con el bot. "
                "Client ID configurado coincide=%s",
                bool(bot_id and bot_id == str(DISCORD_CLIENT_ID)),
            )
            return page(
                "<div class='error'>La configuración del dashboard apunta a una "
                "aplicación distinta del bot activo. El administrador debe corregir "
                "DISCORD_CLIENT_ID y DISCORD_BOT_TOKEN en Render.</div>"
                "<a class='button secondary' href='{{ url_for('index') }}'>Volver</a>",
                user=get_discord_user(token),
            ), 500
    except requests.RequestException:
        app.logger.exception("No se pudo verificar la aplicación del bot.")
        return "No se pudo conectar con Discord para verificar el bot.", 502

    # Algunas aplicaciones tienen activado «Require OAuth2 Code Grant».
    # En ese caso Discord vuelve al callback registrado y exige intercambiar el código.
    install_state = secrets.token_urlsafe(32)
    session["bot_install_state"] = install_state
    session["bot_install_guild_id"] = str(guild_id)

    params = {
        "client_id": DISCORD_CLIENT_ID,
        "permissions": "268520448",
        "scope": "bot applications.commands",
        "guild_id": str(guild_id),
        "disable_guild_select": "true",
        "response_type": "code",
        "redirect_uri": DISCORD_REDIRECT_URI,
        "state": install_state,
    }
    return redirect(f"{DISCORD_API}/oauth2/authorize?{urlencode(params)}")


# ==========================================================
# DASHBOARD DE UN SERVIDOR
# ==========================================================

@app.route("/guild/<guild_id>")
def dashboard(guild_id):
    ensure_auth_table()
    token = get_oauth_token()

    if not token:
        return redirect(url_for("login"))

    user = get_discord_user(token)

    if not user:
        session.clear()
        return redirect(url_for("index"))

    guild = get_authorized_guild(guild_id, token)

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

        <div class="grid">
            <div class="card">
                <div class="muted">Asistencias últimos 7 días</div>
                <div class="number">{{ data.asistencias_ultimos_7 }}</div>
                <p class="muted">Frente a {{ data.asistencias_7_anteriores }} en los 7 días anteriores</p>
            </div>
        </div>

        <div class="section card">
            <h2>Actividad de los últimos 14 días</h2>
            <p class="muted">Cantidad de asistencias registradas por día.</p>
            {% if data.attendance_trend %}
                <div style="display:grid;grid-template-columns:repeat(14,minmax(0,1fr));gap:8px;align-items:end;min-height:190px;padding:12px 0;">
                    {% for day in data.attendance_trend %}
                        <div title="{{ day.fecha }}: {{ day.total }} asistencias" style="display:flex;flex-direction:column;align-items:center;justify-content:end;gap:7px;min-width:0;height:170px;">
                            <strong style="font-size:12px;">{{ day.total }}</strong>
                            <div style="width:100%;max-width:34px;height:{{ day.barra }}%;min-height:{{ '3px' if day.total else '2px' }};background:linear-gradient(180deg,#facc15,#a16207);border-radius:7px 7px 3px 3px;"></div>
                            <span class="muted" style="font-size:10px;white-space:nowrap;transform:rotate(-35deg);">{{ day.fecha_corta }}</span>
                        </div>
                    {% endfor %}
                </div>
            {% else %}
                <p class="muted">Todavía no hay datos suficientes para mostrar la actividad.</p>
            {% endif %}
        </div>

        <div class="overview-grid">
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

        </div>

        <div class="overview-grid">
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

        </div>

        <div class="section card command-docs" id="comandos">
            <h2>Comandos del bot</h2>
            <p class="muted">Consulta qué hace cada comando, cómo se utiliza y qué permisos necesita.</p>
            <div class="command-docs-grid">
                {% for command in commands %}
                    <article class="command-card" id="comando-{{ command.name }}">
                        <h3>/{{ command.name }}</h3>
                        <p>{{ command.description }}</p>
                        <code class="command-usage">{{ command.usage }}</code>
                        <p class="command-permission">🔐 {{ command.permission }}</p>
                    </article>
                {% endfor %}
            </div>
        </div>
        """,
        user=user,
        guild=guild,
        data=data,
    )



@app.route("/guild/<guild_id>/historial")
def history(guild_id):
    ensure_auth_table()
    token = get_oauth_token()
    if not token:
        return redirect(url_for("login"))
    user = get_discord_user(token)
    if not user:
        session.clear()
        return redirect(url_for("index"))
    guild = get_authorized_guild(guild_id, token)
    if not guild:
        return page("<div class='error'>No tienes permiso para consultar este servidor.</div>", user=user), 403

    data = get_history_data(guild_id)

    # Agrupa cada lista por fecha, respetando el orden descendente de la consulta.
    for key in ("asistencias", "ausencias", "justificaciones"):
        grouped = []
        for item in data[key]:
            raw_date = item["fecha"]
            day_key = str(raw_date)
            if not grouped or grouped[-1]["key"] != day_key:
                grouped.append({"key": day_key, "fecha": raw_date, "items": []})
            grouped[-1]["items"].append(item)
        data[key] = grouped

    return page(
        """
        <a class="button secondary" href="{{ url_for('dashboard', guild_id=guild.id) }}">← Resumen general</a>
        <h1 style="margin-top:28px;">Historial de {{ guild.name }}</h1>
        <p class="muted">Registros separados por día y ordenados del más reciente al más antiguo.</p>
        {% if data.error %}<div class="error">{{ data.error }}</div>{% endif %}
        {% for key, heading in [('asistencias', 'Historial de asistencias'), ('ausencias', 'Historial de ausencias'), ('justificaciones', 'Historial de justificaciones')] %}
            <section class="section card">
                <h2>{{ heading }}</h2>
                {% if data[key] %}
                    {% for day in data[key] %}
                        <div class="history-day">
                            <h3>📅 {{ day.fecha }}</h3>
                            <div class="table-wrap"><table>
                                <thead>
                                    {% if key == 'asistencias' %}<tr><th>Usuario</th><th>Hora</th></tr>
                                    {% elif key == 'ausencias' %}<tr><th>Usuario</th><th>Motivo</th></tr>
                                    {% else %}<tr><th>Usuario</th><th>Motivo</th><th>Estado</th><th>Registrada</th></tr>{% endif %}
                                </thead>
                                <tbody>
                                {% for item in day['items'] %}
                                    <tr><td>{{ item.nombre }}</td>
                                    {% if key == 'asistencias' %}<td>{{ item.hora }}</td>
                                    {% elif key == 'ausencias' %}<td>{{ item.motivo or 'Sin motivo' }}</td>
                                    {% else %}<td>{{ item.motivo or 'Sin motivo' }}</td><td>{{ item.estado or 'Sin estado' }}</td><td>{{ item.creado_en or '—' }}</td>{% endif %}
                                    </tr>
                                {% endfor %}
                                </tbody>
                            </table></div>
                        </div>
                    {% endfor %}
                {% else %}<p class="muted">No hay registros para mostrar.</p>{% endif %}
            </section>
        {% endfor %}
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
    code = request.args.get("code")

    # Callback independiente para la instalación del bot cuando Discord exige
    # OAuth2 Code Grant. No reutiliza ni reemplaza la sesión de inicio de usuario.
    expected_install_state = session.pop("bot_install_state", None)
    if expected_install_state and received_state == expected_install_state:
        guild_id = session.pop("bot_install_guild_id", None)
        if not code or not guild_id:
            return "Discord no devolvió los datos necesarios para completar la instalación.", 400

        try:
            install_response = requests.post(
                f"{DISCORD_API}/oauth2/token",
                data={
                    "client_id": DISCORD_CLIENT_ID,
                    "client_secret": DISCORD_CLIENT_SECRET,
                    "grant_type": "authorization_code",
                    "code": code,
                    "redirect_uri": DISCORD_REDIRECT_URI,
                },
                headers={"Content-Type": "application/x-www-form-urlencoded"},
                timeout=20,
            )
            if install_response.status_code != 200:
                app.logger.error(
                    "Discord rechazó el intercambio del código de instalación. HTTP=%s",
                    install_response.status_code,
                )
                return (
                    "Discord no pudo completar la instalación del bot. "
                    "Comprueba que la URL de redirección del portal coincida con "
                    "DISCORD_REDIRECT_URI en Render.",
                    400,
                )

            install_data = install_response.json()
            installed_guild = install_data.get("guild") or {}
            installed_guild_id = str(installed_guild.get("id", ""))
            if installed_guild_id != str(guild_id):
                app.logger.error(
                    "Discord devolvió una instalación para un servidor distinto "
                    "o sin servidor. Esperado=%s Recibido=%s",
                    guild_id,
                    installed_guild_id or "vacío",
                )
                return (
                    "Discord no confirmó que el bot se haya añadido al servidor "
                    "seleccionado. No se marcará como instalado.",
                    400,
                )

            _GUILD_CACHE.clear()
            app.logger.info(
                "Discord confirmó la instalación del bot en el servidor %s.",
                guild_id,
            )
            return redirect(url_for("dashboard", guild_id=guild_id))

        except requests.RequestException:
            app.logger.exception("Falló la instalación OAuth del bot.")
            return "No se pudo conectar con Discord para finalizar la instalación.", 502

    expected_state = session.pop("oauth_state", None)
    if not expected_state or received_state != expected_state:
        return "Error de seguridad: estado OAuth no válido.", 400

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
        _AUTH_TOKEN_CACHE.pop(auth_id, None)
        _USER_CACHE.pop(auth_id, None)
        _GUILD_CACHE.pop(auth_id, None)
        try:
            delete_auth_session(auth_id)
        except Exception:
            app.logger.exception("No se pudo eliminar la sesión persistida.")

    session.clear()

    return redirect(url_for("index"))


# ==========================================================
# DOCUMENTOS LEGALES PÚBLICOS
# ==========================================================

LEGAL_STYLE = """
<style>
    body { margin:0; padding:32px 18px; background:#111318; color:#f4f4f5;
           font-family:Arial,sans-serif; line-height:1.65; }
    main { max-width:860px; margin:0 auto; background:#1b1e25; border:1px solid #30343d;
           border-radius:16px; padding:32px; }
    h1,h2 { color:#facc15; line-height:1.25; }
    a { color:#facc15; }
    .brand { color:#facc15; font-weight:700; }
    .updated { color:#a1a1aa; font-size:13px; }
    @media(max-width:600px) { main { padding:22px 18px; } }
</style>
"""

@app.route("/terminos")
@app.route("/terms")
def terms_of_service():
    return render_template_string("""
    <!doctype html><html lang="es"><head><meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Condiciones del Servicio | Asistencias Bot</title>
    """ + LEGAL_STYLE + """</head><body><main>
    <p class="brand">ASISTENCIAS BOT</p>
    <h1>Condiciones del Servicio</h1>
    <p class="updated">Última actualización: 31 de diciembre de 2026</p>
    <p>Estas condiciones regulan el uso de Asistencias Bot y de su panel web de configuración (en conjunto, el “Servicio”). Al invitar o utilizar el bot, aceptas estas condiciones.</p>
    <h2>1. Qué ofrece el Servicio</h2>
    <p>Asistencias Bot proporciona herramientas para organizar y consultar registros de asistencia, ausencias y justificaciones en servidores de Discord. Las funciones disponibles pueden cambiar, mejorar o dejar de estar disponibles.</p>
    <h2>2. Uso permitido</h2>
    <p>Debes utilizar el Servicio de forma lícita y respetuosa, cumplir las normas de Discord y contar con autorización para instalarlo y configurarlo en el servidor correspondiente. No debes intentar acceder a datos o servidores sin permiso, interferir con el funcionamiento del Servicio ni utilizarlo para acosar o perjudicar a otras personas.</p>
    <h2>3. Responsabilidad de los administradores</h2>
    <p>Los administradores del servidor son responsables de configurar correctamente los canales, roles, permisos y horarios, y de informar a sus miembros sobre el uso del bot y los registros que se realizan. Los administradores deben evitar registrar información innecesaria o sensible en los campos de justificación.</p>
    <h2>4. Disponibilidad y cambios</h2>
    <p>El Servicio se ofrece tal como está y puede experimentar interrupciones por mantenimiento, fallos técnicos o problemas de proveedores externos. No se garantiza disponibilidad ininterrumpida ni que los registros estén libres de errores. Podemos actualizar estas condiciones y las funciones del Servicio.</p>
    <h2>5. Servicios de terceros</h2>
    <p>El Servicio depende de Discord y de proveedores de infraestructura y almacenamiento. El uso de Discord también está sujeto a las condiciones y políticas de Discord.</p>
    <h2>6. Suspensión del uso</h2>
    <p>Podemos limitar o suspender el acceso cuando sea necesario para proteger el Servicio, sus usuarios o la infraestructura, o ante un uso que incumpla estas condiciones.</p>
    <h2>7. Contacto</h2>
    <p>Para consultas sobre estas condiciones, solicita asistencia en el servidor oficial de soporte de Asistencias Bot.</p>
    <p><a href="/">Volver a Asistencias Bot</a> · <a href="/privacidad">Política de Privacidad</a></p>
    </main></body></html>
    """)


@app.route("/privacidad")
@app.route("/privacy")
@app.route("/privacy-policy")
def privacy_policy():
    return render_template_string("""
    <!doctype html><html lang="es"><head><meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Política de Privacidad | Asistencias Bot</title>
    """ + LEGAL_STYLE + """</head><body><main>
    <p class="brand">ASISTENCIAS BOT</p>
    <h1>Política de Privacidad</h1>
    <p class="updated">Última actualización: 31 de diciembre de 2026</p>
    <p>Esta política explica qué información procesa Asistencias Bot, para qué se utiliza y qué opciones tienen los usuarios y administradores de servidores.</p>
    <h2>1. Información que procesamos</h2>
    <ul>
      <li><strong>Datos de Discord:</strong> identificadores de usuario y de servidor necesarios para asociar la configuración y los registros al servidor correcto.</li>
      <li><strong>Registros de asistencia:</strong> marcas de asistencia, fechas, ausencias y justificaciones introducidas mediante las funciones del bot.</li>
      <li><strong>Configuración del servidor:</strong> canales, roles y zona horaria configurados por sus administradores.</li>
      <li><strong>Acceso al panel:</strong> cuando inicias sesión con Discord, procesamos los datos de autenticación y los permisos necesarios para mostrar los servidores que puedes administrar. Los tokens de sesión se almacenan cifrados para mantener la sesión.</li>
      <li><strong>Datos técnicos:</strong> registros de funcionamiento y errores que pueden incluir identificadores de Discord y datos técnicos necesarios para diagnosticar problemas.</li>
    </ul>
    <h2>2. Para qué utilizamos la información</h2>
    <p>Utilizamos esta información para prestar las funciones de asistencia, guardar la configuración por servidor, mostrar historiales y estadísticas, comprobar permisos de administración, mantener la sesión del panel, proteger el Servicio y corregir errores.</p>
    <h2>3. Almacenamiento y proveedores</h2>
    <p>La información se almacena en una base de datos PostgreSQL y la aplicación se ejecuta mediante servicios de infraestructura en la nube. Discord proporciona la identidad y los permisos de inicio de sesión. Estos proveedores procesan información conforme a sus propias políticas.</p>
    <h2>4. Compartición</h2>
    <p>No vendemos información personal. Los registros de asistencia se utilizan dentro del servidor al que pertenecen y se muestran a través de las funciones autorizadas del bot y del panel. Podemos procesar o divulgar información cuando sea necesario para operar el Servicio, cumplir obligaciones legales o proteger su seguridad.</p>
    <h2>5. Conservación y control</h2>
    <p>Conservamos los registros mientras sean necesarios para ofrecer el historial y las funciones del Servicio. Los administradores pueden gestionar el uso del bot en su servidor y solicitar ayuda sobre los registros a través del servidor oficial de soporte de Asistencias Bot. No incluyas datos sensibles en las justificaciones.</p>
    <h2>6. Seguridad</h2>
    <p>Aplicamos medidas técnicas destinadas a proteger la información, incluido el cifrado de los tokens de sesión del panel. Ningún sistema conectado a Internet puede garantizar seguridad absoluta.</p>
    <h2>7. Menores de edad</h2>
    <p>El Servicio está destinado a comunidades de Discord y no solicita deliberadamente información personal adicional de menores. Los administradores deben utilizarlo de forma responsable y conforme a las normas aplicables.</p>
    <h2>8. Cambios y contacto</h2>
    <p>Podemos actualizar esta política cuando cambie el Servicio. Para preguntas o solicitudes relacionadas con la privacidad, contacta al equipo mediante el servidor oficial de soporte de Asistencias Bot.</p>
    <p><a href="/">Volver a Asistencias Bot</a> · <a href="/terminos">Condiciones del Servicio</a></p>
    </main></body></html>
    """)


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
