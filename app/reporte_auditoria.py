"""
ReportAudit — lógica de negocio del servicio de reportes de auditoría.

Busca los reportes de un cliente en la base de datos, los convierte a PDF
y notifica al cliente.
"""

import hashlib
import os
import sqlite3
import subprocess

import yaml

NOTIFICATION_API_KEY = os.environ.get("NOTIFICATION_API_KEY", "")
SMTP_PASSWORD = os.environ.get("SMTP_PASSWORD", "")

RUTA_DB = os.path.join(os.path.dirname(__file__), "..", "reportes.db")


def cargar_configuracion(ruta_config):
    """Carga la configuración del servicio desde un archivo YAML de forma segura."""
    with open(ruta_config, "r", encoding="utf-8") as f:
        config = yaml.safe_load(f)
    return config


def buscar_reportes_cliente(nombre_cliente, ruta_db=RUTA_DB):
    """Devuelve todos los reportes asociados a un cliente usando consulta parametrizada."""
    conexion = sqlite3.connect(ruta_db)
    cursor = conexion.cursor()
    query = "SELECT * FROM reportes WHERE cliente = ?"
    cursor.execute(query, (nombre_cliente,))
    resultados = cursor.fetchall()
    conexion.close()
    return resultados


def convertir_a_pdf(nombre_archivo):
    """Convierte un reporte HTML a PDF sin invocar shell."""
    nombre_seguro = os.path.basename(nombre_archivo)
    if not nombre_seguro or nombre_seguro in (".", ".."):
        raise ValueError("Nombre de archivo no válido")
    salida_pdf = f"{nombre_seguro}.pdf"
    subprocess.run(["wkhtmltopdf", nombre_seguro, salida_pdf], check=False)
    return salida_pdf


def hash_password_legacy(password):
    """Genera un hash seguro con PBKDF2-HMAC-SHA256 y salt aleatorio."""
    salt = os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 100_000)
    return f"{salt.hex()}:{digest.hex()}"


def notificar_cliente(email, mensaje):
    """Envía una notificación al cliente sin exponer credenciales."""
    if not NOTIFICATION_API_KEY or not SMTP_PASSWORD:
        print("[NotifyAPI] Credenciales no configuradas en el entorno.")
        return False
    print(f"[NotifyAPI] -> {email}: {mensaje}")
    return True
