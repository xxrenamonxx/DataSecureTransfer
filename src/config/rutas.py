
import os
import sys

from pathlib import Path

# Directorio raíz del proyecto durante el desarrollo.
BASE_DIR = Path(__file__).resolve().parents[2]


def obtener_directorio_datos():
    """
    Obtiene el directorio persistente de datos de la aplicación.
    """

    if not getattr(sys, "frozen", False):
        return BASE_DIR

    if sys.platform == "win32":
        base = os.environ.get("LOCALAPPDATA")

        if base:
            return Path(base) / "DataSecureTransfer"

        return (
            Path.home()
            / "AppData"
            / "Local"
            / "DataSecureTransfer"
        )

    if sys.platform == "darwin":
        return (
            Path.home()
            / "Library"
            / "Application Support"
            / "DataSecureTransfer"
        )

    base = os.environ.get("XDG_DATA_HOME")

    if base:
        return Path(base) / "DataSecureTransfer"

    return (
        Path.home()
        / ".local"
        / "share"
        / "DataSecureTransfer"
    )


def obtener_directorio_documentos():
    """Obtiene la carpeta Documentos del usuario."""

    if not getattr(sys, "frozen", False):
        return BASE_DIR

    from PySide6.QtCore import QStandardPaths

    documentos = QStandardPaths.writableLocation(
        QStandardPaths.StandardLocation.DocumentsLocation
    )

    if not documentos:
        documentos = str(Path.home() / "Documents")

    return Path(documentos) / "DataSecureTransfer"


# Directorios principales.
APP_DATA_DIR = obtener_directorio_datos()
DOCUMENTS_DIR = obtener_directorio_documentos()

# Llaves y huellas confiables.
KEYS_DIR = APP_DATA_DIR / "keys"

# Registros de auditoría.
LOGS_DIR = APP_DATA_DIR / "logs"
ARCHIVO_AUDITORIA = LOGS_DIR / "auditoria.jsonl"

# Transferencias y documentos recibidos.
TRANSFER_DIR = DOCUMENTS_DIR / "transferencia"
RECEIVED_DIR = DOCUMENTS_DIR / "recibidos"

# Archivo de huellas confiables.
ARCHIVO_HUELLAS = KEYS_DIR / "huellas_confiables.json"

# Configuración y preferencias de la aplicación.
ARCHIVO_CONFIGURACION = APP_DATA_DIR / "configuracion.json"
