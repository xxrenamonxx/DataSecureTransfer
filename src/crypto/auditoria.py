
import json

from pathlib import Path
from datetime import datetime, timezone
from src.config import rutas


BASE_DIR = rutas.BASE_DIR
LOGS_DIR = rutas.LOGS_DIR
ARCHIVO_AUDITORIA = rutas.ARCHIVO_AUDITORIA


def registrar_evento(
    operacion: str,
    usuario: str,
    resultado: str,
    descripcion: str
):
    """
    Registra un evento de seguridad en formato JSONL.
    No almacena contraseñas ni información criptográfica privada.
    """

    LOGS_DIR.mkdir(parents=True, exist_ok=True)

    evento = {
        "fecha_utc": datetime.now(timezone.utc).isoformat(),
        "operacion": operacion,
        "usuario": usuario,
        "resultado": resultado,
        "descripcion": descripcion
    }

    with ARCHIVO_AUDITORIA.open(
        "a",
        encoding="utf-8"
    ) as archivo:
        archivo.write(
            json.dumps(evento, ensure_ascii=False) + "\n"
        )

    return ARCHIVO_AUDITORIA
