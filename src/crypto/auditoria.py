
import json

from pathlib import Path
from datetime import datetime, timezone


BASE_DIR = Path(__file__).resolve().parents[2]
LOGS_DIR = BASE_DIR / "logs"
ARCHIVO_AUDITORIA = LOGS_DIR / "auditoria.jsonl"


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
