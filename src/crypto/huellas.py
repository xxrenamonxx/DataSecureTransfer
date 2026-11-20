
import json
from datetime import datetime, timezone
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parents[2]
ARCHIVO_HUELLAS = BASE_DIR / "keys" / "huellas_confiables.json"


def calcular_huella(datos: bytes) -> str:
    """Calcula la huella SHA-256 de los datos recibidos."""
    import hashlib

    huella = hashlib.sha256(datos).hexdigest().upper()

    return ":".join(
        huella[i:i + 2]
        for i in range(0, len(huella), 2)
    )


def registrar_huella(usuario: str, huella: str) -> None:
    """Registra o actualiza la huella pública de un usuario."""

    if usuario not in ("usuario_A", "usuario_B"):
        raise ValueError("Usuario no válido.")

    datos = {}

    if ARCHIVO_HUELLAS.exists():
        try:
            datos = json.loads(
                ARCHIVO_HUELLAS.read_text(encoding="utf-8")
            )
        except (json.JSONDecodeError, OSError) as error:
            raise ValueError(
                "No se pudo leer el archivo de huellas confiables."
            ) from error

    datos[usuario] = {
        "huella_sha256": huella,
        "fecha_registro": datetime.now(
            timezone.utc
        ).isoformat()
    }

    ARCHIVO_HUELLAS.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    ARCHIVO_HUELLAS.write_text(
        json.dumps(datos, indent=4, ensure_ascii=False),
        encoding="utf-8"
    )


def consultar_huella(usuario: str) -> dict | None:
    """Consulta la huella confiable registrada para un usuario."""

    if usuario not in ("usuario_A", "usuario_B"):
        raise ValueError("Usuario no válido.")

    if not ARCHIVO_HUELLAS.exists():
        return None

    try:
        datos = json.loads(
            ARCHIVO_HUELLAS.read_text(encoding="utf-8")
        )
    except (json.JSONDecodeError, OSError) as error:
        raise ValueError(
            "No se pudo leer el archivo de huellas confiables."
        ) from error

    return datos.get(usuario)


def verificar_huella(usuario: str, huella_recibida: str) -> bool:
    """Compara una huella recibida con la registrada como confiable."""

    registro = consultar_huella(usuario)

    if registro is None:
        return False

    return registro.get("huella_sha256") == huella_recibida
