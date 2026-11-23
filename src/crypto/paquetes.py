
import zipfile
import stat

from pathlib import Path

from src.config import rutas


TRANSFER_DIR = rutas.TRANSFER_DIR

NOMBRE_PAQUETE = "DataSecureTransfer_Paquete.zip"

ARCHIVOS_REQUERIDOS = (
    "documento.enc",
    "llave.enc",
    "metadatos.json",
    "manifiesto.json",
    "firma.bin"
)

MAX_ARCHIVO = 500 * 1024 * 1024
MAX_TOTAL = 1024 * 1024 * 1024


def crear_paquete():
    """Crea un ZIP con los cinco archivos de transferencia."""

    TRANSFER_DIR.mkdir(parents=True, exist_ok=True)

    ruta_zip = TRANSFER_DIR / NOMBRE_PAQUETE

    archivos = []

    for nombre in ARCHIVOS_REQUERIDOS:
        ruta = TRANSFER_DIR / nombre

        if ruta.is_symlink() or not ruta.is_file():
            raise FileNotFoundError(
                f"No se encontró un archivo regular permitido: {nombre}"
            )

        tamano = ruta.stat().st_size

        if tamano > MAX_ARCHIVO:
            raise ValueError(
                f"El archivo {nombre} supera el límite permitido."
            )

        archivos.append(ruta)

    tamano_total = sum(
        ruta.stat().st_size for ruta in archivos
    )

    if tamano_total > MAX_TOTAL:
        raise ValueError(
            "El paquete supera el tamaño total permitido."
        )

    temporal = ruta_zip.with_name(
        ruta_zip.name + ".tmp"
    )

    try:
        with zipfile.ZipFile(
            temporal,
            mode="w",
            compression=zipfile.ZIP_DEFLATED,
            compresslevel=6
        ) as paquete:

            for ruta in archivos:
                paquete.write(
                    ruta,
                    arcname=ruta.name
                )

        # Verificar que el ZIP pueda leerse y contenga
        # exactamente los cinco archivos esperados.
        with zipfile.ZipFile(temporal, mode="r") as paquete:
            nombres = paquete.namelist()

            if (
                len(nombres) != len(ARCHIVOS_REQUERIDOS)
                or set(nombres) != set(ARCHIVOS_REQUERIDOS)
            ):
                raise ValueError(
                    "El ZIP generado no contiene la estructura esperada."
                )

            if paquete.testzip() is not None:
                raise ValueError(
                    "El ZIP generado contiene datos dañados."
                )

        temporal.replace(ruta_zip)

        return ruta_zip

    finally:
        temporal.unlink(missing_ok=True)

def extraer_paquete(ruta_zip: Path, directorio_destino: Path):
    """Valida y extrae de forma segura un paquete ZIP."""

    ruta_zip = Path(ruta_zip)
    directorio_destino = Path(directorio_destino)

    if not ruta_zip.is_file():
        raise FileNotFoundError("No se encontró el paquete ZIP.")

    archivos_creados = []

    try:
        with zipfile.ZipFile(ruta_zip, "r") as paquete:

            entradas = paquete.infolist()
            nombres = [entrada.filename for entrada in entradas]

            if (
                len(entradas) != len(ARCHIVOS_REQUERIDOS)
                or len(set(nombres)) != len(ARCHIVOS_REQUERIDOS)
                or set(nombres) != set(ARCHIVOS_REQUERIDOS)
            ):
                raise ValueError(
                    "El ZIP no contiene exactamente los cinco archivos requeridos."
                )

            tamano_total = 0

            for entrada in entradas:

                nombre = entrada.filename

                if (
                    "/" in nombre
                    or "\\" in nombre
                    or nombre in ("", ".", "..")
                ):
                    raise ValueError(
                        f"Ruta no permitida dentro del ZIP: {nombre}"
                    )

                if entrada.flag_bits & 0x1:
                    raise ValueError(
                        "No se permiten archivos cifrados dentro del ZIP."
                    )

                if entrada.compress_type not in (
                    zipfile.ZIP_STORED,
                    zipfile.ZIP_DEFLATED
                ):
                    raise ValueError(
                        "El ZIP utiliza un método de compresión no permitido."
                    )

                tipo = entrada.external_attr >> 16
                tipo_archivo = stat.S_IFMT(tipo)

                if tipo_archivo == stat.S_IFLNK:
                    raise ValueError(
                        "El ZIP contiene un enlace simbólico."
                    )

                if tipo_archivo not in (0, stat.S_IFREG):
                    raise ValueError(
                        "El ZIP contiene un tipo de archivo no permitido."
                    )

                if entrada.file_size > MAX_ARCHIVO:
                    raise ValueError(
                        f"El archivo {nombre} supera el límite permitido."
                    )

                tamano_total += entrada.file_size

            if tamano_total > MAX_TOTAL:
                raise ValueError(
                    "El contenido del ZIP supera el tamaño total permitido."
                )

            directorio_destino.mkdir(
                parents=True,
                exist_ok=True
            )

            if any(directorio_destino.iterdir()):
                raise FileExistsError(
                    "El directorio de extracción debe estar vacío."
                )

            escritos_total = 0

            for entrada in entradas:

                destino = directorio_destino / entrada.filename

                escritos = 0

                with paquete.open(entrada, "r") as origen:
                    with destino.open("xb") as salida:

                        archivos_creados.append(destino)

                        while True:
                            bloque = origen.read(1024 * 1024)

                            if not bloque:
                                break

                            escritos += len(bloque)
                            escritos_total += len(bloque)

                            if escritos > MAX_ARCHIVO:
                                raise ValueError(
                                    "El archivo descomprimido supera el límite permitido."
                                )

                            if escritos_total > MAX_TOTAL:
                                raise ValueError(
                                    "El contenido descomprimido supera el límite total permitido."
                                )

                            salida.write(bloque)

                if escritos != entrada.file_size:
                    raise ValueError(
                        f"El tamaño extraído de {entrada.filename} no coincide."
                    )
        return archivos_creados

    except Exception:

        for archivo in archivos_creados:
            try:
                archivo.unlink(missing_ok=True)
            except OSError:
                pass

        raise
