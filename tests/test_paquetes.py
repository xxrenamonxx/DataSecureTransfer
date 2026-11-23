
import zipfile

import pytest

from pathlib import Path
from src.crypto import paquetes


@pytest.fixture
def archivos_transferencia(tmp_path, monkeypatch):
    """Prepara los cinco archivos requeridos en un directorio temporal."""

    transfer_dir = tmp_path / "transferencia"
    transfer_dir.mkdir()

    monkeypatch.setattr(
        paquetes,
        "TRANSFER_DIR",
        transfer_dir
    )

    for nombre in paquetes.ARCHIVOS_REQUERIDOS:
        (transfer_dir / nombre).write_bytes(
            f"Contenido de prueba: {nombre}".encode("utf-8")
        )

    return transfer_dir


def test_crear_paquete(archivos_transferencia):
    """Comprueba que se genere un ZIP con los cinco archivos."""

    ruta_zip = paquetes.crear_paquete()

    assert ruta_zip.is_file()

    with zipfile.ZipFile(ruta_zip, "r") as archivo_zip:
        nombres = archivo_zip.namelist()

        assert len(nombres) == 5
        assert set(nombres) == set(paquetes.ARCHIVOS_REQUERIDOS)
        assert archivo_zip.testzip() is None


def test_extraer_paquete(archivos_transferencia, tmp_path):
    """Comprueba la extracción y conservación de los cinco archivos."""

    ruta_zip = paquetes.crear_paquete()
    destino = tmp_path / "extraidos"

    archivos = paquetes.extraer_paquete(ruta_zip, destino)

    assert len(archivos) == 5

    for nombre in paquetes.ARCHIVOS_REQUERIDOS:
        original = archivos_transferencia / nombre
        recuperado = destino / nombre

        assert recuperado.is_file()
        assert recuperado.read_bytes() == original.read_bytes()


def test_rechazar_archivo_faltante(archivos_transferencia):
    """Comprueba que no se genere un ZIP si falta un archivo."""

    archivo = archivos_transferencia / "firma.bin"
    archivo.unlink()

    with pytest.raises(FileNotFoundError):
        paquetes.crear_paquete()


def test_rechazar_zip_con_estructura_incorrecta(tmp_path):
    """Comprueba que se rechace un ZIP con archivos adicionales."""

    ruta_zip = tmp_path / "incorrecto.zip"

    with zipfile.ZipFile(ruta_zip, "w") as archivo_zip:
        for nombre in paquetes.ARCHIVOS_REQUERIDOS:
            archivo_zip.writestr(nombre, b"contenido")

        archivo_zip.writestr("archivo_extra.txt", b"no permitido")

    destino = tmp_path / "extraidos"

    with pytest.raises(ValueError):
        paquetes.extraer_paquete(ruta_zip, destino)


def test_rechazar_zip_con_ruta_maliciosa(tmp_path):
    """Comprueba el rechazo de rutas de extracción peligrosas."""

    ruta_zip = tmp_path / "malicioso.zip"

    nombres = list(paquetes.ARCHIVOS_REQUERIDOS)
    nombres[-1] = "../archivo_malicioso.txt"

    with zipfile.ZipFile(ruta_zip, "w") as archivo_zip:
        for nombre in nombres:
            archivo_zip.writestr(nombre, b"contenido")

    destino = tmp_path / "extraidos"

    with pytest.raises(ValueError):
        paquetes.extraer_paquete(ruta_zip, destino)

    assert not (tmp_path / "archivo_malicioso.txt").exists()


def test_rechazar_directorio_destino_ocupado(
    archivos_transferencia,
    tmp_path
):
    """Comprueba que no se sobrescriban archivos existentes."""

    ruta_zip = paquetes.crear_paquete()
    destino = tmp_path / "extraidos"
    destino.mkdir()

    archivo_existente = destino / "importante.txt"
    archivo_existente.write_text("No modificar", encoding="utf-8")

    with pytest.raises(FileExistsError):
        paquetes.extraer_paquete(ruta_zip, destino)

    assert archivo_existente.read_text(encoding="utf-8") == "No modificar"


def test_rechazar_zip_inexistente(tmp_path):
    """Comprueba el rechazo de un archivo ZIP inexistente."""

    ruta_zip = tmp_path / "inexistente.zip"
    destino = tmp_path / "extraidos"

    with pytest.raises(FileNotFoundError):
        paquetes.extraer_paquete(ruta_zip, destino)
