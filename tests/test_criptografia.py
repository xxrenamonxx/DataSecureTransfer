import json
import hashlib
import pytest
import builtins

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from pathlib import Path
from src.crypto import recibir
from src.crypto import cifrar
from src.crypto import generar_llaves
from src.crypto import huellas

@pytest.fixture
def paquete_valido(tmp_path, monkeypatch):
    """Crea un paquete de transferencia independiente para las pruebas."""

    # Crear directorios temporales
    transfer_dir = tmp_path / "transferencia"
    keys_dir = tmp_path / "keys" / "usuario_A"
    keys_dir_b = tmp_path / "keys" / "usuario_B"

    transfer_dir.mkdir()
    keys_dir.mkdir(parents=True, exist_ok=True)
    keys_dir_b.mkdir(parents=True)

    # Generar llaves RSA temporales
    llave_privada_a = rsa.generate_private_key(
        public_exponent=65537,
        key_size=3072
    )

    llave_publica_a = llave_privada_a.public_key()

    llave_privada_b = rsa.generate_private_key(
        public_exponent=65537,
        key_size=3072
    )

    # Guardar llave privada temporal de B protegida con contraseña
    ruta_privada_b = keys_dir_b / "private_key.pem"

    ruta_privada_b.write_bytes(
        llave_privada_b.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.BestAvailableEncryption(
                b"contrasena-correcta"
            )
        )
    )

    # Guardar llave pública temporal del emisor
    ruta_publica = keys_dir / "public_key.pem"

    ruta_publica.write_bytes(
        llave_publica_a.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )

    # Preparar llave pública externa y huella confiable de A
    externas_dir = tmp_path / "keys" / "externas"
    externas_dir.mkdir(parents=True, exist_ok=True)

    datos_publicos_a = ruta_publica.read_bytes()

    (externas_dir / "usuario_A_public_key.pem").write_bytes(
        datos_publicos_a
    )

    # Utilizar un registro de confianza independiente para las pruebas
    archivo_huellas = tmp_path / "keys" / "huellas_confiables.json"

    monkeypatch.setattr(
        huellas,
        "ARCHIVO_HUELLAS",
        archivo_huellas
    )

    huellas.registrar_huella(
        "usuario_A",
        huellas.calcular_huella(datos_publicos_a)
    )

    # Preparar documento de prueba
    documento_original = b"Documento de prueba de DataSecure Transfer."

    llave_aes = AESGCM.generate_key(bit_length=256)
    nonce = b"123456789012"

    documento_cifrado = AESGCM(llave_aes).encrypt(
        nonce,
        documento_original,
        None
    )

    # Proteger llave AES con RSA-OAEP
    llave_cifrada = llave_privada_b.public_key().encrypt(
        llave_aes,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    # Calcular hashes
    hash_documento = hashlib.sha256(
        documento_cifrado
    ).hexdigest()

    hash_llave = hashlib.sha256(
        llave_cifrada
    ).hexdigest()

    hash_original = hashlib.sha256(
        documento_original
    ).hexdigest()

    # Crear metadatos
    metadatos = {
        "nombre_original": "documento_prueba.txt",
        "algoritmo_cifrado": "AES-256-GCM",
        "algoritmo_proteccion_llave": "RSA-OAEP-SHA256",
        "algoritmo_hash": "SHA-256",
        "nonce": nonce.hex(),
        "hash_original": hash_original,
        "hash_cifrado": hash_documento
    }

    # Crear manifiesto
    manifiesto = {
        "version": "1.0",
        "fecha_utc": "2026-11-19T12:00:00+00:00",
        "emisor": "usuario_A",
        "receptor": "usuario_B",
        "algoritmo_firma": "RSA-PSS-SHA256",
        "algoritmo_hash": "SHA-256",
        "archivos": {
            "documento_cifrado": {
                "nombre": "documento.enc",
                "sha256": hash_documento
            },
            "llave_cifrada": {
                "nombre": "llave.enc",
                "sha256": hash_llave
            }
        },
        "metadatos_documento": metadatos
    }

    # Serializar el manifiesto de forma canónica
    contenido_firmado = json.dumps(
        manifiesto,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False
    ).encode("utf-8")

    # Firmar el manifiesto con la llave temporal de A
    firma = llave_privada_a.sign(
        contenido_firmado,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )

    # Guardar paquete temporal
    (transfer_dir / "documento.enc").write_bytes(documento_cifrado)
    (transfer_dir / "llave.enc").write_bytes(llave_cifrada)

    (transfer_dir / "metadatos.json").write_text(
        json.dumps(metadatos, indent=4),
        encoding="utf-8"
    )

    (transfer_dir / "manifiesto.json").write_text(
        json.dumps(manifiesto, indent=4),
        encoding="utf-8"
    )

    (transfer_dir / "firma.bin").write_bytes(firma)

    # Redirigir las rutas del módulo recibir.py
    monkeypatch.setattr(recibir, "KEYS_DIR", tmp_path / "keys")
    monkeypatch.setattr(recibir, "TRANSFER_DIR", transfer_dir)
    monkeypatch.setattr(
        recibir,
        "DOCUMENTO_CIFRADO",
        transfer_dir / "documento.enc"
    )
    monkeypatch.setattr(
        recibir,
        "LLAVE_CIFRADA",
        transfer_dir / "llave.enc"
    )
    monkeypatch.setattr(
        recibir,
        "METADATOS",
        transfer_dir / "metadatos.json"
    )
    monkeypatch.setattr(
        recibir,
        "MANIFIESTO",
        transfer_dir / "manifiesto.json"
    )
    monkeypatch.setattr(
        recibir,
        "FIRMA",
        transfer_dir / "firma.bin"
    )

    # Preparar directorio temporal de documentos recibidos
    received_dir = tmp_path / "recibidos"

    monkeypatch.setattr(
        recibir,
        "RECEIVED_DIR",
        received_dir
    )

    # Evitar interacción por consola en las pruebas.
    # Se conserva la función real de carga de la llave privada.
    monkeypatch.setattr(
        recibir,
        "getpass",
        lambda mensaje: "contrasena-correcta"
    )

    return {
    "transfer_dir": transfer_dir,
    "received_dir": received_dir,
    "documento_original": documento_original,
    "llave_privada_a": llave_privada_a,
    "llave_privada_b": llave_privada_b
}

def test_paquete_valido(paquete_valido):
    """Un paquete legítimo debe superar la verificación."""

    manifiesto = recibir.verificar_firma()

    assert manifiesto["emisor"] == "usuario_A"
    assert manifiesto["receptor"] == "usuario_B"


def test_documento_cifrado_modificado(paquete_valido):
    """Debe rechazarse un documento cifrado alterado."""

    ruta = paquete_valido["transfer_dir"] / "documento.enc"

    datos = ruta.read_bytes()
    ruta.write_bytes(b"X" + datos[1:])

    with pytest.raises(ValueError, match="documento cifrado fue modificado"):
        recibir.verificar_firma()


def test_llave_cifrada_modificada(paquete_valido):
    """Debe rechazarse una llave AES protegida alterada."""

    ruta = paquete_valido["transfer_dir"] / "llave.enc"

    datos = ruta.read_bytes()
    ruta.write_bytes(b"X" + datos[1:])

    with pytest.raises(ValueError, match="llave AES protegida fue modificada"):
        recibir.verificar_firma()


def test_manifiesto_modificado(paquete_valido):
    """Debe rechazarse un manifiesto cuya firma ya no es válida."""

    ruta = paquete_valido["transfer_dir"] / "manifiesto.json"

    manifiesto = json.loads(
        ruta.read_text(encoding="utf-8")
    )

    manifiesto["fecha_utc"] = "2026-11-20T12:00:00+00:00"

    ruta.write_text(
        json.dumps(manifiesto, indent=4),
        encoding="utf-8"
    )

    with pytest.raises(ValueError, match="Firma inválida"):
        recibir.verificar_firma()


def test_descifrado_y_recuperacion(paquete_valido):
    """Comprueba que el receptor recupera el documento original."""

    manifiesto = recibir.verificar_firma()

    ruta_recuperada = recibir.descifrar_documento(manifiesto)

    # Comprobar que el archivo fue creado
    assert ruta_recuperada.is_file()

    # Comprobar que su contenido es idéntico al original
    assert ruta_recuperada.read_bytes() == (
        paquete_valido["documento_original"]
    )

    # Comprobar que se guardó en el directorio correcto
    assert ruta_recuperada.parent == paquete_valido["received_dir"]


def test_llave_privada_incorrecta(paquete_valido, monkeypatch):
    """Una llave privada ajena no debe recuperar la llave AES."""

    # Generar una llave RSA distinta a la del receptor
    llave_incorrecta = rsa.generate_private_key(
        public_exponent=65537,
        key_size=3072
    )

    # Simular que el receptor intenta usar esa llave
    monkeypatch.setattr(
        recibir,
        "cargar_llave_privada_usuario_b",
        lambda: llave_incorrecta
    )

    manifiesto = recibir.verificar_firma()

    with pytest.raises(ValueError):
        recibir.descifrar_documento(manifiesto)

    # No debe haberse creado ningún documento
    assert not paquete_valido["received_dir"].exists()


def test_contrasena_incorrecta(paquete_valido, monkeypatch):
    """Una contraseña incorrecta debe impedir el descifrado."""

    # Simular que el usuario introduce una contraseña incorrecta
    monkeypatch.setattr(
        recibir,
        "getpass",
        lambda mensaje: "contrasena-incorrecta"
    )

    # Verificar primero la autenticidad del paquete
    manifiesto = recibir.verificar_firma()

    # La contraseña incorrecta debe impedir cargar la llave privada
    with pytest.raises(ValueError):
        recibir.descifrar_documento(manifiesto)

    # No debe crearse el directorio de documentos recibidos
    assert not paquete_valido["received_dir"].exists()

def test_firma_digital_modificada(paquete_valido):
    """Una firma digital modificada debe invalidar el paquete."""

    # Obtener la firma original
    firma_original = recibir.FIRMA.read_bytes()

    # Alterar el primer byte de la firma
    firma_modificada = bytearray(firma_original)
    firma_modificada[0] ^= 1

    # Guardar la firma alterada
    recibir.FIRMA.write_bytes(firma_modificada)

    # La verificación debe rechazar la firma
    with pytest.raises(ValueError, match="Firma inválida"):
        recibir.verificar_firma()

def test_firma_digital_incorrecta(paquete_valido):
    """Una firma digital alterada debe ser rechazada."""

    ruta_firma = (
        paquete_valido["transfer_dir"] / "firma.bin"
    )

    # Leer la firma original
    firma_original = ruta_firma.read_bytes()

    # Alterar un byte de la firma
    firma_alterada = bytes(
        [firma_original[0] ^ 0xFF]
    ) + firma_original[1:]

    ruta_firma.write_bytes(firma_alterada)

    # La verificación debe rechazar la firma alterada
    with pytest.raises(ValueError, match="Firma inválida"):
        recibir.verificar_firma()

def test_nonce_alterado(paquete_valido):
    """Un nonce incorrecto debe impedir el descifrado AES-GCM."""

    # Obtener el manifiesto y verificar la firma
    manifiesto = recibir.verificar_firma()

    # Alterar el nonce de los metadatos
    nonce_original = manifiesto["metadatos_documento"]["nonce"]

    nonce_bytes = bytearray.fromhex(nonce_original)
    nonce_bytes[0] ^= 0x01

    manifiesto["metadatos_documento"]["nonce"] = (
        bytes(nonce_bytes).hex()
    )

    # El descifrado debe detectar la alteración
    with pytest.raises(
        ValueError,
        match="Falló la autenticación AES-GCM"
    ):
        recibir.descifrar_documento(manifiesto)

    # No debe generarse ningún documento recuperado
    assert not list(
        paquete_valido["received_dir"].glob("*")
    )

def test_documento_vacio(tmp_path, monkeypatch):
    """El sistema debe rechazar archivos vacíos."""

    # Crear un archivo vacío de prueba
    documento_vacio = tmp_path / "documento_vacio.txt"
    documento_vacio.write_bytes(b"")

    # Redirigir la carpeta de transferencia
    transfer_dir = tmp_path / "transferencia"
    transfer_dir.mkdir()

    monkeypatch.setattr(
        cifrar,
        "TRANSFER_DIR",
        transfer_dir
    )

    # El cifrado debe rechazar el archivo vacío
    with pytest.raises(ValueError, match="vacío"):
        cifrar.cifrar_documento(documento_vacio)

    # No deben generarse archivos de transferencia
    assert not list(transfer_dir.iterdir())

def test_no_sobrescribir_archivo_recibido(paquete_valido):
    """El sistema no debe sobrescribir un documento existente."""

    # Verificar la autenticidad del paquete
    manifiesto = recibir.verificar_firma()

    # Crear previamente el archivo que se intentará recuperar
    ruta_existente = (
        paquete_valido["received_dir"] / "documento_prueba.txt"
    )

    paquete_valido["received_dir"].mkdir(
        parents=True,
        exist_ok=True
    )

    contenido_existente = b"Este archivo no debe sobrescribirse."

    ruta_existente.write_bytes(contenido_existente)

    # Ajustar el nombre original del documento en el manifiesto
    manifiesto["metadatos_documento"]["nombre_original"] = (
        "documento_prueba.txt"
    )

    # El sistema debe conservar el archivo existente
    # y generar un nombre alternativo.
    ruta_recuperada = recibir.descifrar_documento(manifiesto)

    assert ruta_recuperada.name == "documento_prueba_1.txt"
    assert ruta_recuperada.exists()

    # Comprobar que ambos documentos conservan su contenido.
    assert ruta_existente.read_bytes() == contenido_existente
    assert ruta_recuperada.read_bytes() == (
    b"Documento de prueba de DataSecure Transfer."
)

@pytest.mark.parametrize(
"nombre_archivo",
[
    "documento.enc",
    "llave.enc",
    "metadatos.json",
    "manifiesto.json",
    "firma.bin"
]
)
def test_archivo_transferencia_faltante(
    paquete_valido,
    nombre_archivo
):
    """Debe rechazarse el paquete si falta cualquiera de sus archivos."""

    ruta = paquete_valido["transfer_dir"] / nombre_archivo
    ruta.unlink()

    with pytest.raises(FileNotFoundError):
        recibir.verificar_firma()

def test_metadatos_modificados(paquete_valido):
    """Debe rechazarse un archivo de metadatos alterado."""

    ruta = paquete_valido["transfer_dir"] / "metadatos.json"

    metadatos = json.loads(
        ruta.read_text(encoding="utf-8")
    )

    metadatos["nombre_original"] = "documento_alterado.txt"

    ruta.write_text(
        json.dumps(metadatos, indent=4),
        encoding="utf-8"
    )

    with pytest.raises(
        ValueError,
        match="Los metadatos no coinciden con el manifiesto firmado"
    ):
        recibir.verificar_firma()

def test_metadatos_json_danados(paquete_valido):
    """Debe rechazarse un archivo metadatos.json con JSON inválido."""

    ruta = paquete_valido["transfer_dir"] / "metadatos.json"

    ruta.write_text(
        "{ contenido json incorrecto",
        encoding="utf-8"
    )

    with pytest.raises(
        ValueError,
        match="El archivo metadatos.json está dañado"
    ):
        recibir.verificar_firma()

@pytest.mark.parametrize(
    "nombre",
    [
        "",
        ".",
        "..",
        None,
        123
    ]
)
def test_nombre_original_invalido(paquete_valido, nombre):
    """Debe rechazar nombres de archivo inválidos."""

    manifiesto = recibir.verificar_firma()

    manifiesto["metadatos_documento"]["nombre_original"] = nombre

    with pytest.raises(
        ValueError,
        match="nombre (del documento|original)"
    ):
        recibir.descifrar_documento(manifiesto)

def test_nombre_original_con_caracteres_especiales(
    paquete_valido
):
    """Debe conservar nombres con acentos y caracteres Unicode."""

    manifiesto = recibir.verificar_firma()

    nombre = "documento_prueba_áéíóú_ñ.txt"

    manifiesto["metadatos_documento"]["nombre_original"] = nombre

    ruta_recuperada = recibir.descifrar_documento(manifiesto)

    assert ruta_recuperada.name == nombre
    assert ruta_recuperada.exists()
    assert ruta_recuperada.read_bytes() == (
        paquete_valido["documento_original"]
    )

@pytest.mark.parametrize(
    "nombre",
    [
        "..\\documento.txt",
        "../documento.txt",
        "C:\\Windows\\documento.txt",
        "/etc/documento.txt",
        "\\\\servidor\\carpeta\\documento.txt",
    ]
)
def test_nombre_original_sin_rutas_externas(
    paquete_valido,
    nombre
):
    """Debe impedir que el nombre permita escribir fuera de recibidos."""

    manifiesto = recibir.verificar_firma()

    manifiesto["metadatos_documento"]["nombre_original"] = nombre

    ruta_recuperada = recibir.descifrar_documento(manifiesto)

    assert ruta_recuperada.parent == paquete_valido["received_dir"]
    assert ruta_recuperada.name == "documento.txt"
    assert ruta_recuperada.exists()

def test_error_escritura_elimina_archivo_parcial(
    paquete_valido,
    monkeypatch
):
    """Debe eliminar el archivo parcial si falla la escritura."""

    manifiesto = recibir.verificar_firma()

    ruta_original = Path.open

    def escritura_fallida(self, *args, **kwargs):
        if "xb" in args:
            archivo = ruta_original(self, *args, **kwargs)

            class ArchivoConError:
                def __enter__(self):
                    return self

                def __exit__(self, exc_type, exc_value, traceback):
                    archivo.close()

                def write(self, datos):
                    archivo.write(datos[:5])
                    raise OSError("Error simulado de escritura")

            return ArchivoConError()

        return ruta_original(self, *args, **kwargs)

    monkeypatch.setattr(Path, "open", escritura_fallida)

    with pytest.raises(OSError, match="Error simulado de escritura"):
        recibir.descifrar_documento(manifiesto)

    archivos = list(
        paquete_valido["received_dir"].glob("*")
    )

    assert archivos == []

@pytest.mark.parametrize(
    "tamano",
    [
        1,
        1024,
        1024 * 1024,
        5 * 1024 * 1024
    ]
)
def test_descifrado_diferentes_tamanos(
    paquete_valido,
    tamano
):
    """Debe cifrar y recuperar documentos de distintos tamaños."""

    import secrets

    datos_originales = secrets.token_bytes(tamano)

    # Generar llave AES y nonce nuevos
    llave_aes = AESGCM.generate_key(bit_length=256)
    nonce = secrets.token_bytes(12)

    # Cifrar documento
    documento_cifrado = AESGCM(llave_aes).encrypt(
        nonce,
        datos_originales,
        None
    )

    # Proteger llave AES con RSA-OAEP
    llave_privada_b = paquete_valido["llave_privada_b"]

    llave_cifrada = llave_privada_b.public_key().encrypt(
        llave_aes,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    # Calcular hashes
    hash_cifrado = hashlib.sha256(
        documento_cifrado
    ).hexdigest()

    hash_llave = hashlib.sha256(
        llave_cifrada
    ).hexdigest()

    hash_original = hashlib.sha256(
        datos_originales
    ).hexdigest()

    # Construir metadatos
    metadatos = {
        "nombre_original": f"documento_{tamano}.bin",
        "algoritmo_cifrado": "AES-256-GCM",
        "algoritmo_proteccion_llave": "RSA-OAEP-SHA256",
        "algoritmo_hash": "SHA-256",
        "nonce": nonce.hex(),
        "hash_original": hash_original,
        "hash_cifrado": hash_cifrado
    }

    # Construir manifiesto
    manifiesto = {
        "version": "1.0",
        "fecha_utc": "2026-11-20T12:00:00+00:00",
        "emisor": "usuario_A",
        "receptor": "usuario_B",
        "algoritmo_firma": "RSA-PSS-SHA256",
        "algoritmo_hash": "SHA-256",
        "archivos": {
            "documento_cifrado": {
                "nombre": "documento.enc",
                "sha256": hash_cifrado
            },
            "llave_cifrada": {
                "nombre": "llave.enc",
                "sha256": hash_llave
            }
        },
        "metadatos_documento": metadatos
    }

    # Recuperar llave privada A del fixture:
    # la prueba original no la devuelve, por lo que se obtiene
    # mediante la llave pública y privada generadas en el fixture.
    #
    # Para firmar se utiliza la llave privada A temporal.
    # Se conserva en el fixture mediante el siguiente ajuste.

    # Guardar archivos del paquete
    transfer_dir = paquete_valido["transfer_dir"]

    (transfer_dir / "documento.enc").write_bytes(
        documento_cifrado
    )

    (transfer_dir / "llave.enc").write_bytes(
        llave_cifrada
    )

    (transfer_dir / "metadatos.json").write_text(
        json.dumps(metadatos, indent=4),
        encoding="utf-8"
    )

    # Serializar y firmar el manifiesto con RSA-PSS
    contenido_firmado = json.dumps(
        manifiesto,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False
    ).encode("utf-8")

    firma = paquete_valido["llave_privada_a"].sign(
        contenido_firmado,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )

    (transfer_dir / "manifiesto.json").write_text(
        json.dumps(manifiesto, indent=4),
        encoding="utf-8"
    )

    (transfer_dir / "firma.bin").write_bytes(firma)

    # Verificar firma e integridad
    manifiesto_verificado = recibir.verificar_firma()

    # Descifrar documento
    ruta_recuperada = recibir.descifrar_documento(
        manifiesto_verificado
    )

    # Comprobar tamaño y contenido exactos
    assert ruta_recuperada.stat().st_size == tamano
    assert ruta_recuperada.read_bytes() == datos_originales

@pytest.mark.parametrize(
    "nombre",
    [
        "CON",
        "NUL.txt",
        "PRN",
        "COM1.txt",
        "LPT1",
        "archivo?.txt",
        "archivo*.txt",
        "archivo|prueba.txt",
        "archivo<prueba>.txt",
        "archivo.txt.",
        "archivo.txt "
    ]
)
def test_nombre_original_reservado_o_invalido(
    paquete_valido,
    nombre
):
    """Debe rechazar nombres reservados o inválidos en Windows."""

    manifiesto = recibir.verificar_firma()

    manifiesto["metadatos_documento"]["nombre_original"] = nombre

    with pytest.raises(ValueError):
        recibir.descifrar_documento(manifiesto)

    assert list(paquete_valido["received_dir"].glob("*")) == []

def test_autenticacion_aes_gcm_documento_alterado(
    paquete_valido
):
    """AES-GCM debe detectar alteraciones aunque los hashes y la firma sean válidos."""

    import secrets

    # Crear un documento cifrado válido
    datos_originales = b"Documento para probar autenticacion AES-GCM."

    llave_aes = AESGCM.generate_key(bit_length=256)
    nonce = secrets.token_bytes(12)

    documento_cifrado = AESGCM(llave_aes).encrypt(
        nonce,
        datos_originales,
        None
    )

    # Alterar un byte del contenido cifrado, conservando su longitud
    documento_alterado = bytearray(documento_cifrado)
    documento_alterado[0] ^= 1
    documento_alterado = bytes(documento_alterado)

    # Proteger la llave AES con la llave pública de B
    llave_privada_b = paquete_valido["llave_privada_b"]

    llave_cifrada = llave_privada_b.public_key().encrypt(
        llave_aes,
        padding.OAEP(
            mgf=padding.MGF1(hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    hash_cifrado = hashlib.sha256(
        documento_alterado
    ).hexdigest()

    hash_llave = hashlib.sha256(
        llave_cifrada
    ).hexdigest()

    metadatos = {
        "nombre_original": "prueba_gcm.txt",
        "algoritmo_cifrado": "AES-256-GCM",
        "algoritmo_proteccion_llave": "RSA-OAEP-SHA256",
        "algoritmo_hash": "SHA-256",
        "nonce": nonce.hex(),
        "hash_original": hashlib.sha256(
            datos_originales
        ).hexdigest(),
        "hash_cifrado": hash_cifrado
    }

    manifiesto = {
        "version": "1.0",
        "fecha_utc": "2026-11-20T12:00:00+00:00",
        "emisor": "usuario_A",
        "receptor": "usuario_B",
        "algoritmo_firma": "RSA-PSS-SHA256",
        "algoritmo_hash": "SHA-256",
        "archivos": {
            "documento_cifrado": {
                "nombre": "documento.enc",
                "sha256": hash_cifrado
            },
            "llave_cifrada": {
                "nombre": "llave.enc",
                "sha256": hash_llave
            }
        },
        "metadatos_documento": metadatos
    }

    transfer_dir = paquete_valido["transfer_dir"]

    (transfer_dir / "documento.enc").write_bytes(
        documento_alterado
    )

    (transfer_dir / "llave.enc").write_bytes(
        llave_cifrada
    )

    (transfer_dir / "metadatos.json").write_text(
        json.dumps(metadatos, indent=4),
        encoding="utf-8"
    )

    # Firmar el manifiesto actualizado con la llave privada A
    contenido_firmado = json.dumps(
        manifiesto,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False
    ).encode("utf-8")

    firma = paquete_valido["llave_privada_a"].sign(
        contenido_firmado,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )

    (transfer_dir / "manifiesto.json").write_text(
        json.dumps(manifiesto, indent=4),
        encoding="utf-8"
    )

    (transfer_dir / "firma.bin").write_bytes(firma)

    # La firma y los hashes deben ser válidos
    manifiesto_verificado = recibir.verificar_firma()

    # AES-GCM debe detectar la alteración
    with pytest.raises(
        ValueError,
        match="autenticación AES-GCM"
    ):
        recibir.descifrar_documento(manifiesto_verificado)

    # No debe quedar ningún documento recibido
    assert not paquete_valido["received_dir"].exists()

def test_generar_llaves_no_sobrescribe_existentes(
    tmp_path,
    monkeypatch
):
    directorio_keys = tmp_path / "keys"
    directorio_usuario = directorio_keys / "usuario_A"
    directorio_usuario.mkdir(parents=True)

    archivo_privada = directorio_usuario / "private_key.pem"
    archivo_publica = directorio_usuario / "public_key.pem"

    contenido_privado = b"llave privada existente"
    contenido_publico = b"llave publica existente"

    archivo_privada.write_bytes(contenido_privado)
    archivo_publica.write_bytes(contenido_publico)

    monkeypatch.setattr(
        generar_llaves,
        "KEYS_DIR",
        directorio_keys
    )

    with pytest.raises(FileExistsError):
        generar_llaves.generar_par_llaves(
            "usuario_A",
            "Contrasena-Segura-123!"
        )

    assert archivo_privada.read_bytes() == contenido_privado
    assert archivo_publica.read_bytes() == contenido_publico

def test_generar_llaves_guarda_privada_cifrada(
    tmp_path,
    monkeypatch
):
    directorio_keys = tmp_path / "keys"

    monkeypatch.setattr(
        generar_llaves,
        "KEYS_DIR",
        directorio_keys
    )

    contrasena = "Contrasena-Segura-123!"

    generar_llaves.generar_par_llaves(
        "usuario_A",
        contrasena
    )

    archivo_privada = (
        directorio_keys / "usuario_A" / "private_key.pem"
    )
    archivo_publica = (
        directorio_keys / "usuario_A" / "public_key.pem"
    )

    assert archivo_privada.exists()
    assert archivo_publica.exists()

    contenido_privado = archivo_privada.read_bytes()
    contenido_publico = archivo_publica.read_bytes()

    assert b"ENCRYPTED PRIVATE KEY" in contenido_privado
    assert b"PUBLIC KEY" in contenido_publico

    llave_cargada = serialization.load_pem_private_key(
        contenido_privado,
        password=contrasena.encode("utf-8")
    )

    assert llave_cargada.key_size == 3072

    with pytest.raises(ValueError):
        serialization.load_pem_private_key(
            contenido_privado,
            password=b"contrasena-incorrecta"
        )

def test_generar_llaves_limpia_archivos_si_falla_guardado(
    tmp_path,
    monkeypatch
):
    directorio_keys = tmp_path / "keys"

    monkeypatch.setattr(
        generar_llaves,
        "KEYS_DIR",
        directorio_keys
    )

    escritura_original = Path.write_bytes

    def escritura_con_fallo(self, datos):
        if self.name == "public_key.pem":
            raise OSError("Fallo simulado de escritura")

        return escritura_original(self, datos)

    monkeypatch.setattr(
        Path,
        "write_bytes",
        escritura_con_fallo
    )

    with pytest.raises(OSError, match="Fallo simulado"):
        generar_llaves.generar_par_llaves(
            "usuario_A",
           "Contrasena-Segura-123!"
        )

    directorio_usuario = directorio_keys / "usuario_A"

    assert not (
        directorio_usuario / "private_key.pem"
    ).exists()

    assert not (
        directorio_usuario / "public_key.pem"
    ).exists()


@pytest.mark.parametrize(
    "contrasena, mensaje",
    [
        ("", "al menos 12 caracteres"),
        ("corta", "al menos 12 caracteres"),
        ("12345678901", "al menos 12 caracteres"),
        (None, "debe ser texto"),
        (123, "debe ser texto"),
        ("contrasena-segura-123", "mayúscula"),
        ("CONTRASENA-SEGURA-123!", "minúscula"),
        ("Contrasena-Segura-ABC!", "número"),
        ("ContrasenaSegura123", "carácter especial"),
    ]
)
def test_generar_llaves_rechaza_contrasena_invalida(
    tmp_path,
    monkeypatch,
    contrasena,
    mensaje
):
    directorio_keys = tmp_path / "keys"

    monkeypatch.setattr(
        generar_llaves,
        "KEYS_DIR",
        directorio_keys
    )

    with pytest.raises(ValueError, match=mensaje):
        generar_llaves.generar_par_llaves(
            "usuario_A",
            contrasena
        )

    assert not directorio_keys.exists()
