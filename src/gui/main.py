import sys
import json
import hashlib

from pathlib import Path
from datetime import datetime
from src.crypto import generar_llaves
from src.crypto import huellas
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from PySide6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QLabel, QPushButton, QStackedWidget, QMessageBox, QFileDialog,
    QInputDialog, QLineEdit,QTableWidget, QTableWidgetItem, QHeaderView
)
from PySide6.QtCore import Qt

from src.crypto import cifrar
from src.crypto import auditoria


class DataSecureTransfer(QMainWindow):

    def __init__(self):
        super().__init__()

        self.setWindowTitle("DataSecure Transfer")
        self.setMinimumSize(900, 600)

        self.archivo_seleccionado = None

        self.crear_interfaz()

    def crear_interfaz(self):

        central = QWidget()
        self.setCentralWidget(central)

        layout_principal = QHBoxLayout(central)

        menu = QVBoxLayout()

        titulo = QLabel("DATASECURE\nTRANSFER")
        titulo.setAlignment(Qt.AlignmentFlag.AlignCenter)
        titulo.setStyleSheet(
            "font-size: 20px; font-weight: bold; padding: 20px;"
        )

        menu.addWidget(titulo)

        self.contenido = QStackedWidget()

        opciones = [
            ("Inicio", self.crear_inicio),
            ("Enviar documento", self.crear_envio),
            ("Recibir documento", self.crear_recepcion),
            ("Gestión de llaves", self.crear_llaves),
            ("Auditoría", self.crear_auditoria),
        ]

        for nombre, funcion in opciones:
            boton = QPushButton(nombre)
            boton.setMinimumHeight(45)
            boton.clicked.connect(
                lambda checked=False, f=funcion: self.mostrar_pagina(f)
            )
            menu.addWidget(boton)

        menu.addStretch()

        layout_principal.addLayout(menu, 1)
        layout_principal.addWidget(self.contenido, 4)

        self.paginas = {}

        for nombre, funcion in opciones:
            pagina = funcion()
            self.paginas[funcion] = pagina
            self.contenido.addWidget(pagina)

        self.mostrar_pagina(self.crear_inicio)

    def mostrar_pagina(self, funcion):
        self.contenido.setCurrentWidget(self.paginas[funcion])

    def crear_pagina_base(self, titulo, descripcion):

        pagina = QWidget()
        layout = QVBoxLayout(pagina)

        encabezado = QLabel(titulo)
        encabezado.setStyleSheet(
            "font-size: 26px; font-weight: bold;"
        )

        texto = QLabel(descripcion)
        texto.setWordWrap(True)
        texto.setStyleSheet("font-size: 14px;")

        layout.addWidget(encabezado)
        layout.addWidget(texto)
        layout.addStretch()

        return pagina

    def crear_inicio(self):

        return self.crear_pagina_base(
            "Bienvenido a DataSecure Transfer",
            "Sistema de transferencia segura de documentos "
            "mediante cifrado AES-256-GCM, protección RSA-3072 "
            "y firmas digitales RSA-PSS."
        )

    def crear_envio(self):

        pagina = QWidget()
        layout = QVBoxLayout(pagina)

        encabezado = QLabel("Enviar documento")
        encabezado.setStyleSheet(
            "font-size: 26px; font-weight: bold;"
        )

        descripcion = QLabel(
            "Selecciona un documento para cifrarlo y preparar "
            "su transferencia segura a Usuario B."
        )
        descripcion.setWordWrap(True)

        self.etiqueta_archivo = QLabel(
            "No se ha seleccionado ningún documento."
        )
        self.etiqueta_archivo.setWordWrap(True)

        boton_seleccionar = QPushButton("Seleccionar documento")
        boton_seleccionar.setMinimumHeight(40)
        boton_seleccionar.clicked.connect(
            self.seleccionar_documento
        )

        self.boton_cifrar = QPushButton("Cifrar documento")
        self.boton_cifrar.setMinimumHeight(45)
        self.boton_cifrar.setEnabled(False)
        self.boton_cifrar.clicked.connect(
            self.ejecutar_cifrado
        )

        layout.addWidget(encabezado)
        layout.addWidget(descripcion)
        layout.addSpacing(25)
        layout.addWidget(self.etiqueta_archivo)
        layout.addWidget(boton_seleccionar)
        layout.addSpacing(15)
        layout.addWidget(self.boton_cifrar)
        layout.addStretch()

        return pagina

    def seleccionar_documento(self):

        archivo, _ = QFileDialog.getOpenFileName(
            self,
            "Seleccionar documento",
            "",
            "Todos los archivos (*.*)"
        )

        if archivo:
            self.archivo_seleccionado = Path(archivo)

            self.etiqueta_archivo.setText(
                f"Documento seleccionado:\n"
                f"{self.archivo_seleccionado}"
            )

            self.boton_cifrar.setEnabled(True)

    

    
    def ejecutar_cifrado(self):

        if self.archivo_seleccionado is None:
            return

        contrasena, aceptado = QInputDialog.getText(
            self,
            "Autenticación de Usuario A",
            "Introduce la contraseña de tu llave privada:",
            QLineEdit.EchoMode.Password
        )

        if not aceptado:
            return

        if not contrasena:
            QMessageBox.warning(
                self,
                "Contraseña requerida",
                "Debes introducir la contraseña de Usuario A."
            )
            return

        self.boton_cifrar.setEnabled(False)

        try:
            cifrar.cifrar_documento(self.archivo_seleccionado)

            from src.crypto import firmar

            firmar.firmar_transferencia(contrasena)

            auditoria.registrar_evento(
                operacion="ENVIO",
                usuario="usuario_A",
                resultado="CORRECTO",
                descripcion=(
                    "Documento cifrado y transferencia "
                    "firmada correctamente."
                )
            )

            QMessageBox.information(
                self,
                "Transferencia exitosa",
                "El documento fue cifrado y firmado correctamente."
            )

        except Exception as error:

            auditoria.registrar_evento(
                operacion="ENVIO",
                usuario="usuario_A",
                resultado="ERROR",
                descripcion=f"{type(error).__name__}: {error}"
            )

            QMessageBox.critical(
                self,
                "Error en la transferencia",
                f"Ocurrió un error:\n{error}"
            )

        finally:
            self.boton_cifrar.setEnabled(True)


    def crear_recepcion(self):
        pagina = QWidget()
        layout = QVBoxLayout(pagina)

        encabezado = QLabel("Recibir documento")
        encabezado.setStyleSheet(
            "font-size: 26px; font-weight: bold;"
        )

        descripcion = QLabel(
            "Verifica la autenticidad de la transferencia y recupera "
            "el documento utilizando la llave privada de Usuario B."
        )
        descripcion.setWordWrap(True)

        informacion = QLabel(
            "El paquete debe encontrarse en la carpeta transferencia."
        )
        informacion.setWordWrap(True)

        self.boton_recibir = QPushButton(
            "Verificar y recuperar documento"
        )
        self.boton_recibir.setMinimumHeight(45)
        self.boton_recibir.clicked.connect(
            self.ejecutar_recepcion
        )

        layout.addWidget(encabezado)
        layout.addSpacing(10)
        layout.addWidget(descripcion)
        layout.addSpacing(20)
        layout.addWidget(informacion)
        layout.addSpacing(15)
        layout.addWidget(self.boton_recibir)
        layout.addStretch()

        return pagina

    
    def ejecutar_recepcion(self):

        from src.crypto import recibir

        self.boton_recibir.setEnabled(False)

        try:
            # Primera etapa: verificar firma e integridad
            manifiesto = recibir.verificar_firma()

            QMessageBox.information(
                self,
                "Verificación correcta",
                "La firma digital es válida.\n"
                "La integridad de los archivos fue comprobada.\n\n"
                "Ahora se solicitará la contraseña de Usuario B."
            )

            # Segunda etapa: solicitar contraseña
            contrasena, aceptado = QInputDialog.getText(
                self,
                "Autenticación de Usuario B",
                "Introduce la contraseña de la llave privada:",
                QLineEdit.EchoMode.Password
            )

            if not aceptado:
                auditoria.registrar_evento(
                    operacion="RECEPCION",
                    usuario="usuario_B",
                    resultado="CANCELADO",
                    descripcion="El usuario canceló la autenticación."
                )
                return

            if not contrasena:
                QMessageBox.warning(
                    self,
                    "Contraseña requerida",
                    "Debes introducir la contraseña de Usuario B."
                )
                return

            # Tercera etapa: descifrar y recuperar documento
            ruta_recuperada = recibir.descifrar_documento(
                manifiesto,
                contrasena
            )

            # Registrar recepción exitosa
            auditoria.registrar_evento(
                operacion="RECEPCION",
                usuario="usuario_B",
                resultado="CORRECTO",
                descripcion="Firma, integridad y descifrado verificados. Documento recuperado correctamente."
            )

            QMessageBox.information(
                self,
                "Documento recuperado",
                "La transferencia se recibió correctamente.\n\n"
                f"Documento: {ruta_recuperada.name}\n"
                f"Ubicación: {ruta_recuperada}\n\n"
                "Verificaciones:\n"
                "Firma digital: válida\n"
                "Integridad: correcta\n"
                "Descifrado AES-256-GCM: correcto\n"
                "Hash SHA-256: correcto"
            )

        except Exception as error:

            auditoria.registrar_evento(
                operacion="RECEPCION",
                usuario="usuario_B",
                resultado="ERROR",
                descripcion=f"{type(error).__name__}: {error}"
            )

            QMessageBox.critical(
                self,
                "Error durante la recepción",
                f"{type(error).__name__}: {error}"
            )

        finally:
            self.boton_recibir.setEnabled(True)


    def crear_llaves(self):
        pagina = QWidget()
        layout = QVBoxLayout(pagina)

        titulo = QLabel("Gestión de llaves")
        titulo.setStyleSheet(
            "font-size: 22px; font-weight: bold;"
        )

        descripcion = QLabel(
            "Administración de identidades criptográficas RSA."
        )

        layout.addWidget(titulo)
        layout.addWidget(descripcion)

        # Usuario A
        etiqueta_a = QLabel("Usuario A - Emisor")
        etiqueta_a.setStyleSheet("font-weight: bold;")

        self.estado_llaves_a = QLabel(
            self.obtener_estado_llaves("usuario_A")
        )

        self.huella_llaves_a = QLabel(
            "SHA-256: " + self.obtener_huella_publica("usuario_A")
        )
        self.huella_llaves_a.setWordWrap(True)

        self.boton_llaves_a = QPushButton(
            "Generar llaves de Usuario A"
        )

        self.boton_consultar_a = QPushButton(
            "Consultar llave pública de Usuario A"
        )
        self.boton_consultar_a.clicked.connect(
            lambda: self.consultar_llave_publica("usuario_A")
        )
        self.boton_llaves_a.clicked.connect(
            lambda: self.generar_llaves_usuario("usuario_A")
        )

        self.boton_copiar_a = QPushButton(
            "Copiar llave pública de Usuario A"
        )
        self.boton_copiar_a.clicked.connect(
            lambda: self.copiar_llave_publica("usuario_A")
        )

        self.boton_exportar_a = QPushButton(
            "Exportar llave pública de Usuario A"
        )
        self.boton_exportar_a.clicked.connect(
            lambda: self.exportar_llave_publica("usuario_A")
        )
        self.boton_registrar_huella_a = QPushButton(
            "Registrar huella confiable de Usuario A"
        )
        self.boton_registrar_huella_a.clicked.connect(
            lambda: self.registrar_huella_confiable("usuario_A")
        )

        self.boton_consultar_huella_a = QPushButton(
            "Consultar huella confiable de Usuario A"
        )
        self.boton_consultar_huella_a.clicked.connect(
            lambda: self.consultar_huella_confiable("usuario_A")
        )

        self.boton_importar_a = QPushButton(
            "Importar y verificar llave pública de Usuario A"
        )
        self.boton_importar_a.clicked.connect(
            lambda: self.importar_llave_publica("usuario_A")
        )

        layout.addWidget(etiqueta_a)
        layout.addWidget(self.estado_llaves_a)
        layout.addWidget(self.boton_llaves_a)
        layout.addWidget(self.huella_llaves_a)
        layout.addWidget(self.boton_consultar_a)
        layout.addWidget(self.boton_copiar_a)
        layout.addWidget(self.boton_exportar_a)
        layout.addWidget(self.boton_registrar_huella_a)
        layout.addWidget(self.boton_consultar_huella_a)
        layout.addWidget(self.boton_importar_a)

        # Usuario B
        etiqueta_b = QLabel("Usuario B - Receptor")
        etiqueta_b.setStyleSheet("font-weight: bold;")

        self.estado_llaves_b = QLabel(
            self.obtener_estado_llaves("usuario_B")
        )

        self.huella_llaves_b = QLabel(
            "SHA-256: " + self.obtener_huella_publica("usuario_B")
        )
        self.huella_llaves_b.setWordWrap(True)

        self.boton_llaves_b = QPushButton(
            "Generar llaves de Usuario B"
        )

        self.boton_consultar_b = QPushButton(
            "Consultar llave pública de Usuario B"
        )
        self.boton_consultar_b.clicked.connect(
            lambda: self.consultar_llave_publica("usuario_B")
        )

        self.boton_llaves_b.clicked.connect(
            lambda: self.generar_llaves_usuario("usuario_B")
        )

        self.boton_copiar_b = QPushButton(
            "Copiar llave pública de Usuario B"
        )
        self.boton_copiar_b.clicked.connect(
            lambda: self.copiar_llave_publica("usuario_B")
        )

        self.boton_exportar_b = QPushButton(
            "Exportar llave pública de Usuario B"
        )
        self.boton_exportar_b.clicked.connect(
            lambda: self.exportar_llave_publica("usuario_B")
        )

        self.boton_registrar_huella_b = QPushButton(
            "Registrar huella confiable de Usuario B"
        )
        self.boton_registrar_huella_b.clicked.connect(
            lambda: self.registrar_huella_confiable("usuario_B")
        )

        self.boton_consultar_huella_b = QPushButton(
            "Consultar huella confiable de Usuario B"
        )
        self.boton_consultar_huella_b.clicked.connect(
            lambda: self.consultar_huella_confiable("usuario_B")
        )

        self.boton_importar_b = QPushButton(
            "Importar y verificar llave pública de Usuario B"
        )
        self.boton_importar_b.clicked.connect(
            lambda: self.importar_llave_publica("usuario_B")
        )

        layout.addWidget(etiqueta_b)
        layout.addWidget(self.estado_llaves_b)
        layout.addWidget(self.boton_llaves_b)
        layout.addWidget(self.huella_llaves_b)
        layout.addWidget(self.boton_consultar_b)
        layout.addWidget(self.boton_copiar_b)
        layout.addWidget(self.boton_exportar_b)
        layout.addWidget(self.boton_registrar_huella_b)
        layout.addWidget(self.boton_consultar_huella_b)
        layout.addWidget(self.boton_importar_b)

        layout.addStretch()

        return pagina

    def generar_llaves_usuario(self, usuario):

        directorio = (
            Path(__file__).resolve().parents[2]
            / "keys"
            / usuario
        )

        archivo_privada = directorio / "private_key.pem"
        archivo_publica = directorio / "public_key.pem"

        # Evitar generar llaves si ya existen
        if archivo_privada.exists() or archivo_publica.exists():
            QMessageBox.warning(
                self,
                "Llaves existentes",
                f"Ya existen archivos de llaves para {usuario}.\n\n"
                "No se generarán nuevas llaves para evitar "
                "perder la identidad criptográfica existente."
            )
            return

        # Solicitar contraseña
        contrasena, aceptado = QInputDialog.getText(
            self,
            f"Configuración de {usuario}",
            "Introduce una contraseña de al menos 12 caracteres:",
            QLineEdit.EchoMode.Password
        )

        if not aceptado:
            return

        if len(contrasena) < 12:
            QMessageBox.warning(
                self,
                "Contraseña insuficiente",
                "La contraseña debe tener al menos 12 caracteres."
            )
            return

        # Confirmar contraseña
        confirmacion, aceptado = QInputDialog.getText(
            self,
            f"Confirmar contraseña de {usuario}",
            "Vuelve a introducir la contraseña:",
            QLineEdit.EchoMode.Password
        )

        if not aceptado:
            return

        if contrasena != confirmacion:
            QMessageBox.warning(
                self,
                "Contraseñas diferentes",
                "Las contraseñas no coinciden."
            )
            return

        try:
            generar_llaves.generar_par_llaves(
                usuario,
                contrasena
            )

            auditoria.registrar_evento(
                operacion="GENERACION_LLAVES",
                usuario=usuario,
                resultado="CORRECTO",
                descripcion=(
                    "Se generó un par de llaves RSA de 3072 bits."
                )
            )

            QMessageBox.information(
                self,
                "Generación exitosa",
                f"Las llaves de {usuario} se generaron correctamente."
            )

        except Exception as error:

            auditoria.registrar_evento(
                operacion="GENERACION_LLAVES",
                usuario=usuario,
                resultado="ERROR",
                descripcion=f"{type(error).__name__}: {error}"
            )

            QMessageBox.critical(
                self,
                "Error al generar llaves",
                f"No fue posible generar las llaves:\n{error}"
            )

    def obtener_estado_llaves(self, usuario):
        directorio = (
            Path(__file__).resolve().parents[2]
            / "keys"
            / usuario
        )

        privada = directorio / "private_key.pem"
        publica = directorio / "public_key.pem"

        if privada.is_file() and publica.is_file():
            return "Par de llaves disponible"

        if privada.is_file():
            return "Llave privada disponible; falta la pública"

        if publica.is_file():
            return "Llave pública disponible; falta la privada"

        return "Sin llaves configuradas"

    def obtener_huella_publica(self, usuario):
        ruta = (
            Path(__file__).resolve().parents[2]
            / "keys"
            / usuario
            / "public_key.pem"
        )

        if not ruta.is_file():
            return "No disponible"

        datos = ruta.read_bytes()

        huella = hashlib.sha256(datos).hexdigest()

        return ":".join(
            huella[i:i + 2].upper()
            for i in range(0, len(huella), 2)
        )


    def importar_llave_publica(self, usuario):

        archivo, _ = QFileDialog.getOpenFileName(
            self,
            f"Seleccionar llave pública de {usuario}",
            "",
            "Archivos PEM (*.pem);;Todos los archivos (*.*)"
        )

        if not archivo:
            return

        try:
            # Leer el archivo seleccionado
            ruta_origen = Path(archivo)
            datos = ruta_origen.read_bytes()

            # Validar que sea una llave pública RSA
            llave = serialization.load_pem_public_key(datos)

            if not isinstance(llave, rsa.RSAPublicKey):
                raise ValueError(
                    "El archivo no contiene una llave pública RSA."
                )

            if llave.key_size != 3072:
                raise ValueError(
                    f"Tamaño RSA no permitido: {llave.key_size} bits. "
                    "Se requieren 3072 bits."
                )

            # Calcular huella del archivo recibido
            huella_recibida = huellas.calcular_huella(datos)

            # Consultar huella confiable del propietario esperado
            registro = huellas.consultar_huella(usuario)

            if registro is None:
                QMessageBox.warning(
                    self,
                    "Sin huella confiable",
                    f"No existe una huella confiable registrada "
                    f"para {usuario}.\n\n"
                    "No es posible verificar la autenticidad "
                    "de esta llave."
                )
                return

            huella_confiable = registro.get("huella_sha256")

            # Comparar las huellas
            if huella_recibida != huella_confiable:

                auditoria.registrar_evento(
                    operacion="IMPORTACION_LLAVE_PUBLICA",
                    usuario=usuario,
                    resultado="NO COINCIDE",
                    descripcion=(
                        "La llave pública importada no coincide "
                        "con la huella confiable registrada."
                    )
                )

                QMessageBox.warning(
                    self,
                    "Verificación fallida",
                    f"La huella de la llave recibida no coincide "
                    f"con la registrada para {usuario}.\n\n"
                    f"Huella recibida:\n{huella_recibida}\n\n"
                    f"Huella confiable:\n{huella_confiable}\n\n"
                    "La llave no fue importada."
                )
                return

            # Guardar la llave verificada sin reemplazar originales
            directorio = (
                Path(__file__).resolve().parents[2]
                / "keys"
                / "externas"
            )

            directorio.mkdir(parents=True, exist_ok=True)

            destino = directorio / f"{usuario}_public_key.pem"

            if destino.exists():
                QMessageBox.warning(
                    self,
                    "Archivo existente",
                    f"Ya existe una llave importada para {usuario}:\n"
                    f"{destino}\n\n"
                    "No se sobrescribió el archivo existente."
                )
                return

            destino.write_bytes(datos)

            auditoria.registrar_evento(
                operacion="IMPORTACION_LLAVE_PUBLICA",
                usuario=usuario,
                resultado="CORRECTO",
                descripcion=(
                    "La llave pública RSA de 3072 bits fue "
                    "validada y su huella coincidió con "
                    "el registro confiable."
                )
            )

            QMessageBox.information(
                self,
                "Verificación exitosa",
                f"La llave pública de {usuario} fue verificada.\n\n"
                "Resultados:\n"
                "Formato: PEM válido\n"
                "Algoritmo: RSA\n"
                "Tamaño: 3072 bits\n"
                "Huella SHA-256: coincide\n\n"
                f"Archivo guardado en:\n{destino}"
            )

        except Exception as error:

            auditoria.registrar_evento(
                operacion="IMPORTACION_LLAVE_PUBLICA",
                usuario=usuario,
                resultado="ERROR",
                descripcion=f"{type(error).__name__}: {error}"
            )

            QMessageBox.critical(
                self,
                "Error de importación",
                f"No fue posible importar la llave:\n\n{error}"
            )
    
    def crear_auditoria(self):
        pagina = QWidget()
        layout = QVBoxLayout(pagina)

        titulo = QLabel("Auditoría del sistema")
        titulo.setStyleSheet(
            "font-size: 22px; font-weight: bold;"
        )

        descripcion = QLabel(
            "Historial de operaciones y resultados "
            "de las verificaciones criptográficas."
        )

        self.boton_actualizar_auditoria = QPushButton(
            "Actualizar registros"
        )
        self.boton_actualizar_auditoria.clicked.connect(
            self.cargar_auditoria
        )

        self.etiqueta_estado_auditoria = QLabel("")

        self.tabla_auditoria = QTableWidget()
        self.tabla_auditoria.setColumnCount(5)
        self.tabla_auditoria.setHorizontalHeaderLabels([
            "Fecha UTC",
            "Operación",
            "Usuario",
            "Resultado",
            "Descripción"
        ])

        self.tabla_auditoria.setEditTriggers(
            QTableWidget.EditTrigger.NoEditTriggers
        )

        self.tabla_auditoria.setSelectionBehavior(
            QTableWidget.SelectionBehavior.SelectRows
        )

        self.tabla_auditoria.setAlternatingRowColors(True)

        encabezado = self.tabla_auditoria.horizontalHeader()
        encabezado.setSectionResizeMode(
            QHeaderView.ResizeMode.ResizeToContents
        )
        encabezado.setSectionResizeMode(
            4,
            QHeaderView.ResizeMode.Stretch
        )

        layout.addWidget(titulo)
        layout.addWidget(descripcion)
        layout.addWidget(self.boton_actualizar_auditoria)
        layout.addWidget(self.etiqueta_estado_auditoria)
        layout.addWidget(self.tabla_auditoria)

        self.cargar_auditoria()

        return pagina


    def registrar_huella_confiable(self, usuario):

        ruta = (
            Path(__file__).resolve().parents[2]
            / "keys"
            / usuario
            / "public_key.pem"
        )

        if not ruta.is_file():
            QMessageBox.warning(
                self,
                "Llave no disponible",
                f"No existe la llave pública de {usuario}."
            )
            return

        try:
            huella_actual = huellas.calcular_huella(
                ruta.read_bytes()
            )

            respuesta = QMessageBox.question(
                self,
                "Confirmar registro de confianza",
                f"Usuario: {usuario}\n\n"
                f"Huella SHA-256:\n{huella_actual}\n\n"
                "¿Ya verificaste esta huella mediante "
                "un canal independiente y confiable?\n\n"
                "Solo registra la huella si has confirmado "
                "que pertenece al usuario esperado.",
                QMessageBox.StandardButton.Yes
                | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No
            )

            if respuesta != QMessageBox.StandardButton.Yes:
                return

            huellas.registrar_huella(
                usuario,
                huella_actual
            )

            auditoria.registrar_evento(
                operacion="REGISTRO_HUELLA_CONFIABLE",
                usuario=usuario,
                resultado="CORRECTO",
                descripcion=(
                    "Se registró la huella SHA-256 de la "
                    "llave pública como confiable."
                )
            )

            QMessageBox.information(
                self,
                "Registro exitoso",
                f"La huella de {usuario} se registró "
                "correctamente como confiable."
            )

        except Exception as error:

            QMessageBox.critical(
                self,
                "Error de registro",
                f"No fue posible registrar la huella:\n{error}"
            )


    def consultar_huella_confiable(self, usuario):

        try:
            registro = huellas.consultar_huella(usuario)

            if registro is None:
                QMessageBox.information(
                    self,
                    "Sin registro de confianza",
                    f"No existe una huella confiable registrada "
                    f"para {usuario}."
                )
                return

            huella = registro.get(
                "huella_sha256",
                "No disponible"
            )

            fecha = registro.get(
                "fecha_registro",
                "No disponible"
            )

            QMessageBox.information(
                self,
                f"Huella confiable de {usuario}",
                f"Usuario: {usuario}\n\n"
                f"Huella SHA-256:\n{huella}\n\n"
                f"Fecha de registro (UTC):\n{fecha}"
            )

        except Exception as error:

            QMessageBox.critical(
                self,
                "Error de consulta",
                f"No fue posible consultar la huella:\n{error}"
            )


    def cargar_auditoria(self):
        archivo = (
            Path(__file__).resolve().parents[2]
            / "logs"
            / "auditoria.jsonl"
        )

        self.tabla_auditoria.setRowCount(0)

        if not archivo.is_file():
            self.etiqueta_estado_auditoria.setText(
                "Todavía no existe un archivo de auditoría."
            )
            return

        registros = []

        try:
            with archivo.open("r", encoding="utf-8") as entrada:
                for numero, linea in enumerate(entrada, start=1):
                    if not linea.strip():
                        continue

                    try:
                        evento = json.loads(linea)
                        registros.append(evento)

                    except json.JSONDecodeError:
                        registros.append({
                            "fecha_utc": "Desconocida",
                            "operacion": "ERROR",
                            "usuario": "Sistema",
                            "resultado": "INVÁLIDO",
                            "descripcion": (
                                f"Registro {numero} con formato incorrecto."
                            )
                        })

            registros.reverse()

            self.tabla_auditoria.setRowCount(len(registros))

            for fila, evento in enumerate(registros):
                fecha = evento.get("fecha_utc", "")

                try:
                    fecha_local = datetime.fromisoformat(
                        fecha
                    ).astimezone().strftime("%d/%m/%Y %H:%M:%S")
                except (ValueError, TypeError):
                    fecha_local = fecha

                valores = [
                    fecha_local,
                    evento.get("operacion", ""),
                    evento.get("usuario", ""),
                    evento.get("resultado", ""),
                    evento.get("descripcion", "")
                ]

                for columna, valor in enumerate(valores):
                    elemento = QTableWidgetItem(str(valor))
                    self.tabla_auditoria.setItem(
                        fila,
                        columna,
                        elemento
                    )

            self.etiqueta_estado_auditoria.setText(
                f"Registros encontrados: {len(registros)}"
            )

        except OSError as error:
            QMessageBox.critical(
                self,
                "Error de auditoría",
                f"No se pudo leer el archivo:\n{error}"
            )

    def consultar_llave_publica(self, usuario):
        ruta = (
            Path(__file__).resolve().parents[2]
            / "keys"
            / usuario
            / "public_key.pem"
        )

        if not ruta.is_file():
            QMessageBox.warning(
                self,
                "Llave no disponible",
                f"No existe la llave pública de {usuario}."
            )
            return

        contenido = ruta.read_text(encoding="utf-8")

        QMessageBox.information(
            self,
            f"Llave pública de {usuario}",
            contenido
        )

    def copiar_llave_publica(self, usuario):
        ruta = (
            Path(__file__).resolve().parents[2]
            / "keys"
            / usuario
            / "public_key.pem"
        )

        if not ruta.is_file():
            QMessageBox.warning(
                self,
                "Llave no disponible",
                f"No existe la llave pública de {usuario}."
            )
            return

        contenido = ruta.read_text(encoding="utf-8")

        QApplication.clipboard().setText(contenido)

        QMessageBox.information(
            self,
            "Llave copiada",
            f"La llave pública de {usuario} se copió al portapapeles."
        )

    def exportar_llave_publica(self, usuario):
        ruta = (
            Path(__file__).resolve().parents[2]
            / "keys"
            / usuario
            / "public_key.pem"
        )

        if not ruta.is_file():
            QMessageBox.warning(
                self,
                "Llave no disponible",
                f"No existe la llave pública de {usuario}."
            )
            return

        destino, _ = QFileDialog.getSaveFileName(
            self,
            f"Exportar llave pública de {usuario}",
            f"{usuario}_public_key.pem",
            "Archivos PEM (*.pem);;Todos los archivos (*.*)"
        )

        if not destino:
            return

        try:
            Path(destino).write_bytes(ruta.read_bytes())

            QMessageBox.information(
                self,
                "Exportación exitosa",
                f"Llave pública exportada correctamente:\n{destino}"
            )

        except OSError as error:
            QMessageBox.critical(
                self,
                "Error de exportación",
                f"No fue posible exportar la llave:\n{error}"
            )


if __name__ == "__main__":

    app = QApplication(sys.argv)

    ventana = DataSecureTransfer()
    ventana.show()

    sys.exit(app.exec())
