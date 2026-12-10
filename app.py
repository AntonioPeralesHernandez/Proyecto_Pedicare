# ==========================================
# IMPORTACIONES
# ==========================================

from flask import (
    Flask, render_template, request,
    redirect, url_for, session, flash
)

from werkzeug.security import (
    generate_password_hash,
    check_password_hash
)

from flask_mysqldb import MySQL

from datetime import datetime, date
import re


# ==========================================
# CONFIGURACION DE FLASK
# ==========================================

app = Flask(__name__)

app.config['MYSQL_HOST'] = 'localhost'
app.config['MYSQL_USER'] = 'root'
app.config['MYSQL_PASSWORD'] = ''
app.config['MYSQL_DB'] = 'db_pedicare'

app.config['TEMPLATES_AUTO_RELOAD'] = True
app.config['MYSQL_CURSORCLASS'] = 'DictCursor'

app.secret_key = 'pedicare_clave_segura_2026'

mysql = MySQL(app)


# ==========================================
# FUNCIONES GENERALES Y VALIDACIONES
# ==========================================

def validar_correo(correo):
    patron = r'^[\w.+-]+@[\w-]+\.[\w.-]+$'
    return re.match(patron, correo) is not None


def validar_telefono(telefono):
    if not telefono:
        return True

    return telefono.isdigit() and 10 <= len(telefono) <= 15


def validar_nombre(nombre):
    return (
        len(nombre.strip()) >= 2
        and re.match(r"^[a-zA-ZáéíóúÁÉÍÓÚñÑüÜ\s'-]+$", nombre) is not None
    )


def obtener_medico_id():
    cursor = mysql.connection.cursor()

    cursor.execute("""
        SELECT m.id_medico
        FROM medicos m
        INNER JOIN usuarios u ON m.id_usuario = u.id
        WHERE m.id_usuario = %s
        AND u.estado = 'Activo'
    """, (session['id_usuario'],))

    medico = cursor.fetchone()
    cursor.close()

    return medico['id_medico'] if medico else None


# ==========================================
# PROTECCION DE RUTAS
# ==========================================

def requiere_login():
    if 'id_usuario' not in session:
        return redirect(url_for('login'))

    return None


def requiere_rol(*roles):
    if 'id_usuario' not in session:
        return redirect(url_for('login'))

    if session.get('rol') not in roles:
        flash('No tienes permiso para acceder a esta sección.', 'error')
        return redirect(url_for('inicio'))

    return None


# ==========================================
# INICIO
# ==========================================

@app.route('/')
def inicio():
    if 'id_usuario' in session:
        if session['rol'] == 'Administrador':
            return redirect(url_for('admin'))
        elif session['rol'] == 'Medico':
            return redirect(url_for('medico'))
        elif session['rol'] == 'Paciente':
            return redirect(url_for('paciente'))

    return redirect(url_for('login'))


# ==========================================
# INICIO DE SESION
# ==========================================

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        correo = request.form.get('correo', '').strip().lower()
        password = request.form.get('password', '')

        if not correo or not password:
            flash('Todos los campos son obligatorios.', 'error')
            return render_template('login.html')

        if not validar_correo(correo):
            flash('Ingresa un correo electrónico válido.', 'error')
            return render_template('login.html')

        cursor = mysql.connection.cursor()

        cursor.execute("""
            SELECT
                u.id AS id_usuario,
                u.nombre,
                u.a_paterno AS apellido_paterno,
                u.a_materno AS apellido_materno,
                u.correo,
                u.password,
                u.estado,
                r.nombre AS nombre_rol
            FROM usuarios u
            INNER JOIN roles r ON u.id_rol = r.id_rol
            WHERE u.correo = %s
        """, (correo,))

        usuario = cursor.fetchone()
        cursor.close()

        if (
            usuario
            and usuario['estado'] == 'Activo'
            and check_password_hash(usuario['password'], password)
        ):
            session.clear()
            session['id_usuario'] = usuario['id_usuario']
            session['nombre'] = usuario['nombre']
            session['apellido_paterno'] = usuario['apellido_paterno']
            session['rol'] = usuario['nombre_rol']

            return redirect(url_for('inicio'))

        flash('Correo o contraseña incorrectos.', 'error')

    return render_template('login.html')


# ==========================================
# REGISTRO DE PADRES O TUTORES
# ==========================================

@app.route('/registro', methods=['GET', 'POST'])
def registro():
    if request.method == 'POST':
        nombre = request.form.get('nombre', '').strip()
        apellido_paterno = request.form.get('apellido_paterno', '').strip()
        apellido_materno = request.form.get('apellido_materno', '').strip()
        correo = request.form.get('correo', '').strip().lower()
        telefono = request.form.get('telefono', '').strip()
        password = request.form.get('password', '')
        confirmar = request.form.get('confirmar_password', '')

        if not nombre or not apellido_paterno or not correo or not password:
            flash('Completa todos los campos obligatorios.', 'error')
            return render_template('registro.html')

        if not validar_nombre(nombre) or not validar_nombre(apellido_paterno):
            flash('El nombre y apellido no tienen un formato válido.', 'error')
            return render_template('registro.html')

        if apellido_materno and not validar_nombre(apellido_materno):
            flash('El apellido materno no es válido.', 'error')
            return render_template('registro.html')

        if not validar_correo(correo):
            flash('El correo electrónico no es válido.', 'error')
            return render_template('registro.html')

        if not validar_telefono(telefono):
            flash('El teléfono debe contener entre 10 y 15 dígitos.', 'error')
            return render_template('registro.html')

        if len(password) < 8:
            flash('La contraseña debe tener al menos 8 caracteres.', 'error')
            return render_template('registro.html')

        if password != confirmar:
            flash('Las contraseñas no coinciden.', 'error')
            return render_template('registro.html')

        cursor = mysql.connection.cursor()

        cursor.execute("SELECT id FROM usuarios WHERE correo = %s", (correo,))
        if cursor.fetchone():
            cursor.close()
            flash('Este correo ya se encuentra registrado.', 'error')
            return render_template('registro.html')

        cursor.execute("SELECT id_rol FROM roles WHERE nombre = 'Paciente'")
        rol = cursor.fetchone()

        password_hash = generate_password_hash(password)

        cursor.execute("""
            INSERT INTO usuarios
            (id_rol, nombre, a_paterno, a_materno, correo, password, telefono)
            VALUES (%s, %s, %s, %s, %s, %s, %s)
        """, (
            rol['id_rol'],
            nombre,
            apellido_paterno,
            apellido_materno or None,
            correo,
            password_hash,
            telefono or None
        ))

        mysql.connection.commit()
        cursor.close()

        flash('Tu cuenta fue creada correctamente. Ya puedes iniciar sesión.', 'success')
        return redirect(url_for('login'))

    return render_template('registro.html')


# ==========================================
# PANEL DEL ADMINISTRADOR
# ==========================================

@app.route('/admin')
def admin():
    acceso = requiere_rol('Administrador')
    if acceso:
        return acceso

    cursor = mysql.connection.cursor()

    cursor.execute("SELECT COUNT(*) AS total FROM usuarios")
    total_usuarios = cursor.fetchone()['total']

    cursor.execute("""
        SELECT COUNT(*) AS total
        FROM medicos m
        INNER JOIN usuarios u ON m.id_usuario = u.id
        WHERE u.estado = 'Activo'
    """)
    total_medicos = cursor.fetchone()['total']

    cursor.execute("SELECT COUNT(*) AS total FROM pacientes")
    total_pacientes = cursor.fetchone()['total']

    cursor.execute("""
        SELECT COUNT(*) AS total
        FROM citas
        WHERE fecha = CURDATE()
        AND estado <> 'Cancelada'
    """)
    citas_hoy = cursor.fetchone()['total']

    cursor.execute("""
        SELECT
            u.id AS id_usuario,
            u.nombre,
            u.a_paterno AS apellido_paterno,
            u.a_materno AS apellido_materno,
            u.correo,
            r.nombre AS nombre_rol
        FROM usuarios u
        INNER JOIN roles r ON u.id_rol = r.id_rol
        ORDER BY u.id DESC
    """)
    listUsuarios = cursor.fetchall()
    cursor.close()

    return render_template(
        'administrador.html',
        nombre=session['nombre'],
        total_usuarios=total_usuarios,
        total_medicos=total_medicos,
        total_pacientes=total_pacientes,
        citas_hoy=citas_hoy,
        listUsuarios=listUsuarios
    )


# ==========================================
# PANEL DEL MEDICO
# ==========================================

@app.route('/medico')
def medico():
    acceso = requiere_rol('Medico')
    if acceso:
        return acceso

    id_medico = obtener_medico_id()
    if not id_medico:
        session.clear()
        flash('No se encontró un perfil médico activo.', 'error')
        return redirect(url_for('login'))

    cursor = mysql.connection.cursor()

    cursor.execute("""
        SELECT COUNT(*) AS total
        FROM citas
        WHERE id_medico = %s
        AND fecha = CURDATE()
        AND estado <> 'Cancelada'
    """, (id_medico,))
    citas_hoy = cursor.fetchone()['total']

    cursor.execute("""
        SELECT COUNT(DISTINCT id_paciente) AS total
        FROM citas
        WHERE id_medico = %s
    """, (id_medico,))
    total_pacientes = cursor.fetchone()['total']

    cursor.execute("""
        SELECT
            c.id_cita,
            c.fecha,
            c.hora,
            c.motivo,
            c.estado,
            p.nombre AS paciente,
            p.apellido_paterno
        FROM citas c
        INNER JOIN pacientes p ON c.id_paciente = p.id_paciente
        WHERE c.id_medico = %s
        AND c.fecha >= CURDATE()
        AND c.estado <> 'Cancelada'
        ORDER BY c.fecha, c.hora
    """, (id_medico,))
    listCitas = cursor.fetchall()
    cursor.close()

    return render_template(
        'medico.html',
        nombre=session['nombre'],
        citas_hoy=citas_hoy,
        total_pacientes=total_pacientes,
        listCitas=listCitas
    )


# ==========================================
# PANEL DEL PACIENTE / TUTOR
# ==========================================

@app.route('/paciente')
def paciente():
    acceso = requiere_rol('Paciente')
    if acceso:
        return acceso

    cursor = mysql.connection.cursor()

    cursor.execute("""
        SELECT
            p.id_paciente,
            p.nombre,
            p.apellido_paterno,
            p.apellido_materno,
            p.fecha_nacimiento,
            p.sexo,
            tp.parentesco
        FROM pacientes p
        INNER JOIN tutores_pacientes tp ON p.id_paciente = tp.id_paciente
        WHERE tp.id_usuario = %s
        AND tp.verificado = TRUE
    """, (session['id_usuario'],))
    listPacientes = cursor.fetchall()

    cursor.execute("""
        SELECT
            c.id_cita,
            c.fecha,
            c.hora,
            c.motivo,
            c.estado,
            p.nombre AS paciente,
            m.id_medico,
            u.nombre AS medico
        FROM citas c
        INNER JOIN pacientes p ON c.id_paciente = p.id_paciente
        INNER JOIN medicos m ON c.id_medico = m.id_medico
        INNER JOIN usuarios u ON m.id_usuario = u.id
        INNER JOIN tutores_pacientes tp ON tp.id_paciente = p.id_paciente
        WHERE tp.id_usuario = %s
        AND tp.verificado = TRUE
        ORDER BY c.fecha DESC, c.hora DESC
    """, (session['id_usuario'],))
    listCitas = cursor.fetchall()
    cursor.close()

    return render_template(
        'paciente.html',
        nombre=session['nombre'],
        listPacientes=listPacientes,
        listCitas=listCitas
    )


# ==========================================
# REGISTRAR MEDICOS
# SOLO ADMINISTRADOR
# ==========================================

@app.route('/registro_medico', methods=['GET', 'POST'])
def registro_medico():
    acceso = requiere_rol('Administrador')
    if acceso:
        return acceso

    if request.method == 'POST':
        nombre = request.form.get('nombre', '').strip()
        apellido_paterno = request.form.get('apellido_paterno', '').strip()
        apellido_materno = request.form.get('apellido_materno', '').strip()
        correo = request.form.get('correo', '').strip().lower()
        telefono = request.form.get('telefono', '').strip()
        especialidad = request.form.get('especialidad', '').strip() or 'Pediatría'
        horario = request.form.get('horario_atencion', '').strip()
        password = request.form.get('password', '')

        if not all([nombre, apellido_paterno, correo, especialidad, password]):
            flash('Completa los campos obligatorios.', 'error')
            return render_template('registro_medico.html')

        if not validar_nombre(nombre) or not validar_nombre(apellido_paterno):
            flash('Nombre o apellido no válido.', 'error')
            return render_template('registro_medico.html')

        if not validar_correo(correo):
            flash('Correo electrónico no válido.', 'error')
            return render_template('registro_medico.html')

        if not validar_telefono(telefono):
            flash('El teléfono debe tener entre 10 y 15 dígitos.', 'error')
            return render_template('registro_medico.html')

        if len(password) < 8:
            flash('La contraseña debe tener al menos 8 caracteres.', 'error')
            return render_template('registro_medico.html')

        cursor = mysql.connection.cursor()

        cursor.execute("SELECT id FROM usuarios WHERE correo = %s", (correo,))
        if cursor.fetchone():
            cursor.close()
            flash('El correo ya está registrado.', 'error')
            return render_template('registro_medico.html')

        cursor.execute("SELECT id_rol FROM roles WHERE nombre = 'Medico'")
        rol = cursor.fetchone()

        cursor.execute("""
            INSERT INTO usuarios
            (id_rol, nombre, a_paterno, a_materno, correo, password, telefono)
            VALUES (%s, %s, %s, %s, %s, %s, %s)
        """, (
            rol['id_rol'], nombre, apellido_paterno,
            apellido_materno or None, correo,
            generate_password_hash(password), telefono or None
        ))

        id_usuario = cursor.lastrowid

        cursor.execute("""
            INSERT INTO medicos
            (id_usuario, especialidad, horario_atencion)
            VALUES (%s, %s, %s)
        """, (id_usuario, especialidad, horario or None))

        mysql.connection.commit()
        cursor.close()

        flash('Médico registrado correctamente.', 'success')
        return redirect(url_for('medicos'))

    return render_template('registro_medico.html')


# ==========================================
# LISTA DE MEDICOS
# ==========================================

@app.route('/medicos')
def medicos():
    acceso = requiere_rol('Administrador')
    if acceso:
        return acceso

    cursor = mysql.connection.cursor()

    cursor.execute("""
        SELECT
            m.id_medico,
            u.nombre,
            u.a_paterno AS apellido_paterno,
            u.a_materno AS apellido_materno,
            u.correo,
            u.telefono,
            m.especialidad,
            m.horario_atencion,
            u.estado
        FROM medicos m
        INNER JOIN usuarios u ON m.id_usuario = u.id
        ORDER BY u.nombre
    """)
    listMedicos = cursor.fetchall()
    cursor.close()

    return render_template('medicos.html', listMedicos=listMedicos)


# ==========================================
# ACTIVAR / DESACTIVAR MEDICOS
# ==========================================

@app.route('/estado_medico/<int:id_medico>', methods=['POST'])
def estado_medico(id_medico):
    acceso = requiere_rol('Administrador')
    if acceso:
        return acceso

    cursor = mysql.connection.cursor()

    cursor.execute("""
        SELECT m.id_usuario, u.estado
        FROM medicos m
        INNER JOIN usuarios u ON m.id_usuario = u.id
        WHERE m.id_medico = %s
    """, (id_medico,))
    medico = cursor.fetchone()

    if not medico:
        cursor.close()
        flash('Médico no encontrado.', 'error')
        return redirect(url_for('medicos'))

    nuevo_estado = 'Inactivo' if medico['estado'] == 'Activo' else 'Activo'

    cursor.execute("""
        UPDATE usuarios
        SET estado = %s
        WHERE id = %s
    """, (nuevo_estado, medico['id_usuario']))

    mysql.connection.commit()
    cursor.close()

    flash('Estado del médico actualizado.', 'success')
    return redirect(url_for('medicos'))


# ==========================================
# REGISTRAR PACIENTES MENORES
# ==========================================

@app.route('/registro_paciente', methods=['GET', 'POST'])
def registro_paciente():
    acceso = requiere_rol('Paciente')
    if acceso:
        return acceso

    if request.method == 'POST':
        nombre = request.form.get('nombre', '').strip()
        apellido_paterno = request.form.get('apellido_paterno', '').strip()
        apellido_materno = request.form.get('apellido_materno', '').strip()
        fecha_nacimiento = request.form.get('fecha_nacimiento', '')
        sexo = request.form.get('sexo', '')
        alergias = request.form.get('alergias', '').strip()
        antecedentes = request.form.get('antecedentes_medicos', '').strip()
        parentesco = request.form.get('parentesco', '').strip()

        if not all([nombre, apellido_paterno, fecha_nacimiento, sexo, parentesco]):
            flash('Completa los campos obligatorios.', 'error')
            return render_template('registro_paciente.html')

        if not validar_nombre(nombre) or not validar_nombre(apellido_paterno):
            flash('El nombre o apellido no es válido.', 'error')
            return render_template('registro_paciente.html')

        try:
            nacimiento = datetime.strptime(fecha_nacimiento, '%Y-%m-%d').date()
            if nacimiento > date.today():
                raise ValueError

            try:
                limite_edad = date.today().replace(year=date.today().year - 18)
            except ValueError:
                limite_edad = date.today().replace(year=date.today().year - 18, day=28)

            if nacimiento < limite_edad:
                flash('El paciente debe ser menor de edad.', 'error')
                return render_template('registro_paciente.html')

        except ValueError:
            flash('La fecha de nacimiento no es válida.', 'error')
            return render_template('registro_paciente.html')

        if sexo not in ['Masculino', 'Femenino', 'Otro']:
            flash('Selecciona un sexo válido.', 'error')
            return render_template('registro_paciente.html')

        cursor = mysql.connection.cursor()

        cursor.execute("""
            INSERT INTO pacientes
            (nombre, apellido_paterno, apellido_materno,
             fecha_nacimiento, sexo, alergias, antecedentes_medicos)
            VALUES (%s, %s, %s, %s, %s, %s, %s)
        """, (
            nombre, apellido_paterno, apellido_materno or None,
            fecha_nacimiento, sexo, alergias or None, antecedentes or None
        ))

        id_paciente = cursor.lastrowid

        cursor.execute("""
            INSERT INTO tutores_pacientes
            (id_usuario, id_paciente, parentesco, verificado)
            VALUES (%s, %s, %s, TRUE)
        """, (session['id_usuario'], id_paciente, parentesco))

        mysql.connection.commit()
        cursor.close()

        flash('Paciente registrado correctamente.', 'success')
        return redirect(url_for('paciente'))

    return render_template('registro_paciente.html')


# ==========================================
# GESTION DE PACIENTES
# ==========================================

@app.route('/pacientes')
def pacientes():
    acceso = requiere_rol('Administrador', 'Medico')
    if acceso:
        return acceso

    cursor = mysql.connection.cursor()

    if session['rol'] == 'Administrador':
        cursor.execute("""
            SELECT
                id_paciente,
                nombre,
                apellido_paterno,
                apellido_materno,
                fecha_nacimiento,
                sexo
            FROM pacientes
            ORDER BY nombre
        """)
    else:
        id_medico = obtener_medico_id()
        cursor.execute("""
            SELECT DISTINCT
                p.id_paciente,
                p.nombre,
                p.apellido_paterno,
                p.apellido_materno,
                p.fecha_nacimiento,
                p.sexo
            FROM pacientes p
            INNER JOIN citas c ON p.id_paciente = c.id_paciente
            WHERE c.id_medico = %s
            ORDER BY p.nombre
        """, (id_medico,))

    listPacientes = cursor.fetchall()
    cursor.close()

    return render_template('pacientes.html', listPacientes=listPacientes)


# ==========================================
# GESTION DE CITAS
# ==========================================

@app.route('/citas')
def citas():
    acceso = requiere_rol('Administrador', 'Medico', 'Paciente')
    if acceso:
        return acceso

    cursor = mysql.connection.cursor()

    consulta = """
        SELECT
            c.id_cita,
            c.fecha,
            c.hora,
            c.motivo,
            c.estado,
            p.nombre AS paciente,
            p.apellido_paterno,
            u.nombre AS medico
        FROM citas c
        INNER JOIN pacientes p ON c.id_paciente = p.id_paciente
        INNER JOIN medicos m ON c.id_medico = m.id_medico
        INNER JOIN usuarios u ON m.id_usuario = u.id
    """

    if session['rol'] == 'Medico':
        consulta += " WHERE c.id_medico = %s ORDER BY c.fecha DESC, c.hora DESC"
        cursor.execute(consulta, (obtener_medico_id(),))

    elif session['rol'] == 'Paciente':
        consulta += """
            INNER JOIN tutores_pacientes tp ON tp.id_paciente = p.id_paciente
            WHERE tp.id_usuario = %s
            AND tp.verificado = TRUE
            ORDER BY c.fecha DESC, c.hora DESC
        """
        cursor.execute(consulta, (session['id_usuario'],))

    else:
        consulta += " ORDER BY c.fecha DESC, c.hora DESC"
        cursor.execute(consulta)

    listCitas = cursor.fetchall()

    cursor.execute("""
        SELECT m.id_medico, u.nombre, u.a_paterno AS apellido_paterno
        FROM medicos m
        INNER JOIN usuarios u ON m.id_usuario = u.id
        WHERE u.estado = 'Activo'
        ORDER BY u.nombre
    """)
    listMedicos = cursor.fetchall()
    cursor.close()

    return render_template(
        'citas.html',
        listCitas=listCitas,
        listMedicos=listMedicos
    )


# ==========================================
# REGISTRAR UNA CITA
# ==========================================

@app.route('/registro_cita', methods=['GET', 'POST'])
def registro_cita():
    acceso = requiere_rol('Paciente')
    if acceso:
        return acceso

    cursor = mysql.connection.cursor()

    cursor.execute("""
        SELECT p.id_paciente, p.nombre, p.apellido_paterno
        FROM pacientes p
        INNER JOIN tutores_pacientes tp ON p.id_paciente = tp.id_paciente
        WHERE tp.id_usuario = %s
        AND tp.verificado = TRUE
    """, (session['id_usuario'],))
    listPacientes = cursor.fetchall()

    cursor.execute("""
        SELECT m.id_medico, u.nombre, u.a_paterno AS apellido_paterno, m.especialidad
        FROM medicos m
        INNER JOIN usuarios u ON m.id_usuario = u.id
        WHERE u.estado = 'Activo'
        ORDER BY u.nombre
    """)
    listMedicos = cursor.fetchall()
    cursor.close()

    if request.method == 'POST':
        id_paciente = request.form.get('id_paciente', '')
        id_medico = request.form.get('id_medico', '')
        fecha = request.form.get('fecha', '')
        hora = request.form.get('hora', '')
        motivo = request.form.get('motivo', '').strip()

        try:
            id_paciente = int(id_paciente)
            id_medico = int(id_medico)
            fecha_cita = datetime.strptime(fecha, '%Y-%m-%d').date()
            datetime.strptime(hora, '%H:%M')
        except (ValueError, TypeError):
            flash('Selecciona datos válidos para la cita.', 'error')
            return render_template(
                'registro_cita.html',
                listPacientes=listPacientes,
                listMedicos=listMedicos
            )

        if not motivo:
            flash('Escribe el motivo de la cita.', 'error')
        elif fecha_cita < date.today():
            flash('No puedes solicitar citas en fechas pasadas.', 'error')
        elif not any(p['id_paciente'] == id_paciente for p in listPacientes):
            flash('No puedes solicitar citas para este paciente.', 'error')
        elif not any(m['id_medico'] == id_medico for m in listMedicos):
            flash('El médico seleccionado no está disponible.', 'error')
        else:
            cursor = mysql.connection.cursor()

            cursor.execute("""
                SELECT id_cita
                FROM citas
                WHERE id_medico = %s
                AND fecha = %s
                AND hora = %s
                AND estado <> 'Cancelada'
            """, (id_medico, fecha, hora))

            if cursor.fetchone():
                cursor.close()
                flash('Ese horario ya está ocupado. Selecciona otro.', 'error')
            else:
                cursor.execute("""
                    INSERT INTO citas
                    (id_paciente, id_medico, fecha, hora, motivo)
                    VALUES (%s, %s, %s, %s, %s)
                """, (id_paciente, id_medico, fecha, hora, motivo))

                mysql.connection.commit()
                cursor.close()

                flash('Tu cita fue solicitada correctamente.', 'success')
                return redirect(url_for('citas'))

        return render_template(
            'registro_cita.html',
            listPacientes=listPacientes,
            listMedicos=listMedicos
        )

    return render_template(
        'registro_cita.html',
        listPacientes=listPacientes,
        listMedicos=listMedicos
    )


# ==========================================
# CANCELAR CITAS
# ==========================================

@app.route('/cancelar_cita/<int:id_cita>', methods=['POST'])
def cancelar_cita(id_cita):
    acceso = requiere_rol('Administrador', 'Paciente')
    if acceso:
        return acceso

    cursor = mysql.connection.cursor()

    cursor.execute("""
        SELECT id_cita, id_paciente, estado
        FROM citas
        WHERE id_cita = %s
    """, (id_cita,))
    cita = cursor.fetchone()

    if not cita:
        cursor.close()
        flash('La cita no existe.', 'error')
        return redirect(url_for('citas'))

    if session['rol'] == 'Paciente':
        cursor.execute("""
            SELECT id_vinculo
            FROM tutores_pacientes
            WHERE id_usuario = %s
            AND id_paciente = %s
            AND verificado = TRUE
        """, (session['id_usuario'], cita['id_paciente']))

        if not cursor.fetchone():
            cursor.close()
            flash('No puedes cancelar esta cita.', 'error')
            return redirect(url_for('citas'))

    if cita['estado'] in ['Cancelada', 'Completada']:
        cursor.close()
        flash('Esta cita ya no se puede cancelar.', 'error')
        return redirect(url_for('citas'))

    cursor.execute("""
        UPDATE citas
        SET estado = 'Cancelada'
        WHERE id_cita = %s
    """, (id_cita,))

    mysql.connection.commit()
    cursor.close()

    flash('La cita fue cancelada correctamente.', 'success')
    return redirect(url_for('citas'))


# ==========================================
# REGISTRAR CONSULTAS PEDIATRICAS
# ==========================================

@app.route('/consulta/<int:id_cita>', methods=['GET', 'POST'])
def consulta(id_cita):
    acceso = requiere_rol('Medico')
    if acceso:
        return acceso

    id_medico = obtener_medico_id()
    cursor = mysql.connection.cursor()

    cursor.execute("""
        SELECT
            c.id_cita,
            c.id_paciente,
            c.estado,
            p.nombre,
            p.apellido_paterno
        FROM citas c
        INNER JOIN pacientes p ON c.id_paciente = p.id_paciente
        WHERE c.id_cita = %s
        AND c.id_medico = %s
    """, (id_cita, id_medico))
    cita = cursor.fetchone()

    if not cita:
        cursor.close()
        flash('No tienes autorización para esta consulta.', 'error')
        return redirect(url_for('medico'))

    cursor.execute("""
        SELECT *
        FROM consultas
        WHERE id_cita = %s
    """, (id_cita,))
    consulta_existente = cursor.fetchone()
    cursor.close()

    if request.method == 'POST':
        sintomas = request.form.get('sintomas', '').strip()
        signos = request.form.get('signos_vitales', '').strip()
        diagnostico = request.form.get('diagnostico', '').strip()
        tratamiento = request.form.get('tratamiento', '').strip()
        recomendaciones = request.form.get('recomendaciones', '').strip()

        if not sintomas or not diagnostico or not tratamiento:
            flash('Los síntomas, diagnóstico y tratamiento son obligatorios.', 'error')
        else:
            cursor = mysql.connection.cursor()

            if consulta_existente:
                cursor.execute("""
                    UPDATE consultas
                    SET sintomas = %s,
                        signos_vitales = %s,
                        diagnostico = %s,
                        tratamiento = %s,
                        recomendaciones = %s
                    WHERE id_cita = %s
                """, (
                    sintomas, signos or None, diagnostico,
                    tratamiento, recomendaciones or None, id_cita
                ))
            else:
                cursor.execute("""
                    INSERT INTO consultas
                    (id_cita, sintomas, signos_vitales,
                     diagnostico, tratamiento, recomendaciones)
                    VALUES (%s, %s, %s, %s, %s, %s)
                """, (
                    id_cita, sintomas, signos or None,
                    diagnostico, tratamiento, recomendaciones or None
                ))

            cursor.execute("""
                UPDATE citas
                SET estado = 'Completada'
                WHERE id_cita = %s
            """, (id_cita,))

            mysql.connection.commit()
            cursor.close()

            flash('Consulta registrada correctamente.', 'success')
            return redirect(url_for('medico'))

    return render_template(
        'consulta.html',
        cita=cita,
        consulta=consulta_existente
    )


# ==========================================
# PERFIL DE USUARIO
# ==========================================

@app.route('/perfil', methods=['GET', 'POST'])
def perfil():
    acceso = requiere_login()
    if acceso:
        return acceso

    cursor = mysql.connection.cursor()

    if request.method == 'POST':
        nombre = request.form.get('nombre', '').strip()
        apellido_paterno = request.form.get('apellido_paterno', '').strip()
        apellido_materno = request.form.get('apellido_materno', '').strip()
        telefono = request.form.get('telefono', '').strip()

        if not validar_nombre(nombre) or not validar_nombre(apellido_paterno):
            flash('Nombre o apellido no válido.', 'error')
        elif not validar_telefono(telefono):
            flash('El teléfono debe tener entre 10 y 15 dígitos.', 'error')
        else:
            cursor.execute("""
                UPDATE usuarios
                SET nombre = %s,
                    a_paterno = %s,
                    a_materno = %s,
                    telefono = %s
                WHERE id = %s
            """, (
                nombre, apellido_paterno,
                apellido_materno or None, telefono or None,
                session['id_usuario']
            ))
            mysql.connection.commit()

            session['nombre'] = nombre
            session['apellido_paterno'] = apellido_paterno

            flash('Perfil actualizado correctamente.', 'success')

    cursor.execute("""
        SELECT
            nombre,
            a_paterno AS apellido_paterno,
            a_materno AS apellido_materno,
            correo,
            telefono
        FROM usuarios
        WHERE id = %s
    """, (session['id_usuario'],))
    usuario = cursor.fetchone()
    cursor.close()

    return render_template('perfil.html', usuario=usuario)


# ==========================================
# CERRAR SESION
# ==========================================

@app.route('/logout')
def logout():
    session.clear()
    flash('Sesión cerrada correctamente.', 'success')
    return redirect(url_for('login'))


# ==========================================
# EJECUTAR APLICACION
# ==========================================

if __name__ == '__main__':
    app.run(port=5000, debug=True)