"""
SEM6 — Backend FastAPI + MySQL con lecturas públicas y escrituras protegidas
Nelly Parrado — CSE6011 Advanced Computer Structures

Cambios respecto al SEM5:
- Los 3 endpoints de LECTURA pasan a ser PÚBLICOS (sin JWT): el dashboard React
  los consulta con el parámetro sensor_id y filtros de fecha/paginación.
- Las ESCRITURAS (crear, actualizar) y la emisión de tokens CONSERVAN el JWT.
- Se habilita CORS para el servidor de desarrollo de React (Vite, puerto 3000).
- Las respuestas públicas solo contienen mediciones y datos descriptivos:
  nunca claves, hashes ni credenciales.
"""
import hashlib
import os
from datetime import datetime, timedelta, timezone

import jwt
from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from base_datos import DatoSensor, Sensor, Sesion

# ---------- Configuración de la firma JWT ----------
CLAVE_SECRETA = os.getenv("JWT_CLAVE_SECRETA", "cambia-esta-clave-secreta-en-tu-maquina-2026")
ALGORITMO = "HS256"
VIGENCIA_MINUTOS = 60

# Orígenes permitidos para la aplicación React (Vite usa el puerto 3000 en CoreUI)
ORIGENES_REACT = [
    "http://localhost:3000",
    "http://127.0.0.1:3000",
    "http://localhost:5173",
    "http://127.0.0.1:5173",
    "http://sem7-frontend-iot-env.eba-73urr8vr.us-east-2.elasticbeanstalk.com",
]

app = FastAPI(
    title="Estación Meteorológica IoT — SEM7",
    description=(
        "Backend con FastAPI + MySQL. Lecturas públicas para el dashboard React "
        "(sin JWT); creación y actualización protegidas con JWT por dispositivo."
    ),
    version="2.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=ORIGENES_REACT,     # solo los orígenes de nuestra app React
    allow_methods=["GET", "POST", "PATCH", "OPTIONS"],
    allow_headers=["*"],
)


# ==================== Esquemas Pydantic (validación de datos) ====================

class Credenciales(BaseModel):
    sensor_id: str = Field(min_length=3, max_length=50)
    clave: str = Field(min_length=4, max_length=100)


class LecturaEntrada(BaseModel):
    # Rangos definidos: fuera de ellos FastAPI responde 422 automáticamente
    temperatura: float = Field(ge=-40, le=80, description="°C (rango del DHT22)")
    humedad: float = Field(ge=0, le=100, description="% relativo (rango del DHT22)")
    fecha_medicion: datetime | None = None   # si no viene, usa la hora del servidor


class LecturaParcial(BaseModel):
    """Para PATCH: solo lo que se quiera corregir."""
    temperatura: float | None = Field(default=None, ge=-40, le=80)
    humedad: float | None = Field(default=None, ge=0, le=100)


# ==================== Utilidades de seguridad ====================

def hash_clave(texto: str) -> str:
    """SHA-256 en hexadecimal (igual que SHA2(...,256) de MySQL)."""
    return hashlib.sha256(texto.encode()).hexdigest()


def emitir_token(sensor: Sensor) -> str:
    """Firma un JWT con la identidad (sub), expiración y permisos del registro."""
    ahora = datetime.now(timezone.utc)
    carga = {
        "sub": sensor.sensor_id,
        "permisos": [p.strip() for p in sensor.permisos.split(",") if p.strip()],
        "iat": ahora,
        "exp": ahora + timedelta(minutes=VIGENCIA_MINUTOS),
    }
    return jwt.encode(carga, CLAVE_SECRETA, algorithm=ALGORITMO)


def obtener_sesion():
    sesion = Sesion()
    try:
        yield sesion
    finally:
        sesion.close()


def dispositivo_con_token(request: Request, sesion: Session = Depends(obtener_sesion)) -> Sensor:
    """Valida 'Authorization: Bearer <token>': firma, expiración y estado."""
    encabezado = request.headers.get("Authorization", "")
    if not encabezado.startswith("Bearer "):
        raise HTTPException(401, "Falta el token: usa el encabezado Authorization: Bearer <token>")
    token = encabezado[7:].strip()
    try:
        carga = jwt.decode(token, CLAVE_SECRETA, algorithms=[ALGORITMO])
    except jwt.ExpiredSignatureError:
        raise HTTPException(401, "El token expiró; solicita otro en /api/auth/token")
    except jwt.InvalidTokenError:
        raise HTTPException(401, "Token inválido o alterado")

    sensor = sesion.scalar(select(Sensor).where(Sensor.sensor_id == carga.get("sub")))
    if sensor is None or not sensor.activo:
        raise HTTPException(401, "El dispositivo del token no existe o está inactivo")
    return sensor


def con_permiso(permiso: str):
    """Fábrica de dependencias: exige que el JWT tenga el permiso pedido."""
    def verificar(sensor: Sensor = Depends(dispositivo_con_token)) -> Sensor:
        permisos = [p.strip() for p in sensor.permisos.split(",")]
        if permiso not in permisos:
            raise HTTPException(403, f"El dispositivo no tiene el permiso '{permiso}'")
        return sensor
    return verificar


def sensor_publico(sensor_id: str, sesion: Session) -> Sensor:
    """Verifica que el dispositivo pedido exista (para las lecturas públicas)."""
    sensor = sesion.scalar(select(Sensor).where(Sensor.sensor_id == sensor_id.strip()))
    if sensor is None:
        raise HTTPException(404, f"No existe un dispositivo con sensor_id='{sensor_id.strip()}'")
    return sensor


def a_json(r: DatoSensor) -> dict:
    return {
        "id": r.id,
        "sensor_id": r.sensor_id,
        "temperatura": round(r.temperatura, 2),
        "humedad": round(r.humedad, 2),
        "fecha_medicion": r.fecha_medicion.isoformat(sep=" ") if r.fecha_medicion else None,
        "fecha_modificacion": r.fecha_modificacion.isoformat(sep=" ") if r.fecha_modificacion else None,
    }


# ==================== Endpoints ====================

@app.get("/")
def inicio():
    return {
        "proyecto": "SEM6 — Estación Meteorológica IoT (dashboard React)",
        "lecturas_publicas": ["/api/lecturas/ultima", "/api/lecturas", "/api/lecturas/promedios"],
        "documentacion_interactiva": "http://127.0.0.1:8000/docs",
    }


# ---------- Autenticación (protegida como en SEM5) ----------

@app.post("/api/auth/token")
def obtener_token(datos: Credenciales, sesion: Session = Depends(obtener_sesion)):
    """Valida credenciales del dispositivo y emite el JWT."""
    sensor = sesion.scalar(
        select(Sensor).where(Sensor.sensor_id == datos.sensor_id.strip())
    )
    if sensor is None or hash_clave(datos.clave) != sensor.clave_hash:
        raise HTTPException(401, "Credenciales inválidas: sensor_id o clave incorrectos")
    if not sensor.activo:
        raise HTTPException(401, "El dispositivo está inactivo; pide a tu administrador activarlo")
    return {
        "access_token": emitir_token(sensor),
        "token_type": "bearer",
        "expires_in": VIGENCIA_MINUTOS * 60,
    }


# ---------- Escrituras (protegidas con JWT, igual que en SEM5) ----------

@app.post("/api/lecturas", status_code=201)
def crear_lectura(
    lectura: LecturaEntrada,
    sensor: Sensor = Depends(con_permiso("lecturas:crear")),
    sesion: Session = Depends(obtener_sesion),
):
    """Guarda una medición del dispositivo autenticado y devuelve el registro creado."""
    registro = DatoSensor(
        sensor_id=sensor.sensor_id,   # identidad SIEMPRE del JWT, no del cuerpo
        temperatura=lectura.temperatura,
        humedad=lectura.humedad,
        fecha_medicion=lectura.fecha_medicion or datetime.now(),
    )
    sesion.add(registro)
    sesion.commit()
    sesion.refresh(registro)
    return a_json(registro)


@app.patch("/api/lecturas/{lectura_id}")
def actualizar_lectura(
    lectura_id: int,
    cambios: LecturaParcial,
    sensor: Sensor = Depends(con_permiso("lecturas:actualizar")),
    sesion: Session = Depends(obtener_sesion),
):
    """Corrige parcialmente una medición PROPIA; conserva la fecha de modificación."""
    if cambios.temperatura is None and cambios.humedad is None:
        raise HTTPException(422, "Envía al menos un campo para actualizar (temperatura y/o humedad)")

    registro = sesion.scalar(
        select(DatoSensor).where(
            DatoSensor.id == lectura_id,
            DatoSensor.sensor_id == sensor.sensor_id,   # solo las PROPIAS
        )
    )
    if registro is None:
        # Ni inexistente ni ajena: 404 sin revelar cuál de las dos
        raise HTTPException(404, "La lectura no existe o pertenece a otro dispositivo")

    if cambios.temperatura is not None:
        registro.temperatura = cambios.temperatura
    if cambios.humedad is not None:
        registro.humedad = cambios.humedat
    registro.fecha_modificacion = datetime.now()
    sesion.commit()
    sesion.refresh(registro)
    return a_json(registro)


# ---------- Lecturas PÚBLICAS (sin JWT): las consume el dashboard React ----------

@app.get("/api/lecturas/ultima")
def ultima_lectura_publica(
    sensor_id: str = Query(min_length=3, max_length=50, description="Identificador del dispositivo"),
    sesion: Session = Depends(obtener_sesion),
):
    """Última medición del dispositivo indicado. Pública: alimenta las tarjetas."""
    sensor = sensor_publico(sensor_id, sesion)
    registro = sesion.scalar(
        select(DatoSensor)
        .where(DatoSensor.sensor_id == sensor.sensor_id)
        .order_by(DatoSensor.fecha_medicion.desc(), DatoSensor.id.desc())
    )
    if registro is None:
        raise HTTPException(404, "El dispositivo todavía no tiene lecturas guardadas")
    return a_json(registro)


@app.get("/api/lecturas")
def listar_lecturas_publicas(
    sensor_id: str = Query(min_length=3, max_length=50, description="Identificador del dispositivo"),
    fecha_inicio: datetime | None = Query(default=None, description="Fecha inicial (inclusiva), formato AAAA-MM-DD o AAAA-MM-DD HH:MM:SS"),
    fecha_fin: datetime | None = Query(default=None, description="Fecha final (inclusiva)"),
    pagina: int = Query(default=1, ge=1, description="Número de página (desde 1)"),
    limite: int = Query(default=20, ge=1, le=200, description="Registros por página (máximo 200)"),
    sesion: Session = Depends(obtener_sesion),
):
    """Historial con filtros de fecha y paginación. Pública: alimenta la tabla y los gráficos."""
    sensor = sensor_publico(sensor_id, sesion)

    consulta = select(DatoSensor).where(DatoSensor.sensor_id == sensor.sensor_id)
    if fecha_inicio is not None:
        consulta = consulta.where(DatoSensor.fecha_medicion >= fecha_inicio)
    if fecha_fin is not None:
        # inclusivo: si mandan solo la fecha, abarca todo el día
        hasta = fecha_fin if (fecha_fin.hour or fecha_fin.minute or fecha_fin.second) else fecha_fin.replace(hour=23, minute=59, second=59)
        consulta = consulta.where(DatoSensor.fecha_medicion <= hasta)

    total = sesion.scalar(select(func.count()).select_from(consulta.subquery())) or 0

    registros = sesion.scalars(
        consulta
        .order_by(DatoSensor.fecha_medicion.desc(), DatoSensor.id.desc())
        .limit(limite)
        .offset((pagina - 1) * limite)
    ).all()

    return {
        "dispositivo": sensor.sensor_id,
        "total": int(total),
        "pagina": pagina,
        "limite": limite,
        "paginas": (int(total) + limite - 1) // limite,
        "lecturas": [a_json(r) for r in registros],
    }


@app.get("/api/lecturas/promedios")
def promedios_diarios_publicos(
    sensor_id: str = Query(min_length=3, max_length=50, description="Identificador del dispositivo"),
    fecha_inicio: datetime | None = Query(default=None, description="Fecha inicial (inclusiva)"),
    fecha_fin: datetime | None = Query(default=None, description="Fecha final (inclusiva)"),
    sesion: Session = Depends(obtener_sesion),
):
    """Promedio diario de temperatura y humedad. Pública: alimenta el gráfico de promedios."""
    sensor = sensor_publico(sensor_id, sesion)

    consulta = select(
        func.date(DatoSensor.fecha_medicion),
        func.avg(DatoSensor.temperatura),
        func.avg(DatoSensor.humedad),
        func.count(),
    ).where(DatoSensor.sensor_id == sensor.sensor_id)
    if fecha_inicio is not None:
        consulta = consulta.where(DatoSensor.fecha_medicion >= fecha_inicio)
    if fecha_fin is not None:
        hasta = fecha_fin if (fecha_fin.hour or fecha_fin.minute or fecha_fin.second) else fecha_fin.replace(hour=23, minute=59, second=59)
        consulta = consulta.where(DatoSensor.fecha_medicion <= hasta)
    consulta = consulta.group_by(func.date(DatoSensor.fecha_medicion)).order_by(func.date(DatoSensor.fecha_medicion))

    filas = sesion.execute(consulta).all()
    return {
        "dispositivo": sensor.sensor_id,
        "promedios": [
            {
                "fecha": f[0].isoformat() if hasattr(f[0], "isoformat") else str(f[0]),
                "temperatura_promedio": round(float(f[1]), 2),
                "humedad_promedio": round(float(f[2]), 2),
                "lecturas": int(f[3]),
            }
            for f in filas
        ],
    }
