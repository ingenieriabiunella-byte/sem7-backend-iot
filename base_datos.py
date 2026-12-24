"""
SEM5 — Conexión a MySQL con SQLAlchemy (ORM)
Nelly Parrado — CSE6011 Advanced Computer Structures

Un ORM nos deja trabajar con la base de datos usando clases de Python
en lugar de escribir SQL a mano (y usa consultas parametrizadas, seguro
contra inyección SQL).
"""
import os

from sqlalchemy import Boolean, Column, DateTime, Float, ForeignKey, Integer, String, create_engine
from sqlalchemy.orm import declarative_base, sessionmaker

# Si tu MySQL tiene otra contraseña, cámbiala aquí o usa la variable
# de entorno DATABASE_URL, por ejemplo:
#   set DATABASE_URL=mysql+pymysql://root:TU_CLAVE@127.0.0.1:3306/estacion_iot
DATABASE_URL = os.getenv(
    "DATABASE_URL",
    "mysql+pymysql://root@127.0.0.1:3306/estacion_iot?charset=utf8mb4",
)

engine = create_engine(DATABASE_URL, pool_pre_ping=True)
Sesion = sessionmaker(bind=engine)
Base = declarative_base()


class Sensor(Base):
    """Un dispositivo IoT registrado (nuestra 'tabla de usuarios' maquinal)."""

    __tablename__ = "sensores"

    id = Column(Integer, primary_key=True, autoincrement=True)
    sensor_id = Column(String(50), unique=True, nullable=False)   # identificador del dispositivo
    clave_hash = Column(String(64), nullable=False)               # SHA-256 de su clave (nunca en texto claro)
    activo = Column(Boolean, default=True)                        # se puede dar de baja sin borrarlo
    permisos = Column(String(200), default="lecturas:leer")       # separados por coma


class DatoSensor(Base):
    """Una medición de la estación (temperatura y humedad)."""

    __tablename__ = "datos_sensores"

    id = Column(Integer, primary_key=True, autoincrement=True)
    sensor_id = Column(String(50), ForeignKey("sensores.sensor_id"), nullable=False)
    temperatura = Column(Float, nullable=False)
    humedad = Column(Float, nullable=False)
    fecha_medicion = Column(DateTime, nullable=False)
    fecha_modificacion = Column(DateTime, nullable=True)   # solo se llena al corregir (PATCH)
