<div align="center">

```
██████╗  ██████╗ ███╗   ███╗██╗███╗   ██╗██╗
██╔══██╗██╔═══██╗████╗ ████║██║████╗  ██║██║
██║  ██║██║   ██║██╔████╔██║██║██╔██╗ ██║██║
██║  ██║██║   ██║██║╚██╔╝██║██║██║╚██╗██║██║
██████╔╝╚██████╔╝██║ ╚═╝ ██║██║██║ ╚████║██║
╚═════╝  ╚═════╝ ╚═╝     ╚═╝╚═╝╚═╝  ╚═══╝╚═╝
```

**Suite OSINT de reconocimiento ofensivo para dominios y empresas**

[![Python](https://img.shields.io/badge/Python-3.9%2B-3776AB?style=flat-square&logo=python&logoColor=white)](https://python.org)
[![Flask](https://img.shields.io/badge/Flask-3.0-000000?style=flat-square&logo=flask&logoColor=white)](https://flask.palletsprojects.com)
[![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)](LICENSE)
[![Status](https://img.shields.io/badge/Status-Active-brightgreen?style=flat-square)]()
[![HTTPS](https://img.shields.io/badge/HTTPS-Enabled-blue?style=flat-square&logo=letsencrypt&logoColor=white)]()

*Desarrollado como proyecto/herramienta de módulo — Máster en Ciberseguridad*

</div>

---

## ¿Qué es DOMINI?

DOMINI es una plataforma OSINT web que integra dos herramientas de reconocimiento propias — **DOMINUS** (análisis de dominios) y **SENTINEL** (análisis de IPs) — en un único panel con autenticación, historial de escaneos, motor de correlación de señales y exportación de informes.

Diseñada para pentesters, analistas de seguridad y estudiantes de ciberseguridad que necesitan una herramienta funcional, rápida y con resultados accionables.

---

## Cómo abrir la interfaz (inicio rápido)

DOMINI es una aplicación web que se ejecuta **en tu propio ordenador** y se usa
desde el navegador. No hay versión pública: cada persona la levanta en local.
Hay dos formas; la primera no necesita instalar nada salvo Docker.

### Opción A · Docker (recomendada, un solo comando)

Requisitos: [Docker Desktop](https://www.docker.com/products/docker-desktop/)
(o Docker Engine con el plugin `compose`) en marcha.

```bash
git clone https://github.com/evolve-space/domini.git
cd domini/lab
docker compose up -d --build        # la primera vez tarda 2-3 minutos
docker compose logs domini          # muestra el usuario y la contraseña
```

1. Abre **<https://localhost:8443>** en el navegador.
2. El navegador avisará de que el certificado no es de confianza: es un
   certificado autofirmado generado en tu máquina. Acepta la excepción
   («Avanzado → Acceder a localhost»).
3. Entra con el usuario `admin` y la contraseña que aparece en los logs (se
   genera al primer arranque y se conserva entre reinicios).
4. Escribe un dominio o una IP en el panel y pulsa **Lanzar**. Para practicar
   sin pedir permiso a nadie: `demo.testfire.net`, `scanme.nmap.org` o
   `172.28.0.20` (el servidor vulnerable que viene con el laboratorio).

Para pararlo: `docker compose down` (añade `-v` para borrar también los datos).

### Opción B · Sin Docker (Python + nmap)

Necesitas Python 3.9+, nmap y los tres repositorios clonados. Los pasos
completos están en [Instalación (en local)](#instalación-en-local); al final la
interfaz también se abre en **<https://localhost:8443>**.

---

## Arquitectura de la suite

```
DOMINI (panel web Flask)
├── DOMINUS — Reconocimiento de dominios
│   ├── WHOIS            → registrador, fechas, privacidad
│   ├── DNS              → SPF, DMARC, DKIM, registros A/MX/TXT
│   ├── Subdominios      → enumeración pasiva vía Certificate Transparency
│   ├── Puertos          → escaneo TCP con nmap, fingerprinting de versión
│   ├── Cabeceras HTTP   → headers de seguridad, banner del servidor
│   └── LeakRadar        → menciones del dominio en Pastebin
│
├── SENTINEL — Análisis de IPs
│   ├── Geolocalización  → país, ciudad, ISP, ASN
│   ├── Reputación       → AbuseIPDB, OTX AlienVault
│   ├── Cloud            → detección AWS/Azure/GCP/Cloudflare
│   ├── Tor              → verificación de nodos de salida activos
│   └── Puertos          → escaneo independiente con severidad por puerto
│
├── Motor de correlación → señales cruzadas entre DOMINUS y SENTINEL
├── Supply Chain         → dependencias externas y CDNs detectados
├── Shadow IT            → subdominios no declarados
└── Secretos expuestos   → búsqueda en repositorios públicos
```

---

## Funcionalidades principales

### 🔍 Reconocimiento completo de dominio
Lanza un análisis en 6 fases sobre cualquier dominio: WHOIS, DNS, subdominios, puertos, cabeceras HTTP y búsqueda de filtraciones. Genera un **Risk Score 0-100** con desglose por fase y recomendaciones accionables.

### 🛡️ Análisis de IPs con SENTINEL
Para cada IP descubierta, SENTINEL lanza un análisis independiente: geolocalización, reputación en bases de datos de abuso, detección de nodos Tor, identificación de proveedor cloud y escaneo de puertos con severidad.

### 🔗 Motor de correlación de señales
El diferenciador clave de DOMINI: cruza los hallazgos de DOMINUS y SENTINEL para generar **insights de alta confianza** que ninguna herramienta detectaría por separado.

| Regla | Condición | Severidad |
|-------|-----------|-----------|
| Puerto confirmado | Puerto de alto riesgo detectado por ambas herramientas | HIGH |
| Email sin protección | DMARC p=none con servidor MX activo | HIGH |
| Servidor sin hardening | ≥5 cabeceras de seguridad ausentes | HIGH |
| Hosting compartido expuesto | Servicios sensibles en IONOS/OVH/Arsys | MEDIUM |
| Superficie de ataque amplia | >3 puertos confirmados por ambas herramientas | MEDIUM |
| Stack tecnológico visible | Banner expuesto + dependencias externas | MEDIUM |

### 📊 Panel web con historial
- Dashboard con KPIs: targets monitorizados, scans completados, score medio, alertas activas
- Historial de escaneos por target con gráfica de evolución del Risk Score
- Tendencia entre scans (↑ riesgo aumentó / ↓ riesgo bajó / = sin cambios)

### 🚨 Alertas comparativas automáticas
Cada nuevo scan compara con el anterior del mismo target y genera alertas si:
- El Risk Score subió ≥5 puntos
- Aparece un puerto de alto riesgo nuevo
- DMARC se debilita o desaparece
- SPF es eliminado
- Los subdominios aumentan significativamente

### 🌐 Supply Chain Fingerprinting
Detecta dependencias externas cargadas por el dominio objetivo: CDNs, librerías JS, trackers, proveedores de analytics y dominios de terceros vía dns-prefetch.

### 🔒 Seguridad de la plataforma
- Autenticación con Flask-Login + bcrypt
- Registro público con validación estricta
- Recuperación de contraseña por email con tokens SHA256 (expiración 1h)
- Protección contra fuerza bruta: bloqueo de cuenta tras 5 intentos fallidos (15 min)
- Rate limiting por IP
- CSRF en todos los formularios
- Headers de seguridad: HSTS, X-Frame-Options, CSP, X-Content-Type-Options
- Cookies: Secure, HttpOnly, SameSite=Lax
- HTTPS con certificado propio

### 🌍 Internacionalización
Interfaz completa en **Español**, **Inglés** y **Ruso** con traducción dinámica de todos los hallazgos y mensajes del sistema.

### 📄 Exportación de informes
Exporta informes completos en HTML standalone con todos los hallazgos, correlaciones, datos raw por fase y JSON embebido. Listos para adjuntar a un informe de auditoría.

---

## Stack técnico

| Componente | Tecnología |
|------------|------------|
| Backend | Python 3.9+, Flask 3.0 |
| Base de datos | SQLite (dev) / PostgreSQL (prod) |
| Auth | Flask-Login, Flask-Bcrypt |
| Reconocimiento | nmap, python-whois, dnspython, requests |
| Frontend | HTML5, CSS3, JS vanilla |
| HTTPS | pyOpenSSL |
| Despliegue | Railway / cualquier VPS con Python |

---

## Instalación (en local)

La versión web pública ya no está desplegada: DOMINI se ejecuta en local desde
los repositorios. Requisitos: **Python 3.9+**, **nmap** instalado en el sistema
(`brew install nmap` en macOS, `sudo apt install nmap` en Debian/Ubuntu) y los
tres repositorios clonados.

```bash
# 1. Clona los tres repositorios en la misma carpeta
git clone https://github.com/evolve-space/domini.git
git clone https://github.com/KristinaSabitova/dominus.git
git clone https://github.com/KristinaSabitova/sentinel.git

# 2. DOMINUS y SENTINEL necesitan cada uno su propio entorno virtual:
#    DOMINI los lanza como subprocesos con <repo>/.venv/bin/python
for repo in dominus sentinel; do
  (cd "$repo" && python3 -m venv .venv && .venv/bin/pip install -r requirements.txt)
done

# 3. Configura DOMINI
cd domini
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# 4. Variables de entorno
cp .env.example .env
# Edita .env (ver la tabla de abajo). Como mínimo:
#   SECRET_KEY        → python3 -c "import secrets; print(secrets.token_hex(32))"
#   ADMIN_PASSWORD    → 16 caracteres o más (si no, la app no arranca)
#   DOMINUS_DIR / SENTINEL_DIR → rutas absolutas a los repos del paso 1
#   Borra la línea DATABASE_URL de ejemplo: sin ella se usa instance/domini.db

# 5. Arranca. La app NO lee .env por sí sola: hay que exportarlo al entorno
set -a; source .env; set +a
python app.py
# → https://localhost:8443  (usuario: ADMIN_USERNAME / ADMIN_PASSWORD)
```

**Notas importantes**

- **HTTPS obligatorio.** La cookie de sesión es `Secure`, así que por
  `http://` el login no funciona. `app.py` genera un certificado autofirmado
  en `certs/` en el primer arranque (no hace falta `openssl`). El navegador
  avisará de que no es de confianza: acepta la excepción para `localhost`.
- **`DOMINUS_DIR` y `SENTINEL_DIR`** valen por defecto `~/dominus` y
  `~/sentinel`. Si los clonaste en otra ruta, defínelas en `.env`. Si los
  entornos virtuales están en otro sitio, usa `DOMINUS_PYTHON` y
  `SENTINEL_PYTHON` (ruta al intérprete de Python de cada repo).
- **Contraseña de administrador.** Fuera de modo desarrollo, la app se niega
  a arrancar si `ADMIN_PASSWORD` tiene menos de 16 caracteres o es un valor
  por defecto. Para pruebas rápidas puedes usar `FLASK_ENV=development`.
- **Sin API keys.** Funciona sin claves externas. AbuseIPDB (`ABUSEIPDB_KEY`) y OTX (`OTX_KEY`) son
  opcionales y sin ellas esas comprobaciones se omiten.
- Para escanear sin permiso de terceros, usa `scanme.nmap.org`, un objetivo
  autorizado por el proyecto nmap.

### Laboratorio vulnerable con Docker

`lab/` levanta en un solo comando la suite completa y un servidor "legacy"
mal configurado a propósito, ambos en una red Docker aislada. No hace falta
instalar Python, nmap ni clonar DOMINUS/SENTINEL:

```bash
cd domini/lab
docker compose up -d --build
docker compose logs domini   # muestra el usuario y la contraseña generada
# → https://localhost:8443
```

No hay credenciales fijas: en el primer arranque se generan una contraseña de
administrador y una `SECRET_KEY` aleatorias, que se guardan en el volumen de
datos y se mantienen entre reinicios. Si prefieres la tuya:
`ADMIN_PASSWORD='tu-clave-de-16-o-más' docker compose up -d`.

Objetivos para probar:

| Objetivo | Qué es | Qué encuentra DOMINI |
|----------|--------|----------------------|
| `172.28.0.20` | Servidor del laboratorio (Telnet, FTP anónimo, Redis y PostgreSQL sin contraseña, Memcached, nginx con listado de directorios) | 5 puertos sensibles abiertos, 3 de severidad alta |
| `demo.testfire.net` | Banco ficticio de IBM, vulnerable a propósito y publicado para probar escáneres | Sin SPF/DMARC, 6 cabeceras de seguridad ausentes, banner expuesto, correlaciones entre herramientas |
| `scanme.nmap.org` | Host que el proyecto nmap autoriza para escaneos | Puertos y servicios expuestos |

- Los servicios vulnerables **no se publican en tu máquina**: solo son
  accesibles dentro de la red `labnet`. El único puerto publicado es el
  panel de DOMINI, y solo en `127.0.0.1`.
- DOMINI bloquea por diseño las IPs privadas y de loopback (anti-SSRF). El
  laboratorio habilita únicamente `172.28.0.20` mediante la variable
  `DOMINI_LAB_TARGETS` (lista de IPs separadas por comas). Fuera del
  laboratorio está vacía y el bloqueo se mantiene intacto: no la uses en un
  despliegue público.
- La puntuación de SENTINEL mide la **reputación** de una IP (país, listas de
  abuso, Tor…) y limita la contribución de los puertos a 25 puntos. Por eso
  una IP privada muy expuesta marca 25/100: la exposición está al máximo,
  pero no hay señales de reputación que sumar.
- Para pararlo y borrar los datos: `docker compose down -v`.

### Vídeo demo

[Vídeo de 3 minutos](https://kristinasabitova.github.io/portfolio/assets/demos/domini-demo.mp4):
escaneo de `demo.testfire.net` (correlación de señales, cabeceras ausentes,
inteligencia de IP) y del servidor vulnerable del laboratorio, multi-idioma y
exportación del informe.

---

## Variables de entorno

```bash
SECRET_KEY=               # Clave secreta Flask (obligatoria en producción)
DATABASE_URL=             # URL de BD (por defecto SQLite local)
ADMIN_USERNAME=           # Usuario administrador inicial
ADMIN_PASSWORD=           # Contraseña administrador inicial
DOMINUS_DIR=              # Ruta absoluta al repositorio dominus (por defecto ~/dominus)
SENTINEL_DIR=             # Ruta absoluta al repositorio sentinel (por defecto ~/sentinel)
DOMINUS_PYTHON=           # Opcional: intérprete de dominus (por defecto $DOMINUS_DIR/.venv/bin/python)
SENTINEL_PYTHON=          # Opcional: intérprete de sentinel (por defecto $SENTINEL_DIR/.venv/bin/python)
FLASK_ENV=                # 'development' desactiva la comprobación de ADMIN_PASSWORD (solo pruebas)
DOMINI_LAB_TARGETS=       # Solo laboratorio local: IPs privadas que se permite escanear (vacío = ninguna)
DEFAULT_LANG=es           # Idioma por defecto (es/en/ru)

# Opcional — para recuperación de contraseña por email
MAIL_SERVER=smtp.gmail.com
MAIL_PORT=587
MAIL_USERNAME=
MAIL_PASSWORD=
MAIL_FROM=
```

---

## Casos de uso

- **Auditorías de seguridad**: análisis rápido de la superficie de ataque de un dominio antes de un pentest
- **Monitorización continua**: re-escanea periódicamente y recibe alertas de cambios
- **CTF / laboratorios**: reconocimiento pasivo de objetivos en entornos de práctica
- **Due diligence**: evaluación del nivel de seguridad de un proveedor o empresa
- **Formación**: herramienta didáctica para aprender OSINT y reconocimiento ofensivo

---

## Repositorios relacionados

| Repositorio | Descripción |
|-------------|-------------|
| [KristinaSabitova/dominus](https://github.com/KristinaSabitova/dominus) | Motor de reconocimiento de dominios (CLI) |
| [KristinaSabitova/sentinel](https://github.com/KristinaSabitova/sentinel) | Motor de análisis de IPs (CLI) |
| [evolve-space/domini](https://github.com/evolve-space/domini) | Suite web que integra ambos |

---

## Roadmap

- [ ] Integración con AbuseIPDB y OTX (API keys configurables desde el panel)
- [ ] Escaneos programados / alertas por email
- [ ] Soporte PostgreSQL para despliegue en producción
- [ ] API REST para integración con otras herramientas
- [ ] Módulo de comparación entre dos dominios

---

<div align="center">

**DOMINI** · OSINT Suite · v0.1.0

*Desarrollado por [Kristina Sabitova](https://github.com/KristinaSabitova)*

</div>
