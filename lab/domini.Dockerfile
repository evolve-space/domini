# Imagen de DOMINI para el laboratorio: incluye nmap y clona DOMINUS y SENTINEL.
FROM python:3.12-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends nmap git ca-certificates \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /opt
RUN git clone --depth 1 https://github.com/KristinaSabitova/dominus.git \
 && git clone --depth 1 https://github.com/KristinaSabitova/sentinel.git \
 && pip install --no-cache-dir -r dominus/requirements.txt -r sentinel/requirements.txt
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt gunicorn
COPY . .
ENV DOMINUS_DIR=/opt/dominus SENTINEL_DIR=/opt/sentinel \
    DOMINUS_PYTHON=/usr/local/bin/python SENTINEL_PYTHON=/usr/local/bin/python
EXPOSE 8443
CMD ["sh", "-c", "python -c 'from pathlib import Path; from app import create_self_signed_cert; create_self_signed_cert(Path(\"certs\"))' && exec gunicorn -w 1 --threads 4 --timeout 600 --certfile certs/domini.crt --keyfile certs/domini.key -b 0.0.0.0:8443 app:app"]
