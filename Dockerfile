FROM python:3.12-slim

# Бот управляет пирами через `docker exec` в контейнеры amnezia-*, поэтому
# внутрь нужен клиент docker — демон берётся с хоста через сокет. Второй сервер
# (Рига) — по SSH: ключ и known_hosts лежат в /data/ssh, не в образе.
ARG DOCKER_VERSION=29.6.2
RUN set -eux; \
    apt-get update && apt-get install -y --no-install-recommends curl ca-certificates openssh-client; \
    curl -fsSL "https://download.docker.com/linux/static/stable/x86_64/docker-${DOCKER_VERSION}.tgz" \
      | tar -xz -C /usr/local/bin --strip-components=1 docker/docker; \
    apt-get purge -y curl && apt-get autoremove -y && rm -rf /var/lib/apt/lists/*; \
    docker --version; ssh -V

RUN pip install --no-cache-dir pyTelegramBotAPI==4.29.1 qrcode==8.2 pillow==12.3.0 paramiko==3.5.1

WORKDIR /app
COPY app/ /app/
# обёртка, которую бот ставит на новые серверы при «➕ Добавить сервер»
COPY remote/awgbot-remote /app/remote/awgbot-remote
ENV AWGBOT_BASE=/data PYTHONUNBUFFERED=1
CMD ["python", "/app/bot.py"]
