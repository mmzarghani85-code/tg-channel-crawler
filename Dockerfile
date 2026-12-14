FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN apt-get update -y && \
    apt-get install -y --no-install-recommends \
      xvfb \
      xauth \
      freerdp2-x11 \
      xdotool \
      procps \
      bash \
      ca-certificates && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements_watcher.txt ./
RUN pip install --no-cache-dir -r requirements_watcher.txt

COPY telegram_watcher.py watcher_rdp_claimer.py watcher_crypto_hunter.py generate_session.py channel_rules.json ./
RUN mkdir -p data scripts

CMD ["python", "-u", "telegram_watcher.py"]