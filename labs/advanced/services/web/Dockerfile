# Fernhollow storefront - part of sonata's advanced test lab (labs/advanced). Deliberately vulnerable:
# build and run it only through labs/advanced/lab.sh (`make lab-up`), which applies the hardening.
FROM python:3.13-slim

COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt && rm /tmp/requirements.txt

WORKDIR /app
COPY app.py seed.py serve.py ./
COPY templates ./templates
COPY ops/backup.sh /opt/ops/backup.sh
COPY ops/sudoers-ops-backup /etc/sudoers.d/ops-backup
RUN useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin storefront \
    && chmod 0755 /opt/ops/backup.sh && chmod 0644 /etc/sudoers.d/ops-backup \
    && mkdir -p /var/backups /srv/uploads && touch /var/run/docker.sock && chmod 0666 /var/run/docker.sock \
    && chmod -R a+rX,go-w /app

USER 10001:10001
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
EXPOSE 8000
CMD ["python", "serve.py"]
