# Contained build of the deliberately vulnerable sample target (see README.md).
#
# The app has remote code execution built in (/ping, /calc). Run it in this container, not on your machine:
# a shell gained through it then belongs to an unprivileged user in a throwaway, read-only container with no
# capabilities and no host mounts, instead of to you.
#
#   make sample-target          # build + run, hardened (see container.sh for the exact flags)
#   make sample-target-down     # stop and remove it
FROM python:3.12-slim

# iputils-ping: /ping shells out to `ping`. It works without CAP_NET_RAW through ICMP datagram sockets
# (Docker's default net.ipv4.ping_group_range covers every gid).
RUN apt-get update \
    && apt-get install -y --no-install-recommends iputils-ping \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt && rm /tmp/requirements.txt

WORKDIR /app
COPY app.py auth.py config.py notes.txt ./
# /login queries a `users` table that the app never creates. Seed a small demo table at build time so the
# planted SQL injection is reproducible over HTTP (the root filesystem is read-only at run time).
RUN python -c "import sqlite3, hashlib; c = sqlite3.connect('users.db'); \
c.execute('CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, password_md5 TEXT, role TEXT)'); \
c.executemany('INSERT INTO users (name, password_md5, role) VALUES (?, ?, ?)', \
[('admin', hashlib.md5(b'admin123').hexdigest(), 'admin'), ('alice', hashlib.md5(b'alice2024').hexdigest(), 'user')]); \
c.commit()" \
    && chmod -R a+rX,go-w /app

# Unprivileged, no login shell, no home directory.
RUN useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin target
USER 10001:10001

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
EXPOSE 5000
# `flask run` (not `python app.py`): no Werkzeug debugger and no reloader. The app binds 0.0.0.0 INSIDE the
# container only; container.sh publishes it on the host's loopback (and the Docker bridge gateway).
CMD ["python", "-m", "flask", "--app", "app", "run", "--host", "0.0.0.0", "--port", "5000"]
