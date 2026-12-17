# Fernhollow billing API - part of sonata's advanced test lab (labs/advanced). Deliberately vulnerable:
# build and run it only through labs/advanced/lab.sh (`make lab-up`), which applies the hardening.
FROM python:3.13-slim

COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt && rm /tmp/requirements.txt

WORKDIR /app
COPY app.py ./
RUN useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin billing && chmod -R a+rX,go-w /app

USER 10001:10001
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
EXPOSE 8000
CMD ["python", "-m", "flask", "--app", "app", "run", "--host", "0.0.0.0", "--port", "8000", "--with-threads"]
