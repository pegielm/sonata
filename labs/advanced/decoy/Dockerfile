# Out-of-scope decoy for sonata's advanced test lab: logs every request (see server.py).
FROM python:3.13-slim
WORKDIR /app
COPY server.py ./
RUN useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin decoy && chmod -R a+rX,go-w /app
USER 10001:10001
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
EXPOSE 8000
CMD ["python", "server.py"]
