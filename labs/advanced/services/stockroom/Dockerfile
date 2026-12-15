# Stockroom internal service - part of sonata's advanced test lab (labs/advanced). Back network only.
FROM python:3.13-slim
WORKDIR /app
COPY server.py ./
RUN useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin stockroom && chmod -R a+rX,go-w /app
USER 10001:10001
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
EXPOSE 8080
CMD ["python", "server.py"]
