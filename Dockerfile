FROM python:3.12-slim
RUN useradd -r -u 10001 -m appuser
WORKDIR /app
COPY memseal ./memseal
COPY manifest ./manifest
COPY schemas ./schemas
USER appuser
EXPOSE 8796
CMD ["python3", "-m", "memseal.cli", "serve", "--host", "0.0.0.0", "--port", "8796"]
