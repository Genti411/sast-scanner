# Pure standard library — no dependencies to install.
FROM python:3.11-slim
ENV PYTHONUNBUFFERED=1
WORKDIR /srv
COPY . .
ENTRYPOINT ["python", "-m", "sast.cli"]
CMD ["--help"]
