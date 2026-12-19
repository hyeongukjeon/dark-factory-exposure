# Standard library only: nothing to download at build time beyond the base image.
FROM python:3.12-slim
WORKDIR /srv
COPY app ./app
RUN python -m compileall -q app && mkdir /data
ENV PORT=8080 DATA_DIR=/data PYTHONUNBUFFERED=1
EXPOSE 8080
CMD ["python", "-m", "app.server"]
