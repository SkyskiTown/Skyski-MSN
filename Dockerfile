FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
RUN groupadd --gid 10001 skyski && useradd --uid 10001 --gid 10001 --no-create-home skyski \
    && install -d -m 0700 -o skyski -g skyski /state
WORKDIR /app
COPY skyski_msn/ /app/skyski_msn/
USER 10001:10001
VOLUME ["/state"]
# Development only: no external service connects.
CMD ["python", "-m", "skyski_msn", "serve", "--state-dir", "/state"]
