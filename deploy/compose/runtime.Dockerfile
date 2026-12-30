FROM node:24-bookworm-slim@sha256:57701ab7c5e907b8a28c043c4ae5dad66156fc2016bc05602f07d688cf2c0202 AS ui
WORKDIR /repo/frontend/dashboard
COPY frontend/dashboard/package*.json ./
RUN npm ci --no-audit --no-fund
COPY assets/branding/intriqo-logo.svg /repo/assets/branding/intriqo-logo.svg
COPY frontend/dashboard/public public
COPY frontend/dashboard/src src
COPY frontend/dashboard/installed installed
COPY frontend/dashboard/tsconfig*.json frontend/dashboard/installed.vite.config.ts ./
RUN npx --no-install tsc -p installed && npx --no-install vite build --config installed.vite.config.ts

FROM python:3.14-slim-bookworm@sha256:4d84f2ac464feeb211ba2fdc3e8766446938404b01ab71b16171404119d20b85 AS base
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /opt/intriqo
COPY control-plane/requirements-runtime.txt ./
RUN pip install --no-cache-dir -r requirements-runtime.txt && pip check
RUN install -d -o 10001 -g 10001 -m 2770 /capture /features /spool /ml-state /investigation-health /ml-health \
    && install -d -o 10001 -g 10001 -m 0700 /credentials/spool /credentials/investigation /credentials/ml

FROM base AS app
COPY control-plane/src control-plane/src
COPY control-plane/alembic control-plane/alembic
COPY control-plane/alembic.ini control-plane/
COPY infrastructure/postgres/runtime-role.sql .
COPY deploy/compose/migrate.py .
COPY --from=ui /repo/frontend/dashboard/installed/dist ui
ENV PYTHONPATH=/opt/intriqo/control-plane/src
USER 10001:10001
CMD ["uvicorn", "intriqo.api.installed:app", "--host", "0.0.0.0", "--port", "8080", "--no-proxy-headers", "--no-access-log"]

FROM base AS worker
COPY agents/src agents/src
COPY scripts/intriqo-spool.py deploy/compose/worker.py ./
ENV PYTHONPATH=/opt/intriqo/agents/src
USER 10001:10001

FROM base AS ml
COPY deploy/compose/ml-requirements.txt ./
RUN pip install --no-cache-dir -r ml-requirements.txt && pip check
COPY ml/src ml/src
COPY contracts/features/flow_features_v2.json contracts/features/
COPY deploy/compose/ml.sh .
ENV PYTHONPATH=/opt/intriqo/ml/src
USER 10001:10001
CMD ["/opt/intriqo/ml.sh"]
