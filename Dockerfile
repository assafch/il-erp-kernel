# Production multi-stage image for il-erp-kernel (gateway + worker)
# Target region: AWS il-central-1 (Tel Aviv, Israel) — Sec 25 / REG-05 residency
FROM node:22-slim AS deps

WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci

FROM node:22-slim AS runtime

RUN apt-get update \
  && apt-get install -y --no-install-recommends ca-certificates curl postgresql-client \
  && rm -rf /var/lib/apt/lists/* \
  && groupadd --system ilerp \
  && useradd --system --gid ilerp --home /app ilerp

WORKDIR /app
ENV NODE_ENV=production \
    TZ=Asia/Jerusalem \
    HOST=0.0.0.0 \
    PORT=3000

COPY --from=deps /app/node_modules ./node_modules
COPY package.json tsconfig.json ./
COPY src ./src
COPY db ./db
COPY apps ./apps
COPY scripts ./scripts

RUN chown -R ilerp:ilerp /app
USER ilerp

EXPOSE 3000

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD curl -fsS http://127.0.0.1:3000/healthz || exit 1

CMD ["npx", "tsx", "src/bin/gateway.ts"]
