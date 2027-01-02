FROM node:24-alpine

WORKDIR /app

COPY package.json tsconfig.json ./
COPY src ./src
COPY public ./public

RUN mkdir -p /app/data && chown -R node:node /app
USER node

ENV CIPHRA_HOST=0.0.0.0
ENV CIPHRA_PORT=8787
ENV CIPHRA_DB_PATH=/app/data/ciphragate.db

EXPOSE 8787

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:8787/api/health').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"

CMD ["node", "src/server/index.ts"]
