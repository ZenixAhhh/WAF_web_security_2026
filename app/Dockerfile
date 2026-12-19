# app/Dockerfile
# Hardened non-root Dockerfile for Vulnerable Target Application (Node.js 20 / Express)

FROM node:20-alpine@sha256:fb4cd12c85ee03686f6af5362a0b0d56d50c58a04632e6c0fb8363f609372293

WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci --ignore-scripts --omit=dev && \
    mkdir -p /var/log/app && \
    chown -R node:node /app /var/log/app && \
    chmod 0755 /var/log/app

COPY --chown=node:node src/ ./src/
COPY --chown=node:node public/ ./public/

USER node

EXPOSE 3000

CMD ["node", "src/server.js"]
