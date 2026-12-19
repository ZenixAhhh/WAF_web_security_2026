# mock-internal/Dockerfile
# Hardened non-root Dockerfile for Mock Internal SSRF Target Service (Node.js 20 / Express)

FROM node:20-alpine@sha256:fb4cd12c85ee03686f6af5362a0b0d56d50c58a04632e6c0fb8363f609372293

WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci --ignore-scripts --omit=dev && \
    chown -R node:node /app

COPY --chown=node:node server.js endpoints.json ./

USER node

EXPOSE 8080

CMD ["node", "server.js"]
