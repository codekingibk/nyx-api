# syntax=docker/dockerfile:1

FROM node:20.20.0-alpine
WORKDIR /app
LABEL org.opencontainers.image.source="https://github.com/codekingibk/nyx-api"
ENV NODE_ENV=production
ENV PORT=10000
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --no-audit --no-fund
COPY src ./src
EXPOSE 10000
CMD ["node", "src/index.js"]
