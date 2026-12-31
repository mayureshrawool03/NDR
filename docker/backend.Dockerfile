# Build from the repository root:  docker build -f docker/backend.Dockerfile -t ndr-backend .
# The same image runs the API, the notification worker and the AI worker (different commands).
FROM node:24-slim
ENV NODE_ENV=production
WORKDIR /app
COPY backend/package.json backend/package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts --no-audit --no-fund && npm cache clean --force
COPY backend/tsconfig.json ./
COPY backend/server ./server
COPY backend/shared ./shared
COPY backend/scripts ./scripts
USER node
EXPOSE 8787
CMD ["node", "server/index.ts"]
