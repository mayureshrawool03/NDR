# Build from the repository root:  docker build -f docker/frontend.Dockerfile -t ndr-frontend .
FROM node:24-slim AS build
WORKDIR /src
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund
COPY frontend/ ./
# The type check covers tests that import backend modules, so CI runs it; the image only bundles.
RUN npx vite build

FROM nginxinc/nginx-unprivileged:1.27-alpine
# The base image expands ${API_UPSTREAM} in templates at start-up.
ENV API_UPSTREAM=http://ndr-backend:8787
COPY frontend/nginx.conf.template /etc/nginx/templates/default.conf.template
COPY --from=build /src/dist /usr/share/nginx/html
EXPOSE 8080
