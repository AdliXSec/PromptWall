# PromptWall console: static React build served by nginx, which also forwards the API.
FROM node:22-alpine AS build
WORKDIR /src
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY . .
# Empty base URL: the console talks to the API on its own origin through nginx.
ARG VITE_API_BASE_URL=""
ENV VITE_API_BASE_URL=$VITE_API_BASE_URL
RUN npm run build && sh docker/build-id.sh > /tmp/build.txt && mv /tmp/build.txt dist/build.txt

FROM nginx:1.30-alpine-slim
# Security fixes published after the base image was built. The pipeline scans the result.
RUN apk upgrade --no-cache || echo "Could not reach the package server: keeping the base image as it is"
COPY nginx.conf /etc/nginx/templates/default.conf.template
COPY --chmod=755 docker/16-backend-url.envsh /docker-entrypoint.d/
COPY --from=build /src/dist /usr/share/nginx/html
# Where the API is: the compose service name by default. With an https:// address on another server
# the browser calls it directly; add the console's address to CORS_ORIGINS there.
ENV PROMPTWALL_BACKEND=http://backend:8000
EXPOSE 80
HEALTHCHECK --interval=15s --timeout=3s --retries=3 CMD wget -qO- http://127.0.0.1/healthz >/dev/null || exit 1
