FROM node:20-alpine AS builder

WORKDIR /app

COPY package.json package-lock.json* ./
RUN npm install --legacy-peer-deps

COPY . .

# VITE_* variables are baked into the JS bundle at build time by Vite.
# Pass them as Docker build-args:
#   docker build --build-arg VITE_API_URL=https://your.domain \
#                --build-arg VITE_WS_URL=wss://your.domain  .
# Or set them in docker-compose.yml under build.args.
ARG VITE_API_URL=http://localhost
ARG VITE_WS_URL=ws://localhost
ENV VITE_API_URL=$VITE_API_URL
ENV VITE_WS_URL=$VITE_WS_URL

RUN npm run build

FROM nginx:alpine
COPY --from=builder /app/dist /usr/share/nginx/html
COPY nginx.conf /etc/nginx/conf.d/default.conf
EXPOSE 80
CMD ["nginx", "-g", "daemon off;"]
