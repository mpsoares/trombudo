FROM node:22-alpine AS build
WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci

COPY . .

ARG VITE_API_BASE_URL=
ARG VITE_ENABLE_DEV_AUTH=true
ARG VITE_DEV_AUTH_ROLE=Admin
ARG VERSION=0.0.0-dev

ENV VITE_API_BASE_URL=${VITE_API_BASE_URL}
ENV VITE_ENABLE_DEV_AUTH=${VITE_ENABLE_DEV_AUTH}
ENV VITE_DEV_AUTH_ROLE=${VITE_DEV_AUTH_ROLE}
ENV VITE_APP_VERSION=${VERSION}

RUN npm run build

FROM nginx:1.27-alpine AS runtime
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build /app/dist /usr/share/nginx/html

EXPOSE 80
CMD ["nginx", "-g", "daemon off;"]
