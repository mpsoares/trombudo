# The portal chart is outside this folder: docker build --build-context charts=deploy/helm operator
FROM node:22-alpine AS web
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/ ./
RUN npm run build

FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src
COPY Directory.Build.props ./
COPY src/TrombaOperator/TrombaOperator.csproj src/TrombaOperator/
RUN dotnet restore src/TrombaOperator/TrombaOperator.csproj
COPY src/ src/
RUN dotnet publish src/TrombaOperator/TrombaOperator.csproj -c Release -o /app/publish --no-restore

FROM mcr.microsoft.com/dotnet/sdk:10.0 AS helm
WORKDIR /helm
ADD --checksum=sha256:6cdf79e68da335e67f615c89c9ff090ff4733dbfef5ee8fd5f93ffbdd7460656 https://get.helm.sh/helm-v4.3.3-linux-amd64.tar.gz helm.tgz
RUN tar -xzf helm.tgz --strip-components=1 linux-amd64/helm
COPY --from=charts tromba-portal/ tromba-portal/
# The chart gets the version of the release, as the published one does.
ARG VERSION=0.0.0-dev
RUN ./helm package tromba-portal --version "$VERSION" --app-version "$VERSION" && mv tromba-portal-*.tgz tromba-portal.tgz

FROM mcr.microsoft.com/dotnet/aspnet:10.0
WORKDIR /app
COPY --from=helm /helm/helm /usr/local/bin/helm
COPY --from=helm /helm/tromba-portal.tgz ./
COPY --from=build /app/publish ./
COPY --from=web /web/dist ./wwwroot
USER 1654
ENTRYPOINT ["dotnet", "TrombaOperator.dll"]
