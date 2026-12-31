FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src

COPY Directory.Build.props ./
COPY src/TrombaPortal.Api/TrombaPortal.Api.csproj src/TrombaPortal.Api/
COPY src/TrombaPortal.Infrastructure/TrombaPortal.Infrastructure.csproj src/TrombaPortal.Infrastructure/
COPY src/Modules/Ingestion/TrombaPortal.Modules.Ingestion.csproj src/Modules/Ingestion/
COPY src/Modules/Governance/TrombaPortal.Modules.Governance.csproj src/Modules/Governance/
COPY src/Modules/Scanning/TrombaPortal.Modules.Scanning.csproj src/Modules/Scanning/
COPY src/Modules/Integrations/TrombaPortal.Modules.Integrations.csproj src/Modules/Integrations/

RUN dotnet restore src/TrombaPortal.Api/TrombaPortal.Api.csproj

COPY src/ src/

ARG VERSION=0.0.0-dev
ARG GIT_SHA=

RUN INFO_VER="${VERSION}" && \
    if [ -n "${GIT_SHA}" ]; then INFO_VER="${VERSION}+${GIT_SHA}"; fi && \
    dotnet publish src/TrombaPortal.Api/TrombaPortal.Api.csproj \
    -c Release \
    -o /app/publish \
    --no-restore \
    "-p:InformationalVersion=${INFO_VER}"

FROM mcr.microsoft.com/dotnet/aspnet:10.0 AS runtime
WORKDIR /app

ENV ASPNETCORE_URLS=http://+:8080
EXPOSE 8080

COPY --from=build /app/publish ./

ENTRYPOINT ["dotnet", "TrombaPortal.Api.dll"]
