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

FROM mcr.microsoft.com/dotnet/aspnet:10.0
WORKDIR /app
COPY --from=build /app/publish ./
COPY --from=web /web/dist ./wwwroot
USER 1654
ENTRYPOINT ["dotnet", "TrombaOperator.dll"]
