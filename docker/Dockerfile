# ReusableAuth API image. Build from the repository root:
#   docker build -f docker/Dockerfile -t reusableauth-api .
#
# Nothing secret is baked in: connection strings, certificates and passwords come from the environment and mounted
# files at run time (see docker-compose.yml and README.md).

ARG DOTNET_VERSION=10.0

# ---- Build -----------------------------------------------------------------------------------------------------------
FROM mcr.microsoft.com/dotnet/sdk:${DOTNET_VERSION} AS build
WORKDIR /src

# Restore first, from the project files only, so the package layer is cached until a dependency changes.
COPY global.json Directory.Build.props Directory.Packages.props ./
COPY src/ReusableAuth.Domain/ReusableAuth.Domain.csproj src/ReusableAuth.Domain/
COPY src/ReusableAuth.Application/ReusableAuth.Application.csproj src/ReusableAuth.Application/
COPY src/ReusableAuth.Infrastructure/ReusableAuth.Infrastructure.csproj src/ReusableAuth.Infrastructure/
COPY src/ReusableAuth.API/ReusableAuth.API.csproj src/ReusableAuth.API/
RUN dotnet restore src/ReusableAuth.API/ReusableAuth.API.csproj

COPY src/ src/
RUN dotnet publish src/ReusableAuth.API/ReusableAuth.API.csproj \
    --configuration Release --no-restore --output /app/publish -p:UseAppHost=false

# ---- Runtime ---------------------------------------------------------------------------------------------------------
FROM mcr.microsoft.com/dotnet/aspnet:${DOTNET_VERSION} AS runtime
WORKDIR /app

# Plain HTTP inside the container network (health probes, or a TLS-terminating reverse proxy in front). Add HTTPS with
# ASPNETCORE_HTTPS_PORTS and a Kestrel certificate when the container is exposed directly (see docker-compose.yml).
ENV ASPNETCORE_HTTP_PORTS=8080 \
    ASPNETCORE_ENVIRONMENT=Production \
    DOTNET_NOLOGO=true

COPY --from=build /app/publish .

# The non-root user that ships with the .NET images.
USER $APP_UID
EXPOSE 8080

# Liveness over plain HTTP, with bash only (the image has no curl or wget).
HEALTHCHECK --interval=30s --timeout=5s --start-period=40s --retries=3 \
    CMD ["bash", "-c", "exec 3<>/dev/tcp/127.0.0.1/8080 && printf 'GET /health/live HTTP/1.1\\r\\nHost: localhost\\r\\nConnection: close\\r\\n\\r\\n' >&3 && head -n 1 <&3 | grep -q ' 200 '"]

ENTRYPOINT ["dotnet", "ReusableAuth.API.dll"]
