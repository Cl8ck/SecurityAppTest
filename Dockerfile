FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src

COPY ["SafeVaultApp/SafeVaultApp.csproj", "SafeVaultApp/"]
COPY ["SafeVaultApp.Server/SafeVaultApp.Server.csproj", "SafeVaultApp.Server/"]
RUN dotnet restore "SafeVaultApp.Server/SafeVaultApp.Server.csproj"

COPY . .
RUN dotnet publish "SafeVaultApp/SafeVaultApp.csproj" \
    --configuration Release \
    --no-restore \
    --output /app/client \
    /p:UseAppHost=false

WORKDIR /src/SafeVaultApp.Server
RUN dotnet publish "SafeVaultApp.Server.csproj" \
    --configuration Release \
    --no-restore \
    --output /app/publish \
    /p:UseAppHost=false

FROM mcr.microsoft.com/dotnet/aspnet:10.0 AS runtime
WORKDIR /app
COPY --from=build /app/publish .
COPY --from=build /app/client/wwwroot ./wwwroot

ENV ASPNETCORE_URLS=http://0.0.0.0:10000
EXPOSE 10000

ENTRYPOINT ["dotnet", "SafeVaultApp.Server.dll"]
