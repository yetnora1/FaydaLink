# ReadyLink portal: one ASP.NET Core process, no database.
FROM mcr.microsoft.com/dotnet/sdk:8.0 AS build
WORKDIR /src
COPY . .
RUN dotnet publish src/ReadyLink.Portal/ReadyLink.Portal.csproj -c Release -o /app

FROM mcr.microsoft.com/dotnet/aspnet:8.0
WORKDIR /app
COPY --from=build /app .
# Data lives in /data. Mount a disk there to keep it across restarts.
RUN mkdir -p /data && chown "$APP_UID" /data
ENV PORT=8080 \
    Storage__Path=/data \
    DOTNET_gcServer=0
VOLUME /data
EXPOSE 8080
# Run as the image's unprivileged "app" user, not root.
USER $APP_UID
ENTRYPOINT ["dotnet", "ReadyLink.Portal.dll"]
