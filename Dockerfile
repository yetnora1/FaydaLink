# ReadyLink portal: one ASP.NET Core process, no database.
FROM mcr.microsoft.com/dotnet/sdk:8.0 AS build
WORKDIR /src
COPY . .
RUN dotnet publish src/ReadyLink.Portal/ReadyLink.Portal.csproj -c Release -o /app

FROM mcr.microsoft.com/dotnet/aspnet:8.0
WORKDIR /app
COPY --from=build /app .
ENV ASPNETCORE_URLS=http://+:8080 \
    Storage__Path=/data
VOLUME /data
EXPOSE 8080
ENTRYPOINT ["dotnet", "ReadyLink.Portal.dll"]
