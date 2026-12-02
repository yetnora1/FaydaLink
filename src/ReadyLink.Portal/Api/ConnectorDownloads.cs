using System.IO.Compression;

namespace ReadyLink.Portal.Api;

/// <summary>Serves the ready-made connectors. The .NET connector's source is zipped on request from the copy beside the app.</summary>
public static class ConnectorDownloads
{
    public static void MapConnectorDownloads(this WebApplication app)
    {
        var root = Path.Combine(AppContext.BaseDirectory, "connectors");

        app.MapGet("/connectors/{name}", (string name) =>
        {
            switch (name)
            {
                case "fayda-connect.mjs":
                    return File(Path.Combine(root, "node", name), "text/javascript", name);
                case "FaydaConnect.php":
                    return File(Path.Combine(root, "php", name), "text/plain", name);
                case "ReadyLink.Connector.zip":
                    var dir = Path.Combine(root, "dotnet");
                    if (!Directory.Exists(dir)) return Results.NotFound();
                    var ms = new MemoryStream();
                    using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
                    {
                        foreach (var file in Directory.EnumerateFiles(dir, "*", SearchOption.AllDirectories))
                            zip.CreateEntryFromFile(file, Path.Combine("ReadyLink.Connector", Path.GetRelativePath(dir, file)).Replace('\\', '/'));
                    }
                    ms.Position = 0;
                    return Results.File(ms, "application/zip", name);
                default:
                    return Results.NotFound();
            }
        });
    }

    private static IResult File(string path, string contentType, string downloadName) =>
        System.IO.File.Exists(path) ? Results.File(path, contentType, downloadName) : Results.NotFound();
}
