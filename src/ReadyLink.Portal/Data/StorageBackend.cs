using System.Xml.Linq;
using Microsoft.AspNetCore.DataProtection.Repositories;
using Npgsql;

namespace ReadyLink.Portal.Data;

/// <summary>
/// Where ReadyLink keeps its state: the JSON document, uploaded files (already encrypted) and, for PostgreSQL,
/// the data-protection keys. One instance only; every write replaces the saved state.
/// </summary>
public interface IStorageBackend
{
    /// <summary>Short description for the start-up log, without secrets.</summary>
    string Describe { get; }
    string? Load();
    void Save(string json);
    void PutBlob(string name, byte[] content);
    byte[]? GetBlob(string name);
    void DeleteBlob(string name);
}

/// <summary>Keeps nothing on disk. For tests and throwaway runs.</summary>
public sealed class MemoryStorage : IStorageBackend
{
    private readonly Dictionary<string, byte[]> _blobs = new();
    public string Describe => "memory (nothing is kept)";
    public string? Load() => null;
    public void Save(string json) { }
    public void PutBlob(string name, byte[] content) { lock (_blobs) _blobs[name] = content; }
    public byte[]? GetBlob(string name) { lock (_blobs) return _blobs.TryGetValue(name, out var b) ? b : null; }
    public void DeleteBlob(string name) { lock (_blobs) _blobs.Remove(name); }
}

/// <summary>A folder: readylink.json, written atomically, and uploads/ for files.</summary>
public sealed class FileStorage : IStorageBackend
{
    private readonly string _dir;
    private readonly string _file;

    public FileStorage(string directory)
    {
        _dir = directory;
        Directory.CreateDirectory(directory);
        _file = Path.Combine(directory, "readylink.json");
    }

    public string Describe => $"folder {_dir}";
    public string? Load() => File.Exists(_file) ? File.ReadAllText(_file) : null;

    public void Save(string json)
    {
        var tmp = _file + ".tmp";
        File.WriteAllText(tmp, json);
        File.Move(tmp, _file, overwrite: true);
    }

    public void PutBlob(string name, byte[] content)
    {
        var path = BlobPath(name);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllBytes(path, content);
    }

    public byte[]? GetBlob(string name) => File.Exists(BlobPath(name)) ? File.ReadAllBytes(BlobPath(name)) : null;

    public void DeleteBlob(string name)
    {
        if (File.Exists(BlobPath(name))) File.Delete(BlobPath(name));
    }

    // Names are "{requestId}/{docId}" made from generated ids; anything else is refused rather than trusted.
    private string BlobPath(string name)
    {
        if (name.Split('/') is not [var folder, var file] || !Safe(folder) || !Safe(file))
            throw new ArgumentException("Bad blob name.", nameof(name));
        return Path.Combine(_dir, "uploads", folder, file + ".bin");
        static bool Safe(string s) => s.Length is > 0 and < 64 && s.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_');
    }
}

/// <summary>
/// PostgreSQL, for hosts without a lasting disk (for example Render's free plan with a free Neon or Supabase database).
/// Three tables are created if missing. Accepts a postgres:// URL or an Npgsql connection string.
/// </summary>
public sealed class PostgresStorage : IStorageBackend, IXmlRepository
{
    private readonly NpgsqlDataSource _db;
    private readonly string _host;

    public PostgresStorage(string connection)
    {
        var builder = new NpgsqlConnectionStringBuilder(ToConnectionString(connection)) { ApplicationName = "ReadyLink" };
        _host = $"{builder.Host}/{builder.Database}";
        _db = NpgsqlDataSource.Create(builder.ConnectionString);
        Execute("""
            CREATE TABLE IF NOT EXISTS readylink_state (id smallint PRIMARY KEY, data text NOT NULL, saved_at timestamptz NOT NULL DEFAULT now());
            CREATE TABLE IF NOT EXISTS readylink_blobs (name text PRIMARY KEY, content bytea NOT NULL, saved_at timestamptz NOT NULL DEFAULT now());
            CREATE TABLE IF NOT EXISTS readylink_keys (name text PRIMARY KEY, xml text NOT NULL, saved_at timestamptz NOT NULL DEFAULT now());
            """);
    }

    public string Describe => $"PostgreSQL {_host}";

    public string? Load() => Scalar<string>("SELECT data FROM readylink_state WHERE id = 1");

    public void Save(string json) => Execute(
        "INSERT INTO readylink_state (id, data, saved_at) VALUES (1, @v, now()) ON CONFLICT (id) DO UPDATE SET data = excluded.data, saved_at = now()",
        ("v", json));

    public void PutBlob(string name, byte[] content) => Execute(
        "INSERT INTO readylink_blobs (name, content, saved_at) VALUES (@n, @v, now()) ON CONFLICT (name) DO UPDATE SET content = excluded.content, saved_at = now()",
        ("n", name), ("v", content));

    public byte[]? GetBlob(string name) => Scalar<byte[]>("SELECT content FROM readylink_blobs WHERE name = @n", ("n", name));
    public void DeleteBlob(string name) => Execute("DELETE FROM readylink_blobs WHERE name = @n", ("n", name));

    // ASP.NET Core Data Protection keys, so encrypted documents and sign-in secrets can be read after a restart.
    public IReadOnlyCollection<XElement> GetAllElements()
    {
        using var cmd = _db.CreateCommand("SELECT xml FROM readylink_keys ORDER BY saved_at");
        using var reader = cmd.ExecuteReader();
        var list = new List<XElement>();
        while (reader.Read()) list.Add(XElement.Parse(reader.GetString(0)));
        return list;
    }

    public void StoreElement(XElement element, string friendlyName) => Execute(
        "INSERT INTO readylink_keys (name, xml) VALUES (@n, @v) ON CONFLICT (name) DO UPDATE SET xml = excluded.xml",
        ("n", friendlyName), ("v", element.ToString(SaveOptions.DisableFormatting)));

    private void Execute(string sql, params (string Name, object Value)[] args)
    {
        using var cmd = _db.CreateCommand(sql);
        foreach (var (n, v) in args) cmd.Parameters.AddWithValue(n, v);
        cmd.ExecuteNonQuery();
    }

    private T? Scalar<T>(string sql, params (string Name, object Value)[] args) where T : class
    {
        using var cmd = _db.CreateCommand(sql);
        foreach (var (n, v) in args) cmd.Parameters.AddWithValue(n, v);
        return cmd.ExecuteScalar() as T;
    }

    /// <summary>Turns postgres://user:pass@host:port/db?sslmode=require into an Npgsql connection string.</summary>
    public static string ToConnectionString(string value)
    {
        value = value.Trim();
        if (!value.StartsWith("postgres://", StringComparison.OrdinalIgnoreCase) && !value.StartsWith("postgresql://", StringComparison.OrdinalIgnoreCase))
            return value;
        var uri = new Uri(value);
        var user = uri.UserInfo.Split(':', 2);
        var b = new NpgsqlConnectionStringBuilder
        {
            Host = uri.Host,
            Port = uri.IsDefaultPort || uri.Port <= 0 ? 5432 : uri.Port,
            Database = Uri.UnescapeDataString(uri.AbsolutePath.TrimStart('/')),
            Username = Uri.UnescapeDataString(user[0]),
            Password = user.Length > 1 ? Uri.UnescapeDataString(user[1]) : null,
            // A remote database is only used encrypted; a local one may be plain.
            SslMode = uri.IsLoopback ? SslMode.Prefer : SslMode.Require,
        };
        foreach (var pair in uri.Query.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            var kv = pair.Split('=', 2);
            var v = kv.Length > 1 ? Uri.UnescapeDataString(kv[1]) : "";
            switch (kv[0].ToLowerInvariant())
            {
                case "sslmode" when Enum.TryParse<SslMode>(v.Replace("-", ""), true, out var mode): b.SslMode = mode; break;
                case "channel_binding" when Enum.TryParse<ChannelBinding>(v, true, out var cb): b.ChannelBinding = cb; break;
                case "options": b.Options = v; break;
            }
        }
        return b.ConnectionString;
    }
}
