using System.Text.Json;
using System.Text.Json.Serialization;
using ReadyLink.Portal.Domain;

namespace ReadyLink.Portal.Data;

public sealed class StoreData
{
    public List<Organisation> Organisations { get; set; } = new();
    public List<UserAccount> Users { get; set; } = new();
    public List<AccountToken> Tokens { get; set; } = new();
    public List<OnboardingRequest> Requests { get; set; } = new();
    public List<AuditEntry> Audit { get; set; } = new();
    public List<FaydaEnvironment> Environments { get; set; } = new();

    /// <summary>
    /// The test sign-in service's private signing key, encrypted with ASP.NET Core Data Protection,
    /// kept so its published keys survive restarts.
    /// </summary>
    public string? SimulatorSigningKey { get; set; }
}

/// <summary>
/// A small JSON-file store. Every read and write goes through one lock, and writes are saved atomically
/// (write to a temporary file, then replace). Pass a null directory to keep everything in memory.
/// </summary>
public sealed class Store
{
    private static readonly JsonSerializerOptions Json = new()
    {
        WriteIndented = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Converters = { new JsonStringEnumConverter() },
    };

    private readonly object _gate = new();
    private readonly string? _file;
    private StoreData _data;

    public Store(string? directory)
    {
        Directory = directory;
        if (directory is null)
        {
            _data = new StoreData();
            return;
        }
        System.IO.Directory.CreateDirectory(directory);
        _file = Path.Combine(directory, "readylink.json");
        _data = File.Exists(_file)
            ? JsonSerializer.Deserialize<StoreData>(File.ReadAllText(_file), Json) ?? new StoreData()
            : new StoreData();
    }

    /// <summary>Folder for data and uploads, or null when running in memory.</summary>
    public string? Directory { get; }

    public T Read<T>(Func<StoreData, T> read)
    {
        lock (_gate) return read(_data);
    }

    public T Write<T>(Func<StoreData, T> write)
    {
        lock (_gate)
        {
            var result = write(_data);
            Save();
            return result;
        }
    }

    public void Write(Action<StoreData> write) => Write<object?>(d => { write(d); return null; });

    private void Save()
    {
        if (_file is null) return;
        var tmp = _file + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(_data, Json));
        File.Move(tmp, _file, overwrite: true);
    }
}
