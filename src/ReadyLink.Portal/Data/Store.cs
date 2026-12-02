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
    public List<ExportToken> ExportTokens { get; set; } = new();

    /// <summary>
    /// The test sign-in service's private signing key, encrypted with ASP.NET Core Data Protection,
    /// kept so its published keys survive restarts.
    /// </summary>
    public string? SimulatorSigningKey { get; set; }
}

/// <summary>
/// The whole state as one JSON document, behind one lock. Every write is saved through the storage backend
/// (a folder, PostgreSQL, or nothing for memory). Uploaded files go through the same backend.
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
    private readonly IStorageBackend _backend;
    private StoreData _data;

    public Store(IStorageBackend backend)
    {
        _backend = backend;
        var saved = backend.Load();
        _data = saved is null ? new StoreData() : JsonSerializer.Deserialize<StoreData>(saved, Json) ?? new StoreData();
    }

    /// <summary>A store that keeps nothing, for tests.</summary>
    public Store() : this(new MemoryStorage()) { }

    public string Describe => _backend.Describe;

    public T Read<T>(Func<StoreData, T> read)
    {
        lock (_gate) return read(_data);
    }

    public T Write<T>(Func<StoreData, T> write)
    {
        lock (_gate)
        {
            var result = write(_data);
            _backend.Save(JsonSerializer.Serialize(_data, Json));
            return result;
        }
    }

    public void Write(Action<StoreData> write) => Write<object?>(d => { write(d); return null; });

    public void PutBlob(string name, byte[] content) => _backend.PutBlob(name, content);
    public byte[]? GetBlob(string name) => _backend.GetBlob(name);
    public void DeleteBlob(string name) => _backend.DeleteBlob(name);
}
