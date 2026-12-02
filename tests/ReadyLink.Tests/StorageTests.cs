using System.Net.Http.Json;
using System.Text.Json.Nodes;
using Npgsql;
using ReadyLink.Portal.Data;

namespace ReadyLink.Tests;

/// <summary>Runs only when READYLINK_TEST_POSTGRES names a PostgreSQL server the tests may create databases on.</summary>
public sealed class PostgresFactAttribute : FactAttribute
{
    public PostgresFactAttribute()
    {
        if (string.IsNullOrEmpty(Environment.GetEnvironmentVariable("READYLINK_TEST_POSTGRES")))
            Skip = "Set READYLINK_TEST_POSTGRES to a PostgreSQL connection string to run this test.";
    }
}

public class StorageTests
{
    [PostgresFact]
    public async Task Data_documents_and_keys_survive_a_restart_with_PostgreSQL()
    {
        var server = Environment.GetEnvironmentVariable("READYLINK_TEST_POSTGRES")!;
        var name = $"readylink_test_{Guid.NewGuid():N}"[..30];
        await using (var admin = new NpgsqlConnection(server))
        {
            await admin.OpenAsync();
            await new NpgsqlCommand($"CREATE DATABASE {name}", admin).ExecuteNonQueryAsync();
        }
        var connection = new NpgsqlConnectionStringBuilder(server) { Database = name }.ConnectionString;
        var settings = new Dictionary<string, string> { ["Storage:Postgres"] = connection };
        try
        {
            string id, email, docId;
            using (var first = new PortalHarness(storagePath: "postgres", settings: settings))
            {
                HttpClient session;
                (session, id, email) = await first.SignUpAsync();
                (await OnboardingTests.Upload(session, id, "registration", OnboardingTests.Pdf)).EnsureSuccessStatusCode();
                docId = (await first.GetRequestAsync(id, session))["documents"]!.AsArray()
                    .Select(d => d!["item"]).First(i => i is not null)!["id"]!.GetValue<string>();
            }

            // A new process with the same database: the account signs in and the encrypted document opens.
            using var second = new PortalHarness(storagePath: "postgres", settings: settings);
            var again = await second.SignInAsync(email);
            var view = await second.GetRequestAsync(id, again);
            Assert.Equal(id, view["id"]!.GetValue<string>());
            var file = await again.GetAsync($"/api/requests/{id}/documents/{docId}");
            Assert.True(file.IsSuccessStatusCode, await file.Content.ReadAsStringAsync());
            Assert.Equal(OnboardingTests.Pdf, await file.Content.ReadAsByteArrayAsync());
        }
        finally
        {
            NpgsqlConnection.ClearAllPools();
            await using var admin = new NpgsqlConnection(server);
            await admin.OpenAsync();
            await new NpgsqlCommand($"DROP DATABASE IF EXISTS {name} WITH (FORCE)", admin).ExecuteNonQueryAsync();
        }
    }

    [Fact]
    public void Postgres_urls_from_Neon_and_Supabase_become_connection_strings()
    {
        var b = new NpgsqlConnectionStringBuilder(PostgresStorage.ToConnectionString(
            "postgresql://app_user:p%40ss%2Fword@ep-quiet-sky-123.eu-central-1.aws.neon.tech/neondb?sslmode=require&channel_binding=require"));
        Assert.Equal("ep-quiet-sky-123.eu-central-1.aws.neon.tech", b.Host);
        Assert.Equal(5432, b.Port);
        Assert.Equal("neondb", b.Database);
        Assert.Equal("app_user", b.Username);
        Assert.Equal("p@ss/word", b.Password);
        Assert.Equal(SslMode.Require, b.SslMode);
        Assert.Equal(ChannelBinding.Require, b.ChannelBinding);

        var pooler = new NpgsqlConnectionStringBuilder(PostgresStorage.ToConnectionString(
            "postgres://postgres.abcd:secret@aws-0-eu-central-1.pooler.supabase.com:5432/postgres"));
        Assert.Equal(SslMode.Require, pooler.SslMode); // remote databases are always encrypted
        Assert.Equal("Host=localhost;Database=x", PostgresStorage.ToConnectionString("Host=localhost;Database=x"));
    }

    [Theory]
    [InlineData("../../etc/passwd")]
    [InlineData("rq-1/../../x")]
    [InlineData("rq-1\\doc")]
    [InlineData("C:/Windows/x")]
    [InlineData("only-one-part")]
    public void File_storage_refuses_names_outside_the_uploads_folder(string name)
    {
        var storage = new FileStorage(Path.Combine(Path.GetTempPath(), $"readylink-test-{Guid.NewGuid():N}"));
        Assert.Throws<ArgumentException>(() => storage.PutBlob(name, new byte[] { 1 }));
    }
}
