using System.Net;
using System.Net.Sockets;

namespace ReadyLink.Portal.Security;

/// <summary>
/// The only way the portal calls out to the internet: reading a Fayda environment's public discovery document and keys.
/// Connections to private, local or link-local addresses are refused at connect time (after DNS, so DNS rebinding
/// can't get around it), redirects aren't followed, and requests time out quickly.
/// </summary>
public static class SafeHttp
{
    public const string ClientName = "fayda-discovery";
    public const int MaxResponseBytes = 512 * 1024;
    public const int ConnectSeconds = 6;
    public const int TotalSeconds = 12;

    public static void AddSafeOutboundHttp(this IServiceCollection services, bool allowPrivateAddresses)
    {
        services.AddHttpClient(ClientName, c =>
        {
            c.Timeout = TimeSpan.FromSeconds(TotalSeconds);
            c.DefaultRequestHeaders.UserAgent.ParseAdd("ReadyLink/1.0 (integration check)");
            c.DefaultRequestHeaders.Accept.ParseAdd("application/json");
        }).ConfigurePrimaryHttpMessageHandler(() => new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            ConnectTimeout = TimeSpan.FromSeconds(ConnectSeconds),
            PooledConnectionLifetime = TimeSpan.FromMinutes(2),
            ConnectCallback = async (context, ct) =>
            {
                var host = context.DnsEndPoint.Host;
                var addresses = await Dns.GetHostAddressesAsync(host, ct);
                var allowed = addresses.Where(a => allowPrivateAddresses || IsPublic(a)).ToArray();
                if (allowed.Length == 0)
                    throw new HttpRequestException($"{host} points to a private network address, which checks don't connect to.");
                // Try each allowed address in turn (IPv4 first), with a socket of the address's own family.
                SocketException? last = null;
                foreach (var address in allowed.OrderBy(a => a.AddressFamily == AddressFamily.InterNetwork ? 0 : 1))
                {
                    var socket = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
                    try
                    {
                        await socket.ConnectAsync(new IPEndPoint(address, context.DnsEndPoint.Port), ct);
                        return new NetworkStream(socket, ownsSocket: true);
                    }
                    catch (SocketException ex)
                    {
                        socket.Dispose();
                        last = ex;
                    }
                    catch
                    {
                        socket.Dispose();
                        throw;
                    }
                }
                throw new HttpRequestException($"Couldn't connect to {host}: {last?.Message}", last);
            },
        });
    }

    /// <summary>False for loopback, private (RFC 1918), carrier-grade NAT, link-local, multicast and unique-local addresses.</summary>
    public static bool IsPublic(IPAddress ip)
    {
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
        if (IPAddress.IsLoopback(ip)) return false;
        var b = ip.GetAddressBytes();
        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            return !(b[0] == 0 || b[0] == 10 || b[0] == 127 || b[0] >= 224
                     || (b[0] == 100 && b[1] >= 64 && b[1] <= 127)
                     || (b[0] == 169 && b[1] == 254)
                     || (b[0] == 172 && b[1] >= 16 && b[1] <= 31)
                     || (b[0] == 192 && b[1] == 168));
        }
        if (ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal || ip.IsIPv6Multicast || ip.Equals(IPAddress.IPv6Any)) return false;
        return (b[0] & 0xFE) != 0xFC; // fc00::/7 unique local
    }

    /// <summary>Reads a response body, refusing anything larger than <see cref="MaxResponseBytes"/>.</summary>
    public static async Task<string> ReadLimitedAsync(HttpResponseMessage response, CancellationToken ct)
    {
        if (response.Content.Headers.ContentLength > MaxResponseBytes) throw new HttpRequestException("The response is too large.");
        await using var stream = await response.Content.ReadAsStreamAsync(ct);
        using var buffer = new MemoryStream();
        var chunk = new byte[16 * 1024];
        int read;
        while ((read = await stream.ReadAsync(chunk, ct)) > 0)
        {
            buffer.Write(chunk, 0, read);
            if (buffer.Length > MaxResponseBytes) throw new HttpRequestException("The response is too large.");
        }
        return System.Text.Encoding.UTF8.GetString(buffer.ToArray());
    }
}
