using System.Net.Security;
using System.Security.Authentication;

namespace SentinelAI.Hosting;

internal static class HttpsTransport
{
    public const SslProtocols EnabledProtocols = SslProtocols.Tls12 | SslProtocols.Tls13;

    public static SocketsHttpHandler CreateClientHandler() => new()
    {
        AllowAutoRedirect = false,
        UseCookies = false,
        SslOptions = new SslClientAuthenticationOptions
        {
            EnabledSslProtocols = EnabledProtocols
        }
    };
}
