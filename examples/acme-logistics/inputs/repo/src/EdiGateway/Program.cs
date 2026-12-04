// Carrier EDI gateway (AS2 over HTTPS). Fictional example code, not meant to run.
using System.Security.Authentication;

var builder = WebApplication.CreateBuilder(args);
builder.WebHost.ConfigureKestrel(kestrel =>
{
    kestrel.ListenAnyIP(8443, listen => listen.UseHttps(https =>
    {
        // two carriers still connect with TLS 1.1
        https.SslProtocols = SslProtocols.Tls12 | SslProtocols.Tls11;
    }));
});
builder.Build().Run();
