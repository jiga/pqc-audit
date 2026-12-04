using System.Security.Authentication;
using System.Security.Cryptography;

class Crypto
{
    RSA Rsa() => RSA.Create(2048);
    ECDsa Ec() => ECDsa.Create(ECCurve.NamedCurves.nistP256);
    ECDiffieHellman Dh() => ECDiffieHellman.Create();
    SslProtocols Protocols() => SslProtocols.Tls11;
    byte[] Hash(byte[] d) => SHA1.HashData(d);
}
