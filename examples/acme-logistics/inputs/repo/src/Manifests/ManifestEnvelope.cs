// Customs manifests: an AES-256 content key wrapped for the customs broker's RSA key (RSA-OAEP-256).
// Fictional example code, not meant to run.
using System.Security.Cryptography;

namespace Acme.Logistics.Manifests;

public static class ManifestEnvelope
{
    public static byte[] WrapKey(RSA brokerKey, byte[] contentKey) =>
        brokerKey.Encrypt(contentKey, RSAEncryptionPadding.OaepSHA256);
}
