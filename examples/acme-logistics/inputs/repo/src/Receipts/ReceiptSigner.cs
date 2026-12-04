// Proof-of-delivery receipts are signed with ECDSA P-256 (Key Vault key "receipt-signing") so shippers and auditors
// can check them for seven years. Fictional example code, not meant to run.
using System.Security.Cryptography;

namespace Acme.Logistics.Receipts;

public static class ReceiptSigner
{
    // Local test double; production signs through Key Vault.
    public static byte[] SignWithEphemeralKey(byte[] receipt)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return key.SignData(receipt, HashAlgorithmName.SHA256);
    }
}
