import CryptoKit
import Foundation
import Security

let signing = P256.Signing.PrivateKey()
let agreement = Curve25519.KeyAgreement.PrivateKey()
let attrs: [String: Any] = [kSecAttrKeyType as String: kSecAttrKeyTypeRSA, kSecAttrKeySizeInBits as String: 2048]
let digest = Insecure.SHA1.hash(data: Data())
