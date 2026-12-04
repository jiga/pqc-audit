import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.Signature;
import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.net.ssl.SSLContext;

public class KeyService {
    KeyPair rsa() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(3072);
        return kpg.generateKeyPair();
    }

    byte[] sign(PrivateKey k, byte[] m) throws Exception {
        Signature s = Signature.getInstance("SHA256withECDSA");
        s.initSign(k);
        s.update(m);
        return s.sign();
    }

    KeyAgreement agreement() throws Exception { return KeyAgreement.getInstance("ECDH"); }

    Cipher wrap() throws Exception { return Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding"); }

    SSLContext ctx() throws Exception { return SSLContext.getInstance("TLSv1.2"); }

    MessageDigest md() throws Exception { return MessageDigest.getInstance("SHA-1"); }
}
