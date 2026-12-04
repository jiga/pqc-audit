import java.security.KeyPairGenerator;
import javax.crypto.KEM;

public class Pq {
    void run() throws Exception {
        KeyPairGenerator sig = KeyPairGenerator.getInstance("ML-DSA-87");
        KeyPairGenerator kem = KeyPairGenerator.getInstance("ML-KEM-1024");
        KEM k = KEM.getInstance("ML-KEM");
    }
}
