package in.bank.hdfc.auth.hybrid_auth.util.jwt;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.HashMap;
import java.util.Map;
@Component
public class JwtKeyStore {

    private final Map<String, KeyPair> keys = new HashMap<>();

    public JwtKeyStore(
            @Value("${jwt.keys.rsa-key-1.public}") String publicPath,
            @Value("${jwt.keys.rsa-key-1.private}") String privatePath
    ) {
        try {
            PublicKey publicKey = RsaKeyLoader.loadPublicKey(publicPath);
            PrivateKey privateKey = RsaKeyLoader.loadPrivateKey(privatePath);

            keys.put("rsa-key-1", new KeyPair(publicKey, privateKey));

            System.out.println("✅ RSA keys loaded from files");

        } catch (Exception e) {
            throw new IllegalStateException("Failed to load RSA keys", e);
        }
    }

    public PrivateKey getPrivateKey(String keyId) {

        KeyPair pair = keys.get(keyId);

        if (pair == null) {
            throw new IllegalArgumentException("Unknown keyId: " + keyId);
        }

        return pair.getPrivate();
    }

    public PublicKey getPublicKey(String keyId) {

        KeyPair pair = keys.get(keyId);

        if (pair == null) {
            throw new IllegalArgumentException("Unknown keyId: " + keyId);
        }

        return pair.getPublic();
    }
}