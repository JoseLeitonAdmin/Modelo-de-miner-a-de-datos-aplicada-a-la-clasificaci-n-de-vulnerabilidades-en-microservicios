package ec.espe.products;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;

public class PriceSigner {

    public String sign(String productId, String price) throws NoSuchAlgorithmException {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        byte[] hash = digest.digest((productId + ":" + price).getBytes());
        return HexFormat.of().formatHex(hash);
    }

    public String legacyChecksum(String payload) throws NoSuchAlgorithmException {
        MessageDigest md = MessageDigest.getInstance("MD5");
        return HexFormat.of().formatHex(md.digest(payload.getBytes()));
    }
}
