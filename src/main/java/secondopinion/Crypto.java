package secondopinion;

import java.security.MessageDigest;
import java.security.Provider;
import java.security.Security;

import org.bouncycastle.jce.provider.BouncyCastleProvider;

/** All cryptography in this program goes through Bouncy Castle and nothing else. */
public final class Crypto {
    private Crypto() {}

    public static final Provider BC;
    static {
        Provider p = Security.getProvider("BC");
        if (p == null) { p = new BouncyCastleProvider(); Security.addProvider(p); }
        BC = p;
    }

    public static byte[] digest(String name, byte[] data) {
        try { return MessageDigest.getInstance(name, BC).digest(data); }
        catch (Exception e) { throw new IllegalStateException(e); }
    }
    public static byte[] sha1(byte[] d) { return digest("SHA-1", d); }
    public static byte[] sha256(byte[] d) { return digest("SHA-256", d); }

    private static final char[] HEX = "0123456789abcdef".toCharArray();
    public static String hex(byte[] b) {
        char[] c = new char[b.length * 2];
        for (int i = 0; i < b.length; i++) { c[2 * i] = HEX[(b[i] >> 4) & 15]; c[2 * i + 1] = HEX[b[i] & 15]; }
        return new String(c);
    }
}
