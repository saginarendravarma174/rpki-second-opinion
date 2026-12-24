package secondopinion;

import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;

/**
 * A signature suite: the kind of key a certificate holds, and the exact
 * identifiers a signature made by that key must carry.
 *
 * The RSA suite is RFC 7935. The others follow the experimental encodings in
 * draft-ietf-sidrops-pqc-rpki-00, section 9.
 */
public enum Suite {
    RSA("rsa", "1.2.840.113549.1.1.1", "1.2.840.113549.1.1.11", "SHA256withRSA", Oids.SHA256, true),
    MLDSA44("ml-dsa-44", "2.16.840.1.101.3.4.3.17", "2.16.840.1.101.3.4.3.17", "ML-DSA-44", Oids.SHA512, false),
    MLDSA65("ml-dsa-65", "2.16.840.1.101.3.4.3.18", "2.16.840.1.101.3.4.3.18", "ML-DSA-65", Oids.SHA512, false),
    MLDSA87("ml-dsa-87", "2.16.840.1.101.3.4.3.19", "2.16.840.1.101.3.4.3.19", "ML-DSA-87", Oids.SHA512, false),
    COMPOSITE_MLDSA65_P256("composite-mldsa65-p256", "1.3.6.1.5.5.7.6.45", "1.3.6.1.5.5.7.6.45",
            "MLDSA65-ECDSA-P256-SHA512", Oids.SHA512, false);

    public final String label;
    public final ASN1ObjectIdentifier keyOid;
    public final ASN1ObjectIdentifier sigOid;
    public final String jcaName;
    public final ASN1ObjectIdentifier cmsDigest;
    /** RSA identifiers carry an explicit NULL parameter; the others carry none. */
    public final boolean nullParams;

    Suite(String label, String keyOid, String sigOid, String jcaName, ASN1ObjectIdentifier cmsDigest, boolean nullParams) {
        this.label = label;
        this.keyOid = new ASN1ObjectIdentifier(keyOid);
        this.sigOid = new ASN1ObjectIdentifier(sigOid);
        this.jcaName = jcaName;
        this.cmsDigest = cmsDigest;
        this.nullParams = nullParams;
    }

    public boolean postQuantum() { return this != RSA; }

    public String digestName() { return cmsDigest.equals(Oids.SHA256) ? "SHA-256" : "SHA-512"; }

    public static Suite byKeyOid(ASN1ObjectIdentifier oid) {
        for (Suite s : values()) if (s.keyOid.equals(oid)) return s;
        return null;
    }

    public static Suite byLabel(String label) {
        for (Suite s : values()) if (s.label.equalsIgnoreCase(label)) return s;
        throw new IllegalArgumentException("unknown suite: " + label);
    }

    public PublicKey decodeKey(byte[] spki) throws Exception {
        return KeyFactory.getInstance(keyOid.getId(), Crypto.BC).generatePublic(new X509EncodedKeySpec(spki));
    }

    public boolean verify(PublicKey key, byte[] message, byte[] signature) {
        try {
            Signature s = Signature.getInstance(jcaName, Crypto.BC);
            s.initVerify(key);
            s.update(message);
            return s.verify(signature);
        } catch (Exception e) {
            return false;
        }
    }
}
