package secondopinion;

import java.math.BigInteger;
import java.time.Instant;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.x509.AuthorityKeyIdentifier;
import org.bouncycastle.asn1.x509.CertificateList;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.Extensions;
import org.bouncycastle.asn1.x509.TBSCertList;

/** A certificate revocation list in the RFC 6487 profile. */
public final class Crl {
    public byte[] issuerName, aki, tbs, signature;
    public org.bouncycastle.asn1.x509.AlgorithmIdentifier sigAlg;
    public Instant thisUpdate, nextUpdate;
    public BigInteger number;
    public Set<BigInteger> revoked = new HashSet<>();

    public static Crl parse(byte[] der) throws Bad {
        Crl c = new Crl();
        try {
            CertificateList l = CertificateList.getInstance(Der.parse(der, "CRL"));
            TBSCertList t = l.getTBSCertList();
            if (t.getVersionNumber() != 2) throw new Bad("crl.version");
            c.tbs = t.getEncoded("DER");
            c.sigAlg = l.getSignatureAlgorithm();
            if (!Arrays.equals(Der.encode(c.sigAlg), Der.encode(t.getSignature()))) throw new Bad("crl.sigalg-mismatch");
            if (l.getSignature().getPadBits() != 0) throw new Bad("crl.signature-bits");
            c.signature = l.getSignature().getOctets();
            c.issuerName = t.getIssuer().getEncoded("DER");
            c.thisUpdate = t.getThisUpdate().getDate().toInstant();
            if (t.getNextUpdate() == null) throw new Bad("crl.no-next-update");
            c.nextUpdate = t.getNextUpdate().getDate().toInstant();
            for (TBSCertList.CRLEntry e : t.getRevokedCertificates()) {
                if (e.getExtensions() != null) throw new Bad("crl.entry-extensions");
                c.revoked.add(e.getUserCertificate().getValue());
            }
            Extensions x = t.getExtensions();
            if (x == null) throw new Bad("crl.no-extensions");
            for (ASN1ObjectIdentifier oid : x.getExtensionOIDs()) {
                Extension e = x.getExtension(oid);
                if (oid.equals(Oids.EXT_AKI)) {
                    AuthorityKeyIdentifier a = AuthorityKeyIdentifier.getInstance(Der.parse(e.getExtnValue().getOctets(), "CRL AKI"));
                    c.aki = a.getKeyIdentifierOctets();
                } else if (oid.equals(Oids.EXT_CRL_NUMBER)) {
                    c.number = Der.integer(Der.parse(e.getExtnValue().getOctets(), "CRL number"), "CRL number").getValue();
                } else {
                    throw new Bad("crl.extension-not-allowed", oid.getId());
                }
            }
            if (c.aki == null || c.number == null) throw new Bad("crl.extension-missing");
        } catch (Bad b) {
            throw b;
        } catch (Exception e) {
            throw new Bad("crl.unreadable", String.valueOf(e.getMessage()));
        }
        return c;
    }

    public void verifySignedBy(Cert issuer, Counters n) throws Bad {
        Cert.checkSignatureAlgorithm(sigAlg, issuer.keySuite, "crl");
        if (!Arrays.equals(issuerName, issuer.subjectName)) throw new Bad("crl.issuer-name");
        if (!Arrays.equals(aki, issuer.ski)) throw new Bad("crl.aki-mismatch");
        if (n != null) n.verify(issuer.keySuite);
        if (!issuer.keySuite.verify(issuer.key(), tbs, signature)) throw new Bad("crl.bad-signature");
    }
}
