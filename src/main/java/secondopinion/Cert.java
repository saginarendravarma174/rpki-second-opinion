package secondopinion;

import java.math.BigInteger;
import java.security.PublicKey;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.x509.AccessDescription;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.AuthorityKeyIdentifier;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.CRLDistPoint;
import org.bouncycastle.asn1.x509.Certificate;
import org.bouncycastle.asn1.x509.DistributionPoint;
import org.bouncycastle.asn1.x509.DistributionPointName;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.Extensions;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.asn1.x509.PolicyInformation;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.asn1.x509.TBSCertificate;
import org.bouncycastle.asn1.pkcs.RSAPublicKey;

/** An RPKI resource certificate, checked against the RFC 6487 profile as it is read. */
public final class Cert {
    public byte[] der;
    public byte[] tbs;
    public AlgorithmIdentifier sigAlg;
    public byte[] signature;
    public BigInteger serial;
    public byte[] issuerName, subjectName;
    public Instant notBefore, notAfter;
    public byte[] spki;
    public Suite keySuite;
    public byte[] ski, aki;
    public boolean ca, selfIssued, router;
    public String caRepository, manifestUri, signedObjectUri, notifyUri, caIssuers, crlUri;
    public Resources resources = new Resources();
    private PublicKey key;

    public static Cert parse(byte[] der) throws Bad {
        return fromStructure(Der.parse(der, "certificate"), der);
    }

    static Cert fromStructure(ASN1Primitive p, byte[] der) throws Bad {
        Cert c = new Cert();
        c.der = der;
        Certificate x;
        TBSCertificate t;
        try {
            x = Certificate.getInstance(p);
            t = x.getTBSCertificate();
            c.tbs = t.getEncoded("DER");
            c.issuerName = t.getIssuer().getEncoded("DER");
            c.subjectName = t.getSubject().getEncoded("DER");
            c.spki = t.getSubjectPublicKeyInfo().getEncoded("DER");
            c.notBefore = t.getStartDate().getDate().toInstant();
            c.notAfter = t.getEndDate().getDate().toInstant();
        } catch (Exception e) {
            throw new Bad("cert.unreadable", e.getMessage());
        }
        if (t.getVersionNumber() != 3) throw new Bad("cert.version");
        c.serial = t.getSerialNumber().getValue();
        if (c.serial.signum() <= 0 || Der.encode(t.getSerialNumber()).length - 2 > 20) throw new Bad("cert.serial");
        if (t.getIssuerUniqueId() != null || t.getSubjectUniqueId() != null) throw new Bad("cert.unique-id");
        c.sigAlg = x.getSignatureAlgorithm();
        if (!Arrays.equals(Der.encode(c.sigAlg), Der.encode(t.getSignature()))) throw new Bad("cert.sigalg-mismatch", "inner and outer signature algorithm differ");
        if (x.getSignature().getPadBits() != 0) throw new Bad("cert.signature-bits");
        c.signature = x.getSignature().getOctets();
        c.selfIssued = Arrays.equals(c.issuerName, c.subjectName);

        SubjectPublicKeyInfo info = t.getSubjectPublicKeyInfo();
        c.keySuite = Suite.byKeyOid(info.getAlgorithm().getAlgorithm());
        if (c.keySuite == null) throw new Bad("cert.key-algorithm", "unknown key algorithm " + info.getAlgorithm().getAlgorithm());
        checkParams(info.getAlgorithm(), c.keySuite.nullParams, false, "cert.key-params");
        if (info.getPublicKeyData().getPadBits() != 0) throw new Bad("cert.key-bits");
        if (c.keySuite == Suite.RSA) checkRsaKey(info);

        Extensions exts = t.getExtensions();
        if (exts == null) throw new Bad("cert.no-extensions");
        for (ASN1ObjectIdentifier oid : exts.getExtensionOIDs()) {
            Extension e = exts.getExtension(oid);
            byte[] v = e.getExtnValue().getOctets();
            try {
                c.extension(oid, e.isCritical(), v, info);
            } catch (Bad b) {
                throw b;
            } catch (Exception ex) {
                throw new Bad("cert.extension-unreadable", oid.getId() + " " + ex);
            }
        }
        c.finish();
        return c;
    }

    static void checkParams(AlgorithmIdentifier a, boolean wantNull, boolean nullOptional, String code) throws Bad {
        ASN1Encodable p = a.getParameters();
        if (wantNull) {
            if (p == null) { if (!nullOptional) throw new Bad(code, "NULL parameters missing"); }
            else if (!DERNull.INSTANCE.equals(p.toASN1Primitive())) throw new Bad(code, "unexpected parameters");
        } else if (p != null) throw new Bad(code, "parameters must be absent");
    }

    static void checkRsaKey(SubjectPublicKeyInfo info) throws Bad {
        try {
            RSAPublicKey k = RSAPublicKey.getInstance(Der.parse(info.getPublicKeyData().getOctets(), "RSA key"));
            if (k.getModulus().bitLength() != 2048) throw new Bad("cert.rsa-size", "RSA modulus must be 2048 bits");
            if (!k.getPublicExponent().equals(BigInteger.valueOf(65537))) throw new Bad("cert.rsa-exponent");
        } catch (Bad b) { throw b; } catch (Exception e) { throw new Bad("cert.rsa-key"); }
    }

    private boolean sawBc, sawKu, sawPolicy, sawSia;
    private int keyUsageBits;

    private void extension(ASN1ObjectIdentifier oid, boolean critical, byte[] v, SubjectPublicKeyInfo info) throws Exception {
        ASN1Primitive p = Der.parse(v, "extension " + oid);
        if (oid.equals(Oids.EXT_BASIC_CONSTRAINTS)) {
            if (!critical) throw new Bad("cert.basic-constraints-critical");
            BasicConstraints bc = BasicConstraints.getInstance(p);
            if (!bc.isCA()) throw new Bad("cert.basic-constraints", "cA must be true when present");
            if (bc.getPathLenConstraint() != null) throw new Bad("cert.path-length");
            ca = true; sawBc = true;
        } else if (oid.equals(Oids.EXT_KEY_USAGE)) {
            if (!critical) throw new Bad("cert.key-usage-critical");
            org.bouncycastle.asn1.ASN1BitString bs = Der.bits(p, "key usage");
            byte[] b = bs.getBytes();
            keyUsageBits = b.length == 0 ? 0 : (b[0] & 255) | (b.length > 1 ? (b[1] & 255) << 8 : 0);
            sawKu = true;
        } else if (oid.equals(Oids.EXT_SKI)) {
            if (critical) throw new Bad("cert.ski-critical");
            ski = Der.octets(p, "subject key identifier");
            if (!Arrays.equals(ski, Crypto.sha1(info.getPublicKeyData().getOctets()))) throw new Bad("cert.ski-mismatch", "not the SHA-1 of the public key");
        } else if (oid.equals(Oids.EXT_AKI)) {
            if (critical) throw new Bad("cert.aki-critical");
            AuthorityKeyIdentifier a = AuthorityKeyIdentifier.getInstance(p);
            if (a.getKeyIdentifierOctets() == null || a.getAuthorityCertIssuer() != null || a.getAuthorityCertSerialNumber() != null) throw new Bad("cert.aki-shape");
            aki = a.getKeyIdentifierOctets();
        } else if (oid.equals(Oids.EXT_CRLDP)) {
            if (critical) throw new Bad("cert.crldp-critical");
            DistributionPoint[] dps = CRLDistPoint.getInstance(p).getDistributionPoints();
            if (dps.length != 1 || dps[0].getReasons() != null || dps[0].getCRLIssuer() != null || dps[0].getDistributionPoint() == null
                    || dps[0].getDistributionPoint().getType() != DistributionPointName.FULL_NAME) throw new Bad("cert.crldp-shape");
            for (GeneralName n : GeneralNames.getInstance(dps[0].getDistributionPoint().getName()).getNames()) {
                String u = uri(n);
                if (u != null && u.startsWith("rsync://") && crlUri == null) crlUri = u;
            }
            if (crlUri == null) throw new Bad("cert.crldp-no-rsync");
        } else if (oid.equals(Oids.EXT_AIA)) {
            if (critical) throw new Bad("cert.aia-critical");
            for (ASN1Encodable e : Der.seq(p, "AIA")) {
                AccessDescription d = AccessDescription.getInstance(e);
                String u = uri(d.getAccessLocation());
                if (d.getAccessMethod().equals(Oids.AD_CA_ISSUERS) && u != null && u.startsWith("rsync://") && caIssuers == null) caIssuers = u;
            }
            if (caIssuers == null) throw new Bad("cert.aia-no-rsync");
        } else if (oid.equals(Oids.EXT_SIA)) {
            if (critical) throw new Bad("cert.sia-critical");
            sawSia = true;
            for (ASN1Encodable e : Der.seq(p, "SIA")) {
                AccessDescription d = AccessDescription.getInstance(e);
                String u = uri(d.getAccessLocation());
                if (u == null) continue;
                ASN1ObjectIdentifier m = d.getAccessMethod();
                if (m.equals(Oids.AD_CA_REPOSITORY) && u.startsWith("rsync://") && caRepository == null) caRepository = u;
                else if (m.equals(Oids.AD_MANIFEST) && u.startsWith("rsync://") && manifestUri == null) manifestUri = u;
                else if (m.equals(Oids.AD_SIGNED_OBJECT) && u.startsWith("rsync://") && signedObjectUri == null) signedObjectUri = u;
                else if (m.equals(Oids.AD_RPKI_NOTIFY) && notifyUri == null) notifyUri = u;
            }
        } else if (oid.equals(Oids.EXT_POLICIES)) {
            if (!critical) throw new Bad("cert.policies-critical");
            ASN1Sequence s = Der.seq(p, "policies");
            if (s.size() != 1 || !PolicyInformation.getInstance(s.getObjectAt(0)).getPolicyIdentifier().equals(Oids.CP_RPKI)) throw new Bad("cert.policy", "exactly the RPKI policy is required");
            sawPolicy = true;
        } else if (oid.equals(Oids.EXT_IP)) {
            if (!critical) throw new Bad("cert.ip-critical");
            resources.parseIp(v);
        } else if (oid.equals(Oids.EXT_AS)) {
            if (!critical) throw new Bad("cert.as-critical");
            resources.parseAs(v);
        } else if (oid.equals(Oids.EXT_EXT_KEY_USAGE)) {
            if (critical) throw new Bad("cert.eku-critical");
            for (ASN1Encodable e : Der.seq(p, "EKU")) if (Der.oid(e, "EKU").equals(Oids.KP_BGPSEC_ROUTER)) router = true;
        } else if (critical) {
            throw new Bad("cert.unknown-critical-extension", oid.getId());
        }
    }

    private static String uri(GeneralName n) {
        return n.getTagNo() == GeneralName.uniformResourceIdentifier ? n.getName().toString() : null;
    }

    private void finish() throws Bad {
        if (!sawKu) throw new Bad("cert.no-key-usage");
        if (ski == null) throw new Bad("cert.no-ski");
        if (!sawPolicy) throw new Bad("cert.no-policy");
        if (ca) {
            if (keyUsageBits != (KeyUsage.keyCertSign | KeyUsage.cRLSign)) throw new Bad("cert.key-usage", "a CA must have exactly keyCertSign and cRLSign");
            if (caRepository == null || manifestUri == null) throw new Bad("cert.sia", "a CA needs a repository and a manifest address");
            if (signedObjectUri != null) throw new Bad("cert.sia", "a CA must not name a signed object");
            if (router) throw new Bad("cert.eku", "a CA must not carry an extended key usage");
        } else {
            if (keyUsageBits != KeyUsage.digitalSignature) throw new Bad("cert.key-usage", "an end-entity must have exactly digitalSignature");
            if (router) { if (sawSia) throw new Bad("cert.sia", "a router certificate must not have SIA"); }
            else if (signedObjectUri == null || caRepository != null || manifestUri != null) throw new Bad("cert.sia", "an end-entity must name exactly its signed object");
        }
        if (!resources.hasIp() && !resources.hasAs()) throw new Bad("cert.no-resources");
        boolean selfSigned = selfIssued && (aki == null || Arrays.equals(aki, ski));
        if (selfSigned) {
            if (crlUri != null || caIssuers != null) throw new Bad("cert.trust-anchor-shape", "a self-signed certificate must not have CRLDP or AIA");
            if (!ca) throw new Bad("cert.trust-anchor-shape", "a self-signed certificate must be a CA");
            if (resources.anyInherit()) throw new Bad("cert.trust-anchor-inherit");
        } else {
            if (aki == null) throw new Bad("cert.no-aki");
            if (crlUri == null) throw new Bad("cert.no-crldp");
            if (caIssuers == null) throw new Bad("cert.no-aia");
        }
    }

    public boolean selfSigned() { return selfIssued && (aki == null || Arrays.equals(aki, ski)); }

    public PublicKey key() throws Bad {
        if (key == null) {
            try { key = keySuite.decodeKey(spki); }
            catch (Exception e) { throw new Bad("cert.key-undecodable", keySuite.label); }
        }
        return key;
    }

    /**
     * Check this certificate's signature with the issuer's key. The signature
     * algorithm written in the certificate must be the one that belongs to the
     * issuer's key type; nothing else is tried.
     */
    public void verifySignedBy(Cert issuer, Counters n) throws Bad {
        checkSignatureAlgorithm(sigAlg, issuer.keySuite, "cert");
        if (n != null) n.verify(issuer.keySuite);
        if (!issuer.keySuite.verify(issuer.key(), tbs, signature)) throw new Bad("cert.bad-signature");
    }

    static void checkSignatureAlgorithm(AlgorithmIdentifier a, Suite issuerSuite, String what) throws Bad {
        if (!a.getAlgorithm().equals(issuerSuite.sigOid))
            throw new Bad(what + ".signature-algorithm", "signed with " + a.getAlgorithm() + " but the issuer key is " + issuerSuite.label);
        // RFC 4055 lets sha256WithRSAEncryption carry NULL or nothing; the newer suites carry nothing.
        checkParams(a, issuerSuite.nullParams, true, what + ".signature-params");
    }

    public List<String> describe() {
        List<String> l = new ArrayList<>();
        l.add("key=" + keySuite.label);
        l.add("ca=" + ca);
        return l;
    }
}
