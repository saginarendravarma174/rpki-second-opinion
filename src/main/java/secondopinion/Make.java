package secondopinion;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Map;

import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.DERBitString;
import org.bouncycastle.asn1.DERGeneralizedTime;
import org.bouncycastle.asn1.DERIA5String;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.DERPrintableString;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.DERSet;
import org.bouncycastle.asn1.DERTaggedObject;
import org.bouncycastle.asn1.DERUTCTime;
import org.bouncycastle.asn1.x509.GeneralName;

/**
 * Builds RPKI objects byte by byte. Every object is assembled by hand so that
 * the damage cases can change one field at a time.
 */
public final class Make {
    private Make() {}

    static final SecureRandom RNG = new SecureRandom();

    /** A key pair with its suite and the identifiers derived from the public key. */
    public static final class Key {
        public final Suite suite;
        public final PrivateKey priv;
        public byte[] spki;
        public final byte[] ski;
        Key(Suite suite, KeyPair kp) {
            this.suite = suite; this.priv = kp.getPrivate(); this.spki = kp.getPublic().getEncoded();
            try {
                this.ski = Crypto.sha1(org.bouncycastle.asn1.x509.SubjectPublicKeyInfo.getInstance(spki).getPublicKeyData().getOctets());
            } catch (Exception e) { throw new IllegalStateException(e); }
        }
    }

    public static Key key(Suite s) {
        try {
            KeyPairGenerator g = KeyPairGenerator.getInstance(s == Suite.RSA ? "RSA" : s.jcaName, Crypto.BC);
            if (s == Suite.RSA) g.initialize(2048, RNG);
            return new Key(s, g.generateKeyPair());
        } catch (Exception e) { throw new IllegalStateException(e); }
    }

    public static byte[] sign(Key k, byte[] message) {
        try {
            Signature s = Signature.getInstance(k.suite.jcaName, Crypto.BC);
            s.initSign(k.priv, RNG);
            s.update(message);
            return s.sign();
        } catch (Exception e) { throw new IllegalStateException(e); }
    }

    static ASN1Encodable algId(ASN1ObjectIdentifier oid, boolean nullParams) {
        return nullParams ? new DERSequence(new ASN1Encodable[] {oid, DERNull.INSTANCE}) : new DERSequence(oid);
    }
    static ASN1Encodable sigAlg(Suite s) { return algId(s.sigOid, s.nullParams); }

    static ASN1Encodable name(String cn) {
        return new DERSequence(new DERSet(new DERSequence(new ASN1Encodable[] {new ASN1ObjectIdentifier("2.5.4.3"), new DERPrintableString(cn)})));
    }
    static ASN1Encodable time(Instant t) { return new DERUTCTime(Date.from(t.truncatedTo(ChronoUnit.SECONDS))); }
    static BigInteger serial() { return new BigInteger(127, RNG).setBit(120); }

    static ASN1Encodable ext(ASN1ObjectIdentifier oid, boolean critical, byte[] value) {
        ASN1EncodableVector v = new ASN1EncodableVector();
        v.add(oid);
        if (critical) v.add(org.bouncycastle.asn1.ASN1Boolean.TRUE);
        v.add(new DEROctetString(value));
        return new DERSequence(v);
    }
    static ASN1Encodable access(ASN1ObjectIdentifier method, String uri) {
        return new DERSequence(new ASN1Encodable[] {method, new GeneralName(GeneralName.uniformResourceIdentifier, uri)});
    }

    /** What goes into a certificate. Fields left null are left out. */
    public static final class CertSpec {
        public String issuerCn, subjectCn;
        public BigInteger serial = serial();
        public Instant notBefore, notAfter;
        public Key subject;
        public byte[] issuerSki;        // null for a self-signed certificate without AKI
        public boolean ca;
        public String crlUri, caIssuers, caRepository, manifestUri, signedObjectUri;
        public byte[] ipExt, asExt;
        public Map<String, Object> fault = Map.of();
    }

    public static byte[] cert(CertSpec c, Key issuer) {
        boolean F = !c.fault.isEmpty();
        ASN1EncodableVector x = new ASN1EncodableVector();
        if (c.ca) x.add(ext(Oids.EXT_BASIC_CONSTRAINTS, true, Der.encode(new DERSequence(org.bouncycastle.asn1.ASN1Boolean.TRUE))));
        byte[] ski = F && c.fault.containsKey("ski-wrong") ? Crypto.sha1(new byte[] {1}) : c.subject.ski;
        x.add(ext(Oids.EXT_SKI, false, Der.encode(new DEROctetString(ski))));
        if (c.issuerSki != null) x.add(ext(Oids.EXT_AKI, false, Der.encode(new DERSequence(new DERTaggedObject(false, 0, new DEROctetString(c.issuerSki))))));
        x.add(ext(Oids.EXT_KEY_USAGE, true, Der.encode(c.ca ? new DERBitString(new byte[] {0x06}, 1) : new DERBitString(new byte[] {(byte) 0x80}, 7))));
        if (c.crlUri != null) x.add(ext(Oids.EXT_CRLDP, false, Der.encode(new DERSequence(new DERSequence(
                new DERTaggedObject(true, 0, new DERTaggedObject(false, 0, new DERSequence(new GeneralName(GeneralName.uniformResourceIdentifier, c.crlUri)))))))));
        if (c.caIssuers != null) x.add(ext(Oids.EXT_AIA, false, Der.encode(new DERSequence(access(Oids.AD_CA_ISSUERS, c.caIssuers)))));
        ASN1EncodableVector sia = new ASN1EncodableVector();
        if (c.caRepository != null) sia.add(access(Oids.AD_CA_REPOSITORY, c.caRepository));
        if (c.manifestUri != null) sia.add(access(Oids.AD_MANIFEST, c.manifestUri));
        if (c.signedObjectUri != null) sia.add(access(Oids.AD_SIGNED_OBJECT, c.signedObjectUri));
        if (sia.size() > 0) x.add(ext(Oids.EXT_SIA, false, Der.encode(new DERSequence(sia))));
        x.add(ext(Oids.EXT_POLICIES, true, Der.encode(new DERSequence(new DERSequence(Oids.CP_RPKI)))));
        if (c.ipExt != null) x.add(ext(Oids.EXT_IP, true, c.ipExt));
        if (c.asExt != null) x.add(ext(Oids.EXT_AS, true, c.asExt));

        ASN1Encodable innerAlg = sigAlg(issuer.suite), outerAlg = innerAlg;
        if (F && c.fault.containsKey("sigalg-params-null")) innerAlg = outerAlg = algId(issuer.suite.sigOid, true);
        if (F && c.fault.containsKey("sigalg-inner-rsa")) innerAlg = sigAlg(Suite.RSA);
        if (F && c.fault.containsKey("sigalg-other-suite")) innerAlg = outerAlg = sigAlg(otherSuite(issuer.suite));
        byte[] spki = c.subject.spki;
        if (F && c.fault.containsKey("spki-params-null")) spki = respki(spki, true, 0);
        if (F && c.fault.containsKey("spki-truncated")) spki = respki(spki, false, 1);

        ASN1EncodableVector t = new ASN1EncodableVector();
        t.add(new DERTaggedObject(true, 0, new ASN1Integer(2)));
        t.add(new ASN1Integer(c.serial));
        t.add(innerAlg);
        t.add(name(c.issuerCn));
        t.add(new DERSequence(new ASN1Encodable[] {time(c.notBefore), time(c.notAfter)}));
        t.add(name(c.subjectCn));
        try { t.add(org.bouncycastle.asn1.ASN1Primitive.fromByteArray(spki)); } catch (Exception e) { throw new IllegalStateException(e); }
        t.add(new DERTaggedObject(true, 3, new DERSequence(x)));
        byte[] tbs = Der.encode(new DERSequence(t));
        byte[] sig = damageSig(sign(issuer, tbs), issuer.suite, c.fault);
        try {
            return Der.encode(new DERSequence(new ASN1Encodable[] {org.bouncycastle.asn1.ASN1Primitive.fromByteArray(tbs), outerAlg, new DERBitString(sig)}));
        } catch (Exception e) { throw new IllegalStateException(e); }
    }

    /** The label swap used by the mislabelling cases: combined and plain ML-DSA-65 stand in for each other. */
    static Suite otherSuite(Suite s) { return s == Suite.COMPOSITE_MLDSA65_P256 ? Suite.MLDSA65 : Suite.COMPOSITE_MLDSA65_P256; }

    /** Re-wrap a public key: optionally add NULL parameters, optionally cut bytes off the key. */
    static byte[] respki(byte[] spki, boolean nullParams, int cut) {
        org.bouncycastle.asn1.x509.SubjectPublicKeyInfo i = org.bouncycastle.asn1.x509.SubjectPublicKeyInfo.getInstance(spki);
        byte[] k = i.getPublicKeyData().getOctets();
        byte[] k2 = java.util.Arrays.copyOf(k, k.length - cut);
        return Der.encode(new DERSequence(new ASN1Encodable[] {algId(i.getAlgorithm().getAlgorithm(), nullParams || i.getAlgorithm().getParameters() != null), new DERBitString(k2)}));
    }

    /** ML-DSA-65 signatures are always this long; in the composite they come first, then the ECDSA part. */
    static final int MLDSA65_SIG = 3309;

    static byte[] damageSig(byte[] sig, Suite s, Map<String, Object> fault) {
        if (fault.isEmpty()) return sig;
        byte[] out = sig.clone();
        if (fault.containsKey("sig-flip-first")) out[10] ^= 1;
        if (fault.containsKey("sig-flip-last")) out[out.length - 3] ^= 1;
        if (fault.containsKey("sig-drop-ecdsa") && s == Suite.COMPOSITE_MLDSA65_P256) out = java.util.Arrays.copyOf(sig, MLDSA65_SIG);
        if (fault.containsKey("sig-swap-parts") && s == Suite.COMPOSITE_MLDSA65_P256) {
            out = new byte[sig.length];
            System.arraycopy(sig, MLDSA65_SIG, out, 0, sig.length - MLDSA65_SIG);
            System.arraycopy(sig, 0, out, sig.length - MLDSA65_SIG, MLDSA65_SIG);
        }
        if (fault.containsKey("sig-ecdsa-high-s") && s == Suite.COMPOSITE_MLDSA65_P256) {
            try {
                org.bouncycastle.asn1.ASN1Sequence es = org.bouncycastle.asn1.ASN1Sequence.getInstance(java.util.Arrays.copyOfRange(sig, MLDSA65_SIG, sig.length));
                BigInteger n = org.bouncycastle.asn1.x9.ECNamedCurveTable.getByName("P-256").getN();
                BigInteger sv = ASN1Integer.getInstance(es.getObjectAt(1)).getValue();
                byte[] e2 = Der.encode(new DERSequence(new ASN1Encodable[] {es.getObjectAt(0), new ASN1Integer(n.subtract(sv))}));
                out = new byte[MLDSA65_SIG + e2.length];
                System.arraycopy(sig, 0, out, 0, MLDSA65_SIG);
                System.arraycopy(e2, 0, out, MLDSA65_SIG, e2.length);
            } catch (Exception e) { throw new IllegalStateException(e); }
        }
        return out;
    }

    public static byte[] crl(String issuerCn, Key issuer, Instant thisUpdate, Instant nextUpdate, BigInteger number, List<BigInteger> revoked, Map<String, Object> fault) {
        ASN1EncodableVector t = new ASN1EncodableVector();
        t.add(new ASN1Integer(1));
        t.add(sigAlg(issuer.suite));
        t.add(name(issuerCn));
        t.add(time(thisUpdate));
        t.add(time(nextUpdate));
        if (!revoked.isEmpty()) {
            ASN1EncodableVector r = new ASN1EncodableVector();
            for (BigInteger s : revoked) r.add(new DERSequence(new ASN1Encodable[] {new ASN1Integer(s), time(thisUpdate)}));
            t.add(new DERSequence(r));
        }
        ASN1EncodableVector x = new ASN1EncodableVector();
        x.add(ext(Oids.EXT_AKI, false, Der.encode(new DERSequence(new DERTaggedObject(false, 0, new DEROctetString(issuer.ski))))));
        x.add(ext(Oids.EXT_CRL_NUMBER, false, Der.encode(new ASN1Integer(number))));
        t.add(new DERTaggedObject(true, 0, new DERSequence(x)));
        byte[] tbs = Der.encode(new DERSequence(t));
        byte[] sig = damageSig(sign(issuer, tbs), issuer.suite, fault);
        try {
            return Der.encode(new DERSequence(new ASN1Encodable[] {org.bouncycastle.asn1.ASN1Primitive.fromByteArray(tbs), sigAlg(issuer.suite), new DERBitString(sig)}));
        } catch (Exception e) { throw new IllegalStateException(e); }
    }

    /** Wrap content in a signed object. {@code eeCert} is the already-issued certificate for {@code ee}. */
    public static byte[] signedObject(ASN1ObjectIdentifier contentType, byte[] content, Key ee, byte[] eeCert, Instant signingTime, Map<String, Object> fault) {
        boolean F = !fault.isEmpty();
        Suite s = ee.suite;
        ASN1ObjectIdentifier digestOid = s.cmsDigest;
        String digestName = s.digestName();
        if (F && fault.containsKey("cms-digest-sha256")) { digestOid = Oids.SHA256; digestName = "SHA-256"; }
        if (F && fault.containsKey("cms-digest-sha512")) { digestOid = Oids.SHA512; digestName = "SHA-512"; }
        ASN1Encodable digestAlg = algId(digestOid, F && fault.containsKey("cms-digest-params-null"));
        byte[] signedContent = content;
        ASN1EncodableVector attrs = new ASN1EncodableVector();
        attrs.add(new DERSequence(new ASN1Encodable[] {Oids.ATTR_CONTENT_TYPE, new DERSet(contentType)}));
        if (!(F && fault.containsKey("cms-no-signing-time")))
            attrs.add(new DERSequence(new ASN1Encodable[] {Oids.ATTR_SIGNING_TIME, new DERSet(time(signingTime))}));
        attrs.add(new DERSequence(new ASN1Encodable[] {Oids.ATTR_MESSAGE_DIGEST, new DERSet(new DEROctetString(Crypto.digest(digestName, signedContent)))}));
        DERSet attrSet = new DERSet(attrs);
        byte[] sig = damageSig(sign(ee, Der.encode(attrSet)), s, fault);
        if (F && fault.containsKey("cms-content-altered")) { content = content.clone(); content[content.length - 1] ^= 1; }

        ASN1Encodable sa = s == Suite.RSA ? algId(Oids.RSA_ENCRYPTION, true) : sigAlg(s);
        if (F && fault.containsKey("cms-sigalg-params-null")) sa = algId(s.sigOid, true);
        if (F && fault.containsKey("cms-sigalg-other-suite")) sa = sigAlg(otherSuite(s));
        ASN1EncodableVector si = new ASN1EncodableVector();
        si.add(new ASN1Integer(3));
        si.add(new DERTaggedObject(false, 0, new DEROctetString(ee.ski)));
        si.add(digestAlg);
        si.add(new DERTaggedObject(false, 0, attrSet));
        si.add(sa);
        si.add(new DEROctetString(sig));
        ASN1EncodableVector sd = new ASN1EncodableVector();
        sd.add(new ASN1Integer(3));
        sd.add(new DERSet(digestAlg));
        sd.add(new DERSequence(new ASN1Encodable[] {contentType, new DERTaggedObject(true, 0, new DEROctetString(content))}));
        try { sd.add(new DERTaggedObject(false, 0, new DERSet(org.bouncycastle.asn1.ASN1Primitive.fromByteArray(eeCert)))); }
        catch (Exception e) { throw new IllegalStateException(e); }
        sd.add(new DERSet(new DERSequence(si)));
        return Der.encode(new DERSequence(new ASN1Encodable[] {Oids.SIGNED_DATA, new DERTaggedObject(true, 0, new DERSequence(sd))}));
    }

    public static byte[] roaContent(long asn, List<Payloads.Vrp> vrps) {
        ASN1EncodableVector fams = new ASN1EncodableVector();
        for (int family : new int[] {4, 6}) {
            ASN1EncodableVector a = new ASN1EncodableVector();
            for (Payloads.Vrp v : vrps) if (v.prefix().family() == family) {
                ASN1EncodableVector e = new ASN1EncodableVector();
                e.add(Resources.prefixBits(v.prefix()));
                if (v.maxLength() != v.prefix().length()) e.add(new ASN1Integer(v.maxLength()));
                a.add(new DERSequence(e));
            }
            if (a.size() > 0) fams.add(new DERSequence(new ASN1Encodable[] {new DEROctetString(new byte[] {0, (byte) (family == 4 ? 1 : 2)}), new DERSequence(a)}));
        }
        return Der.encode(new DERSequence(new ASN1Encodable[] {new ASN1Integer(asn), new DERSequence(fams)}));
    }

    public static byte[] manifestContent(BigInteger number, Instant thisUpdate, Instant nextUpdate, Map<String, byte[]> hashes) {
        ASN1EncodableVector files = new ASN1EncodableVector();
        for (Map.Entry<String, byte[]> e : hashes.entrySet())
            files.add(new DERSequence(new ASN1Encodable[] {new DERIA5String(e.getKey()), new DERBitString(e.getValue())}));
        return Der.encode(new DERSequence(new ASN1Encodable[] {new ASN1Integer(number),
                new DERGeneralizedTime(Date.from(thisUpdate.truncatedTo(ChronoUnit.SECONDS))),
                new DERGeneralizedTime(Date.from(nextUpdate.truncatedTo(ChronoUnit.SECONDS))), Oids.SHA256, new DERSequence(files)}));
    }

    public static byte[] aspaContent(long customer, List<Long> providers) {
        ASN1EncodableVector p = new ASN1EncodableVector();
        for (long a : providers) p.add(new ASN1Integer(a));
        return Der.encode(new DERSequence(new ASN1Encodable[] {new DERTaggedObject(true, 0, new ASN1Integer(1)), new ASN1Integer(customer), new DERSequence(p)}));
    }

    static List<Resources.Prefix> prefixes(List<Payloads.Vrp> vrps) {
        List<Resources.Prefix> l = new ArrayList<>();
        for (Payloads.Vrp v : vrps) l.add(v.prefix());
        return l;
    }
}
