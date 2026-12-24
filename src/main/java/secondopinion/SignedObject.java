package secondopinion;

import java.time.Instant;
import java.util.Arrays;

import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1GeneralizedTime;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.ASN1Set;
import org.bouncycastle.asn1.ASN1UTCTime;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;

/**
 * An RPKI signed object (RFC 6488 as updated by RFC 9589): a CMS wrapper with
 * exactly one signer and exactly one embedded end-entity certificate.
 *
 * The CMS structure is read field by field here rather than through a CMS
 * library, so every departure from the profile has its own reason code.
 */
public final class SignedObject {
    public byte[] der;
    public ASN1ObjectIdentifier contentType;
    public byte[] content;
    public Cert ee;
    public Suite suite;
    public Instant signingTime;
    byte[] signedAttrs;
    byte[] signature;

    public static SignedObject parse(byte[] der) throws Bad {
        SignedObject o = new SignedObject();
        o.der = der;
        ASN1Sequence ci = Der.seq(Der.parse(der, "signed object"), "ContentInfo");
        if (ci.size() != 2 || !Der.oid(ci.getObjectAt(0), "content type").equals(Oids.SIGNED_DATA)) throw new Bad("cms.not-signed-data");
        ASN1Sequence sd = Der.seq(Der.tagged(ci.getObjectAt(1), 0, "SignedData").getExplicitBaseObject(), "SignedData");
        if (sd.size() != 5) throw new Bad("cms.shape", "SignedData must have exactly version, digests, content, one certificate set and signers");
        if (Der.integer(sd.getObjectAt(0), "version").getValue().intValue() != 3) throw new Bad("cms.version");

        ASN1Set digests = Der.set(sd.getObjectAt(1), "digestAlgorithms");
        if (digests.size() != 1) throw new Bad("cms.digest-count", "exactly one digest algorithm is required");
        AlgorithmIdentifier setDigest = alg(digests.getObjectAt(0));

        ASN1Sequence eci = Der.seq(sd.getObjectAt(2), "encapContentInfo");
        if (eci.size() != 2) throw new Bad("cms.no-content");
        o.contentType = Der.oid(eci.getObjectAt(0), "eContentType");
        o.content = Der.octets(Der.tagged(eci.getObjectAt(1), 0, "eContent").getExplicitBaseObject(), "eContent");

        ASN1Set certs;
        try { certs = ASN1Set.getInstance(Der.tagged(sd.getObjectAt(3), 0, "certificates"), false); }
        catch (Bad b) { throw new Bad("cms.certificates", "the certificate set is missing"); }
        catch (Exception e) { throw new Bad("cms.certificates"); }
        if (certs.size() != 1) throw new Bad("cms.certificate-count", "exactly one certificate is required");
        ASN1Primitive certP = certs.getObjectAt(0).toASN1Primitive();
        o.ee = Cert.fromStructure(certP, Der.encode(certP));
        if (o.ee.ca) throw new Bad("cms.ee-is-ca");
        o.suite = o.ee.keySuite;

        ASN1Set signers = Der.set(sd.getObjectAt(4), "signerInfos");
        if (signers.size() != 1) throw new Bad("cms.signer-count", "exactly one signer is required");
        ASN1Sequence si = Der.seq(signers.getObjectAt(0), "SignerInfo");
        if (si.size() != 6) throw new Bad("cms.signer-shape", "signed attributes are required and unsigned attributes are forbidden");
        if (Der.integer(si.getObjectAt(0), "signer version").getValue().intValue() != 3) throw new Bad("cms.signer-version");
        byte[] sid;
        try { sid = org.bouncycastle.asn1.ASN1OctetString.getInstance(Der.tagged(si.getObjectAt(1), 0, "sid"), false).getOctets(); }
        catch (Exception e) { throw new Bad("cms.sid", "the signer must be named by key identifier"); }
        if (!Arrays.equals(sid, o.ee.ski)) throw new Bad("cms.sid-mismatch", "signer identifier is not the certificate's key identifier");

        AlgorithmIdentifier signerDigest = alg(si.getObjectAt(2));
        if (!signerDigest.getAlgorithm().equals(o.suite.cmsDigest))
            throw new Bad("cms.digest-algorithm", "digest " + signerDigest.getAlgorithm() + " is not the one for " + o.suite.label);
        if (!setDigest.getAlgorithm().equals(signerDigest.getAlgorithm())) throw new Bad("cms.digest-mismatch");
        // SHA-256 identifiers are seen both with NULL and with nothing (RFC 5754); the draft's SHA-512 use has nothing.
        boolean sha256 = o.suite.cmsDigest.equals(Oids.SHA256);
        Cert.checkParams(setDigest, sha256, true, "cms.digest-params");
        Cert.checkParams(signerDigest, sha256, true, "cms.digest-params");

        ASN1Set attrs;
        try { attrs = ASN1Set.getInstance(Der.tagged(si.getObjectAt(3), 0, "signedAttrs"), false); }
        catch (Exception e) { throw new Bad("cms.signed-attrs"); }
        o.signedAttrs = Der.encode(attrs);
        boolean sawType = false, sawDigest = false;
        for (ASN1Encodable a : attrs) {
            ASN1Sequence at = Der.seq(a, "attribute");
            if (at.size() != 2) throw new Bad("cms.attribute-shape");
            ASN1ObjectIdentifier type = Der.oid(at.getObjectAt(0), "attribute type");
            ASN1Set vals = Der.set(at.getObjectAt(1), "attribute values");
            if (vals.size() != 1) throw new Bad("cms.attribute-values", "one value per attribute");
            ASN1Primitive v = vals.getObjectAt(0).toASN1Primitive();
            if (type.equals(Oids.ATTR_CONTENT_TYPE)) {
                if (sawType) throw new Bad("cms.attribute-duplicate");
                sawType = true;
                if (!Der.oid(v, "content-type").equals(o.contentType)) throw new Bad("cms.content-type-mismatch");
            } else if (type.equals(Oids.ATTR_MESSAGE_DIGEST)) {
                if (sawDigest) throw new Bad("cms.attribute-duplicate");
                sawDigest = true;
                if (!Arrays.equals(Der.octets(v, "message-digest"), Crypto.digest(o.suite.digestName(), o.content)))
                    throw new Bad("cms.message-digest", "the content does not match its signed digest");
            } else if (type.equals(Oids.ATTR_SIGNING_TIME)) {
                if (o.signingTime != null) throw new Bad("cms.attribute-duplicate");
                try {
                    if (v instanceof ASN1UTCTime u) o.signingTime = u.getAdjustedDate().toInstant();
                    else if (v instanceof ASN1GeneralizedTime g) o.signingTime = g.getDate().toInstant();
                    else throw new Bad("cms.signing-time");
                } catch (Bad b) { throw b; } catch (Exception e) { throw new Bad("cms.signing-time"); }
            } else {
                throw new Bad("cms.attribute-not-allowed", type.getId());
            }
        }
        if (!sawType || !sawDigest) throw new Bad("cms.attribute-missing", "content-type and message-digest are required");
        if (o.signingTime == null) throw new Bad("cms.attribute-missing", "signing-time is required (RFC 9589)");

        AlgorithmIdentifier sigAlg = alg(si.getObjectAt(4));
        if (o.suite == Suite.RSA) {
            // RFC 7935: rsaEncryption, with sha256WithRSAEncryption also accepted on receipt.
            if (!sigAlg.getAlgorithm().equals(Oids.RSA_ENCRYPTION) && !sigAlg.getAlgorithm().equals(Oids.SHA256_WITH_RSA))
                throw new Bad("cms.signature-algorithm", sigAlg.getAlgorithm().getId());
            Cert.checkParams(sigAlg, true, true, "cms.signature-params");
        } else {
            Cert.checkSignatureAlgorithm(sigAlg, o.suite, "cms");
        }
        o.signature = Der.octets(si.getObjectAt(5), "signature");
        return o;
    }

    private static AlgorithmIdentifier alg(ASN1Encodable e) throws Bad {
        try {
            ASN1Sequence s = Der.seq(e, "AlgorithmIdentifier");
            if (s.size() < 1 || s.size() > 2) throw new Bad("cms.algorithm-identifier");
            return AlgorithmIdentifier.getInstance(s);
        } catch (Bad b) { throw b; } catch (Exception x) { throw new Bad("cms.algorithm-identifier"); }
    }

    /** Check the object's own signature with the key in its embedded certificate. */
    public void verifySignature(Counters n) throws Bad {
        if (n != null) n.verify(suite);
        if (!suite.verify(ee.key(), signedAttrs, signature)) throw new Bad("cms.bad-signature");
    }

}
