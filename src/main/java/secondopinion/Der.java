package secondopinion;

import java.util.Arrays;

import org.bouncycastle.asn1.ASN1BitString;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1InputStream;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.ASN1Set;
import org.bouncycastle.asn1.ASN1TaggedObject;
import org.bouncycastle.asn1.BERTags;

/** Strict helpers for reading DER. Anything that is not exactly DER is refused. */
public final class Der {
    private Der() {}

    /** Parse one object and require that the input is its exact DER encoding, with nothing after it. */
    public static ASN1Primitive parse(byte[] der, String what) throws Bad {
        try (ASN1InputStream in = new ASN1InputStream(der)) {
            ASN1Primitive p = in.readObject();
            if (p == null) throw new Bad("der.empty", what);
            if (in.readObject() != null) throw new Bad("der.trailing-data", what);
            if (!Arrays.equals(p.getEncoded("DER"), der)) throw new Bad("der.not-canonical", what);
            return p;
        } catch (Bad b) {
            throw b;
        } catch (Exception | StackOverflowError e) {
            throw new Bad("der.unreadable", what + " (" + e.getClass().getSimpleName() + ")");
        }
    }

    public static ASN1Sequence seq(ASN1Encodable e, String what) throws Bad {
        if (e != null && e.toASN1Primitive() instanceof ASN1Sequence s) return s;
        throw new Bad("der.expected-sequence", what);
    }
    public static ASN1Set set(ASN1Encodable e, String what) throws Bad {
        if (e != null && e.toASN1Primitive() instanceof ASN1Set s) return s;
        throw new Bad("der.expected-set", what);
    }
    public static ASN1Integer integer(ASN1Encodable e, String what) throws Bad {
        if (e != null && e.toASN1Primitive() instanceof ASN1Integer s) return s;
        throw new Bad("der.expected-integer", what);
    }
    public static ASN1ObjectIdentifier oid(ASN1Encodable e, String what) throws Bad {
        if (e != null && e.toASN1Primitive() instanceof ASN1ObjectIdentifier s) return s;
        throw new Bad("der.expected-oid", what);
    }
    public static byte[] octets(ASN1Encodable e, String what) throws Bad {
        if (e != null && e.toASN1Primitive() instanceof ASN1OctetString s) return s.getOctets();
        throw new Bad("der.expected-octet-string", what);
    }
    public static ASN1BitString bits(ASN1Encodable e, String what) throws Bad {
        if (e != null && e.toASN1Primitive() instanceof ASN1BitString s) return s;
        throw new Bad("der.expected-bit-string", what);
    }
    /** A context-specific tagged object with the given tag number. */
    public static ASN1TaggedObject tagged(ASN1Encodable e, int tagNo, String what) throws Bad {
        if (e != null && e.toASN1Primitive() instanceof ASN1TaggedObject t
                && t.getTagClass() == BERTags.CONTEXT_SPECIFIC && t.getTagNo() == tagNo) return t;
        throw new Bad("der.expected-tag", what);
    }
    public static boolean isTagged(ASN1Encodable e, int tagNo) {
        return e != null && e.toASN1Primitive() instanceof ASN1TaggedObject t
                && t.getTagClass() == BERTags.CONTEXT_SPECIFIC && t.getTagNo() == tagNo;
    }
    public static byte[] encode(ASN1Encodable e) {
        try { return e.toASN1Primitive().getEncoded("DER"); }
        catch (Exception x) { throw new IllegalStateException(x); }
    }
}
