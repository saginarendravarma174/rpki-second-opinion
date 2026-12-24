package secondopinion;

import java.math.BigInteger;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1GeneralizedTime;
import org.bouncycastle.asn1.ASN1IA5String;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.ASN1Sequence;

/** The contents carried inside signed objects: ROAs, manifests and ASPAs. */
public final class Payloads {
    private Payloads() {}

    /** One approved route: this AS may originate this prefix, up to this length. */
    public record Vrp(long asn, Resources.Prefix prefix, int maxLength) implements Comparable<Vrp> {
        @Override public int compareTo(Vrp o) {
            int c = Integer.compare(prefix.family(), o.prefix.family());
            if (c == 0) c = prefix.address().compareTo(o.prefix.address());
            if (c == 0) c = Integer.compare(prefix.length(), o.prefix.length());
            if (c == 0) c = Integer.compare(maxLength, o.maxLength);
            if (c == 0) c = Long.compare(asn, o.asn);
            return c;
        }
        public String csv() { return "AS" + asn + "," + prefix + "," + maxLength; }
    }

    public record Roa(long asn, List<Vrp> vrps) {}

    /** RFC 9582. */
    public static Roa roa(byte[] content) throws Bad {
        ASN1Sequence s = Der.seq(Der.parse(content, "ROA"), "ROA");
        int i = 0;
        if (s.size() == 3) throw new Bad("roa.version", "version 0 must be left out, and no other version exists");
        if (s.size() != 2) throw new Bad("roa.shape");
        BigInteger as = Der.integer(s.getObjectAt(i++), "asID").getValue();
        if (as.signum() < 0 || as.bitLength() > 32) throw new Bad("roa.asn");
        ASN1Sequence fams = Der.seq(s.getObjectAt(i), "ipAddrBlocks");
        if (fams.size() < 1 || fams.size() > 2) throw new Bad("roa.families");
        List<Vrp> out = new ArrayList<>();
        int seen = 0;
        for (ASN1Encodable f : fams) {
            ASN1Sequence fam = Der.seq(f, "ROA family");
            if (fam.size() != 2) throw new Bad("roa.family-shape");
            byte[] afi = Der.octets(fam.getObjectAt(0), "address family");
            if (afi.length != 2 || afi[0] != 0 || (afi[1] != 1 && afi[1] != 2)) throw new Bad("roa.afi");
            int family = afi[1] == 1 ? 4 : 6;
            int bit = family == 4 ? 1 : 2;
            if ((seen & bit) != 0) throw new Bad("roa.duplicate-family");
            seen |= bit;
            ASN1Sequence addrs = Der.seq(fam.getObjectAt(1), "ROA addresses");
            if (addrs.size() == 0) throw new Bad("roa.empty-family");
            for (ASN1Encodable a : addrs) {
                ASN1Sequence ra = Der.seq(a, "ROA address");
                if (ra.size() < 1 || ra.size() > 2) throw new Bad("roa.address-shape");
                Resources.Prefix p = Resources.prefix(Der.bits(ra.getObjectAt(0), "address"), family);
                int max = p.length();
                if (ra.size() == 2) {
                    BigInteger m = Der.integer(ra.getObjectAt(1), "maxLength").getValue();
                    if (m.signum() < 0 || m.compareTo(BigInteger.valueOf(p.bits())) > 0 || m.intValue() < p.length()) throw new Bad("roa.max-length");
                    max = m.intValue();
                }
                out.add(new Vrp(as.longValue(), p, max));
            }
        }
        return new Roa(as.longValue(), out);
    }

    public static final class Manifest {
        public BigInteger number;
        public Instant thisUpdate, nextUpdate;
        public Map<String, byte[]> files = new LinkedHashMap<>();
    }

    /** RFC 9286. */
    public static Manifest manifest(byte[] content) throws Bad {
        ASN1Sequence s = Der.seq(Der.parse(content, "manifest"), "manifest");
        if (s.size() != 5) throw new Bad("manifest.shape", "version 0 must be left out, and no other version exists");
        Manifest m = new Manifest();
        m.number = Der.integer(s.getObjectAt(0), "manifestNumber").getValue();
        if (m.number.signum() < 0 || m.number.bitLength() > 159) throw new Bad("manifest.number");
        m.thisUpdate = time(s.getObjectAt(1));
        m.nextUpdate = time(s.getObjectAt(2));
        if (!m.thisUpdate.isBefore(m.nextUpdate)) throw new Bad("manifest.times");
        if (!Der.oid(s.getObjectAt(3), "fileHashAlg").equals(Oids.SHA256)) throw new Bad("manifest.hash-algorithm");
        for (ASN1Encodable e : Der.seq(s.getObjectAt(4), "fileList")) {
            ASN1Sequence fh = Der.seq(e, "FileAndHash");
            if (fh.size() != 2 || !(fh.getObjectAt(0).toASN1Primitive() instanceof ASN1IA5String name)) throw new Bad("manifest.entry-shape");
            String n = name.getString();
            if (!n.matches("[A-Za-z0-9_-]+\\.[a-z]{3}")) throw new Bad("manifest.file-name", n);
            org.bouncycastle.asn1.ASN1BitString h = Der.bits(fh.getObjectAt(1), "hash");
            if (h.getPadBits() != 0 || h.getOctets().length != 32) throw new Bad("manifest.hash-length");
            if (m.files.put(n, h.getOctets()) != null) throw new Bad("manifest.duplicate-file", n);
        }
        return m;
    }

    private static Instant time(ASN1Encodable e) throws Bad {
        ASN1Primitive p = e.toASN1Primitive();
        if (!(p instanceof ASN1GeneralizedTime g)) throw new Bad("manifest.time-type");
        try { return g.getDate().toInstant(); } catch (Exception x) { throw new Bad("manifest.time"); }
    }

    public record Aspa(long customer, List<Long> providers) {}

    /** One line of the ASPA list: "AS64496,AS64497 AS64498". */
    public static String aspaCsv(long customer, List<Long> providers) {
        StringBuilder b = new StringBuilder("AS").append(customer).append(',');
        for (int i = 0; i < providers.size(); i++) b.append(i == 0 ? "" : " ").append("AS").append(providers.get(i));
        return b.toString();
    }

    /** draft-ietf-sidrops-aspa-profile: version [0] EXPLICIT 1, customer, sorted providers. */
    public static Aspa aspa(byte[] content) throws Bad {
        ASN1Sequence s = Der.seq(Der.parse(content, "ASPA"), "ASPA");
        if (s.size() != 3) throw new Bad("aspa.shape");
        if (Der.integer(Der.tagged(s.getObjectAt(0), 0, "ASPA version").getExplicitBaseObject(), "ASPA version").getValue().intValue() != 1) throw new Bad("aspa.version");
        BigInteger c = Der.integer(s.getObjectAt(1), "customer").getValue();
        if (c.signum() < 0 || c.bitLength() > 32) throw new Bad("aspa.customer");
        List<Long> providers = new ArrayList<>();
        long prev = -1;
        ASN1Sequence ps = Der.seq(s.getObjectAt(2), "providers");
        if (ps.size() == 0) throw new Bad("aspa.no-providers");
        for (ASN1Encodable e : ps) {
            BigInteger v = Der.integer(e, "provider").getValue();
            if (v.signum() < 0 || v.bitLength() > 32) throw new Bad("aspa.provider");
            if (v.longValue() <= prev) throw new Bad("aspa.provider-order");
            if (v.equals(c)) throw new Bad("aspa.customer-is-provider");
            prev = v.longValue();
            providers.add(prev);
        }
        return new Aspa(c.longValue(), providers);
    }
}
