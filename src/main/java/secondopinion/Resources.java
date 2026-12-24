package secondopinion;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;

import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1Null;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.ASN1TaggedObject;
import org.bouncycastle.asn1.DERBitString;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.DERTaggedObject;
import org.bouncycastle.asn1.ASN1BitString;

/** Internet number resources from RFC 3779: IPv4 and IPv6 ranges and AS number ranges. */
public final class Resources {

    /** An inclusive range of numbers. */
    public record Range(BigInteger lo, BigInteger hi) {}

    /** A prefix: family 4 or 6, address bits, length. */
    public record Prefix(int family, BigInteger address, int length) {
        public int bits() { return family == 4 ? 32 : 128; }
        public BigInteger lo() { return address; }
        public BigInteger hi() { return address.or(BigInteger.ONE.shiftLeft(bits() - length).subtract(BigInteger.ONE)); }
        public Range range() { return new Range(lo(), hi()); }
        @Override public String toString() { return format(family, address) + "/" + length; }
    }

    /** null list means the extension (or family) is absent. */
    public List<Range> v4, v6, as;
    public boolean v4Inherit, v6Inherit, asInherit;

    public boolean anyInherit() { return v4Inherit || v6Inherit || asInherit; }
    public boolean hasIp() { return v4 != null || v6 != null || v4Inherit || v6Inherit; }
    public boolean hasAs() { return as != null || asInherit; }

    public static Resources all() {
        Resources r = new Resources();
        r.v4 = List.of(new Range(BigInteger.ZERO, max(32)));
        r.v6 = List.of(new Range(BigInteger.ZERO, max(128)));
        r.as = List.of(new Range(BigInteger.ZERO, max(32)));
        return r;
    }

    public static Resources inheritAll() {
        Resources r = new Resources();
        r.v4Inherit = r.v6Inherit = r.asInherit = true;
        return r;
    }

    static BigInteger max(int bits) { return BigInteger.ONE.shiftLeft(bits).subtract(BigInteger.ONE); }

    // ---- parsing ---------------------------------------------------------------------------

    public void parseIp(byte[] extValue) throws Bad {
        ASN1Sequence blocks = Der.seq(Der.parse(extValue, "IP resources"), "IP resources");
        if (blocks.size() == 0) throw new Bad("resources.ip.empty");
        for (ASN1Encodable e : blocks) {
            ASN1Sequence fam = Der.seq(e, "IP family");
            if (fam.size() != 2) throw new Bad("resources.ip.family");
            byte[] afi = Der.octets(fam.getObjectAt(0), "address family");
            if (afi.length != 2) throw new Bad("resources.ip.safi", "address family must be two bytes");
            int family = ((afi[0] & 255) << 8 | (afi[1] & 255)) == 1 ? 4 : ((afi[0] & 255) << 8 | (afi[1] & 255)) == 2 ? 6 : 0;
            if (family == 0) throw new Bad("resources.ip.afi", "unknown address family");
            if ((family == 4 ? (v4 != null || v4Inherit) : (v6 != null || v6Inherit))) throw new Bad("resources.ip.duplicate-family");
            ASN1Primitive choice = fam.getObjectAt(1).toASN1Primitive();
            if (choice instanceof ASN1Null) {
                if (family == 4) v4Inherit = true; else v6Inherit = true;
                continue;
            }
            ASN1Sequence items = Der.seq(choice, "IP list");
            if (items.size() == 0) throw new Bad("resources.ip.empty-family");
            int bits = family == 4 ? 32 : 128;
            List<Range> out = new ArrayList<>(items.size());
            BigInteger prevHi = null;
            for (ASN1Encodable it : items) {
                ASN1Primitive p = it.toASN1Primitive();
                Range r;
                if (p instanceof ASN1BitString bs) {
                    r = prefixRange(bs, bits);
                } else {
                    ASN1Sequence rs = Der.seq(p, "IP range");
                    if (rs.size() != 2) throw new Bad("resources.ip.range");
                    BigInteger lo = bitsLow(Der.bits(rs.getObjectAt(0), "range min"), bits);
                    BigInteger hi = bitsHigh(Der.bits(rs.getObjectAt(1), "range max"), bits);
                    if (lo.compareTo(hi) > 0) throw new Bad("resources.ip.range-order");
                    r = new Range(lo, hi);
                }
                // RFC 3779: sorted, not overlapping, not adjacent
                if (prevHi != null && r.lo.compareTo(prevHi.add(BigInteger.ONE)) <= 0) throw new Bad("resources.ip.not-canonical");
                prevHi = r.hi;
                out.add(r);
            }
            if (family == 4) v4 = out; else v6 = out;
        }
    }

    static Range prefixRange(ASN1BitString bs, int bits) throws Bad {
        Prefix p = prefix(bs, bits == 32 ? 4 : 6);
        return p.range();
    }

    public static Prefix prefix(ASN1BitString bs, int family) throws Bad {
        int bits = family == 4 ? 32 : 128;
        byte[] b = bs.getBytes();
        int len = b.length * 8 - bs.getPadBits();
        if (len > bits) throw new Bad("resources.ip.prefix-too-long");
        if (b.length > 0 && bs.getPadBits() > 0 && (b[b.length - 1] & ((1 << bs.getPadBits()) - 1)) != 0) throw new Bad("resources.ip.pad-bits");
        return new Prefix(family, shift(b, bits), len);
    }

    static BigInteger shift(byte[] b, int bits) {
        if (b.length == 0) return BigInteger.ZERO;
        return new BigInteger(1, b).shiftLeft(bits - b.length * 8);
    }
    static BigInteger bitsLow(ASN1BitString bs, int bits) throws Bad {
        if (bs.getBytes().length * 8 > bits) throw new Bad("resources.ip.prefix-too-long");
        return shift(bs.getBytes(), bits);
    }
    static BigInteger bitsHigh(ASN1BitString bs, int bits) throws Bad {
        byte[] b = bs.getBytes();
        int len = b.length * 8 - bs.getPadBits();
        if (len > bits) throw new Bad("resources.ip.prefix-too-long");
        return shift(b, bits).or(BigInteger.ONE.shiftLeft(bits - len).subtract(BigInteger.ONE));
    }

    public void parseAs(byte[] extValue) throws Bad {
        ASN1Sequence ids = Der.seq(Der.parse(extValue, "AS resources"), "AS resources");
        if (ids.size() != 1) throw new Bad("resources.as.shape", "exactly the asnum element is allowed");
        ASN1TaggedObject t = Der.tagged(ids.getObjectAt(0), 0, "asnum");
        ASN1Primitive choice = t.getExplicitBaseObject().toASN1Primitive();
        if (choice instanceof ASN1Null) { asInherit = true; return; }
        ASN1Sequence items = Der.seq(choice, "AS list");
        if (items.size() == 0) throw new Bad("resources.as.empty");
        List<Range> out = new ArrayList<>(items.size());
        BigInteger prevHi = null;
        for (ASN1Encodable it : items) {
            ASN1Primitive p = it.toASN1Primitive();
            Range r;
            if (p instanceof ASN1Integer i) {
                r = new Range(asn(i), asn(i));
            } else {
                ASN1Sequence rs = Der.seq(p, "AS range");
                if (rs.size() != 2) throw new Bad("resources.as.range");
                r = new Range(asn(Der.integer(rs.getObjectAt(0), "AS min")), asn(Der.integer(rs.getObjectAt(1), "AS max")));
                if (r.lo.compareTo(r.hi) >= 0) throw new Bad("resources.as.range-order");
            }
            if (prevHi != null && r.lo.compareTo(prevHi.add(BigInteger.ONE)) <= 0) throw new Bad("resources.as.not-canonical");
            prevHi = r.hi;
            out.add(r);
        }
        as = out;
    }

    static BigInteger asn(ASN1Integer i) throws Bad {
        BigInteger v = i.getValue();
        if (v.signum() < 0 || v.bitLength() > 32) throw new Bad("resources.as.out-of-range");
        return v;
    }

    // ---- containment -----------------------------------------------------------------------

    static boolean covers(List<Range> have, Range want) {
        if (have == null) return false;
        int lo = 0, hi = have.size() - 1;
        while (lo <= hi) {
            int mid = (lo + hi) >>> 1;
            Range r = have.get(mid);
            if (want.lo.compareTo(r.lo) < 0) hi = mid - 1;
            else if (want.lo.compareTo(r.hi) > 0) lo = mid + 1;
            else return want.hi.compareTo(r.hi) <= 0;
        }
        return false;
    }
    static boolean coversAll(List<Range> have, List<Range> want) {
        if (want == null) return true;
        for (Range r : want) if (!covers(have, r)) return false;
        return true;
    }

    /** True when every resource in {@code child} is inside this set. Both must be free of "inherit". */
    public boolean contains(Resources child) {
        return coversAll(v4, child.v4) && coversAll(v6, child.v6) && coversAll(as, child.as);
    }
    public boolean containsPrefix(Prefix p) { return covers(p.family == 4 ? v4 : v6, p.range()); }
    public boolean containsAs(long asn) { BigInteger a = BigInteger.valueOf(asn); return covers(as, new Range(a, a)); }

    /** Replace "inherit" with the issuer's effective resources. */
    public Resources resolve(Resources parent) {
        Resources r = new Resources();
        r.v4 = v4Inherit ? parent.v4 : v4;
        r.v6 = v6Inherit ? parent.v6 : v6;
        r.as = asInherit ? parent.as : as;
        return r;
    }

    // ---- encoding (used by the generator) --------------------------------------------------

    public static DERBitString prefixBits(Prefix p) {
        int nbytes = (p.length + 7) / 8;
        byte[] full = toBytes(p.address, p.bits() / 8);
        byte[] b = new byte[nbytes];
        System.arraycopy(full, 0, b, 0, nbytes);
        return new DERBitString(b, nbytes * 8 - p.length);
    }

    static byte[] toBytes(BigInteger v, int n) {
        byte[] raw = v.toByteArray();
        byte[] out = new byte[n];
        int copy = Math.min(raw.length, n);
        System.arraycopy(raw, raw.length - copy, out, n - copy, copy);
        return out;
    }

    /** Encode an IP extension from prefixes (callers pass prefixes that do not touch). */
    public static byte[] encodeIp(List<Prefix> prefixes, boolean inherit) {
        try {
            ASN1EncodableVector fams = new ASN1EncodableVector();
            for (int family : new int[] {4, 6}) {
                ASN1Encodable choice;
                if (inherit) {
                    choice = DERNull.INSTANCE;
                } else {
                    List<Prefix> mine = new ArrayList<>();
                    for (Prefix p : prefixes) if (p != null && p.family == family) mine.add(p);
                    if (mine.isEmpty()) continue;
                    mine.sort(Comparator.comparing(Prefix::lo));
                    ASN1EncodableVector v = new ASN1EncodableVector();
                    for (Prefix p : mine) v.add(prefixBits(p));
                    choice = new DERSequence(v);
                }
                fams.add(new DERSequence(new ASN1Encodable[] {new DEROctetString(new byte[] {0, (byte) (family == 4 ? 1 : 2)}), choice}));
            }
            return new DERSequence(fams).getEncoded("DER");
        } catch (Exception e) { throw new IllegalStateException(e); }
    }

    public static byte[] encodeAs(List<long[]> ranges, boolean inherit) {
        try {
            ASN1Encodable choice;
            if (inherit) choice = DERNull.INSTANCE;
            else {
                ASN1EncodableVector v = new ASN1EncodableVector();
                for (long[] r : ranges) {
                    if (r[0] == r[1]) v.add(new ASN1Integer(r[0]));
                    else v.add(new DERSequence(new ASN1Encodable[] {new ASN1Integer(r[0]), new ASN1Integer(r[1])}));
                }
                choice = new DERSequence(v);
            }
            return new DERSequence(new DERTaggedObject(true, 0, choice)).getEncoded("DER");
        } catch (Exception e) { throw new IllegalStateException(e); }
    }

    /** Text form; IPv6 follows RFC 5952 (longest run of zero groups shortened). */
    public static String format(int family, BigInteger address) {
        byte[] b = toBytes(address, family == 4 ? 4 : 16);
        if (family == 4) return (b[0] & 255) + "." + (b[1] & 255) + "." + (b[2] & 255) + "." + (b[3] & 255);
        int[] g = new int[8];
        for (int i = 0; i < 8; i++) g[i] = (b[2 * i] & 255) << 8 | (b[2 * i + 1] & 255);
        int best = -1, bestLen = 1;
        for (int i = 0; i < 8; ) {
            if (g[i] != 0) { i++; continue; }
            int j = i;
            while (j < 8 && g[j] == 0) j++;
            if (j - i > bestLen) { best = i; bestLen = j - i; }
            i = j;
        }
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 8; i++) {
            if (i == best) { sb.append("::"); i += bestLen - 1; continue; }
            if (sb.length() > 0 && sb.charAt(sb.length() - 1) != ':') sb.append(':');
            sb.append(Integer.toHexString(g[i]));
        }
        return sb.toString();
    }

    public static Prefix parsePrefix(String s) {
        try {
            int slash = s.indexOf('/');
            byte[] b = java.net.InetAddress.getByName(s.substring(0, slash)).getAddress();
            return new Prefix(b.length == 4 ? 4 : 6, new BigInteger(1, b), Integer.parseInt(s.substring(slash + 1)));
        } catch (Exception e) { throw new IllegalArgumentException("bad prefix " + s); }
    }

}
