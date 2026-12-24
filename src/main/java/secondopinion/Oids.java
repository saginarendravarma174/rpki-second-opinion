package secondopinion;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;

public final class Oids {
    private Oids() {}
    static ASN1ObjectIdentifier o(String s) { return new ASN1ObjectIdentifier(s); }

    public static final ASN1ObjectIdentifier SHA256 = o("2.16.840.1.101.3.4.2.1");
    public static final ASN1ObjectIdentifier SHA512 = o("2.16.840.1.101.3.4.2.3");
    public static final ASN1ObjectIdentifier RSA_ENCRYPTION = o("1.2.840.113549.1.1.1");
    public static final ASN1ObjectIdentifier SHA256_WITH_RSA = o("1.2.840.113549.1.1.11");

    public static final ASN1ObjectIdentifier SIGNED_DATA = o("1.2.840.113549.1.7.2");
    public static final ASN1ObjectIdentifier ATTR_CONTENT_TYPE = o("1.2.840.113549.1.9.3");
    public static final ASN1ObjectIdentifier ATTR_MESSAGE_DIGEST = o("1.2.840.113549.1.9.4");
    public static final ASN1ObjectIdentifier ATTR_SIGNING_TIME = o("1.2.840.113549.1.9.5");

    public static final ASN1ObjectIdentifier CT_ROA = o("1.2.840.113549.1.9.16.1.24");
    public static final ASN1ObjectIdentifier CT_MANIFEST = o("1.2.840.113549.1.9.16.1.26");
    public static final ASN1ObjectIdentifier CT_GHOSTBUSTERS = o("1.2.840.113549.1.9.16.1.35");
    public static final ASN1ObjectIdentifier CT_ASPA = o("1.2.840.113549.1.9.16.1.49");

    public static final ASN1ObjectIdentifier EXT_BASIC_CONSTRAINTS = o("2.5.29.19");
    public static final ASN1ObjectIdentifier EXT_KEY_USAGE = o("2.5.29.15");
    public static final ASN1ObjectIdentifier EXT_EXT_KEY_USAGE = o("2.5.29.37");
    public static final ASN1ObjectIdentifier EXT_SKI = o("2.5.29.14");
    public static final ASN1ObjectIdentifier EXT_AKI = o("2.5.29.35");
    public static final ASN1ObjectIdentifier EXT_CRLDP = o("2.5.29.31");
    public static final ASN1ObjectIdentifier EXT_POLICIES = o("2.5.29.32");
    public static final ASN1ObjectIdentifier EXT_CRL_NUMBER = o("2.5.29.20");
    public static final ASN1ObjectIdentifier EXT_AIA = o("1.3.6.1.5.5.7.1.1");
    public static final ASN1ObjectIdentifier EXT_SIA = o("1.3.6.1.5.5.7.1.11");
    public static final ASN1ObjectIdentifier EXT_IP = o("1.3.6.1.5.5.7.1.7");
    public static final ASN1ObjectIdentifier EXT_AS = o("1.3.6.1.5.5.7.1.8");

    public static final ASN1ObjectIdentifier AD_CA_ISSUERS = o("1.3.6.1.5.5.7.48.2");
    public static final ASN1ObjectIdentifier AD_CA_REPOSITORY = o("1.3.6.1.5.5.7.48.5");
    public static final ASN1ObjectIdentifier AD_MANIFEST = o("1.3.6.1.5.5.7.48.10");
    public static final ASN1ObjectIdentifier AD_SIGNED_OBJECT = o("1.3.6.1.5.5.7.48.11");
    public static final ASN1ObjectIdentifier AD_RPKI_NOTIFY = o("1.3.6.1.5.5.7.48.13");

    public static final ASN1ObjectIdentifier CP_RPKI = o("1.3.6.1.5.5.7.14.2");
    public static final ASN1ObjectIdentifier KP_BGPSEC_ROUTER = o("1.3.6.1.5.5.7.3.30");
}
