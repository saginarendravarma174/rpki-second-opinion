package secondopinion;

import java.nio.file.Files;
import java.nio.file.Path;

/** Checks one file on its own, optionally against the certificate that should have signed it. */
final class Inspect {
    static int main(Main.Args a) throws Exception {
        Cert issuer = a.has("issuer") ? Cert.parse(Files.readAllBytes(Path.of(a.need("issuer")))) : null;
        int bad = 0;
        for (String f : a.rest) {
            String verdict;
            try {
                byte[] der = Files.readAllBytes(Path.of(f));
                if (f.endsWith(".cer")) {
                    Cert c = Cert.parse(der);
                    if (issuer != null) c.verifySignedBy(issuer, null);
                    else if (c.selfSigned()) c.verifySignedBy(c, null);
                } else if (f.endsWith(".crl")) {
                    Crl c = Crl.parse(der);
                    if (issuer != null) c.verifySignedBy(issuer, null);
                } else {
                    SignedObject o = SignedObject.parse(der);
                    if (issuer != null) o.ee.verifySignedBy(issuer, null);
                    o.verifySignature(null);
                    if (o.contentType.equals(Oids.CT_ROA)) Payloads.roa(o.content);
                    else if (o.contentType.equals(Oids.CT_MANIFEST)) Payloads.manifest(o.content);
                    else if (o.contentType.equals(Oids.CT_ASPA)) Payloads.aspa(o.content);
                }
                verdict = "accept";
            } catch (Bad b) {
                verdict = "reject  " + b.getMessage();
                bad++;
            }
            System.out.println(Path.of(f).getFileName() + "\t" + verdict);
        }
        return bad;
    }
}
