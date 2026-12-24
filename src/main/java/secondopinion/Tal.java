package secondopinion;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;

/** A trust anchor locator (RFC 8630): where the root certificate lives, and the key it must hold. */
public final class Tal {
    public List<String> uris = new ArrayList<>();
    public byte[] spki;

    public static Tal read(Path file) throws Exception {
        Tal t = new Tal();
        StringBuilder b64 = new StringBuilder();
        boolean inKey = false;
        for (String line : Files.readAllLines(file, StandardCharsets.US_ASCII)) {
            String s = line.strip();
            if (!inKey) {
                if (s.startsWith("#")) continue;
                if (s.isEmpty()) { if (!t.uris.isEmpty()) inKey = true; continue; }
                t.uris.add(s);
            } else {
                b64.append(s);
            }
        }
        if (t.uris.isEmpty() || b64.isEmpty()) throw new Bad("tal.shape", file.toString());
        t.spki = Base64.getDecoder().decode(b64.toString());
        return t;
    }
}
