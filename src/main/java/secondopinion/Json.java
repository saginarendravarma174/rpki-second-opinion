package secondopinion;

import java.util.Collection;
import java.util.Map;

/** A very small JSON writer, enough for the reports. */
public final class Json {
    private Json() {}
    public static String write(Object o) { StringBuilder b = new StringBuilder(); w(b, o, 0); return b.append('\n').toString(); }
    private static void w(StringBuilder b, Object o, int ind) {
        if (o == null) b.append("null");
        else if (o instanceof Number || o instanceof Boolean) b.append(o);
        else if (o instanceof Map<?, ?> m) {
            if (m.isEmpty()) { b.append("{}"); return; }
            b.append("{\n");
            int i = 0;
            for (Map.Entry<?, ?> e : m.entrySet()) {
                pad(b, ind + 1); str(b, String.valueOf(e.getKey())); b.append(": "); w(b, e.getValue(), ind + 1);
                b.append(++i < m.size() ? ",\n" : "\n");
            }
            pad(b, ind); b.append('}');
        } else if (o instanceof Collection<?> c) {
            if (c.isEmpty()) { b.append("[]"); return; }
            b.append("[\n");
            int i = 0;
            for (Object e : c) { pad(b, ind + 1); w(b, e, ind + 1); b.append(++i < c.size() ? ",\n" : "\n"); }
            pad(b, ind); b.append(']');
        } else str(b, o.toString());
    }
    private static void pad(StringBuilder b, int n) { for (int i = 0; i < n; i++) b.append("  "); }
    private static void str(StringBuilder b, String s) {
        b.append('"');
        for (char ch : s.toCharArray()) {
            if (ch == '"' || ch == '\\') b.append('\\').append(ch);
            else if (ch < 0x20) b.append(String.format("\\u%04x", (int) ch));
            else b.append(ch);
        }
        b.append('"');
    }
}
