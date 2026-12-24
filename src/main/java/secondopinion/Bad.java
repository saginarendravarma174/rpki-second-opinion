package secondopinion;

/** Thrown when an object breaks a rule. The message is the reason shown in the report. */
public class Bad extends Exception {
    public final String code;
    public Bad(String code, String detail) { super(code + (detail == null || detail.isEmpty() ? "" : ": " + detail)); this.code = code; }
    public Bad(String code) { this(code, null); }
}
