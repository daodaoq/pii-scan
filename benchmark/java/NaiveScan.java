import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Java 基线：一个「常见业务写法」的等价实现，用来和 Rust 版对比性能。
 *
 * 刻意保持「正常水平」而不是故意写慢：
 *   - BufferedReader.readLine() 逐行读（每行必然生成一个 String）
 *   - java.util.regex 的正则 + lookbehind/lookahead 做边界
 *   - 每行 new ArrayList<Hit> 收集命中，再 StringBuilder 拼出脱敏行
 *   - 校验逻辑与 Rust 版一致：GB 11643 校验位、出生日期、Luhn、数字边界
 *
 * 用法：
 *   javac -d out benchmark/java/*.java
 *   java -cp out NaiveScan data/big-5m.csv data/java-5m.masked.csv
 */
public final class NaiveScan {

    // 与 Rust 版同规则（Java 支持环视，所以边界直接写在正则里）
    private static final Pattern ID18 = Pattern.compile(
            "(?<!\\d)[1-9][0-9]{5}(?:19|20)[0-9]{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12][0-9]|3[01])[0-9]{3}[0-9Xx](?!\\d)");
    private static final Pattern ID15 = Pattern.compile(
            "(?<!\\d)[1-9][0-9]{5}[0-9]{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12][0-9]|3[01])[0-9]{3}(?!\\d)");
    private static final Pattern BANK = Pattern.compile("(?<!\\d)[0-9]{13,19}(?!\\d)");
    private static final Pattern PHONE = Pattern.compile("(?<!\\d)1[3-9][0-9]{9}(?!\\d)");
    private static final Pattern EMAIL = Pattern.compile(
            "[A-Za-z0-9._%+\\-]+@[A-Za-z0-9.\\-]+\\.[A-Za-z]{2,24}");

    private static final String[] KEYWORDS = {"手机", "手机号", "电话", "联系电话", "联系方式", "tel", "phone", "mobile", "cell"};

    private static final int ID_CARD = 0, BANK_CARD = 1, PHONE_K = 2, EMAIL_K = 3;

    /** 一处命中：类型、起止、置信度（2=High, 1=Medium） */
    private record Hit(int kind, int start, int end, int conf) {
        int len() {
            return end - start;
        }
    }

    public static void main(String[] args) throws Exception {
        if (args.length < 2) {
            System.err.println("用法: NaiveScan <输入> <输出>");
            System.exit(2);
        }

        long t0 = System.nanoTime();
        long bytes = 0;
        long lines = 0;
        long[] counts = new long[4];

        try (BufferedReader in = new BufferedReader(
                new InputStreamReader(new FileInputStream(args[0]), StandardCharsets.UTF_8), 1 << 16);
             BufferedWriter out = new BufferedWriter(
                     new OutputStreamWriter(new FileOutputStream(args[1]), StandardCharsets.UTF_8), 1 << 16)) {

            String line;
            while ((line = in.readLine()) != null) {
                lines++;
                bytes += line.length() + 1;
                String masked = process(line, counts);
                out.write(masked);
                out.write('\n');
            }
        }

        double sec = (System.nanoTime() - t0) / 1e9;
        System.out.printf(
                "NaiveScan: %d 行 / %.1f MB / %.0f ms / %.1f MB/s / 命中 身份证%d 银行卡%d 手机%d 邮箱%d%n",
                lines, bytes / 1024.0 / 1024.0, sec * 1000, bytes / 1024.0 / 1024.0 / sec,
                counts[ID_CARD], counts[BANK_CARD], counts[PHONE_K], counts[EMAIL_K]);
    }

    /** 处理一行：找出命中 → 消解重叠 → 用 StringBuilder 重建脱敏行 */
    private static String process(String line, long[] counts) {
        List<Hit> hits = new ArrayList<>(4);

        Matcher m = ID18.matcher(line);
        while (m.find()) {
            String s = m.group();
            if (!birthValid(s, 6, 8)) {
                continue;
            }
            int conf = checksum18(s) ? 2 : 1;
            hits.add(new Hit(ID_CARD, m.start(), m.end(), conf));
        }

        m = ID15.matcher(line);
        while (m.find()) {
            String s = m.group();
            if (!birthValid("19" + s.substring(6, 12), 0, 8)) {
                continue;
            }
            hits.add(new Hit(ID_CARD, m.start(), m.end(), 1));
        }

        boolean hasContext = hasKeyword(line);

        m = PHONE.matcher(line);
        while (m.find()) {
            hits.add(new Hit(PHONE_K, m.start(), m.end(), hasContext ? 2 : 1));
        }

        m = BANK.matcher(line);
        while (m.find()) {
            String s = m.group();
            if (isAllSame(s) || isSequential(s) || !luhn(s)) {
                continue;
            }
            if ((s.length() == 15 || s.length() == 18) && looksLikeIdCard(s)) {
                continue;
            }
            hits.add(new Hit(BANK_CARD, m.start(), m.end(), 2));
        }

        m = EMAIL.matcher(line);
        while (m.find()) {
            String s = m.group();
            int at = s.indexOf('@');
            if (at <= 0 || !validDomain(s.substring(at + 1))) {
                continue;
            }
            hits.add(new Hit(EMAIL_K, m.start(), m.end(), 2));
        }

        if (hits.isEmpty()) {
            return line;
        }

        // 置信度优先 → 长匹配优先 → 靠前优先，保证不重叠
        hits.sort(Comparator.<Hit>comparingInt(h -> -h.conf())
                .thenComparingInt(h -> -h.len())
                .thenComparingInt(Hit::start));
        List<Hit> kept = new ArrayList<>(hits.size());
        for (Hit h : hits) {
            boolean overlap = false;
            for (Hit k : kept) {
                if (h.start() < k.end() && k.start() < h.end()) {
                    overlap = true;
                    break;
                }
            }
            if (!overlap) {
                kept.add(h);
            }
        }
        kept.sort(Comparator.comparingInt(Hit::start));

        StringBuilder sb = new StringBuilder(line.length());
        int pos = 0;
        for (Hit h : kept) {
            sb.append(line, pos, h.start());
            sb.append(mask(line.substring(h.start(), h.end()), h.kind()));
            pos = h.end();
            counts[h.kind()]++;
        }
        sb.append(line, pos, line.length());
        return sb.toString();
    }

    /** 等长部分掩码，规则与 Rust 版一致 */
    private static String mask(String raw, int kind) {
        int front = switch (kind) {
            case ID_CARD, BANK_CARD -> 6;
            case PHONE_K -> 3;
            default -> 0;
        };
        if (kind == EMAIL_K) {
            int at = raw.indexOf('@');
            String local = raw.substring(0, at);
            return local.charAt(0) + "*".repeat(local.length() - 1) + raw.substring(at);
        }
        int back = 4;
        return raw.substring(0, front) + "*".repeat(raw.length() - front - back)
                + raw.substring(raw.length() - back);
    }

    // ---------------------------------------------------------------- 校验

    private static final int[] W = {7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2};
    private static final char[] CHECK = "10X98765432".toCharArray();

    static boolean checksum18(String s) {
        int sum = 0;
        for (int i = 0; i < 17; i++) {
            sum += (s.charAt(i) - '0') * W[i];
        }
        return Character.toUpperCase(s.charAt(17)) == CHECK[sum % 11];
    }

    static boolean birthValid(String s, int off, int len) {
        int y = num(s, off, 4), mo = num(s, off + 4, 2), d = num(s, off + 6, 2);
        return dateOk(y, mo, d);
    }

    static boolean dateOk(int y, int m, int d) {
        if (y < 1900 || y > 2099 || m < 1 || m > 12 || d < 1) {
            return false;
        }
        int[] days = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
        boolean leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
        int max = (m == 2 && leap) ? 29 : days[m - 1];
        return d <= max;
    }

    static int num(String s, int off, int len) {
        int v = 0;
        for (int i = 0; i < len; i++) {
            v = v * 10 + (s.charAt(off + i) - '0');
        }
        return v;
    }

    static boolean luhn(String s) {
        int sum = 0;
        boolean dbl = false;
        for (int i = s.length() - 1; i >= 0; i--) {
            int d = s.charAt(i) - '0';
            if (dbl) {
                d *= 2;
                if (d > 9) {
                    d -= 9;
                }
            }
            sum += d;
            dbl = !dbl;
        }
        return sum % 10 == 0;
    }

    static boolean isAllSame(String s) {
        for (int i = 1; i < s.length(); i++) {
            if (s.charAt(i) != s.charAt(0)) {
                return false;
            }
        }
        return true;
    }

    static boolean isSequential(String s) {
        boolean asc = true, desc = true;
        for (int i = 1; i < s.length(); i++) {
            int diff = Math.floorMod(s.charAt(i) - s.charAt(i - 1), 10);
            asc &= diff == 1;
            desc &= diff == 9;
        }
        return asc || desc;
    }

    static boolean looksLikeIdCard(String s) {
        return s.length() == 18 ? birthValid(s, 6, 8) : birthValid("19" + s.substring(6, 12), 0, 8);
    }

    static boolean validDomain(String domain) {
        if (domain.length() < 4 || domain.length() > 255
                || domain.startsWith(".") || domain.endsWith(".") || domain.contains("..")) {
            return false;
        }
        int lastDot = domain.lastIndexOf('.');
        String tld = domain.substring(lastDot + 1);
        if (tld.length() < 2 || tld.length() > 24) {
            return false;
        }
        for (int i = 0; i < tld.length(); i++) {
            char c = tld.charAt(i);
            if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'))) {
                return false;
            }
        }
        return true;
    }

    static boolean hasKeyword(String line) {
        // 与 Rust 版的 aho-corasick 等价：只要出现任一关键词就升置信度
        String lower = line.toLowerCase();
        for (String k : KEYWORDS) {
            if (lower.contains(k)) {
                return true;
            }
        }
        return false;
    }
}
