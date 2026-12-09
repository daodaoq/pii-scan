import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/**
 * Java 上限版：不打「每行一个 String」这张牌，直接按字节扫，尽量贴近 Rust 的做法。
 *
 * 与 NaiveScan 的差别（都是为了省掉 JVM 里最贵的两件事：String 分配和正则调用）：
 *   1. 自己缓冲 + 按 '\n' 切行，整行始终是 byte[] 的区间，不构造 String；
 *   2. 一次扫描统计「连续数字串」并当场校验（校验位 / Luhn / 边界），不用正则；
 *   3. 命中结果放在预分配的 int[] 里，脱敏结果直接写进输出缓冲；
 *   4. 只在遇到 11 位数字串时才做关键词匹配（和 Rust 侧一样）。
 *
 * 用法：
 *   javac -d out benchmark/java/*.java
 *   java -cp out FastScan data/big-5m.csv data/java-fast-5m.masked.csv
 */
public final class FastScan {

    private static final int ID_CARD = 0, BANK_CARD = 1, PHONE_K = 2, EMAIL_K = 3;
    private static final int MAX_HITS = 32;

    private static final int[] W = {7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2};
    private static final byte[] CHECK = "10X98765432".getBytes(StandardCharsets.US_ASCII);
    private static final byte[][] KEYWORDS = {
            "手机".getBytes(StandardCharsets.UTF_8),
            "电话".getBytes(StandardCharsets.UTF_8),
            "联系方式".getBytes(StandardCharsets.UTF_8),
            "tel".getBytes(StandardCharsets.US_ASCII),
            "phone".getBytes(StandardCharsets.US_ASCII),
            "mobile".getBytes(StandardCharsets.US_ASCII),
    };

    // 复用的命中缓冲（每行最多几个命中，32 足够）
    private final int[] hStart = new int[MAX_HITS];
    private final int[] hEnd = new int[MAX_HITS];
    private final byte[] hKind = new byte[MAX_HITS];
    private final byte[] hConf = new byte[MAX_HITS];
    private int hCount;

    private final long[] counts = new long[4];
    private final OutputStream out;
    private final byte[] outBuf = new byte[1 << 20];
    private int outPos;

    private FastScan(OutputStream out) {
        this.out = out;
    }

    public static void main(String[] args) throws Exception {
        if (args.length < 2) {
            System.err.println("用法: FastScan <输入> <输出>");
            System.exit(2);
        }

        long t0 = System.nanoTime();
        long bytes = new java.io.File(args[0]).length();
        long lines = 0;
        long[] counts;

        try (InputStream in = new BufferedInputStream(new FileInputStream(args[0]), 1 << 20);
             OutputStream out = new BufferedOutputStream(new FileOutputStream(args[1]), 1 << 20)) {

            FastScan scan = new FastScan(out);
            byte[] buf = new byte[1 << 20];
            byte[] carry = new byte[1 << 16];
            int carryLen = 0;
            int n;

            while ((n = in.read(buf)) > 0) {
                int start = 0;
                int nl;
                while ((nl = indexOfNewline(buf, start, n)) >= 0) {
                    if (carryLen == 0) {
                        scan.line(buf, start, nl);
                    } else {
                        int piece = nl - start;
                        if (carryLen + piece > carry.length) {
                            carry = Arrays.copyOf(carry, carryLen + piece);
                        }
                        System.arraycopy(buf, start, carry, carryLen, piece);
                        scan.line(carry, 0, carryLen + piece);
                        carryLen = 0;
                    }
                    lines++;
                    start = nl + 1;
                }
                if (start < n) {
                    int rest = n - start;
                    if (carryLen + rest > carry.length) {
                        carry = Arrays.copyOf(carry, carryLen + rest);
                    }
                    System.arraycopy(buf, start, carry, carryLen, rest);
                    carryLen += rest;
                }
                scan.flushIfNeeded();
            }
            if (carryLen > 0) {
                scan.line(carry, 0, carryLen);
                lines++;
            }
            scan.flush();
            counts = scan.counts;
        }

        double sec = (System.nanoTime() - t0) / 1e9;
        System.out.printf(
                "FastScan : %d 行 / %.1f MB / %.0f ms / %.1f MB/s / 命中 身份证%d 银行卡%d 手机%d 邮箱%d%n",
                lines, bytes / 1024.0 / 1024.0, sec * 1000, bytes / 1024.0 / 1024.0 / sec,
                counts[ID_CARD], counts[BANK_CARD], counts[PHONE_K], counts[EMAIL_K]);
    }

    private static int indexOfNewline(byte[] b, int from, int to) {
        for (int i = from; i < to; i++) {
            if (b[i] == '\n') {
                return i;
            }
        }
        return -1;
    }

    /** 处理一行（不含 '\n'），把脱敏结果追加到输出缓冲 */
    private void line(byte[] b, int s, int e) throws java.io.IOException {
        hCount = 0;
        boolean hasAt = false;

        int run = 0;
        for (int i = s; i < e; i++) {
            byte c = b[i];
            if (c >= '0' && c <= '9') {
                run++;
            } else {
                if (run > 0) {
                    checkRun(b, i - run, i, e);
                    run = 0;
                }
                if (c == '@') {
                    hasAt = true;
                }
            }
        }
        if (run > 0) {
            checkRun(b, e - run, e, e);
        }
        if (hasAt) {
            scanEmails(b, s, e);
        }

        if (hCount == 0) {
            append(b, s, e - s);
        } else {
            resolve();
            int pos = s;
            for (int i = 0; i < hCount; i++) {
                int hs = hStart[i];
                int he = hEnd[i];
                append(b, pos, hs - pos);
                maskInto(b, hs, he, hKind[i]);
                pos = he;
                counts[hKind[i]]++;
            }
            append(b, pos, e - pos);
        }
        appendByte((byte) '\n');
    }

    /** 数字串 [rs, re) 的判定：身份证 / 银行卡 / 手机号 */
    private void checkRun(byte[] b, int rs, int re, int lineEnd) {
        int len = re - rs;
        switch (len) {
            case 15 -> {
                if (birthOk(b, rs + 6, 6)) {
                    add(ID_CARD, rs, re, (byte) 1);
                    return;
                }
                bank(b, rs, re);
            }
            case 17 -> {
                // 17 位数字 + X = 带 X 校验位的身份证
                if (re < lineEnd && (b[re] == 'X' || b[re] == 'x') && birthOk(b, rs + 6, 8) && checksumOk(b, rs, re + 1)) {
                    add(ID_CARD, rs, re + 1, (byte) 2);
                    return;
                }
                bank(b, rs, re);
            }
            case 18 -> {
                if (birthOk(b, rs + 6, 8)) {
                    // 有身份证形态就不再按银行卡报（与 Rust 侧一致）
                    int conf = checksumOk(b, rs, re) ? 2 : 1;
                    add(ID_CARD, rs, re, (byte) conf);
                    return;
                }
                bank(b, rs, re);
            }
            case 11 -> {
                if (b[rs] == '1' && b[rs + 1] >= '3' && b[rs + 1] <= '9') {
                    add(PHONE_K, rs, re, (byte) (hasKeyword(b, rs, lineEnd) ? 2 : 1));
                }
            }
            default -> {
                if (len >= 13 && len <= 19) {
                    bank(b, rs, re);
                }
            }
        }
    }

    private void bank(byte[] b, int rs, int re) {
        int len = re - rs;
        if (len < 13 || len > 19) {
            return;
        }
        if (allSame(b, rs, re) || sequential(b, rs, re) || !luhn(b, rs, re)) {
            return;
        }
        add(BANK_CARD, rs, re, (byte) 2);
    }

    /** 邮箱：遇到 '@' 才展开（与 Rust 侧 prefilter 等价） */
    private void scanEmails(byte[] b, int s, int e) {
        for (int i = s; i < e; i++) {
            if (b[i] != '@') {
                continue;
            }
            int ls = i;
            while (ls > s && isLocal(b[ls - 1])) {
                ls--;
            }
            int localLen = i - ls;
            if (localLen < 1 || localLen > 64) {
                continue;
            }
            if (b[ls] == '.' || b[i - 1] == '.' || hasDoubleDot(b, ls, i)) {
                continue;
            }
            int de = i + 1;
            while (de < e && isDomain(b[de])) {
                de++;
            }
            if (domainOk(b, i + 1, de)) {
                add(EMAIL_K, ls, de, (byte) 2);
            }
        }
    }

    // ---------------------------------------------------------------- 命中表

    private void add(int kind, int start, int end, byte conf) {
        if (hCount == MAX_HITS) {
            return;
        }
        hStart[hCount] = start;
        hEnd[hCount] = end;
        hKind[hCount] = (byte) kind;
        hConf[hCount] = conf;
        hCount++;
    }

    /** 置信度降序 → 长度降序 → 起点升序，然后贪心取不重叠的 */
    private void resolve() {
        for (int i = 1; i < hCount; i++) {
            int s = hStart[i], e = hEnd[i];
            byte k = hKind[i], c = hConf[i];
            int j = i - 1;
            while (j >= 0 && better(s, e, c, hStart[j], hEnd[j], hConf[j])) {
                hStart[j + 1] = hStart[j];
                hEnd[j + 1] = hEnd[j];
                hKind[j + 1] = hKind[j];
                hConf[j + 1] = hConf[j];
                j--;
            }
            hStart[j + 1] = s;
            hEnd[j + 1] = e;
            hKind[j + 1] = k;
            hConf[j + 1] = c;
        }

        int kept = 0;
        for (int i = 0; i < hCount; i++) {
            boolean overlap = false;
            for (int j = 0; j < kept; j++) {
                if (hStart[i] < hEnd[j] && hStart[j] < hEnd[i]) {
                    overlap = true;
                    break;
                }
            }
            if (!overlap) {
                hStart[kept] = hStart[i];
                hEnd[kept] = hEnd[i];
                hKind[kept] = hKind[i];
                hConf[kept] = hConf[i];
                kept++;
            }
        }
        hCount = kept;

        // 再按起点升序，方便顺序输出
        for (int i = 1; i < hCount; i++) {
            int s = hStart[i], e = hEnd[i];
            byte k = hKind[i], c = hConf[i];
            int j = i - 1;
            while (j >= 0 && hStart[j] > s) {
                hStart[j + 1] = hStart[j];
                hEnd[j + 1] = hEnd[j];
                hKind[j + 1] = hKind[j];
                hConf[j + 1] = hConf[j];
                j--;
            }
            hStart[j + 1] = s;
            hEnd[j + 1] = e;
            hKind[j + 1] = k;
            hConf[j + 1] = c;
        }
    }

    private static boolean better(int s1, int e1, byte c1, int s2, int e2, byte c2) {
        if (c1 != c2) {
            return c1 > c2;
        }
        int l1 = e1 - s1, l2 = e2 - s2;
        if (l1 != l2) {
            return l1 > l2;
        }
        return s1 < s2;
    }

    // ---------------------------------------------------------------- 脱敏

    private void maskInto(byte[] b, int s, int e, byte kind) {
        int len = e - s;
        switch (kind) {
            case ID_CARD, BANK_CARD -> {
                append(b, s, 6);
                stars(len - 10);
                append(b, e - 4, 4);
            }
            case PHONE_K -> {
                append(b, s, 3);
                stars(len - 7);
                append(b, e - 4, 4);
            }
            default -> {
                // 邮箱：保留首字母 + @域名
                append(b, s, 1);
                int at = s;
                while (at < e && b[at] != '@') {
                    at++;
                }
                stars(at - s - 1);
                append(b, at, e - at);
            }
        }
    }

    private void stars(int n) {
        for (int i = 0; i < n; i++) {
            appendByte((byte) '*');
        }
    }

    private void append(byte[] b, int off, int len) {
        if (outPos + len > outBuf.length) {
            flushQuiet();
        }
        System.arraycopy(b, off, outBuf, outPos, len);
        outPos += len;
    }

    private void appendByte(byte v) {
        if (outPos == outBuf.length) {
            flushQuiet();
        }
        outBuf[outPos++] = v;
    }

    private void flushIfNeeded() {
        if (outPos > outBuf.length - 1024) {
            flushQuiet();
        }
    }

    private void flushQuiet() {
        try {
            out.write(outBuf, 0, outPos);
        } catch (java.io.IOException ex) {
            throw new RuntimeException(ex);
        }
        outPos = 0;
    }

    private void flush() throws java.io.IOException {
        if (outPos > 0) {
            out.write(outBuf, 0, outPos);
            outPos = 0;
        }
        out.flush();
    }

    // ---------------------------------------------------------------- 校验

    private static boolean checksumOk(byte[] b, int off, int endExclusive) {
        int sum = 0;
        for (int i = 0; i < 17; i++) {
            sum += (b[off + i] - '0') * W[i];
        }
        byte last = b[off + 17];
        if (last == 'x') {
            last = 'X';
        }
        return last == CHECK[sum % 11];
    }

    private static boolean birthOk(byte[] b, int off, int len) {
        int y, m, d;
        if (len == 6) {
            y = 1900 + (b[off] - '0') * 10 + (b[off + 1] - '0');
            m = (b[off + 2] - '0') * 10 + (b[off + 3] - '0');
            d = (b[off + 4] - '0') * 10 + (b[off + 5] - '0');
        } else {
            y = (b[off] - '0') * 1000 + (b[off + 1] - '0') * 100 + (b[off + 2] - '0') * 10 + (b[off + 3] - '0');
            m = (b[off + 4] - '0') * 10 + (b[off + 5] - '0');
            d = (b[off + 6] - '0') * 10 + (b[off + 7] - '0');
        }
        if (y < 1900 || y > 2099 || m < 1 || m > 12 || d < 1) {
            return false;
        }
        int[] days = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
        boolean leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
        int max = (m == 2 && leap) ? 29 : days[m - 1];
        return d <= max;
    }

    private static boolean luhn(byte[] b, int s, int e) {
        int sum = 0;
        boolean dbl = false;
        for (int i = e - 1; i >= s; i--) {
            int d = b[i] - '0';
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

    private static boolean allSame(byte[] b, int s, int e) {
        for (int i = s + 1; i < e; i++) {
            if (b[i] != b[s]) {
                return false;
            }
        }
        return true;
    }

    private static boolean sequential(byte[] b, int s, int e) {
        boolean asc = true, desc = true;
        for (int i = s + 1; i < e; i++) {
            int diff = Math.floorMod(b[i] - b[i - 1], 10);
            asc &= diff == 1;
            desc &= diff == 9;
        }
        return asc || desc;
    }

    private static boolean isLocal(byte x) {
        return (x >= 'a' && x <= 'z') || (x >= 'A' && x <= 'Z') || (x >= '0' && x <= '9')
                || x == '.' || x == '_' || x == '%' || x == '+' || x == '-';
    }

    private static boolean isDomain(byte x) {
        return (x >= 'a' && x <= 'z') || (x >= 'A' && x <= 'Z') || (x >= '0' && x <= '9')
                || x == '.' || x == '-';
    }

    private static boolean hasDoubleDot(byte[] b, int s, int e) {
        for (int i = s + 1; i < e; i++) {
            if (b[i] == '.' && b[i - 1] == '.') {
                return true;
            }
        }
        return false;
    }

    private static boolean domainOk(byte[] b, int s, int e) {
        int len = e - s;
        if (len < 4 || len > 255 || b[s] == '.' || b[e - 1] == '.' || hasDoubleDot(b, s, e)) {
            return false;
        }
        int lastDot = -1;
        for (int i = s; i < e; i++) {
            if (b[i] == '.') {
                lastDot = i;
            }
        }
        if (lastDot < 0) {
            return false;
        }
        int tld = e - lastDot - 1;
        if (tld < 2 || tld > 24) {
            return false;
        }
        for (int i = lastDot + 1; i < e; i++) {
            byte c = b[i];
            if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'))) {
                return false;
            }
        }
        // 每段不得以 '-' 开头/结尾
        int segStart = s;
        for (int i = s; i <= e; i++) {
            if (i == e || b[i] == '.') {
                if (i > segStart && (b[segStart] == '-' || b[i - 1] == '-')) {
                    return false;
                }
                segStart = i + 1;
            }
        }
        return true;
    }

    /** 关键词只影响手机号置信度，本基准固定 medium，故仅在命中手机号时做一次 */
    private static boolean hasKeyword(byte[] b, int from, int to) {
        for (byte[] kw : KEYWORDS) {
            outer:
            for (int i = from; i + kw.length <= to; i++) {
                for (int j = 0; j < kw.length; j++) {
                    if (asciiLower(b[i + j]) != asciiLower(kw[j])) {
                        continue outer;
                    }
                }
                return true;
            }
        }
        return false;
    }

    private static byte asciiLower(byte c) {
        return (c >= 'A' && c <= 'Z') ? (byte) (c + 32) : c;
    }
}
