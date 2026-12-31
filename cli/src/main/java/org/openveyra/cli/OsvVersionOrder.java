package org.openveyra.cli;

import java.math.BigInteger;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Conservative version orders. Unrecognized Maven forms are never treated as unaffected. */
final class OsvVersionOrder {
    private static final Pattern MAVEN = Pattern.compile(
            "([0-9]+(?:\\.[0-9]+)*)(?:-([a-z]+)(?:-?([0-9]+))?)?");
    private static final Pattern SEMVER = Pattern.compile(
            "(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)"
                    + "(?:-([0-9A-Za-z-]+(?:\\.[0-9A-Za-z-]+)*))?"
                    + "(?:\\+([0-9A-Za-z-]+(?:\\.[0-9A-Za-z-]+)*))?");
    private static final BigInteger ZERO = BigInteger.ZERO;

    private OsvVersionOrder() {}

    static int maven(String left, String right) {
        MavenVersion a = parseMaven(left), b = parseMaven(right);
        int cmp = numericParts(a.numbers, b.numbers);
        if (cmp != 0) return cmp;
        cmp = Integer.compare(a.qualifier, b.qualifier);
        return cmp != 0 ? cmp : a.qualifierNumber.compareTo(b.qualifierNumber);
    }

    private record MavenVersion(String[] numbers, int qualifier, BigInteger qualifierNumber) {}

    private static MavenVersion parseMaven(String value) {
        if (value == null || value.length() > 200) throw unsupported();
        Matcher m = MAVEN.matcher(value.toLowerCase(Locale.ROOT));
        if (!m.matches()) throw unsupported();
        String qualifier = m.group(2), suffix = m.group(3);
        int rank = qualifier == null ? 5 : switch (qualifier) {
            case "alpha" -> 0;
            case "beta" -> 1;
            case "milestone" -> 2;
            case "a", "b", "m" -> {
                if (suffix == null) throw unsupported();
                yield qualifier.equals("a") ? 0 : qualifier.equals("b") ? 1 : 2;
            }
            case "rc", "cr" -> 3;
            case "snapshot" -> 4;
            case "final", "ga", "release" -> 5;
            case "sp" -> 6;
            default -> throw unsupported();
        };
        if ((rank == 4 || rank == 5) && suffix != null) throw unsupported();
        return new MavenVersion(m.group(1).split("\\."), rank,
                suffix == null ? ZERO : new BigInteger(suffix));
    }

    static int semver(String left, String right) {
        Matcher a = parseSemver(left), b = parseSemver(right);
        for (int i = 1; i <= 3; i++) {
            int cmp = new BigInteger(a.group(i)).compareTo(new BigInteger(b.group(i)));
            if (cmp != 0) return cmp;
        }
        String pa = a.group(4), pb = b.group(4);
        if (pa == null || pb == null) return pa == pb ? 0 : pa == null ? 1 : -1;
        String[] as = pa.split("\\."), bs = pb.split("\\.");
        for (int i = 0; i < Math.min(as.length, bs.length); i++) {
            boolean an = digits(as[i]), bn = digits(bs[i]);
            int cmp = an && bn ? new BigInteger(as[i]).compareTo(new BigInteger(bs[i]))
                    : an != bn ? (an ? -1 : 1) : as[i].compareTo(bs[i]);
            if (cmp != 0) return Integer.signum(cmp);
        }
        return Integer.compare(as.length, bs.length);
    }

    private static Matcher parseSemver(String value) {
        if (value == null || value.length() > 200) throw unsupported();
        Matcher m = SEMVER.matcher(value);
        if (!m.matches()) throw unsupported();
        if (m.group(4) != null) for (String part : m.group(4).split("\\."))
            if (digits(part) && part.length() > 1 && part.startsWith("0")) throw unsupported();
        return m;
    }

    private static boolean digits(String value) { return value.matches("[0-9]+"); }

    private static int numericParts(String[] a, String[] b) {
        for (int i = 0; i < Math.max(a.length, b.length); i++) {
            BigInteger av = i < a.length ? new BigInteger(a[i]) : ZERO;
            BigInteger bv = i < b.length ? new BigInteger(b[i]) : ZERO;
            int cmp = av.compareTo(bv);
            if (cmp != 0) return cmp;
        }
        return 0;
    }

    private static IllegalArgumentException unsupported() {
        return new IllegalArgumentException("Unsupported version ordering");
    }
}
