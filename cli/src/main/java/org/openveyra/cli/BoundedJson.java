package org.openveyra.cli;

import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Small dependency-free, bounded parser for offline advisory JSON. Duplicate keys are errors. */
final class BoundedJson {
    static final int MAX_BYTES = 8 * 1024 * 1024;
    private static final int MAX_NODES = 200_000;
    private static final int MAX_DEPTH = 32;
    private static final int MAX_STRING = 256 * 1024;
    private final String source;
    private int pos, nodes;

    private BoundedJson(String source) { this.source = source; }

    static Object read(Path path) throws IOException {
        if (!Files.isRegularFile(path) || Files.size(path) > MAX_BYTES)
            throw new IOException("Missing or oversized offline advisory file");
        byte[] bytes;
        try (InputStream in = Files.newInputStream(path)) { bytes = in.readNBytes(MAX_BYTES + 1); }
        if (bytes.length > MAX_BYTES) throw new IOException("Offline advisory file exceeds size limit");
        try {
            String source = StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes)).toString();
            BoundedJson parser = new BoundedJson(source);
            Object value = parser.value(0);
            parser.space();
            if (parser.pos != source.length()) throw invalid();
            return value;
        } catch (CharacterCodingException e) {
            throw new IOException("Invalid UTF-8 in offline advisory file", e);
        }
    }

    private Object value(int depth) throws IOException {
        if (depth > MAX_DEPTH || ++nodes > MAX_NODES) throw new IOException("Offline JSON structure exceeds limit");
        space();
        if (pos == source.length()) throw invalid();
        return switch (source.charAt(pos)) {
            case '{' -> object(depth);
            case '[' -> array(depth);
            case '"' -> string();
            case 't' -> literal("true", Boolean.TRUE);
            case 'f' -> literal("false", Boolean.FALSE);
            case 'n' -> literal("null", null);
            default -> number();
        };
    }

    private Map<String, Object> object(int depth) throws IOException {
        pos++;
        Map<String, Object> result = new LinkedHashMap<>();
        space();
        if (take('}')) return result;
        do {
            space();
            if (!take('"')) throw invalid();
            pos--;
            String key = string();
            space();
            if (!take(':') || result.containsKey(key)) throw invalid();
            result.put(key, value(depth + 1));
            space();
            if (take('}')) return result;
        } while (take(','));
        throw invalid();
    }

    private List<Object> array(int depth) throws IOException {
        pos++;
        List<Object> result = new ArrayList<>();
        space();
        if (take(']')) return result;
        do {
            result.add(value(depth + 1));
            space();
            if (take(']')) return result;
        } while (take(','));
        throw invalid();
    }

    private String string() throws IOException {
        if (!take('"')) throw invalid();
        StringBuilder text = new StringBuilder();
        while (pos < source.length()) {
            char ch = source.charAt(pos++);
            if (ch == '"') {
                // Reject invalid surrogate sequences, including escaped isolated surrogates.
                for (int i = 0; i < text.length(); i++) {
                    char c = text.charAt(i);
                    if (Character.isHighSurrogate(c)) {
                        if (++i == text.length() || !Character.isLowSurrogate(text.charAt(i))) throw invalid();
                    } else if (Character.isLowSurrogate(c)) throw invalid();
                }
                return text.toString();
            }
            if (ch < 32) throw invalid();
            if (ch == '\\') {
                if (pos == source.length()) throw invalid();
                ch = switch (source.charAt(pos++)) {
                    case '"' -> '"';
                    case '\\' -> '\\';
                    case '/' -> '/';
                    case 'b' -> '\b';
                    case 'f' -> '\f';
                    case 'n' -> '\n';
                    case 'r' -> '\r';
                    case 't' -> '\t';
                    case 'u' -> hex();
                    default -> throw invalid();
                };
            }
            text.append(ch);
            if (text.length() > MAX_STRING) throw new IOException("Offline JSON string exceeds limit");
        }
        throw invalid();
    }

    private char hex() throws IOException {
        if (source.length() - pos < 4) throw invalid();
        int value = 0;
        for (int i = 0; i < 4; i++) {
            char c = source.charAt(pos++);
            int digit = c >= '0' && c <= '9' ? c - '0'
                    : c >= 'a' && c <= 'f' ? c - 'a' + 10
                    : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
            if (digit < 0) throw invalid();
            value = value * 16 + digit;
        }
        return (char) value;
    }

    private Object literal(String expected, Object result) throws IOException {
        if (!source.startsWith(expected, pos)) throw invalid();
        pos += expected.length();
        return result;
    }

    // Preserve the distinction between JSON numbers and quoted strings, without allocating BigDecimal.
    private enum NumberToken { NUMBER }
    private Object number() throws IOException {
        take('-');
        if (!take('0')) { if (!digit()) throw invalid(); while (digit()) pos++; }
        else if (digit()) throw invalid();
        if (take('.')) { if (!digit()) throw invalid(); while (digit()) pos++; }
        if (take('e') || take('E')) {
            if (!take('+')) take('-');
            if (!digit()) throw invalid(); while (digit()) pos++;
        }
        return NumberToken.NUMBER;
    }

    private boolean digit() { return pos < source.length() && source.charAt(pos) >= '0' && source.charAt(pos) <= '9'; }
    private boolean take(char c) {
        if (pos < source.length() && source.charAt(pos) == c) { pos++; return true; }
        return false;
    }
    private void space() {
        while (pos < source.length() && " \n\t\r".indexOf(source.charAt(pos)) >= 0) pos++;
    }
    private static IOException invalid() { return new IOException("Malformed or ambiguous offline advisory JSON"); }
}
