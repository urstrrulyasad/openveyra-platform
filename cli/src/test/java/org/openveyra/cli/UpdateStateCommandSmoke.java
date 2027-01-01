package org.openveyra.cli;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/** Public CLI workflow; no Maven dependency for local contributor smoke. */
final class UpdateStateCommandSmoke {
    public static void main(String[] args) throws Exception {
        exercise(Files.createTempDirectory("openveyra-state-cli-"));
        System.out.println("Installed state CLI: provisioning, permanent revocation, refusal, loss checks passed");
    }

    static void exercise(Path temp) throws Exception {
        Path state = temp.resolve("floor");
        check(run(state, "status").code() == 2 && !Files.exists(state));
        check(run(state, "init").code() == 2 && !Files.exists(state));
        check(run(state, "init", "--installed-sequence", "-1").code() == 2);
        check(run(state, "init", "--installed-sequence", "9223372036854775808").code() == 2);
        check(run(state, "init", "--installed-sequence", "5", "--extra").code() == 2);
        check(run(state, "init", "--installed-sequence", "5", "--json").code() == 0);
        check(run(state, "init", "--installed-sequence", "0").code() == 2);
        check(run(state, "status", "--json").output().contains("\"installedSequence\":5"));
        check(run(state, "revoke", "--key-id", "retired", "--json").code() == 0);
        check(run(state, "revoke", "--key-id", "retired").code() == 0);
        check(run(state, "revoke", "--key-id", "bad\"key").code() == 2);
        check(run(state, "revoke", "--key-id", "a", "--key-id", "b").code() == 2);
        check(run(state, "status", "--json").output().contains("\"revokedKeyIds\":[\"retired\"]"));
        check(run(state, "reset", "--installed-sequence", "0").code() == 2);
        check(Files.readString(state).equals("seq=5\nrevoked=retired\n"));
        Files.delete(state);
        check(run(state, "status").code() == 2);
        check(run(state, "init", "--installed-sequence", "0").code() == 2 && !Files.exists(state));
    }

    private record Result(int code, String output) {}
    private static Result run(Path state, String action, String... args) {
        List<String> command = new ArrayList<>(List.of("update", "state", action, "--state", state.toString()));
        command.addAll(List.of(args));
        var bytes = new ByteArrayOutputStream();
        var out = new PrintStream(bytes);
        int code = OpenVeyraCli.run(command.toArray(String[]::new), out, out);
        return new Result(code, bytes.toString());
    }
    private static void check(boolean ok) {
        if (!ok) throw new AssertionError("Protected update state CLI invariant failed");
    }
}
