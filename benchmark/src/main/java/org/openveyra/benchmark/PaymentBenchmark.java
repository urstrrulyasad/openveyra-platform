package org.openveyra.benchmark;

import org.openjdk.jmh.annotations.*;
import java.util.SplittableRandom;
import java.util.concurrent.TimeUnit;

/** Synthetic in-memory ledger only; not a production banking transaction benchmark. */
@State(Scope.Thread)
@OutputTimeUnit(TimeUnit.MICROSECONDS)
@Warmup(iterations=3,time=2)
@Measurement(iterations=5,time=2)
@Fork(2)
public class PaymentBenchmark {
    private long[] accounts;
    private SplittableRandom random;
    @Setup(Level.Trial)
    public void setup() {
        accounts=new long[4096];
        java.util.Arrays.fill(accounts,1_000_000_000);
        random=new SplittableRandom(42);
    }
    @Benchmark
    public long transfer() {
        int from=random.nextInt(accounts.length), to=random.nextInt(accounts.length);
        long amount=random.nextLong(1,10_000);
        if(from!=to && accounts[from]>=amount) {
            accounts[from]-=amount;
            accounts[to]=Math.addExact(accounts[to],amount);
        }
        return accounts[to];
    }
}
