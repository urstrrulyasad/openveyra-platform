package org.openveyra.demo;
/** Synthetic allocation workload; no proprietary banking data. */
public final class DemoWorkload {
    public static void main(String[] args) throws InterruptedException {
        System.out.println("Synthetic workload running; Ctrl+C to stop.");
        byte[][] ring = new byte[16][];
        for (int i = 0; ; i++) {
            ring[i & 15] = new byte[256 * 1024 + (i & 7) * 128 * 1024];
            ring[i & 15][0] = (byte)i;
            Thread.sleep(100);
        }
    }
}
