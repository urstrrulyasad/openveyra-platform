import java.util.*;
class StartupFixture {
    public static void main(String[] args) {
        // Load representative standard-library classes before readiness.
        Map<String,Long> accounts=new HashMap<>();
        for(int i=0;i<4096;i++)accounts.put("account-"+i,(long)i);
        if(accounts.size()!=4096)throw new AssertionError();
        System.out.println("READY");System.out.flush();
        long start=System.nanoTime(),deadline=start+200_000_000L,count=0;
        Random rng=new Random(42);
        while(System.nanoTime()<deadline){
            String key="account-"+rng.nextInt(4096);
            accounts.computeIfPresent(key,(k,v)->v+1);
            count++;
        }
        long elapsed=System.nanoTime()-start;
        System.out.println((long)(count*1_000_000_000.0/elapsed));
    }
}
