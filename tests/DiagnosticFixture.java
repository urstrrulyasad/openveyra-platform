import java.util.concurrent.CountDownLatch;
class DiagnosticFixture {
    public static void main(String[] args) throws Exception {
        Object a=new Object(), b=new Object();
        CountDownLatch both=new CountDownLatch(2);
        Thread t=new Thread(()->lock(a,b,both),"SENSITIVE_FIXTURE_THREAD_A");
        Thread u=new Thread(()->lock(b,a,both),"SENSITIVE_FIXTURE_THREAD_B");
        t.setDaemon(true);u.setDaemon(true);t.start();u.start();
        System.out.println("READY");System.out.flush();
        for(int i=0;i<600;i++){byte[][] data=new byte[16][];for(int j=0;j<data.length;j++)data[j]=new byte[65536]; if(i%20==0)System.gc();Thread.sleep(100);}
    }
    static void lock(Object first,Object second,CountDownLatch ready){
        synchronized(first){ready.countDown();try{ready.await();}catch(InterruptedException e){return;}synchronized(second){}}
    }
}
