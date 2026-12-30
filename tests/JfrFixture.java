import jdk.jfr.Recording;
import java.nio.file.Path;
class JfrFixture {
    public static void main(String[] args) throws Exception {
        try(Recording recording=new Recording()){
            recording.enable("jdk.GarbageCollection");
            recording.enable("jdk.GCPhasePause");
            recording.start();System.gc();Thread.sleep(150);
            recording.stop();recording.dump(Path.of(args[0]));
        }
    }
}
