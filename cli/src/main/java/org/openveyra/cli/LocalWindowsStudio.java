package org.openveyra.cli;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclEntryFlag;
import java.nio.file.attribute.AclEntryPermission;
import java.nio.file.attribute.AclEntryType;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.UserPrincipal;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.Base64;
import java.util.EnumSet;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.TimeUnit;

/** Per-user, non-elevated local Windows management launcher. No Windows service is installed. */
final class LocalWindowsStudio {
    private static final LinkOption NOFOLLOW = LinkOption.NOFOLLOW_LINKS;
    private static final SecureRandom RANDOM = new SecureRandom();
    private final Path base;
    private final Path state;
    private final UserPrincipal owner;
    private final Set<UserPrincipal> trusted;
    private final Path javaw;
    private final Path enterpriseJar;
    private final Path marker;
    private final int port;

    record Started(Path readTokenPath, boolean reused) {}
    private record ProcessIdentity(long pid,long startedMs,int port) {}

    static boolean windows() {
        return System.getProperty("os.name","").toLowerCase(Locale.ROOT).startsWith("windows");
    }

    LocalWindowsStudio(Path installBase,String major,int port) throws IOException {
        if (!windows() || !major.matches("8|11|17|21|25") || port<1 || port>65535)
            throw new IOException("Invalid Windows Studio runtime");
        this.port=port;
        this.base=installBase.toRealPath();
        this.javaw=installedFile(base.resolve("mgmt-runtime/bin/javaw.exe"));
        this.enterpriseJar=installedFile(base.resolve("bin/openveyra-enterprise.jar"));
        String local=System.getenv("LOCALAPPDATA");
        if (local==null || local.isBlank()) throw new IOException("Private LocalAppData unavailable");
        Path home=Path.of(System.getProperty("user.home")).toRealPath();
        Path appData=Path.of(local).toRealPath();
        if (!appData.startsWith(home) || appData.equals(home)) throw new IOException("LocalAppData must be inside the Windows user profile");
        var lookup=appData.getFileSystem().getUserPrincipalLookupService();
        this.owner=lookup.lookupPrincipalByName(System.getProperty("user.name"));
        this.trusted=new HashSet<>();
        trusted.add(owner);
        // SYSTEM and local administrators are privileged OS principals; all other
        // inherited allow entries cause the launcher to refuse the directory.
        for (String principal:List.of("NT AUTHORITY\\SYSTEM","BUILTIN\\Administrators")) {
            try {trusted.add(lookup.lookupPrincipalByName(principal));}
            catch(IOException ignored) {}
        }
        Path root=appData.resolve("OpenVeyraStudio");
        privateDirectory(root);
        this.state=root.resolve("jdk-"+major);
        privateDirectory(state);
        this.marker=state.resolve("studio.process");
    }

    Started start() throws IOException,InterruptedException {
        Path lockPath=state.resolve("studio.lock");
        privateFileIfAbsent(lockPath);
        try(FileChannel channel=FileChannel.open(lockPath,StandardOpenOption.WRITE,NOFOLLOW);
            FileLock lock=channel.tryLock()) {
            if(lock==null)throw new IOException("Another Studio startup is in progress");
            var existing=readIdentity();
            if(existing!=null) {
                var live=verifiedProcess(existing);
                if(live!=null) {
                    if(existing.port()!=port||!ownsListener(port,existing.pid())||!healthy(port))
                        throw new IOException("Existing Studio process is not the requested healthy loopback listener");
                    validateTokens();
                    return new Started(state.resolve("read-token"),true);
                }
            }
            if(!canBind(port))throw new IOException("Studio port already in use; no credentials sent to it");
            validateOrCreateTokens();
            String read=readToken(state.resolve("read-token")),ingest=readToken(state.resolve("ingest-token"));
            if(read.equals(ingest))throw new IOException("Studio credentials are not distinct");
            ProcessBuilder builder=new ProcessBuilder(javaw.toString(),"-XX:+DisableAttachMechanism","-jar",enterpriseJar.toString());
            builder.directory(state.toFile());
            cleanEnvironment(builder.environment());
            builder.environment().put("OPENVEYRA_BIND_ADDRESS","127.0.0.1");
            builder.environment().put("OPENVEYRA_PORT",Integer.toString(port));
            builder.environment().put("OPENVEYRA_READ_TOKEN",read);
            builder.environment().put("OPENVEYRA_INGEST_TOKEN",ingest);
            builder.environment().put("OPENVEYRA_BANKING_MODE","true");
            builder.environment().put("OPENVEYRA_DB_URL","jdbc:h2:file:./data/openveyra;AUTO_SERVER=FALSE");
            builder.environment().put("OPENVEYRA_DB_USER","sa");
            builder.redirectOutput(ProcessBuilder.Redirect.DISCARD).redirectError(ProcessBuilder.Redirect.DISCARD);
            Process child=builder.start();
            child.getOutputStream().close();
            boolean ready=false;
            try {
                long start=child.info().startInstant().orElseThrow(()->new IOException("Process identity unavailable")).toEpochMilli();
                ProcessIdentity identity=new ProcessIdentity(child.pid(),start,port);
                writeIdentity(identity);
                long end=System.nanoTime()+Duration.ofSeconds(45).toNanos();
                while(System.nanoTime()<end && child.isAlive()) {
                    if(ownsListener(port,child.pid())&&healthy(port)) {
                        ready=true;
                        return new Started(state.resolve("read-token"),false);
                    }
                    Thread.sleep(500);
                }
                throw new IOException("Bundled management runtime failed to start");
            } finally {
                if(!ready) {
                    child.destroy();
                    if(child.waitFor(10,TimeUnit.SECONDS))Files.deleteIfExists(marker);
                }
            }
        } catch(java.nio.channels.OverlappingFileLockException e) {
            throw new IOException("Another Studio startup is in progress");
        }
    }

    /** Replace one role only. Never write a secret into an existing file or expose it to the browser. */
    void rotateToken(String role) throws IOException {
        if (!"read".equals(role) && !"ingest".equals(role)) throw new IOException("Invalid token role");
        Path lockPath = state.resolve("studio.lock");
        privateFileIfAbsent(lockPath);
        try (FileChannel channel = FileChannel.open(lockPath, StandardOpenOption.WRITE, NOFOLLOW);
             FileLock lock = channel.tryLock()) {
            // Require explicit clean stop. Stale, malformed and unreadable markers also block rotation.
            if (lock == null || !Files.notExists(marker, NOFOLLOW) || !canBind(port))
                throw new IOException("Stop the managed Studio instance before rotation");
            validateTokens();
            Path target = state.resolve(role + "-token");
            Path other = state.resolve("read".equals(role) ? "ingest-token" : "read-token");
            Path staged = Files.createTempFile(state, "credential-", ".tmp", acl(false));
            try {
                privateNew(staged, false);
                writeToken(staged);
                String replacement = readToken(staged);
                if (replacement.equals(readToken(target)) || replacement.equals(readToken(other)))
                    throw new IOException("Credential generation failed");
                Files.move(staged, target, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
                validateTokens();
            } finally {
                Files.deleteIfExists(staged);
            }
        }
    }

    boolean stop() throws IOException,InterruptedException {
        Path lockPath=state.resolve("studio.lock");
        privateFileIfAbsent(lockPath);
        try(FileChannel channel=FileChannel.open(lockPath,StandardOpenOption.WRITE,NOFOLLOW);
            FileLock lock=channel.tryLock()) {
            if(lock==null)throw new IOException("Studio startup or stop is in progress");
            ProcessIdentity identity=readIdentity();
            if(identity==null)return false;
            ProcessHandle process=verifiedProcess(identity);
            if(process==null){Files.deleteIfExists(marker);return false;}
            if(identity.port()!=port)throw new IOException("Studio is running on a different port");
            if(!process.destroy())throw new IOException("Could not stop the verified Studio process");
            try {process.onExit().get(15,TimeUnit.SECONDS);}
            catch(java.util.concurrent.ExecutionException|java.util.concurrent.TimeoutException e){throw new IOException("Studio stop did not complete");}
            Files.deleteIfExists(marker);
            return true;
        }
    }

    private static boolean canBind(int port) {
        try(ServerSocket s=new ServerSocket()){
            s.setReuseAddress(false);s.bind(new InetSocketAddress("127.0.0.1",port));return true;
        }catch(IOException e){return false;}
    }

    private static boolean healthy(int port) {
        try {
            var client=HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(1))
                .proxy(java.net.ProxySelector.of(null)).followRedirects(HttpClient.Redirect.NEVER).build();
            var response=client.send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:"+port+"/health"))
                .timeout(Duration.ofSeconds(2)).GET().build(),HttpResponse.BodyHandlers.discarding());
            return response.statusCode()==200;
        }catch(InterruptedException e){Thread.currentThread().interrupt();return false;}
        catch(Exception e){return false;}
    }

    /** Check OS listener ownership without transmitting either bearer credential. */
    private boolean ownsListener(int port,long pid) throws IOException,InterruptedException {
        String root=System.getenv("SystemRoot");
        if(root==null)throw new IOException("Windows system directory unavailable");
        Path netstat=Path.of(root,"System32","netstat.exe");
        if(!Files.isRegularFile(netstat,NOFOLLOW))throw new IOException("Windows listener verification unavailable");
        Path output=Files.createTempFile(state,"listen-",".txt",acl(false));
        try {
            privateNew(output,false);
            ProcessBuilder b=new ProcessBuilder(netstat.toString(),"-ano","-p","tcp");
            cleanEnvironment(b.environment());
            b.redirectOutput(output.toFile()).redirectError(ProcessBuilder.Redirect.DISCARD);
            Process process=b.start();process.getOutputStream().close();
            if(!process.waitFor(5,TimeUnit.SECONDS)){process.destroy();throw new IOException("Listener verification timed out");}
            if(process.exitValue()!=0||Files.size(output)>1_048_576)throw new IOException("Listener verification failed");
            return listenerMatches(Files.readAllLines(output,StandardCharsets.ISO_8859_1),port,pid);
        } finally {Files.deleteIfExists(output);}
    }

    static boolean listenerMatches(List<String> lines,int port,long pid) {
        String address="127.0.0.1:"+port;
        int matches=0;
        for(String line:lines) {
            String[] fields=line.trim().split("\\s+");
            if(fields.length>=5&&fields[0].equalsIgnoreCase("TCP")&&fields[1].equals(address)
                    &&fields[2].equals("0.0.0.0:0")) {
                if(!fields[fields.length-1].equals(Long.toString(pid)))return false;
                matches++;
            }
        }
        return matches==1;
    }

    private ProcessHandle verifiedProcess(ProcessIdentity identity) throws IOException {
        var found=ProcessHandle.of(identity.pid());
        if(found.isEmpty()||!found.get().isAlive())return null;
        ProcessHandle p=found.get();
        var info=p.info();
        if(info.startInstant().isEmpty()||info.startInstant().get().toEpochMilli()!=identity.startedMs())
            return null; // PID reused; never signal an unrelated process.
        if(info.command().isEmpty()||!Path.of(info.command().get()).toRealPath().equals(javaw))
            throw new IOException("Recorded Studio process identity mismatch");
        return p;
    }

    private ProcessIdentity readIdentity() throws IOException {
        if(!Files.exists(marker,NOFOLLOW))return null;
        assertPrivate(marker,false);
        if(Files.size(marker)>128)throw new IOException("Invalid Studio process state");
        String[] values=Files.readString(marker,StandardCharsets.US_ASCII).trim().split("\\|",-1);
        try {
            if(values.length!=3)throw new IllegalArgumentException();
            long pid=Long.parseLong(values[0]),started=Long.parseLong(values[1]);int p=Integer.parseInt(values[2]);
            if(pid<=0||started<=0||p<1||p>65535)throw new IllegalArgumentException();
            return new ProcessIdentity(pid,started,p);
        }catch(IllegalArgumentException e){throw new IOException("Invalid Studio process state");}
    }

    private void writeIdentity(ProcessIdentity value)throws IOException {
        Path f=Files.createTempFile(state,"process-",".tmp",acl(false));
        try {
            privateNew(f,false);
            Files.writeString(f,value.pid()+"|"+value.startedMs()+"|"+value.port()+"\n",StandardCharsets.US_ASCII,
                StandardOpenOption.WRITE,StandardOpenOption.TRUNCATE_EXISTING);
            Files.move(f,marker,StandardCopyOption.ATOMIC_MOVE,StandardCopyOption.REPLACE_EXISTING);
        }finally{Files.deleteIfExists(f);}
    }

    private void validateOrCreateTokens()throws IOException {
        Path read=state.resolve("read-token"),ingest=state.resolve("ingest-token");
        if(!Files.exists(read,NOFOLLOW)&&!Files.exists(ingest,NOFOLLOW)) {
            createToken(read);createToken(ingest);
        }
        validateTokens();
    }
    private void validateTokens()throws IOException {
        String read=readToken(state.resolve("read-token")),ingest=readToken(state.resolve("ingest-token"));
        if(read.equals(ingest))throw new IOException("Studio credentials are not distinct");
    }
    private String readToken(Path file)throws IOException {
        assertPrivate(file,false);
        if(Files.size(file)>64)throw new IOException("Invalid Studio credential file");
        String value=Files.readString(file,StandardCharsets.US_ASCII).trim();
        if(!value.matches("[A-Za-z0-9_-]{43}"))throw new IOException("Invalid Studio credential file");
        return value;
    }
    private void createToken(Path file)throws IOException {
        Files.createFile(file,acl(false));privateNew(file,false);
        writeToken(file);
    }
    private void writeToken(Path file)throws IOException {
        byte[] bytes=new byte[32];
        try {
            RANDOM.nextBytes(bytes);
            Files.writeString(file,Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)+"\n",
                    StandardCharsets.US_ASCII,StandardOpenOption.WRITE,StandardOpenOption.TRUNCATE_EXISTING,
                    StandardOpenOption.SYNC,NOFOLLOW);
        } finally {
            java.util.Arrays.fill(bytes,(byte)0);
        }
    }
    private Path installedFile(Path file)throws IOException {
        Path real=file.toRealPath();
        if(!real.startsWith(base)||!Files.isRegularFile(file,NOFOLLOW))throw new IOException("Invalid bundled Studio file");
        return real;
    }
    private void privateDirectory(Path dir)throws IOException {
        try{Files.createDirectory(dir,acl(true));privateNew(dir,true);}
        catch(FileAlreadyExistsException ignored){assertPrivate(dir,true);}
    }
    private void privateFileIfAbsent(Path file)throws IOException {
        try{Files.createFile(file,acl(false));privateNew(file,false);}
        catch(FileAlreadyExistsException ignored){assertPrivate(file,false);}
    }
    private FileAttribute<List<AclEntry>> acl(boolean directory) {
        var builder=AclEntry.newBuilder().setType(AclEntryType.ALLOW).setPrincipal(owner)
            .setPermissions(EnumSet.allOf(AclEntryPermission.class));
        if(directory)builder.setFlags(AclEntryFlag.FILE_INHERIT,AclEntryFlag.DIRECTORY_INHERIT);
        List<AclEntry> value=List.of(builder.build());
        return new FileAttribute<>() {
            public String name(){return "acl:acl";}
            public List<AclEntry> value(){return value;}
        };
    }
    private void privateNew(Path path,boolean directory)throws IOException {
        // New objects may be owned by the Administrators group when the user
        // launches from an elevated session. Provision ownership and ACL before writing secrets.
        var view=Files.getFileAttributeView(path,AclFileAttributeView.class,NOFOLLOW);
        if(view==null)throw new IOException("Private Windows ACL unavailable");
        if(!view.getOwner().equals(owner))view.setOwner(owner);
        view.setAcl(acl(directory).value());
        assertPrivate(path,directory);
    }
    private void assertPrivate(Path path,boolean directory)throws IOException {
        if((directory?!Files.isDirectory(path,NOFOLLOW):!Files.isRegularFile(path,NOFOLLOW))
                ||!path.toRealPath().equals(path.toAbsolutePath().normalize()))
            throw new IOException("Invalid private Studio state path");
        var view=Files.getFileAttributeView(path,AclFileAttributeView.class,NOFOLLOW);
        if(view==null||!view.getOwner().equals(owner))throw new IOException("Studio state owner mismatch");
        for(var entry:view.getAcl()) {
            if(entry.type()==AclEntryType.ALLOW&&!trusted.contains(entry.principal()))
                throw new IOException("Studio state is not private; refusing credential access");
        }
    }
    private static void cleanEnvironment(Map<String,String> env) {
        Set<String> keep=Set.of("systemroot","windir","systemdrive","temp","tmp","userprofile","localappdata","appdata");
        env.keySet().removeIf(k->!keep.contains(k.toLowerCase(Locale.ROOT)));
    }
}
