import io
import tarfile


def native_archive(major, platform):
    """A small archive with the same root/file layout as the real build."""
    result = io.BytesIO()
    with tarfile.open(fileobj=result, mode="w:gz") as tar:
        suffix = ".exe" if platform == "windows-x64" else ""
        version = "1.8.0_402" if major == 8 else f"{major}.0.1"
        for name, contents in [
            ("jdk/release", f'JAVA_VERSION="{version}"\n'.encode()),
            ("jdk/bin/java" + suffix, b"synthetic JVM"),
            ("jdk/bin/javac" + suffix, b"synthetic compiler"),
            ("jdk/lib/test.so", b"synthetic native file"),
        ]:
            item = tarfile.TarInfo(name)
            item.size = len(contents)
            tar.addfile(item, io.BytesIO(contents))
        if platform == "linux-x64":
            sym = tarfile.TarInfo("jdk/lib/test-link.so")
            sym.type = tarfile.SYMTYPE
            sym.linkname = "test.so"
            tar.addfile(sym)
            hard = tarfile.TarInfo("jdk/lib/test-hard.so")
            hard.type = tarfile.LNKTYPE
            hard.linkname = "jdk/lib/test.so"
            tar.addfile(hard)
    return result.getvalue()
