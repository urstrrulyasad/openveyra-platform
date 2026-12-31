"""Native cBPF validation in a disposable child. Does not change host policy."""
import pathlib
import platform
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
PROBE = r"""
import ctypes, errno, os, socket, struct, sys
class Insn(ctypes.Structure):
    _fields_=[("code",ctypes.c_ushort),("jt",ctypes.c_ubyte),("jf",ctypes.c_ubyte),("k",ctypes.c_uint32)]
class Program(ctypes.Structure):
    _fields_=[("len",ctypes.c_ushort),("filter",ctypes.POINTER(Insn))]
data=open(sys.argv[1],"rb").read()
assert len(data)%ctypes.sizeof(Insn)==0
arr=(Insn*(len(data)//ctypes.sizeof(Insn))).from_buffer_copy(data)
p=Program(len(arr),arr)
libc=ctypes.CDLL(None,use_errno=True)
assert libc.prctl(38,1,0,0,0)==0, ctypes.get_errno()
assert libc.prctl(22,2,ctypes.byref(p),0,0)==0, ctypes.get_errno()
assert os.getpid()>0
try:
    socket.socket(socket.AF_INET,socket.SOCK_STREAM)
except OSError as ex:
    assert ex.errno==errno.EPERM
else:
    raise AssertionError("network syscall allowed")
assert libc.unshare(0x40000000)==-1 and ctypes.get_errno()==errno.EPERM
# Ordinary local fork and IPC remain available inside the sandbox namespace.
pid=os.fork()
if pid==0:
    os._exit(0)
assert os.waitpid(pid,0)[1]==0
a,b=socket.socketpair()
a.send(b"x")
assert b.recv(1)==b"x"
a.close(); b.close()
print("seccomp denial/allow checks passed")
"""


@unittest.skipUnless(sys.platform == "linux" and platform.machine() == "x86_64" and shutil.which("cc"), "Linux x64 C compiler required")
class SandboxFilterTest(unittest.TestCase):
    def test_actual_filter_in_child(self):
        with tempfile.TemporaryDirectory() as path:
            directory = pathlib.Path(path)
            exe = directory / "filter"
            subprocess.run(["cc", "-std=c11", "-D_GNU_SOURCE", "-O2", "-Wall", "-Wextra", "-Werror",
                            str(ROOT / "packaging/sandbox/seccomp-filter.c"), "-o", str(exe)], check=True)
            policy = directory / "policy"
            policy.write_bytes(subprocess.check_output([str(exe)]))
            result = subprocess.run([sys.executable, "-c", PROBE, str(policy)], capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("seccomp denial/allow checks passed", result.stdout)


if __name__ == "__main__":
    unittest.main()
