// Native boundary qualification, not a general-purpose command launcher.
// The sole worker is a private copy of this binary with fixed arguments.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <userenv.h>
#include <shlobj.h>
#include <sddl.h>
#include <objbase.h>
#include <cstdio>
#include <string>
#include <vector>
#include <filesystem>
#include <stdexcept>
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "userenv.lib")
#pragma comment(lib, "shell32.lib")
namespace fs = std::filesystem;

struct Handle {
    HANDLE value;
    explicit Handle(HANDLE h = nullptr) : value(h) {}
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
    ~Handle() { if (value && value != INVALID_HANDLE_VALUE) CloseHandle(value); }
};

// Workers inherit no output handles. Report only a bounded phase and Win32
// error through the exit code, never paths, arguments or environment data.
static DWORD workerPhase = 0;
static void require(bool ok, const char* phase) {
    if (!ok) {
        const DWORD error = GetLastError();
        if (workerPhase) ExitProcess(workerPhase * 100000 + (error % 100000));
        std::fprintf(stderr, "AppContainer check refused at %s (Windows %lu)\n", phase, error);
        throw std::runtime_error(phase);
    }
}

struct Profile {
    std::wstring name;
    PSID sid = nullptr;
    Profile() {
        GUID id{};
        wchar_t text[40]{};
        require(SUCCEEDED(CoCreateGuid(&id)) && StringFromGUID2(id, text, 40) > 0, "profile id");
        name = L"OpenVeyra.Check." + std::wstring(text + 1, 36);
        HRESULT result = CreateAppContainerProfile(name.c_str(), L"OpenVeyra boundary check",
            L"Disposable no-capability worker", nullptr, 0, &sid);
        require(result == S_OK && sid, "new private profile");
    }
    Profile(const Profile&) = delete;
    bool remove() {
        if (!sid) return true;
        FreeSid(sid);
        sid = nullptr;
        return SUCCEEDED(DeleteAppContainerProfile(name.c_str()));
    }
    ~Profile() { remove(); }
};

struct Descriptor {
    PSECURITY_DESCRIPTOR sd = nullptr;
    SECURITY_ATTRIBUTES attrs{sizeof(SECURITY_ATTRIBUTES), nullptr, FALSE};
    explicit Descriptor(const std::wstring& rules) {
        require(ConvertStringSecurityDescriptorToSecurityDescriptorW(rules.c_str(), SDDL_REVISION_1,
            &sd, nullptr) != FALSE, "security descriptor");
        attrs.lpSecurityDescriptor = sd;
    }
    Descriptor(const Descriptor&) = delete;
    ~Descriptor() { LocalFree(sd); }
};

static std::wstring sidText(PSID sid) {
    LPWSTR text = nullptr;
    require(ConvertSidToStringSidW(sid, &text) != FALSE, "profile SID");
    std::wstring result(text);
    LocalFree(text);
    return result;
}

static void fixture(const fs::path& path, Descriptor& acl) {
    Handle file(CreateFileW(path.c_str(), GENERIC_WRITE, 0, &acl.attrs, CREATE_NEW,
        FILE_ATTRIBUTE_NORMAL, nullptr));
    DWORD written = 0;
    require(file.value != INVALID_HANDLE_VALUE &&
        WriteFile(file.value, "OV", 2, &written, nullptr) && written == 2, "fixture");
}

// A successful process exit alone is insufficient: check effective token,
// job membership, readable input, rejected writes and an owner-only canary.
static int worker() {
    workerPhase = 1;
    Handle token;
    require(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token.value) != FALSE, "token");
    workerPhase = 2;
    DWORD app = 0, size = 0;
    require(GetTokenInformation(token.value, TokenIsAppContainer, &app, sizeof(app), &size)
        && app == 1, "AppContainer token");
    workerPhase = 3;
    TOKEN_GROUPS capabilities{};
    require(GetTokenInformation(token.value, TokenCapabilities, &capabilities, sizeof(capabilities), &size)
        && capabilities.GroupCount == 0, "empty capabilities");
    workerPhase = 4;
    BOOL inJob = FALSE;
    require(IsProcessInJob(GetCurrentProcess(), nullptr, &inJob) && inJob, "job membership");
    workerPhase = 5;
    wchar_t secret[32]{};
    require(GetEnvironmentVariableW(L"OV_SANDBOX_SYNTHETIC", secret, 32) == 0
        && GetLastError() == ERROR_ENVVAR_NOT_FOUND, "empty inherited environment");
    workerPhase = 6;
    Handle input(CreateFileW(L"input.dat", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr, OPEN_EXISTING, 0, nullptr));
    char bytes[2]{};
    DWORD count = 0;
    require(input.value != INVALID_HANDLE_VALUE && ReadFile(input.value, bytes, 2, &count, nullptr)
        && count == 2 && bytes[0] == 'O' && bytes[1] == 'V', "allowed input");
    workerPhase = 7;
    Handle write(CreateFileW(L"input.dat", GENERIC_WRITE, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr));
    require(write.value == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED, "read-only input");
    workerPhase = 8;
    Handle denied(CreateFileW(L"private.dat", GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr));
    require(denied.value == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED, "private file denial");
    // The independent child policy must reject a second instance before it starts.
    workerPhase = 9;
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION pi{};
    wchar_t args[] = L"check.exe --exit";
    if (CreateProcessW(L".\\check.exe", args, nullptr, nullptr, FALSE, 0, nullptr, nullptr, &startup, &pi)) {
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return 45;
    }
    const DWORD deniedReason = GetLastError();
    require(deniedReason == ERROR_ACCESS_DENIED || deniedReason == ERROR_CHILD_PROCESS_BLOCKED,
        "child process restriction");
    return 0;
}

struct Attributes {
    std::vector<unsigned char> bytes;
    LPPROC_THREAD_ATTRIBUTE_LIST list = nullptr;
    Attributes() {
        SIZE_T length = 0;
        InitializeProcThreadAttributeList(nullptr, 3, 0, &length);
        require(length != 0, "attribute size");
        bytes.resize(length);
        list = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(bytes.data());
        require(InitializeProcThreadAttributeList(list, 3, 0, &length) != FALSE, "attributes");
    }
    ~Attributes() { DeleteProcThreadAttributeList(list); }
};

static DWORD run(const fs::path& folder, PSID container, bool timeoutTest) {
    Handle job(CreateJobObjectW(nullptr, nullptr));
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_ACTIVE_PROCESS |
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_JOB_MEMORY;
    limits.BasicLimitInformation.ActiveProcessLimit = 1;
    limits.JobMemoryLimit = 128u * 1024 * 1024;
    require(job.value && SetInformationJobObject(job.value, JobObjectExtendedLimitInformation,
        &limits, sizeof(limits)), "job limits");
    SECURITY_CAPABILITIES caps{};
    caps.AppContainerSid = container;
    Attributes attrs;
    require(UpdateProcThreadAttribute(attrs.list, 0, PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
        &caps, sizeof(caps), nullptr, nullptr) != FALSE, "security capabilities");
    require(UpdateProcThreadAttribute(attrs.list, 0, PROC_THREAD_ATTRIBUTE_JOB_LIST,
        &job.value, sizeof(HANDLE), nullptr, nullptr) != FALSE, "creation-time job");
    DWORD restrictions = PROCESS_CREATION_CHILD_PROCESS_RESTRICTED;
    require(UpdateProcThreadAttribute(attrs.list, 0, PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY,
        &restrictions, sizeof(restrictions), nullptr, nullptr) != FALSE, "child process policy");
    STARTUPINFOEXW si{};
    si.StartupInfo.cb = sizeof(si);
    si.lpAttributeList = attrs.list;
    PROCESS_INFORMATION pi{};
    std::wstring command = timeoutTest ? L"check.exe --wait" : L"check.exe --worker";
    wchar_t windows[MAX_PATH]{};
    UINT length = GetWindowsDirectoryW(windows, MAX_PATH);
    require(length > 0 && length < MAX_PATH, "Windows directory");
    // AppContainer setup on Server 2022 needs LOCALAPPDATA to locate its
    // per-user profile. Resolve the known folder, never copy the host env.
    PWSTR local = nullptr;
    require(SUCCEEDED(SHGetKnownFolderPath(FOLDERID_LocalAppData, 0, nullptr, &local))
        && local, "local app data");
    std::wstring env = L"LOCALAPPDATA=" + std::wstring(local);
    CoTaskMemFree(local);
    env.push_back(0);
    env += L"PATH=" + std::wstring(windows) + L"\\System32";
    env.push_back(0);
    env += L"SystemRoot=" + std::wstring(windows);
    env.push_back(0); // data() supplies the second NUL.
    require(CreateProcessW((folder / L"check.exe").c_str(), command.data(), nullptr, nullptr, FALSE,
        EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW,
        env.data(), folder.c_str(), &si.StartupInfo, &pi) != FALSE, "confined process");
    Handle process(pi.hProcess), thread(pi.hThread);
    BOOL member = FALSE;
    require(IsProcessInJob(process.value, job.value, &member) && member, "correct job");
    DWORD wait = WaitForSingleObject(process.value, timeoutTest ? 1000 : 15000);
    if (wait == WAIT_TIMEOUT) {
        require(TerminateJobObject(job.value, 124) && WaitForSingleObject(process.value, 5000) == WAIT_OBJECT_0,
            "timeout cleanup");
    } else require(wait == WAIT_OBJECT_0 && !timeoutTest, "worker completion");
    DWORD code = 0;
    require(GetExitCodeProcess(process.value, &code) != FALSE, "worker status");
    return code;
}

int wmain(int argc, wchar_t** argv) {
    try {
        if (argc != 2) return 126;
        const std::wstring mode(argv[1]);
        if (mode == L"--exit") return 0;
        if (mode == L"--wait") { Sleep(20000); return 125; }
        if (mode == L"--worker") return worker();
        if (mode != L"--self-test") return 126;
        Profile profile;
        fs::path folder = fs::temp_directory_path() / profile.name;
        const std::wstring owner = L"D:P(A;;FA;;;OW)(A;;FA;;;SY)";
        Descriptor shared(owner + L"(A;;GRGX;;;" + sidText(profile.sid) + L")");
        Descriptor privateOnly(owner);
        require(CreateDirectoryW(folder.c_str(), &shared.attrs) != FALSE, "private directory");
        struct Cleanup {
            fs::path dir;
            ~Cleanup() {
                for (const auto* file : {L"check.exe", L"input.dat", L"private.dat"})
                    DeleteFileW((dir / file).c_str());
                RemoveDirectoryW(dir.c_str());
            }
        } cleanup{folder};
        wchar_t self[MAX_PATH]{};
        DWORD length = GetModuleFileNameW(nullptr, self, MAX_PATH);
        require(length && length < MAX_PATH, "module path");
        const auto executable = folder / L"check.exe";
        require(CopyFileW(self, executable.c_str(), TRUE) != FALSE, "worker copy");
        require(SetFileSecurityW(executable.c_str(), DACL_SECURITY_INFORMATION |
            PROTECTED_DACL_SECURITY_INFORMATION, shared.sd) != FALSE, "worker ACL");
        fixture(folder / L"input.dat", shared);
        fixture(folder / L"private.dat", privateOnly);
        require(SetEnvironmentVariableW(L"OV_SANDBOX_SYNTHETIC", L"test-only") != FALSE, "marker");
        DWORD code = run(folder, profile.sid, false);
        if (code) std::fprintf(stderr, "Unexpected worker status %lu\n", code);
        require(code == 0, "confined checks");
        require(run(folder, profile.sid, true) == 124, "deadline");
        require(profile.remove(), "profile removal");
        std::puts("PASS: AppContainer, no capabilities, job, private file, read-only input, environment and timeout");
        return 0;
    } catch (...) {
        return 126;
    }
}
