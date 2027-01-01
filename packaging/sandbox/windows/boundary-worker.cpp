// Fixed child only. Do not link the shell/profile provisioning code into the restricted process.
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <cwchar>
#ifdef OV_HEAP_ONLY
#include "heap-sample.h"
#endif
#pragma comment(lib, "advapi32.lib")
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
    if (!ok) ExitProcess(workerPhase * 100000 + (GetLastError() % 100000));
    (void)phase;
}

// A successful process exit alone is insufficient: check effective token,
// job membership, readable input, rejected writes and an owner-only canary.
static void checkBoundary() {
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
}

#ifndef OV_HEAP_ONLY
static int worker() {
    checkBoundary();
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


#endif

int wmain(int argc, wchar_t** argv) {
#ifdef OV_HEAP_ONLY
    HeapSample sample;
    if (!sample.parse(argc, argv)) return 126;
    checkBoundary();
    return 1000 + sample.percent();
#else
    if (argc != 2) return 126;
    if (wcscmp(argv[1], L"--exit") == 0) return 0;
    if (wcscmp(argv[1], L"--wait") == 0) { Sleep(20000); return 125; }
    if (wcscmp(argv[1], L"--worker") == 0) return worker();
    return 126;
#endif
}
