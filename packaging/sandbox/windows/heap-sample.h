#pragma once
#include <cstdint>
#include <cwchar>
#include <string>

// No free-form text leaves this parser. All operands fit after multiplication by 100.
struct HeapSample {
    std::uint64_t used = 0;
    std::uint64_t limit = 0;

    static bool number(const wchar_t* text, std::uint64_t& value) {
        if (!text || !*text || (*text == L'0' && text[1])) return false;
        value = 0;
        for (unsigned i = 0; text[i]; ++i) {
            if (i >= 16 || text[i] < L'0' || text[i] > L'9') return false;
            value = value * 10 + (text[i] - L'0');
        }
        return value <= 9007199254740991ULL;
    }
    bool parse(int argc, wchar_t** argv) {
        return argc == 4 && std::wcscmp(argv[1], L"--heap") == 0 &&
            number(argv[2], used) && number(argv[3], limit) && limit && used <= limit;
    }
    int percent() const { return static_cast<int>((used * 100ULL) / limit); }
    std::wstring commandLine() const {
        return L"boundary-worker.exe --heap " + std::to_wstring(used) + L" " + std::to_wstring(limit);
    }
};
