#pragma once

#include <windows.h>
#include <charconv>
#include <cstring>
#include <memory>
#include <string>

namespace EDR {

class DemoProcess {
    using Handle = std::unique_ptr<void, decltype(&CloseHandle)>;

    Handle stop_{nullptr, &CloseHandle};
    Handle child_{nullptr, &CloseHandle};
    DWORD pid_ = 0;

    static std::wstring EventName(DWORD parentPid, const wchar_t* suffix) {
        return L"Local\\CybersecurIT.EdrDemo." + std::to_wstring(parentPid) + suffix;
    }

public:
    ~DemoProcess() {
        if (stop_) SetEvent(stop_.get());
        if (child_) WaitForSingleObject(child_.get(), 2000);
    }

    DWORD Id() const { return pid_; }

    DWORD Start() {
        const DWORD parentPid = GetCurrentProcessId();
        const auto readyName = EventName(parentPid, L".Ready");
        const auto stopName = EventName(parentPid, L".Stop");

        SetLastError(ERROR_SUCCESS);
        const Handle ready(CreateEventW(nullptr, TRUE, FALSE, readyName.c_str()), &CloseHandle);
        const DWORD readyError = GetLastError();
        if (!ready || readyError == ERROR_ALREADY_EXISTS) return readyError;

        SetLastError(ERROR_SUCCESS);
        Handle stop(CreateEventW(nullptr, TRUE, FALSE, stopName.c_str()), &CloseHandle);
        const DWORD stopError = GetLastError();
        if (!stop || stopError == ERROR_ALREADY_EXISTS) return stopError;

        std::wstring imagePath(32768, L'\0');
        const DWORD length = GetModuleFileNameW(nullptr, imagePath.data(),
            static_cast<DWORD>(imagePath.size()));
        if (length == 0) return GetLastError();
        if (length >= imagePath.size()) return ERROR_INSUFFICIENT_BUFFER;
        imagePath.resize(length);

        std::wstring command = L"\"" + imagePath + L"\" --demo-worker " +
            std::to_wstring(parentPid);
        STARTUPINFOW startup = {};
        startup.cb = sizeof(startup);
        PROCESS_INFORMATION process = {};
        if (!CreateProcessW(imagePath.c_str(), command.data(), nullptr, nullptr,
            FALSE, 0, nullptr, nullptr, &startup, &process)) {
            return GetLastError();
        }

        CloseHandle(process.hThread);
        child_.reset(process.hProcess);
        stop_.reset(stop.release());

        const HANDLE startupEvents[] = {child_.get(), ready.get()};
        const DWORD wait = WaitForMultipleObjects(2, startupEvents, FALSE, 5000);
        if (wait == WAIT_FAILED) return GetLastError();
        if (wait == WAIT_TIMEOUT) return ERROR_TIMEOUT;
        if (wait != WAIT_OBJECT_0 + 1) return ERROR_PROCESS_ABORTED;

        pid_ = process.dwProcessId;
        return ERROR_SUCCESS;
    }

    static int RunWorker(const char* value) {
        DWORD parentPid = 0;
        const char* end = value + std::strlen(value);
        const auto parsed = std::from_chars(value, end, parentPid);
        if (parsed.ec != std::errc{} || parsed.ptr != end || parentPid == 0) return 1;

        const Handle parent(OpenProcess(SYNCHRONIZE, FALSE, parentPid), &CloseHandle);
        if (!parent) return 1;
        const Handle stop(OpenEventW(SYNCHRONIZE, FALSE,
            EventName(parentPid, L".Stop").c_str()), &CloseHandle);
        const Handle ready(OpenEventW(EVENT_MODIFY_STATE, FALSE,
            EventName(parentPid, L".Ready").c_str()), &CloseHandle);
        if (!stop || !ready || !SetEvent(ready.get())) return 1;

        const HANDLE lifetimeEvents[] = {stop.get(), parent.get()};
        return WaitForMultipleObjects(2, lifetimeEvents, FALSE, INFINITE) == WAIT_FAILED ? 1 : 0;
    }
};

} // namespace EDR
