#include "store.h"

#include <dpapi.h>
#include <shlobj.h>
#include <vector>

#include <ctime>

#include <cstdarg>
#include <cstdio>

namespace {

void* g_provider_module = nullptr;

std::wstring LogPath() {
  static std::wstring cached;
  if (!cached.empty()) return cached;
  wchar_t exe[MAX_PATH] = {0};
  if (GetModuleFileNameW(static_cast<HMODULE>(g_provider_module), exe, MAX_PATH) == 0) return L"";
  std::wstring dir(exe);
  const auto slash = dir.find_last_of(L'\\');
  if (slash == std::wstring::npos) return L"";
  dir.resize(slash);
  const std::wstring diagnostics = dir + L"\\diagnostics";
  CreateDirectoryW(diagnostics.c_str(), nullptr);  // fine if it already exists
  cached = diagnostics + L"\\credential-provider.log";
  return cached;
}

std::string Narrow(const wchar_t* text) {
  if (!text) return "";
  const int need = WideCharToMultiByte(CP_UTF8, 0, text, -1, nullptr, 0, nullptr, nullptr);
  if (need <= 1) return "";
  std::string out(static_cast<size_t>(need - 1), '\0');
  WideCharToMultiByte(CP_UTF8, 0, text, -1, out.data(), need, nullptr, nullptr);
  return out;
}

}  // namespace

void SetProviderModule(void* module_handle) { g_provider_module = module_handle; }

void LogProvider(const wchar_t* format, ...) {
  const auto path = LogPath();
  if (path.empty()) return;

  wchar_t line[2048] = {0};
  va_list args;
  va_start(args, format);
  _vsnwprintf_s(line, _countof(line), _TRUNCATE, format, args);
  va_end(args);

  SYSTEMTIME now;
  GetLocalTime(&now);
  char stamped[2300] = {0};
  _snprintf_s(stamped, _countof(stamped), _TRUNCATE, "[%04d-%02d-%02d %02d:%02d:%02d] %s\r\n",
              now.wYear, now.wMonth, now.wDay, now.wHour, now.wMinute, now.wSecond,
              Narrow(line).c_str());

  HANDLE file = CreateFileW(path.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ, nullptr, OPEN_ALWAYS,
                            FILE_ATTRIBUTE_NORMAL, nullptr);
  if (file == INVALID_HANDLE_VALUE) return;
  DWORD written = 0;
  WriteFile(file, stamped, static_cast<DWORD>(strlen(stamped)), &written, nullptr);
  CloseHandle(file);
}

namespace {

bool ReadString(HKEY key, const wchar_t* name, std::wstring& out) {
  wchar_t buffer[512] = {0};
  DWORD bytes = sizeof(buffer) - sizeof(wchar_t);
  DWORD type = 0;
  if (RegQueryValueExW(key, name, nullptr, &type, reinterpret_cast<LPBYTE>(buffer), &bytes) !=
      ERROR_SUCCESS)
    return false;
  if (type != REG_SZ && type != REG_EXPAND_SZ) return false;
  buffer[bytes / sizeof(wchar_t)] = L'\0';
  out.assign(buffer);
  return true;
}

bool ReadU64(HKEY key, const wchar_t* name, unsigned long long& out) {
  DWORD bytes = sizeof(out);
  DWORD type = 0;
  return RegQueryValueExW(key, name, nullptr, &type, reinterpret_cast<LPBYTE>(&out), &bytes) ==
             ERROR_SUCCESS &&
         type == REG_QWORD;
}

bool ReadBlob(HKEY key, const wchar_t* name, std::vector<BYTE>& out) {
  DWORD bytes = 0;
  DWORD type = 0;
  if (RegQueryValueExW(key, name, nullptr, &type, nullptr, &bytes) != ERROR_SUCCESS) return false;
  if (type != REG_BINARY || bytes == 0 || bytes > 64 * 1024) return false;
  out.resize(bytes);
  return RegQueryValueExW(key, name, nullptr, &type, out.data(), &bytes) == ERROR_SUCCESS;
}

}  // namespace

bool ReadPendingSecret(std::wstring& user, std::wstring& domain, std::wstring& password) {
  HKEY key = nullptr;
  if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, REMOTE_UNLOCK_KEY, 0, KEY_READ, &key) != ERROR_SUCCESS) {
    return false;
  }
  std::vector<BYTE> blob;
  unsigned long long expires_at = 0;
  // ExpiresAt is optional so a provider built today still works with a service that predates it.
  const bool have_values = ReadString(key, REMOTE_UNLOCK_VALUE_USER, user) &&
                           ReadString(key, REMOTE_UNLOCK_VALUE_DOMAIN, domain) &&
                           ReadBlob(key, REMOTE_UNLOCK_VALUE_SECRET, blob);
  ReadU64(key, REMOTE_UNLOCK_VALUE_EXPIRES, expires_at);
  RegCloseKey(key);
  if (!have_values) return false;

  // A password left behind by an abandoned attempt must not be usable hours later.
  if (expires_at != 0 &&
      std::time(nullptr) > static_cast<std::time_t>(expires_at)) {
    LogProvider(L"pending secret expired, discarded");
    ClearPendingSecret();
    return false;
  }

  DATA_BLOB in{static_cast<DWORD>(blob.size()), blob.data()};
  DATA_BLOB out{0, nullptr};
  if (!CryptUnprotectData(&in, nullptr, nullptr, nullptr, nullptr, CRYPTPROTECT_LOCAL_MACHINE, &out)) {
    LogProvider(L"CryptUnprotectData failed: %lu", GetLastError());
    return false;
  }
  password.assign(reinterpret_cast<const wchar_t*>(out.pbData), out.cbData / sizeof(wchar_t));
  LocalFree(out.pbData);
  return !password.empty();
}

bool ReadPendingPackage(unsigned long* package) {
  HKEY key = nullptr;
  if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, REMOTE_UNLOCK_KEY, 0, KEY_READ, &key) != ERROR_SUCCESS) {
    return false;
  }
  DWORD value = 0;
  DWORD bytes = sizeof(value);
  DWORD type = 0;
  const LONG result =
      RegQueryValueExW(key, REMOTE_UNLOCK_VALUE_PACKAGE, nullptr, &type,
                       reinterpret_cast<LPBYTE>(&value), &bytes);
  RegCloseKey(key);
  if (result != ERROR_SUCCESS || type != REG_DWORD) return false;
  *package = value;
  LogProvider(L"package from the service: %lu", value);
  return true;
}

void ClearPendingSecret() {
  HKEY key = nullptr;
  if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, REMOTE_UNLOCK_KEY, 0, KEY_SET_VALUE, &key) !=
      ERROR_SUCCESS) {
    return;
  }
  RegDeleteValueW(key, REMOTE_UNLOCK_VALUE_SECRET);
  RegDeleteValueW(key, REMOTE_UNLOCK_VALUE_USER);
  RegDeleteValueW(key, REMOTE_UNLOCK_VALUE_DOMAIN);
  RegCloseKey(key);
}
