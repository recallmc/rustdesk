#include "provider.h"

#include <initguid.h>
#include <credentialprovider.h>
#include <ntsecapi.h>
#include <ntstatus.h>
#include <shlwapi.h>
#include <strsafe.h>
#include <wincred.h>

#include <cstring>

#include <new>
#include <string>

#include "guid.h"
#include "store.h"

namespace {

// Set once LSA has rejected the logon form on this machine: the second attempt then uses the
// workstation-unlock form, which is what a locked session expects anyway.
bool g_use_unlock_form = false;

// A tile image is mandatory for LogonUI to draw a tile, so one is generated at 48x48.
const CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR kTileField = {
    0, CPFT_TILE_IMAGE, const_cast<LPWSTR>(L"Remote unlock tile"), {}};

// Simple lock glyph: a filled rounded square with a white body and shackle.
HBITMAP CreateTileBitmap() {
  const int size = 48;
  BITMAPINFO info = {};
  info.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
  info.bmiHeader.biWidth = size;
  info.bmiHeader.biHeight = -size;  // top-down
  info.bmiHeader.biPlanes = 1;
  info.bmiHeader.biBitCount = 32;
  info.bmiHeader.biCompression = BI_RGB;
  void* bits = nullptr;
  HDC screen = GetDC(nullptr);
  HDC memory = CreateCompatibleDC(screen);
  HBITMAP bitmap = CreateDIBSection(screen, &info, DIB_RGB_COLORS, &bits, nullptr, 0);
  const HGDIOBJ old = SelectObject(memory, bitmap);
  const COLORREF accent = RGB(0x2B, 0x6C, 0xB0);
  const HBRUSH background = CreateSolidBrush(accent);
  const HBRUSH body = CreateSolidBrush(RGB(0xFF, 0xFF, 0xFF));
  RECT canvas = {0, 0, size, size};
  FillRect(memory, &canvas, background);
  // Shackle: an arc drawn with a thick pen.
  const HPEN pen = CreatePen(PS_SOLID, 5, RGB(0xFF, 0xFF, 0xFF));
  const HGDIOBJ old_pen = SelectObject(memory, pen);
  const HGDIOBJ old_brush = SelectObject(memory, GetStockObject(NULL_BRUSH));
  Arc(memory, 12, 8, 36, 30, 36, 20, 12, 20);
  SelectObject(memory, old_brush);
  SelectObject(memory, old_pen);
  DeleteObject(pen);
  // Body.
  RoundRect(memory, 10, 20, 38, 40, 6, 6);
  SelectObject(memory, old);
  DeleteObject(body);
  DeleteObject(background);
  DeleteDC(memory);
  ReleaseDC(nullptr, screen);
  return bitmap;
}

std::wstring LastError() {
  wchar_t* buffer = nullptr;
  const DWORD code = GetLastError();
  FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM, nullptr, code, 0,
                 reinterpret_cast<LPWSTR>(&buffer), 0, nullptr);
  std::wstring text = buffer ? buffer : L"";
  if (buffer) LocalFree(buffer);
  return text + L" (" + std::to_wstring(code) + L")";
}

HRESULT DuplicateString(const std::wstring& source, PWSTR* target) {
  *target = static_cast<PWSTR>(CoTaskMemAlloc((source.size() + 1) * sizeof(wchar_t)));
  if (!*target) return E_OUTOFMEMORY;
  wcscpy_s(*target, source.size() + 1, source.c_str());
  return S_OK;
}

// Packs the logon structure the way LSA expects: the struct first, then the strings it points at.
//
// The logon scenario takes KERB_INTERACTIVE_LOGON; only the unlock scenario carries the LUID that
// KERB_INTERACTIVE_UNLOCK_LOGON adds. Sending the unlock layout to a logon request makes LSA reject
// the whole buffer with STATUS_INVALID_PARAMETER, which LogonUI shows as "参数错误".
HRESULT KerbLogonPack(ULONG message_type, bool with_logon_id, const std::wstring& user,
                      const std::wstring& domain, const std::wstring& password, BYTE** buffer,
                      DWORD* size) {
  const DWORD header_size = with_logon_id ? sizeof(KERB_INTERACTIVE_UNLOCK_LOGON)
                                          : sizeof(KERB_INTERACTIVE_LOGON);
  const DWORD user_bytes = static_cast<DWORD>(user.size() * sizeof(wchar_t));
  const DWORD domain_bytes = static_cast<DWORD>(domain.size() * sizeof(wchar_t));
  const DWORD password_bytes = static_cast<DWORD>(password.size() * sizeof(wchar_t));
  // Exactly what LSA counts: the struct plus the three strings, with no trailing NULs. Adding
  // them (or reporting MaximumLength beyond Length) makes LSA reject the buffer outright.
  *size = header_size + user_bytes + domain_bytes + password_bytes;
  *buffer = static_cast<BYTE*>(CoTaskMemAlloc(*size));
  if (!*buffer) return E_OUTOFMEMORY;
  ZeroMemory(*buffer, *size);

  auto* logon = reinterpret_cast<KERB_INTERACTIVE_LOGON*>(*buffer);
  logon->MessageType = static_cast<KERB_LOGON_SUBMIT_TYPE>(message_type);
  if (with_logon_id) {
    auto* unlock = reinterpret_cast<KERB_INTERACTIVE_UNLOCK_LOGON*>(*buffer);
    unlock->LogonId.LowPart = 0;
    unlock->LogonId.HighPart = 0;
  }

  BYTE* cursor = *buffer + header_size;
  const std::wstring* fields[3] = {&domain, &user, &password};
  UNICODE_STRING* targets[3] = {&logon->LogonDomainName, &logon->UserName, &logon->Password};
  for (int i = 0; i < 3; ++i) {
    const DWORD bytes = static_cast<DWORD>(fields[i]->size() * sizeof(wchar_t));
    targets[i]->Buffer = reinterpret_cast<LPWSTR>(cursor);
    targets[i]->Length = static_cast<USHORT>(bytes);
    targets[i]->MaximumLength = static_cast<USHORT>(bytes);
    memcpy(cursor, fields[i]->c_str(), bytes);
    cursor += bytes;
  }
  return S_OK;
}

// Looks one authentication package up on an existing LSA handle.
ULONG LookupWithHandle(HANDLE lsa, const char* package_name, LONG* status) {
  LSA_STRING name;
  name.Buffer = const_cast<char*>(package_name);
  name.Length = static_cast<USHORT>(strlen(package_name));
  name.MaximumLength = name.Length;
  ULONG package = 0;
  *status = LsaLookupAuthenticationPackage(lsa, &name, &package);
  return package;
}

// LogonUI runs as SYSTEM, so it already holds SeTcbPrivilege; enabling it explicitly costs nothing
// and is required for a trusted LSA handle.
void EnableTcbPrivilege() {
  HANDLE token = nullptr;
  if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token)) return;
  LUID luid = {};
  if (LookupPrivilegeValueW(nullptr, SE_TCB_NAME, &luid)) {
    TOKEN_PRIVILEGES privileges = {};
    privileges.PrivilegeCount = 1;
    privileges.Privileges[0].Luid = luid;
    privileges.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    AdjustTokenPrivileges(token, FALSE, &privileges, sizeof(privileges), nullptr, nullptr);
  }
  CloseHandle(token);
}

// Resolves the package id. The untrusted handle is tried first; when it reports success but a zero
// id -- which is what this machine does -- a trusted handle is asked, and 0 is accepted only as the
// last resort. A failed lookup writes 0xFFFFFFFF, which LogonUI turns into STATUS_NOT_SUPPORTED.
bool ResolveAuthenticationPackage(ULONG* package) {
  LONG status = 0;
  BOOL saw_zero_success = FALSE;

  HANDLE untrusted = nullptr;
  const LONG connect = LsaConnectUntrusted(&untrusted);
  if (connect == 0 && untrusted) {
    const ULONG id = LookupWithHandle(untrusted, "Negotiate", &status);
    LogProvider(L"Negotiate (untrusted) -> %lu (status 0x%08lX)", id,
                static_cast<unsigned long>(status));
    LsaDeregisterLogonProcess(untrusted);
    if (status == 0) {
      if (id != 0) {
        *package = id;
        return true;
      }
      saw_zero_success = TRUE;
    }
  } else {
    LogProvider(L"LsaConnectUntrusted failed: 0x%08lX", static_cast<unsigned long>(connect));
  }

  EnableTcbPrivilege();
  LSA_STRING process_name;
  process_name.Buffer = const_cast<char*>("RustDeskRemoteUnlock");
  process_name.Length = static_cast<USHORT>(strlen(process_name.Buffer));
  process_name.MaximumLength = process_name.Length + 1;
  LSA_OPERATIONAL_MODE mode = 0;
  HANDLE trusted = nullptr;
  const LONG registered = LsaRegisterLogonProcess(&process_name, &trusted, &mode);
  LogProvider(L"LsaRegisterLogonProcess: 0x%08lX", static_cast<unsigned long>(registered));
  if (registered == 0 && trusted) {
    for (const char* name : {"Negotiate", "MSV1_0"}) {
      const ULONG id = LookupWithHandle(trusted, name, &status);
      LogProvider(L"%S (trusted) -> %lu (status 0x%08lX)", name, id,
                  static_cast<unsigned long>(status));
      if (status == 0 && id != 0) {
        LsaDeregisterLogonProcess(trusted);
        *package = id;
        return true;
      }
      if (status == 0 && id == 0) saw_zero_success = TRUE;
    }
    LsaDeregisterLogonProcess(trusted);
  }

  if (saw_zero_success) {
    // Both handles insist the id is 0; that is then the real value, not a failed lookup.
    LogProvider(L"authentication package id is 0, using it as reported");
    *package = 0;
    return true;
  }
  return false;
}

}  // namespace

// ---------------------------------------------------------------------------------------------
// Credential
// ---------------------------------------------------------------------------------------------

class CRemoteUnlockCredential final : public ICredentialProviderCredential2 {
 public:
  CRemoteUnlockCredential(CRemoteUnlockProvider* provider, const std::wstring& sid)
      : provider_(provider), sid_(sid) {
    provider_->AddRef();
  }

  IFACEMETHODIMP QueryInterface(REFIID riid, void** ppv) override {
    if (!ppv) return E_INVALIDARG;
    if (riid == IID_IUnknown || riid == IID_ICredentialProviderCredential ||
        riid == IID_ICredentialProviderCredential2) {
      *ppv = static_cast<ICredentialProviderCredential2*>(this);
      AddRef();
      return S_OK;
    }
    *ppv = nullptr;
    return E_NOINTERFACE;
  }
  IFACEMETHODIMP_(ULONG) AddRef() override { return InterlockedIncrement(&refs_); }
  IFACEMETHODIMP_(ULONG) Release() override {
    const ULONG refs = InterlockedDecrement(&refs_);
    if (refs == 0) delete this;
    return refs;
  }

  IFACEMETHODIMP Advise(ICredentialProviderCredentialEvents* events) override {
    events_ = events;
    return S_OK;
  }
  IFACEMETHODIMP UnAdvise() override {
    events_ = nullptr;
    return S_OK;
  }

  IFACEMETHODIMP SetSelected(BOOL* pbAutoLogon) override {
    if (!pbAutoLogon) return E_INVALIDARG;
    std::wstring user, domain, password;
    const bool pending = ReadPendingSecret(user, domain, password);
    LogProvider(L"SetSelected: pending secret = %s", pending ? L"yes" : L"no");
    *pbAutoLogon = pending ? TRUE : FALSE;
    // Without a pending password the tile must not pretend to sign in.
    return pending ? S_OK : S_FALSE;
  }

  IFACEMETHODIMP SetDeselected() override { return S_OK; }

  IFACEMETHODIMP GetFieldState(DWORD field, CREDENTIAL_PROVIDER_FIELD_STATE* state,
                               CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE* interactive) override {
    if (!state || !interactive) return E_INVALIDARG;
    if (field != 0) return E_INVALIDARG;
    *state = CPFS_DISPLAY_IN_BOTH;
    *interactive = CPFIS_NONE;
    return S_OK;
  }

  IFACEMETHODIMP GetStringValue(DWORD field, PWSTR* value) override {
    if (!value) return E_INVALIDARG;
    if (field != 0) return E_INVALIDARG;
    return DuplicateString(REMOTE_UNLOCK_PROVIDER_NAME, value);
  }

  IFACEMETHODIMP GetBitmapValue(DWORD field, HBITMAP* bitmap) override {
    if (!bitmap) return E_INVALIDARG;
    if (field != 0) return E_INVALIDARG;
    *bitmap = CreateTileBitmap();
    return *bitmap ? S_OK : E_FAIL;
  }

  IFACEMETHODIMP GetSubmitButtonValue(DWORD, DWORD* adjacent_to) override {
    if (!adjacent_to) return E_INVALIDARG;
    *adjacent_to = 0;
    return E_NOTIMPL;  // no submit button: selecting the tile is the action
  }

  IFACEMETHODIMP GetCheckboxValue(DWORD, BOOL*, PWSTR*) override { return E_NOTIMPL; }
  IFACEMETHODIMP GetComboBoxValueCount(DWORD, DWORD*, DWORD*) override { return E_NOTIMPL; }
  IFACEMETHODIMP GetComboBoxValueAt(DWORD, DWORD, PWSTR*) override { return E_NOTIMPL; }
  IFACEMETHODIMP SetStringValue(DWORD, PCWSTR) override { return E_NOTIMPL; }
  IFACEMETHODIMP SetCheckboxValue(DWORD, BOOL) override { return E_NOTIMPL; }
  IFACEMETHODIMP SetComboBoxSelectedValue(DWORD, DWORD) override { return E_NOTIMPL; }
  IFACEMETHODIMP CommandLinkClicked(DWORD) override { return E_NOTIMPL; }

  IFACEMETHODIMP GetSerialization(CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE* response,
                                  CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* serialization,
                                  PWSTR* status_text,
                                  CREDENTIAL_PROVIDER_STATUS_ICON* status_icon) override {
    if (!response || !serialization) return E_INVALIDARG;
    *response = CPGSR_NO_CREDENTIAL_NOT_FINISHED;
    if (status_text) *status_text = nullptr;
    if (status_icon) *status_icon = CPSI_NONE;
    ZeroMemory(serialization, sizeof(*serialization));

    std::wstring user, domain, password;
    if (!ReadPendingSecret(user, domain, password)) {
      LogProvider(L"GetSerialization: nothing pending");
      if (status_text) DuplicateString(L"手机端尚未授权", status_text);
      if (status_icon) *status_icon = CPSI_ERROR;
      return E_FAIL;
    }

    const bool unlock =
        provider_->scenario() == CPUS_UNLOCK_WORKSTATION || g_use_unlock_form;
    LogProvider(L"GetSerialization: logon=%s form", unlock ? L"unlock" : L"interactive");
    BYTE* packed = nullptr;
    DWORD packed_size = 0;
    const HRESULT hr = KerbLogonPack(unlock ? KerbWorkstationUnlockLogon : KerbInteractiveLogon,
                                     unlock, user, domain, password, &packed, &packed_size);
    if (FAILED(hr)) {
      LogProvider(L"KerbLogonPack failed: 0x%08lX", hr);
      return hr;
    }

    ULONG authentication_package = 0;
    // The service resolves this from a context that may hold SeTcbPrivilege; LogonUI's own lookup
    // reports success with 0, which LSA then rejects.
    const bool have_package = ReadPendingPackage(&authentication_package);
    if (!have_package && !ResolveAuthenticationPackage(&authentication_package)) {
      LogProvider(L"GetSerialization: no authentication package, refusing to submit");
      if (status_text) DuplicateString(L"无法获取认证包", status_text);
      if (status_icon) *status_icon = CPSI_ERROR;
      CoTaskMemFree(packed);
      return E_FAIL;
    }
    serialization->ulAuthenticationPackage = authentication_package;
    serialization->clsidCredentialProvider = CLSID_RemoteUnlockProvider;
    serialization->rgbSerialization = packed;
    serialization->cbSerialization = packed_size;
    *response = CPGSR_RETURN_CREDENTIAL_FINISHED;
    LogProvider(L"GetSerialization: submitted %s\\%s (%u bytes, package %lu)", domain.c_str(),
                user.c_str(), packed_size, serialization->ulAuthenticationPackage);
    return S_OK;
  }

  IFACEMETHODIMP ReportResult(NTSTATUS status, NTSTATUS substatus, PWSTR* optional_text,
                              CREDENTIAL_PROVIDER_STATUS_ICON* optional_icon) override {
    LogProvider(L"ReportResult: 0x%08lX / 0x%08lX", static_cast<unsigned long>(status),
                static_cast<unsigned long>(substatus));
    if (optional_text) *optional_text = nullptr;
    if (optional_icon) *optional_icon = CPSI_NONE;
    // 0xC000000D is STATUS_INVALID_PARAMETER: LSA refused the shape of the credential, not the
    // password. Switch the form and keep the password so the retry does not need a new one.
    if (static_cast<unsigned long>(status) == 0xC000000D && !g_use_unlock_form) {
      g_use_unlock_form = true;
      LogProvider(L"ReportResult: invalid parameter, retrying with the unlock form");
      return S_OK;
    }
    ClearPendingSecret();
    return S_OK;
  }

  IFACEMETHODIMP GetUserSid(PWSTR* sid) override {
    if (!sid) return E_INVALIDARG;
    if (sid_.empty()) {
      *sid = nullptr;
      return S_FALSE;
    }
    return DuplicateString(sid_, sid);
  }

 public:
  virtual ~CRemoteUnlockCredential() { provider_->Release(); }

  LONG refs_ = 1;
  CRemoteUnlockProvider* provider_;
  std::wstring sid_;
  ICredentialProviderCredentialEvents* events_ = nullptr;
};

// ---------------------------------------------------------------------------------------------
// Provider
// ---------------------------------------------------------------------------------------------

CRemoteUnlockProvider::CRemoteUnlockProvider() = default;
CRemoteUnlockProvider::~CRemoteUnlockProvider() {
  if (events_) events_->Release();
  if (credential_) credential_->Release();
}

IFACEMETHODIMP CRemoteUnlockProvider::QueryInterface(REFIID riid, void** ppv) {
  if (!ppv) return E_INVALIDARG;
  if (riid == IID_IUnknown || riid == IID_ICredentialProvider) {
    *ppv = static_cast<ICredentialProvider*>(this);
  } else if (riid == IID_ICredentialProviderSetUserArray) {
    *ppv = static_cast<ICredentialProviderSetUserArray*>(this);
  } else {
    *ppv = nullptr;
    return E_NOINTERFACE;
  }
  AddRef();
  return S_OK;
}
IFACEMETHODIMP_(ULONG) CRemoteUnlockProvider::AddRef() { return InterlockedIncrement(&refs_); }
IFACEMETHODIMP_(ULONG) CRemoteUnlockProvider::Release() {
  const ULONG refs = InterlockedDecrement(&refs_);
  if (refs == 0) delete this;
  return refs;
}

IFACEMETHODIMP CRemoteUnlockProvider::SetUsageScenario(CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus,
                                                       DWORD) {
  if (cpus != CPUS_LOGON && cpus != CPUS_UNLOCK_WORKSTATION) return E_NOTIMPL;
  scenario_ = cpus;
  LogProvider(L"SetUsageScenario: %d", static_cast<int>(cpus));
  return S_OK;
}

IFACEMETHODIMP CRemoteUnlockProvider::SetSerialization(
    const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION*) {
  // Only the credential we hand out is supported.
  return E_NOTIMPL;
}

IFACEMETHODIMP CRemoteUnlockProvider::Advise(ICredentialProviderEvents* events, UINT_PTR context) {
  if (events_) events_->Release();
  events_ = events;
  if (events_) events_->AddRef();
  advise_context_ = context;
  return S_OK;
}

IFACEMETHODIMP CRemoteUnlockProvider::UnAdvise() {
  if (events_) {
    events_->Release();
    events_ = nullptr;
  }
  advise_context_ = 0;
  return S_OK;
}

IFACEMETHODIMP CRemoteUnlockProvider::GetFieldDescriptorCount(DWORD* count) {
  if (!count) return E_INVALIDARG;
  *count = 1;
  return S_OK;
}

IFACEMETHODIMP CRemoteUnlockProvider::GetFieldDescriptorAt(
    DWORD index, CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR** descriptor) {
  if (!descriptor) return E_INVALIDARG;
  *descriptor = nullptr;
  if (index != 0) return E_INVALIDARG;
  auto* copy = static_cast<CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR*>(
      CoTaskMemAlloc(sizeof(CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR)));
  if (!copy) return E_OUTOFMEMORY;
  *copy = kTileField;
  const HRESULT hr = SHStrDupW(kTileField.pszLabel, &copy->pszLabel);
  if (FAILED(hr)) {
    CoTaskMemFree(copy);
    return hr;
  }
  *descriptor = copy;
  return S_OK;
}

IFACEMETHODIMP CRemoteUnlockProvider::GetCredentialCount(DWORD* count, DWORD* default_index,
                                                         BOOL* auto_logon) {
  if (!count || !default_index || !auto_logon) return E_INVALIDARG;
  *count = 1;
  *default_index = 0;
  // Sign in without a click only when the phone has already authorised this attempt.
  std::wstring user, domain, password;
  *auto_logon = ReadPendingSecret(user, domain, password) ? TRUE : FALSE;
  LogProvider(L"GetCredentialCount: 1 credential, auto logon = %s",
              *auto_logon ? L"yes" : L"no");
  return S_OK;
}

IFACEMETHODIMP CRemoteUnlockProvider::GetCredentialAt(
    DWORD index, ICredentialProviderCredential** credential) {
  if (!credential) return E_INVALIDARG;
  *credential = nullptr;
  if (index != 0) return E_INVALIDARG;
  if (!credential_) {
    credential_ = new (std::nothrow) CRemoteUnlockCredential(this, user_sid_);
    if (!credential_) return E_OUTOFMEMORY;
  }
  return credential_->QueryInterface(IID_ICredentialProviderCredential,
                                     reinterpret_cast<void**>(credential));
}

IFACEMETHODIMP CRemoteUnlockProvider::SetUserArray(ICredentialProviderUserArray* users) {
  if (!users) return E_INVALIDARG;
  DWORD count = 0;
  if (FAILED(users->GetCount(&count)) || count == 0) return S_OK;
  ICredentialProviderUser* user = nullptr;
  if (FAILED(users->GetAt(0, &user)) || !user) return S_OK;
  PWSTR sid = nullptr;
  if (SUCCEEDED(user->GetSid(&sid)) && sid) {
    user_sid_ = sid;
    CoTaskMemFree(sid);
  }
  user->Release();
  LogProvider(L"SetUserArray: %u user(s), sid=%s", count, user_sid_.c_str());
  return S_OK;
}

// ---------------------------------------------------------------------------------------------
// Module
// ---------------------------------------------------------------------------------------------

class CClassFactory final : public IClassFactory {
 public:
  CClassFactory() = default;
  IFACEMETHODIMP QueryInterface(REFIID riid, void** ppv) override {
    if (!ppv) return E_INVALIDARG;
    if (riid == IID_IUnknown || riid == IID_IClassFactory) {
      *ppv = static_cast<IClassFactory*>(this);
      AddRef();
      return S_OK;
    }
    *ppv = nullptr;
    return E_NOINTERFACE;
  }
  IFACEMETHODIMP_(ULONG) AddRef() override { return InterlockedIncrement(&refs_); }
  IFACEMETHODIMP_(ULONG) Release() override {
    const ULONG refs = InterlockedDecrement(&refs_);
    if (refs == 0) delete this;
    return refs;
  }
  IFACEMETHODIMP CreateInstance(IUnknown* outer, REFIID riid, void** ppv) override {
    if (outer) return CLASS_E_NOAGGREGATION;
    auto* provider = new (std::nothrow) CRemoteUnlockProvider();
    if (!provider) return E_OUTOFMEMORY;
    const HRESULT hr = provider->QueryInterface(riid, ppv);
    provider->Release();
    return hr;
  }
  IFACEMETHODIMP LockServer(BOOL) override { return S_OK; }

 private:
  LONG refs_ = 1;
};

HINSTANCE g_module = nullptr;

extern "C" BOOL WINAPI DllMain(HINSTANCE module, DWORD reason, LPVOID) {
  if (reason == DLL_PROCESS_ATTACH) {
    g_module = module;
    DisableThreadLibraryCalls(module);
    SetProviderModule(module);
  }
  return TRUE;
}

extern "C" HRESULT WINAPI DllGetClassObject(REFCLSID clsid, REFIID riid, void** ppv) {
  if (clsid != CLSID_RemoteUnlockProvider) return CLASS_E_CLASSNOTAVAILABLE;
  LogProvider(L"DllGetClassObject: LogonUI asked for the provider");
  static CClassFactory* factory = new CClassFactory();
  if (!factory) return E_OUTOFMEMORY;
  return factory->QueryInterface(riid, ppv);
}

extern "C" HRESULT WINAPI DllCanUnloadNow() { return S_FALSE; }
