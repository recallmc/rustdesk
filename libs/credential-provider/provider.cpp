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
HRESULT KerbUnlockLogonPack(const KERB_INTERACTIVE_UNLOCK_LOGON& logon, BYTE** buffer,
                            DWORD* size) {
  const DWORD struct_size = sizeof(KERB_INTERACTIVE_UNLOCK_LOGON);
  const DWORD user_bytes = logon.Logon.UserName.Length;
  const DWORD domain_bytes = logon.Logon.LogonDomainName.Length;
  const DWORD password_bytes = logon.Logon.Password.Length;
  *size = struct_size + user_bytes + domain_bytes + password_bytes + 3 * sizeof(wchar_t);
  *buffer = static_cast<BYTE*>(CoTaskMemAlloc(*size));
  if (!*buffer) return E_OUTOFMEMORY;

  auto* packed = reinterpret_cast<KERB_INTERACTIVE_UNLOCK_LOGON*>(*buffer);
  *packed = logon;
  BYTE* cursor = *buffer + struct_size;

  packed->Logon.UserName.Buffer = reinterpret_cast<LPWSTR>(cursor);
  packed->Logon.UserName.Length = static_cast<USHORT>(user_bytes);
  packed->Logon.UserName.MaximumLength = static_cast<USHORT>(user_bytes + sizeof(wchar_t));
  memcpy(cursor, logon.Logon.UserName.Buffer, user_bytes);
  cursor += user_bytes + sizeof(wchar_t);

  packed->Logon.LogonDomainName.Buffer = reinterpret_cast<LPWSTR>(cursor);
  packed->Logon.LogonDomainName.Length = static_cast<USHORT>(domain_bytes);
  packed->Logon.LogonDomainName.MaximumLength = static_cast<USHORT>(domain_bytes + sizeof(wchar_t));
  memcpy(cursor, logon.Logon.LogonDomainName.Buffer, domain_bytes);
  cursor += domain_bytes + sizeof(wchar_t);

  packed->Logon.Password.Buffer = reinterpret_cast<LPWSTR>(cursor);
  packed->Logon.Password.Length = static_cast<USHORT>(password_bytes);
  packed->Logon.Password.MaximumLength = static_cast<USHORT>(password_bytes + sizeof(wchar_t));
  memcpy(cursor, logon.Logon.Password.Buffer, password_bytes);
  return S_OK;
}

// Looks one authentication package up by name, reporting why it failed.
ULONG LookupPackage(const char* package_name, LONG* status) {
  HANDLE lsa = nullptr;
  LONG connect_status = LsaConnectUntrusted(&lsa);
  if (connect_status != 0 || !lsa) {
    *status = connect_status;
    return 0;
  }
  LSA_STRING name;
  name.Buffer = const_cast<char*>(package_name);
  name.Length = static_cast<USHORT>(strlen(package_name));
  name.MaximumLength = name.Length;
  ULONG package = 0;
  const LONG lookup_status = LsaLookupAuthenticationPackage(lsa, &name, &package);
  LsaDeregisterLogonProcess(lsa);
  *status = lookup_status;
  return package;
}

// Negotiate first, MSV1_0 as a fallback. The package number is whatever LSA reports -- 0 is a
// valid id on some machines -- so success is decided by the status, never by the number. A failed
// lookup writes 0xFFFFFFFF, which LogonUI turns into STATUS_NOT_SUPPORTED if it is passed on.
bool ResolveAuthenticationPackage(ULONG* package) {
  LONG status = 0;
  ULONG candidate = LookupPackage("Negotiate", &status);
  LogProvider(L"package Negotiate -> %lu (status 0x%08lX)", candidate,
              static_cast<unsigned long>(status));
  if (status == 0) {
    *package = candidate;
    return true;
  }
  candidate = LookupPackage("MSV1_0", &status);
  LogProvider(L"package MSV1_0 -> %lu (status 0x%08lX)", candidate,
              static_cast<unsigned long>(status));
  if (status == 0) {
    *package = candidate;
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

    const bool unlock = provider_->scenario() == CPUS_UNLOCK_WORKSTATION;
    KERB_INTERACTIVE_UNLOCK_LOGON logon = {};
    logon.Logon.MessageType = unlock ? KerbWorkstationUnlockLogon : KerbInteractiveLogon;
    logon.Logon.UserName.Buffer = const_cast<LPWSTR>(user.c_str());
    logon.Logon.UserName.Length = static_cast<USHORT>(user.size() * sizeof(wchar_t));
    logon.Logon.UserName.MaximumLength = logon.Logon.UserName.Length + sizeof(wchar_t);
    logon.Logon.LogonDomainName.Buffer = const_cast<LPWSTR>(domain.c_str());
    logon.Logon.LogonDomainName.Length = static_cast<USHORT>(domain.size() * sizeof(wchar_t));
    logon.Logon.LogonDomainName.MaximumLength = logon.Logon.LogonDomainName.Length + sizeof(wchar_t);
    logon.Logon.Password.Buffer = const_cast<LPWSTR>(password.c_str());
    logon.Logon.Password.Length = static_cast<USHORT>(password.size() * sizeof(wchar_t));
    logon.Logon.Password.MaximumLength = logon.Logon.Password.Length + sizeof(wchar_t);
    logon.LogonId.LowPart = 0;
    logon.LogonId.HighPart = 0;

    BYTE* packed = nullptr;
    DWORD packed_size = 0;
    const HRESULT hr = KerbUnlockLogonPack(logon, &packed, &packed_size);
    if (FAILED(hr)) {
      LogProvider(L"KerbUnlockLogonPack failed: 0x%08lX", hr);
      return hr;
    }

    ULONG authentication_package = 0;
    if (!ResolveAuthenticationPackage(&authentication_package)) {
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
    // One shot: the password must not survive this attempt.
    ClearPendingSecret();
    return S_OK;
  }

  IFACEMETHODIMP ReportResult(NTSTATUS status, NTSTATUS substatus, PWSTR* optional_text,
                              CREDENTIAL_PROVIDER_STATUS_ICON* optional_icon) override {
    LogProvider(L"ReportResult: 0x%08lX / 0x%08lX", static_cast<unsigned long>(status),
                static_cast<unsigned long>(substatus));
    if (optional_text) *optional_text = nullptr;
    if (optional_icon) *optional_icon = CPSI_NONE;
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
