// A logon-screen tile that signs in with the password the RustDesk service left behind.
//
// Why this exists: typing the password through injected keystrokes depends on LogonUI happening to
// show a focused text field, which Windows does not guarantee on a machine that signs in with
// Windows Hello. A credential provider is the documented way to hand Windows a credential: the tile
// is rendered by LogonUI, and the password is delivered through GetSerialization, so nothing is
// typed and no field has to have the focus.
#pragma once

#include <credentialprovider.h>
#include <windows.h>

#include <string>

class CRemoteUnlockCredential;

class CRemoteUnlockProvider final : public ICredentialProvider,
                                    public ICredentialProviderSetUserArray {
 public:
  CRemoteUnlockProvider();

  // IUnknown
  IFACEMETHODIMP QueryInterface(REFIID riid, void** ppv) override;
  IFACEMETHODIMP_(ULONG) AddRef() override;
  IFACEMETHODIMP_(ULONG) Release() override;

  // ICredentialProvider
  IFACEMETHODIMP SetUsageScenario(CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus,
                                  DWORD dwFlags) override;
  IFACEMETHODIMP SetSerialization(const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* pcpcs) override;
  IFACEMETHODIMP Advise(ICredentialProviderEvents* pcpe, UINT_PTR upAdviseContext) override;
  IFACEMETHODIMP UnAdvise() override;
  IFACEMETHODIMP GetFieldDescriptorCount(DWORD* pdwCount) override;
  IFACEMETHODIMP GetFieldDescriptorAt(DWORD dwIndex,
                                      CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR** ppcpfd) override;
  IFACEMETHODIMP GetCredentialCount(DWORD* pdwCount, DWORD* pdwDefault,
                                    BOOL* pbAutoLogonWithDefault) override;
  IFACEMETHODIMP GetCredentialAt(DWORD dwIndex,
                                 ICredentialProviderCredential** ppcpc) override;

  // ICredentialProviderSetUserArray
  IFACEMETHODIMP SetUserArray(ICredentialProviderUserArray* users) override;

  // Used by the credential to find out whose tile it is.
  const std::wstring& TargetUserSid() const { return user_sid_; }
  CREDENTIAL_PROVIDER_USAGE_SCENARIO scenario() const { return scenario_; }

 private:
  ~CRemoteUnlockProvider();

  LONG refs_ = 1;
  CREDENTIAL_PROVIDER_USAGE_SCENARIO scenario_ = CPUS_INVALID;
  ICredentialProviderEvents* events_ = nullptr;
  UINT_PTR advise_context_ = 0;
  std::wstring user_sid_;
  CRemoteUnlockCredential* credential_ = nullptr;
};
