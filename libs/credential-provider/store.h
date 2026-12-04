// Where the service leaves a password for the provider, and how it is protected.
//
// The provider runs inside LogonUI as SYSTEM, so it can read a machine-scoped DPAPI blob that
// nobody else can open. The layout is shared with the Rust side
// (src/platform/windows.rs, write_remote_unlock_secret / clear_remote_unlock_secret).
#pragma once

#include <windows.h>
#include <string>

#define REMOTE_UNLOCK_KEY L"SOFTWARE\\RustDesk\\RemoteUnlock"
#define REMOTE_UNLOCK_VALUE_USER L"User"
#define REMOTE_UNLOCK_VALUE_DOMAIN L"Domain"
#define REMOTE_UNLOCK_VALUE_SECRET L"Secret"  // REG_BINARY, CryptProtectData(CRYPTPROTECT_LOCAL_MACHINE)
#define REMOTE_UNLOCK_VALUE_EXPIRES L"ExpiresAt"  // REG_QWORD, unix seconds
#define REMOTE_UNLOCK_VALUE_PACKAGE L"PackageId"  // REG_DWORD, resolved by the service
#define REMOTE_UNLOCK_VALUE_DOMAIN_OVERRIDE L"DomainOverride"

// Module the DLL was loaded as, so the log lands next to it and not in LogonUI's own folder.
void SetProviderModule(void* module_handle);

// Appends one line to <dll dir>\diagnostics\credential-provider.log.
// Hosts without that directory simply lose the message: logging must never break a logon.
void LogProvider(const wchar_t* format, ...);

// Reads the password the service left behind. Returns false when nothing is pending.
bool ReadPendingSecret(std::wstring& user, std::wstring& domain, std::wstring& password);

// Reads the authentication package id the service resolved, if it left one.
bool ReadPendingPackage(unsigned long* package);

// Removes the pending password, so a submitted or abandoned attempt cannot be replayed.
void ClearPendingSecret();
