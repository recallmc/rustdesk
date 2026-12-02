// GUIDs shared by the provider, its registration and the Rust side that points LogonUI at it.
#pragma once

#include <guiddef.h>

// {7F3C1B2A-9E44-4A51-9B0A-2D6C8E1F4A77}
// Keep in sync with src/platform/windows.rs (REMOTE_UNLOCK_PROVIDER_GUID).
DEFINE_GUID(CLSID_RemoteUnlockProvider,
            0x7f3c1b2a, 0x9e44, 0x4a51, 0x9b, 0x0a, 0x2d, 0x6c, 0x8e, 0x1f, 0x4a, 0x77);

// Human readable name shown in the logon screen tile.
#define REMOTE_UNLOCK_PROVIDER_NAME L"远程解锁 (RustDesk)"
