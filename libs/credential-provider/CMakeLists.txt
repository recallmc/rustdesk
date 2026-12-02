cmake_minimum_required(VERSION 3.20)
project(remote_unlock_credential_provider LANGUAGES CXX)

# A logon-screen credential provider for the RustDesk service. Built as a 64-bit DLL and registered
# by libs/credential-provider/install.ps1.
add_library(remote_unlock_credential_provider SHARED
  provider.cpp
  store.cpp
  exports.def
)

target_compile_features(remote_unlock_credential_provider PRIVATE cxx_std_17)
target_compile_definitions(remote_unlock_credential_provider PRIVATE
  UNICODE
  _UNICODE
  WIN32_LEAN_AND_MEAN
  NOMINMAX
)
target_link_libraries(remote_unlock_credential_provider PRIVATE
  ole32
  oleaut32
  shlwapi
  advapi32
  crypt32
  secur32
  user32
  gdi32
)

set_target_properties(remote_unlock_credential_provider PROPERTIES
  OUTPUT_NAME "RemoteUnlockProvider"
  PREFIX ""
  MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>"
)

target_compile_options(remote_unlock_credential_provider PRIVATE /W4 /permissive-)
