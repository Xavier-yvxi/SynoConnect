// IpcClient.h
// Native Windows C++ IPC & Credential client matching docs/protocol.md §4,
// src/Protocol/IpcPipe.cs, and src/Protocol/CredentialStore.cs.
// Uses Windows DPAPI (CryptUnprotectData) and CNG HMAC-SHA256 (BCrypt).

#pragma once

#include <windows.h>
#include <cstdint>
#include <string>
#include <vector>

namespace BtProximity::CP
{
    constexpr size_t   kIpcKeyLen             = 32;
    constexpr size_t   kIpcFrameMax           = 16 + 1024 + 32; // Header(16) + MaxPayload(1024) + Mac(32)
    constexpr size_t   kCredMaxFieldBytes     = 1024;
    constexpr DWORD    kIpcHeartbeatTimeoutMs = 8000;           // Service sends heartbeat every 2s
    constexpr wchar_t  kDefaultPipe[]         = L"\\\\.\\pipe\\BtProximity.Ipc.v1";
    constexpr wchar_t  kIpcKeyFileName[]      = L"ipc.bin";
    constexpr wchar_t  kCredFileName[]        = L"credentials.bin";
    constexpr wchar_t  kLsaCredKeyName[]      = L"L$BtProximity.Cred.v1";

    enum class IpcDecodeError : uint8_t
    {
        None = 0,
        BadLength,
        BadVersion,
        TooLarge,
        BadMac,
        Stale,
        Replay,
        Timeout,
        Disconnected,
    };

    struct IpcDecodedMessage
    {
        uint8_t type = 0;
        uint32_t seq = 0;
        int64_t timestampMs = 0;
        std::vector<uint8_t> payload;
    };

    struct UnlockCredential
    {
        std::wstring domain;
        std::wstring username;
        std::wstring password;

        void Clear() noexcept
        {
            if (!domain.empty())   { SecureZeroMemory(domain.data(), domain.size() * sizeof(wchar_t)); domain.clear(); }
            if (!username.empty()) { SecureZeroMemory(username.data(), username.size() * sizeof(wchar_t)); username.clear(); }
            if (!password.empty()) { SecureZeroMemory(password.data(), password.size() * sizeof(wchar_t)); password.clear(); }
        }

        ~UnlockCredential() noexcept { Clear(); }
    };

    // Resolves %ProgramData%\BtProximity\<fileName> using SHGetKnownFolderPath(FOLDERID_ProgramData).
    // Falls back to C:\ProgramData\BtProximity\<fileName> if KnownFolder lookup fails.
    bool GetBtProximityDataPath(const wchar_t* fileName, std::wstring& outPath) noexcept;

    // Loads and DPAPI-unprotects the 32-byte IPC key from ipc.bin (entropy "BtProximity.ipc.v1").
    // Rejects reparse points, non-disk files, and (when requireRestrictedAcl is true) files whose
    // owner/DACL is not restricted to LocalSystem and BuiltinAdministrators.
    // Never logs the key. Returns false if missing, unreadable, wrong length, or corrupted.
    bool LoadIpcKey(const wchar_t* path, std::vector<uint8_t>& outKey, bool requireRestrictedAcl = true) noexcept;

    // Decodes plaintext credential bytes (ver(1)=1 | dLen(2 BE) | uLen(2 BE) | pLen(2 BE) | UTF-16LE fields).
    bool DecodeCredentialPlain(const uint8_t* data, size_t len, UnlockCredential& outCred) noexcept;

    // Decodes a Base64-encoded UTF-16LE payload (as stored in LSA Secrets by LsaCredentialStore)
    // into UnlockCredential, zeroing temporary decoded bytes via SecureZeroMemory.
    bool DecodeCredentialLsaBase64(const wchar_t* b64, size_t b64Chars, UnlockCredential& outCred) noexcept;

    // Loads unlock credential directly from Windows LSA Secrets (LsaRetrievePrivateData).
    // Zeroes the LSA secret buffer via SecureZeroMemory before calling LsaFreeMemory.
    // Never logs credential contents.
    bool LoadUnlockCredentialFromLsa(UnlockCredential& outCred, const wchar_t* keyName = kLsaCredKeyName) noexcept;

    // Loads and DPAPI-unprotects unlock credential from credentials.bin (entropy "BtProximity.cred.v1").
    // Never logs credential contents.
    bool LoadUnlockCredentialFromFile(const wchar_t* path, UnlockCredential& outCred, bool requireRestrictedAcl = true) noexcept;

    // Loads unlock credential: tries Windows LSA Secrets (L"L$BtProximity.Cred.v1") first,
    // and seamlessly falls back to DPAPI-protected credentials.bin when the LSA Secret is absent.
    // Never logs credential contents.
    bool LoadUnlockCredential(
        const wchar_t* path,
        UnlockCredential& outCred,
        bool requireRestrictedAcl = true,
        const wchar_t* lsaKeyName = kLsaCredKeyName) noexcept;

    // Resolves the Windows user SID string (e.g. "S-1-5-21-...") for cred.domain + cred.username.
    // Returns false if lookup fails or the account is not a user SID.
    bool ResolveCredentialUserSid(const UnlockCredential& cred, std::wstring& outSid) noexcept;

    // Computes HMAC-SHA256 using Windows CNG (BCrypt). Returns false on API error.
    bool ComputeHmacSha256(
        const uint8_t* key, size_t keyLen,
        const uint8_t* data, size_t dataLen,
        uint8_t outMac[32]) noexcept;

    // Constant-time comparison of two 32-byte MAC buffers.
    bool ConstantTimeEquals32(const uint8_t a[32], const uint8_t b[32]) noexcept;

    // Returns current UTC Unix timestamp in milliseconds.
    int64_t NowUnixMs() noexcept;

    // Decodes and verifies a single IPC frame (format + HMAC-SHA256).
    IpcDecodeError DecodeIpcFrame(
        const uint8_t* key, size_t keyLen,
        const uint8_t* frame, size_t frameLen,
        IpcDecodedMessage& outMsg) noexcept;

    // Checks timestamp freshness (±windowMs, default 5000 ms) and strictly increasing sequence number.
    class IpcReplayGuard
    {
    public:
        explicit IpcReplayGuard(int64_t windowMs = 5000) noexcept
            : _windowMs(windowMs < 0 ? 0 : windowMs) {}
        void Reset() noexcept { _lastSeq = -1; }
        IpcDecodeError Check(uint32_t seq, int64_t timestampMs, int64_t nowMs) noexcept;
    private:
        int64_t _windowMs;
        int64_t _lastSeq = -1;
    };

    // Verifies that the server process of hPipe is LocalSystem or an unrestricted elevated Administrator.
    bool VerifyPipeServerPrivileged(HANDLE hPipe) noexcept;

    // Connects to the named pipe with retry/timeout, stopping early if stopEvent is signaled.
    // Opens with GENERIC_READ | FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS.
    // When requirePrivilegedServer is true (default), closes the handle and fails if the server
    // is not LocalSystem or an elevated Administrator.
    HANDLE ConnectIpcPipe(
        const wchar_t* pipePath,
        HANDLE stopEvent,
        DWORD waitMs,
        bool requirePrivilegedServer = true) noexcept;

    // Reads exactly len bytes from an overlapped pipe handle using CancelIoEx on stop/timeout.
    bool ReadExact(
        HANDLE hPipe,
        uint8_t* buf,
        size_t len,
        HANDLE stopEvent,
        DWORD timeoutMs = kIpcHeartbeatTimeoutMs) noexcept;

    // Reads one length-prefixed frame (4-byte big-endian length + body) from an overlapped pipe handle.
    // Returns Timeout if timeoutMs expires before a complete frame arrives, Disconnected on stop/EOF/error.
    IpcDecodeError ReadFramedPacket(
        HANDLE hPipe,
        std::vector<uint8_t>& outFrame,
        HANDLE stopEvent,
        DWORD timeoutMs = kIpcHeartbeatTimeoutMs) noexcept;

    // Securely zeroes a key vector.
    inline void ZeroKey(std::vector<uint8_t>& v) noexcept
    {
        if (!v.empty())
        {
            SecureZeroMemory(v.data(), v.size());
            v.clear();
        }
    }
}
