// IpcClient.cpp
// Native Windows C++ IPC & DPAPI credential client implementation for BtProximity Credential Provider.

#include "IpcClient.h"
#include <aclapi.h>
#include <bcrypt.h>
#include <ntsecapi.h>
#include <sddl.h>
#include <shlobj.h>
#include <wincrypt.h>
#include <algorithm>
#include <climits>
#include <cstring>
#include <cwchar>
#include <cwctype>
#include <limits>

namespace BtProximity::CP
{
    namespace
    {
        constexpr char kIpcEntropy[]        = "BtProximity.ipc.v1";
        constexpr char kCredEntropy[]       = "BtProximity.cred.v1";
        constexpr size_t kHeaderLen         = 16;
        constexpr size_t kMacLen            = 32;
        constexpr size_t kMaxPayload        = 1024;
        constexpr uint8_t kIpcVer           = 1;
        constexpr uint8_t kCredVer          = 1;
        constexpr size_t kLsaMaxKeyNameBytes = 512;
        constexpr size_t kLsaMaxPayloadBytes = 16384;
        constexpr size_t kLsaMaxBase64Chars  = kLsaMaxPayloadBytes / sizeof(wchar_t);

        struct ScopedHandle
        {
            HANDLE h = nullptr;
            explicit ScopedHandle(HANDLE handle = nullptr) noexcept : h(handle) {}
            ~ScopedHandle() noexcept
            {
                if (h && h != INVALID_HANDLE_VALUE) CloseHandle(h);
            }
            ScopedHandle(const ScopedHandle&) = delete;
            ScopedHandle& operator=(const ScopedHandle&) = delete;
            HANDLE Release() noexcept
            {
                HANDLE tmp = h;
                h = nullptr;
                return tmp;
            }
        };

        struct ScopedLocalFree
        {
            void* ptr = nullptr;
            explicit ScopedLocalFree(void* p = nullptr) noexcept : ptr(p) {}
            ~ScopedLocalFree() noexcept { if (ptr) LocalFree(ptr); }
            ScopedLocalFree(const ScopedLocalFree&) = delete;
            ScopedLocalFree& operator=(const ScopedLocalFree&) = delete;
        };

        uint32_t ReadBE32(const uint8_t* p) noexcept
        {
            return (static_cast<uint32_t>(p[0]) << 24) |
                   (static_cast<uint32_t>(p[1]) << 16) |
                   (static_cast<uint32_t>(p[2]) << 8)  |
                   static_cast<uint32_t>(p[3]);
        }

        uint64_t ReadBE64(const uint8_t* p) noexcept
        {
            return (static_cast<uint64_t>(ReadBE32(p)) << 32) |
                   static_cast<uint64_t>(ReadBE32(p + 4));
        }

        uint16_t ReadBE16(const uint8_t* p) noexcept
        {
            return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
        }

        bool IsSystemOrAdminSid(PSID sid) noexcept
        {
            if (!sid || !IsValidSid(sid)) return false;
            return IsWellKnownSid(sid, WinLocalSystemSid) != FALSE ||
                   IsWellKnownSid(sid, WinBuiltinAdministratorsSid) != FALSE;
        }

        bool IsParentDirSafe(const wchar_t* path) noexcept
        {
            try
            {
                std::wstring p(path);
                size_t sep = p.find_last_of(L"\\/");
                if (sep == std::wstring::npos || sep == 0) return true;
                std::wstring dir = p.substr(0, sep);
                // Handle drive root like "C:" -> "C:\\"
                if (dir.size() == 2 && dir[1] == L':') dir.push_back(L'\\');
                DWORD attrs = GetFileAttributesW(dir.c_str());
                if (attrs == INVALID_FILE_ATTRIBUTES) return false;
                if ((attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) return false;
                return (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;
            }
            catch (...)
            {
                return false;
            }
        }

        bool VerifyFileAclRestricted(HANDLE hFile) noexcept
        {
            PSID pOwner = nullptr;
            PACL pDacl = nullptr;
            PSECURITY_DESCRIPTOR pSd = nullptr;

            DWORD rc = GetSecurityInfo(
                hFile,
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &pOwner,
                nullptr,
                &pDacl,
                nullptr,
                &pSd);
            ScopedLocalFree sdGuard(pSd);
            if (rc != ERROR_SUCCESS) return false;

            if (!IsSystemOrAdminSid(pOwner)) return false;
            // NULL DACL grants Everyone Full Control; reject it.
            if (!pDacl) return false;

            ACL_SIZE_INFORMATION aclInfo{};
            if (!GetAclInformation(pDacl, &aclInfo, sizeof(aclInfo), AclSizeInformation))
                return false;
            if (aclInfo.AceCount == 0) return false;

            bool hasAllowedAdminOrSystem = false;
            for (DWORD i = 0; i < aclInfo.AceCount; ++i)
            {
                LPVOID pAce = nullptr;
                if (!GetAce(pDacl, i, &pAce) || !pAce) return false;
                auto* hdr = static_cast<const ACE_HEADER*>(pAce);
                if (hdr->AceType == ACCESS_ALLOWED_ACE_TYPE)
                {
                    auto* allow = static_cast<const ACCESS_ALLOWED_ACE*>(pAce);
                    PSID sid = reinterpret_cast<PSID>(const_cast<DWORD*>(&allow->SidStart));
                    if (!IsSystemOrAdminSid(sid)) return false;
                    hasAllowedAdminOrSystem = true;
                }
                else if (hdr->AceType == ACCESS_DENIED_ACE_TYPE)
                {
                    continue;
                }
                else
                {
                    // Reject unexpected/exotic allow ACE types.
                    return false;
                }
            }
            return hasAllowedAdminOrSystem;
        }

        bool UnprotectFile(
            const wchar_t* path,
            const char* entropy,
            size_t entropyLen,
            std::vector<uint8_t>& outPlain,
            bool requireRestrictedAcl) noexcept
        {
            ZeroKey(outPlain);
            if (!path || !entropy) return false;

            try
            {
                if (!IsParentDirSafe(path)) return false;

                ScopedHandle hFile(CreateFileW(
                    path,
                    GENERIC_READ,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    nullptr,
                    OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                    nullptr));
                if (hFile.h == INVALID_HANDLE_VALUE || !hFile.h) return false;

                if (GetFileType(hFile.h) != FILE_TYPE_DISK) return false;

                BY_HANDLE_FILE_INFORMATION fi{};
                if (!GetFileInformationByHandle(hFile.h, &fi)) return false;
                if ((fi.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) != 0)
                    return false;

                if (requireRestrictedAcl && !VerifyFileAclRestricted(hFile.h))
                    return false;

                LARGE_INTEGER size{};
                if (!GetFileSizeEx(hFile.h, &size) || size.QuadPart <= 0 || size.QuadPart > 65536)
                    return false;

                std::vector<uint8_t> cipher(static_cast<size_t>(size.QuadPart));
                DWORD read = 0;
                bool readOk = ReadFile(hFile.h, cipher.data(), static_cast<DWORD>(cipher.size()), &read, nullptr) != FALSE &&
                              read == cipher.size();
                if (!readOk) return false;

                DATA_BLOB inBlob{ static_cast<DWORD>(cipher.size()), cipher.data() };
                DATA_BLOB entropyBlob{ static_cast<DWORD>(entropyLen), reinterpret_cast<BYTE*>(const_cast<char*>(entropy)) };
                DATA_BLOB outBlob{};

                if (!CryptUnprotectData(&inBlob, nullptr, &entropyBlob, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &outBlob))
                    return false;

                struct BlobGuard
                {
                    DATA_BLOB& b;
                    ~BlobGuard() noexcept
                    {
                        if (b.pbData)
                        {
                            SecureZeroMemory(b.pbData, b.cbData);
                            LocalFree(b.pbData);
                            b.pbData = nullptr;
                            b.cbData = 0;
                        }
                    }
                } blobGuard{ outBlob };

                if (outBlob.cbData == 0 || !outBlob.pbData)
                    return false;

                outPlain.assign(outBlob.pbData, outBlob.pbData + outBlob.cbData);
                return true;
            }
            catch (...)
            {
                ZeroKey(outPlain);
                return false;
            }
        }

        bool QueryTokenInfo(HANDLE hToken, TOKEN_INFORMATION_CLASS cls, std::vector<BYTE>& buf)
        {
            buf.clear();
            DWORD needed = 0;
            if (GetTokenInformation(hToken, cls, nullptr, 0, &needed))
                return false;
            if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || needed == 0 || needed > 65536)
                return false;
            buf.resize(needed);
            return GetTokenInformation(hToken, cls, buf.data(), needed, &needed) != FALSE;
        }

        enum class ReadResult : uint8_t
        {
            Ok = 0,
            Timeout,
            Stopped,
            Disconnected,
        };

        ReadResult ReadExactDeadline(
            HANDLE hPipe,
            uint8_t* buf,
            size_t len,
            HANDLE stopEvent,
            bool hasDeadline,
            ULONGLONG deadlineTick) noexcept
        {
            if (len == 0) return ReadResult::Ok;
            if (hPipe == INVALID_HANDLE_VALUE || !hPipe || !buf) return ReadResult::Disconnected;

            ScopedHandle hReadEvent(CreateEventW(nullptr, TRUE, FALSE, nullptr));
            if (!hReadEvent.h) return ReadResult::Disconnected;

            size_t total = 0;
            while (total < len)
            {
                if (stopEvent && WaitForSingleObject(stopEvent, 0) == WAIT_OBJECT_0)
                    return ReadResult::Stopped;

                DWORD remain = INFINITE;
                if (hasDeadline)
                {
                    ULONGLONG now = GetTickCount64();
                    if (now >= deadlineTick) return ReadResult::Timeout;
                    ULONGLONG diff = deadlineTick - now;
                    remain = (diff >= INFINITE) ? (INFINITE - 1) : static_cast<DWORD>(diff);
                }

                ResetEvent(hReadEvent.h);
                OVERLAPPED ov{};
                ov.hEvent = hReadEvent.h;

                DWORD want = static_cast<DWORD>((std::min<size_t>)(len - total, 0x10000));
                BOOL ok = ReadFile(hPipe, buf + total, want, nullptr, &ov);
                if (ok)
                {
                    DWORD got = 0;
                    if (!GetOverlappedResult(hPipe, &ov, &got, FALSE) || got == 0)
                        return ReadResult::Disconnected;
                    total += got;
                    continue;
                }

                DWORD err = GetLastError();
                if (err != ERROR_IO_PENDING)
                    return ReadResult::Disconnected;

                HANDLE handles[2] = { hReadEvent.h, stopEvent };
                DWORD count = stopEvent ? 2 : 1;
                DWORD w = WaitForMultipleObjects(count, handles, FALSE, remain);
                if (w == WAIT_OBJECT_0)
                {
                    DWORD got = 0;
                    if (!GetOverlappedResult(hPipe, &ov, &got, FALSE) || got == 0)
                        return ReadResult::Disconnected;
                    total += got;
                }
                else
                {
                    // Cancel the pending overlapped I/O and wait until kernel releases &ov and buf.
                    CancelIoEx(hPipe, &ov);
                    DWORD dummy = 0;
                    GetOverlappedResult(hPipe, &ov, &dummy, TRUE);
                    if (w == WAIT_TIMEOUT) return ReadResult::Timeout;
                    if (stopEvent && w == WAIT_OBJECT_0 + 1) return ReadResult::Stopped;
                    return ReadResult::Disconnected;
                }
            }
            return ReadResult::Ok;
        }

        bool LookupAccountToSidString(const wchar_t* accountName, std::wstring& outSid)
        {
            outSid.clear();
            if (!accountName || accountName[0] == L'\0') return false;

            DWORD cbSid = 0;
            DWORD cchDomain = 0;
            SID_NAME_USE use = SidTypeUnknown;
            LookupAccountNameW(nullptr, accountName, nullptr, &cbSid, nullptr, &cchDomain, &use);
            if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || cbSid == 0 || cbSid > 1024 || cchDomain > 1024)
                return false;

            std::vector<BYTE> sidBuf(cbSid);
            std::vector<wchar_t> refDomain(cchDomain > 0 ? cchDomain : 1);
            if (!LookupAccountNameW(
                    nullptr,
                    accountName,
                    sidBuf.data(),
                    &cbSid,
                    refDomain.data(),
                    &cchDomain,
                    &use))
            {
                return false;
            }
            if (use != SidTypeUser) return false;

            LPWSTR sidStr = nullptr;
            if (!ConvertSidToStringSidW(sidBuf.data(), &sidStr) || !sidStr)
                return false;
            ScopedLocalFree sidGuard(sidStr);
            outSid.assign(sidStr);
            return !outSid.empty();
        }
    }

    bool GetBtProximityDataPath(const wchar_t* fileName, std::wstring& outPath) noexcept
    {
        outPath.clear();
        if (!fileName || fileName[0] == L'\0') return false;
        try
        {
            PWSTR programData = nullptr;
            HRESULT hr = SHGetKnownFolderPath(FOLDERID_ProgramData, 0, nullptr, &programData);
            if (SUCCEEDED(hr) && programData && programData[0] != L'\0')
            {
                outPath.assign(programData);
                CoTaskMemFree(programData);
            }
            else
            {
                if (programData) CoTaskMemFree(programData);
                outPath.assign(L"C:\\ProgramData");
            }
            if (!outPath.empty() && outPath.back() != L'\\') outPath.push_back(L'\\');
            outPath.append(L"BtProximity\\");
            outPath.append(fileName);
            return true;
        }
        catch (...)
        {
            outPath.clear();
            return false;
        }
    }

    int64_t NowUnixMs() noexcept
    {
        FILETIME ft{};
        GetSystemTimeAsFileTime(&ft);
        ULARGE_INTEGER uli{};
        uli.LowPart = ft.dwLowDateTime;
        uli.HighPart = ft.dwHighDateTime;
        constexpr uint64_t kEpochDiff = 116444736000000000ULL;
        if (uli.QuadPart < kEpochDiff) return 0;
        return static_cast<int64_t>((uli.QuadPart - kEpochDiff) / 10000ULL);
    }

    bool ConstantTimeEquals32(const uint8_t a[32], const uint8_t b[32]) noexcept
    {
        volatile uint8_t diff = 0;
        for (size_t i = 0; i < 32; ++i)
        {
            diff = static_cast<uint8_t>(diff | (a[i] ^ b[i]));
        }
        return diff == 0;
    }

    bool ComputeHmacSha256(
        const uint8_t* key, size_t keyLen,
        const uint8_t* data, size_t dataLen,
        uint8_t outMac[32]) noexcept
    {
        if (!key || keyLen == 0 || (!data && dataLen > 0) || !outMac) return false;
        constexpr size_t kMaxUlong = static_cast<size_t>((std::numeric_limits<ULONG>::max)());
        if (keyLen > kMaxUlong || dataLen > kMaxUlong) return false;

        BCRYPT_ALG_HANDLE hAlg = nullptr;
        BCRYPT_HASH_HANDLE hHash = nullptr;
        bool ok = false;

        if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, BCRYPT_ALG_HANDLE_HMAC_FLAG) != 0)
            return false;

        if (BCryptCreateHash(
                hAlg, &hHash, nullptr, 0,
                const_cast<PUCHAR>(key), static_cast<ULONG>(keyLen), 0) == 0)
        {
            if (dataLen == 0 || BCryptHashData(hHash, const_cast<PUCHAR>(data), static_cast<ULONG>(dataLen), 0) == 0)
            {
                if (BCryptFinishHash(hHash, outMac, 32, 0) == 0)
                {
                    ok = true;
                }
            }
            BCryptDestroyHash(hHash);
        }

        BCryptCloseAlgorithmProvider(hAlg, 0);
        return ok;
    }

    bool LoadIpcKey(const wchar_t* path, std::vector<uint8_t>& outKey, bool requireRestrictedAcl) noexcept
    {
        std::vector<uint8_t> plain;
        if (!UnprotectFile(path, kIpcEntropy, sizeof(kIpcEntropy) - 1, plain, requireRestrictedAcl))
            return false;
        if (plain.size() != kIpcKeyLen)
        {
            ZeroKey(plain);
            return false;
        }
        outKey.swap(plain);
        ZeroKey(plain);
        return true;
    }

    bool DecodeCredentialPlain(const uint8_t* data, size_t len, UnlockCredential& outCred) noexcept
    {
        outCred.Clear();
        if (!data || len < 7 || data[0] != kCredVer) return false;
        uint16_t dLen = ReadBE16(data + 1);
        uint16_t uLen = ReadBE16(data + 3);
        uint16_t pLen = ReadBE16(data + 5);
        if (dLen > kCredMaxFieldBytes || uLen > kCredMaxFieldBytes || pLen > kCredMaxFieldBytes) return false;
        if ((dLen & 1) != 0 || (uLen & 1) != 0 || (pLen & 1) != 0) return false;
        if (len != 7 + static_cast<size_t>(dLen) + uLen + pLen) return false;

        try
        {
            auto CopyUtf16 = [](std::wstring& dst, const uint8_t* src, size_t nBytes) {
                dst.resize(nBytes / sizeof(wchar_t));
                if (nBytes > 0)
                {
                    std::memcpy(dst.data(), src, nBytes);
                }
            };

            const uint8_t* p = data + 7;
            CopyUtf16(outCred.domain, p, dLen);   p += dLen;
            CopyUtf16(outCred.username, p, uLen); p += uLen;
            CopyUtf16(outCred.password, p, pLen);

            if (outCred.username.empty() ||
                outCred.domain.find(L'\0') != std::wstring::npos ||
                outCred.username.find(L'\0') != std::wstring::npos ||
                outCred.password.find(L'\0') != std::wstring::npos)
            {
                outCred.Clear();
                return false;
            }
            return true;
        }
        catch (...)
        {
            outCred.Clear();
            return false;
        }
    }

    namespace
    {
        int Base64Value(wchar_t ch) noexcept
        {
            if (ch >= L'A' && ch <= L'Z') return static_cast<int>(ch - L'A');
            if (ch >= L'a' && ch <= L'z') return static_cast<int>(ch - L'a') + 26;
            if (ch >= L'0' && ch <= L'9') return static_cast<int>(ch - L'0') + 52;
            if (ch == L'+') return 62;
            if (ch == L'/') return 63;
            return -1;
        }

        bool DecodeBase64Strict(const wchar_t* b64, size_t b64Chars, std::vector<uint8_t>& out)
        {
            ZeroKey(out);
            if (!b64 || b64Chars == 0 || (b64Chars % 4) != 0 || b64Chars > kLsaMaxBase64Chars)
                return false;

            out.reserve((b64Chars / 4) * 3);
            for (size_t i = 0; i < b64Chars; i += 4)
            {
                const bool isLast = (i + 4 == b64Chars);
                const wchar_t c0 = b64[i];
                const wchar_t c1 = b64[i + 1];
                const wchar_t c2 = b64[i + 2];
                const wchar_t c3 = b64[i + 3];

                const int v0 = Base64Value(c0);
                const int v1 = Base64Value(c1);
                if (v0 < 0 || v1 < 0)
                {
                    ZeroKey(out);
                    return false;
                }

                if (c2 == L'=')
                {
                    if (!isLast || c3 != L'=' || (v1 & 0x0F) != 0)
                    {
                        ZeroKey(out);
                        return false;
                    }
                    out.push_back(static_cast<uint8_t>((v0 << 2) | (v1 >> 4)));
                }
                else
                {
                    const int v2 = Base64Value(c2);
                    if (v2 < 0)
                    {
                        ZeroKey(out);
                        return false;
                    }
                    if (c3 == L'=')
                    {
                        if (!isLast || (v2 & 0x03) != 0)
                        {
                            ZeroKey(out);
                            return false;
                        }
                        out.push_back(static_cast<uint8_t>((v0 << 2) | (v1 >> 4)));
                        out.push_back(static_cast<uint8_t>(((v1 & 0x0F) << 4) | (v2 >> 2)));
                    }
                    else
                    {
                        const int v3 = Base64Value(c3);
                        if (v3 < 0)
                        {
                            ZeroKey(out);
                            return false;
                        }
                        out.push_back(static_cast<uint8_t>((v0 << 2) | (v1 >> 4)));
                        out.push_back(static_cast<uint8_t>(((v1 & 0x0F) << 4) | (v2 >> 2)));
                        out.push_back(static_cast<uint8_t>(((v2 & 0x03) << 6) | v3));
                    }
                }
            }
            return !out.empty();
        }

        bool IsValidLsaKeyName(const wchar_t* keyName, size_t& outChars) noexcept
        {
            outChars = 0;
            if (!keyName || keyName[0] != L'L' || keyName[1] != L'$')
                return false;
            size_t chars = std::wcslen(keyName);
            if (chars <= 2 || chars * sizeof(wchar_t) > kLsaMaxKeyNameBytes)
                return false;
            bool hasNonSpace = false;
            for (size_t i = 2; i < chars; ++i)
            {
                if (!std::iswspace(keyName[i]))
                {
                    hasNonSpace = true;
                    break;
                }
            }
            if (!hasNonSpace) return false;
            outChars = chars;
            return true;
        }
    }

    bool DecodeCredentialLsaBase64(const wchar_t* b64, size_t b64Chars, UnlockCredential& outCred) noexcept
    {
        outCred.Clear();
        std::vector<uint8_t> plain;
        struct PlainWiper { std::vector<uint8_t>& v; ~PlainWiper() noexcept { ZeroKey(v); } } wiper{ plain };

        try
        {
            if (!DecodeBase64Strict(b64, b64Chars, plain))
                return false;
            return DecodeCredentialPlain(plain.data(), plain.size(), outCred);
        }
        catch (...)
        {
            outCred.Clear();
            return false;
        }
    }

    bool LoadUnlockCredentialFromLsa(UnlockCredential& outCred, const wchar_t* keyName) noexcept
    {
        outCred.Clear();
        size_t keyChars = 0;
        if (!IsValidLsaKeyName(keyName, keyChars))
            return false;

        try
        {
            LSA_OBJECT_ATTRIBUTES oa{};
            oa.Length = sizeof(oa);

            LSA_HANDLE hPolicy = nullptr;
            NTSTATUS st = LsaOpenPolicy(nullptr, &oa, POLICY_GET_PRIVATE_INFORMATION, &hPolicy);
            if (st != 0 || !hPolicy)
                return false;

            struct PolicyGuard
            {
                LSA_HANDLE h = nullptr;
                ~PolicyGuard() noexcept { if (h) LsaClose(h); }
            } policyGuard{ hPolicy };

            LSA_UNICODE_STRING keyStr{};
            keyStr.Buffer = const_cast<PWSTR>(keyName);
            keyStr.Length = static_cast<USHORT>(keyChars * sizeof(wchar_t));
            keyStr.MaximumLength = static_cast<USHORT>((keyChars + 1) * sizeof(wchar_t));

            PLSA_UNICODE_STRING pData = nullptr;
            st = LsaRetrievePrivateData(hPolicy, &keyStr, &pData);

            struct LsaDataGuard
            {
                PLSA_UNICODE_STRING p = nullptr;
                ~LsaDataGuard() noexcept
                {
                    if (p)
                    {
                        if (p->Buffer && p->Length > 0)
                        {
                            SecureZeroMemory(p->Buffer, p->Length);
                        }
                        LsaFreeMemory(p);
                        p = nullptr;
                    }
                }
            } dataGuard{ pData };

            if (st != 0 || !pData || !pData->Buffer)
                return false;
            if (pData->Length == 0 ||
                (pData->Length & 1) != 0 ||
                pData->Length > kLsaMaxPayloadBytes ||
                pData->MaximumLength < pData->Length)
            {
                return false;
            }

            return DecodeCredentialLsaBase64(pData->Buffer, pData->Length / sizeof(wchar_t), outCred);
        }
        catch (...)
        {
            outCred.Clear();
            return false;
        }
    }

    bool LoadUnlockCredentialFromFile(const wchar_t* path, UnlockCredential& outCred, bool requireRestrictedAcl) noexcept
    {
        outCred.Clear();
        if (!path) return false;
        std::vector<uint8_t> plain;
        if (!UnprotectFile(path, kCredEntropy, sizeof(kCredEntropy) - 1, plain, requireRestrictedAcl))
            return false;
        bool ok = DecodeCredentialPlain(plain.data(), plain.size(), outCred);
        ZeroKey(plain);
        return ok;
    }

    bool LoadUnlockCredential(
        const wchar_t* path,
        UnlockCredential& outCred,
        bool requireRestrictedAcl,
        const wchar_t* lsaKeyName) noexcept
    {
        outCred.Clear();
        if (lsaKeyName && LoadUnlockCredentialFromLsa(outCred, lsaKeyName))
            return true;
        return LoadUnlockCredentialFromFile(path, outCred, requireRestrictedAcl);
    }

    bool ResolveCredentialUserSid(const UnlockCredential& cred, std::wstring& outSid) noexcept
    {
        outSid.clear();
        if (cred.username.empty()) return false;
        try
        {
            if (!cred.domain.empty() && cred.domain != L".")
            {
                std::wstring qualified = cred.domain + L"\\" + cred.username;
                return LookupAccountToSidString(qualified.c_str(), outSid);
            }

            // When domain is empty or ".", try <ComputerName>\<username> first so that
            // an account sharing the computer's name (e.g. MYPC\mypc) does not resolve
            // to the machine's SidTypeDomain instead of SidTypeUser.
            if (cred.username.find(L'\\') == std::wstring::npos &&
                cred.username.find(L'@') == std::wstring::npos)
            {
                wchar_t compName[MAX_COMPUTERNAME_LENGTH + 1]{};
                DWORD compLen = MAX_COMPUTERNAME_LENGTH + 1;
                if (GetComputerNameW(compName, &compLen) && compLen > 0)
                {
                    std::wstring localQualified = std::wstring(compName, compLen) + L"\\" + cred.username;
                    if (LookupAccountToSidString(localQualified.c_str(), outSid))
                        return true;
                }
            }

            if (LookupAccountToSidString(cred.username.c_str(), outSid))
                return true;

            // Microsoft Account UPN fallback (e.g. "user@outlook.com" -> "MicrosoftAccount\\user@outlook.com")
            if (cred.username.find(L'@') != std::wstring::npos &&
                cred.username.find(L'\\') == std::wstring::npos)
            {
                std::wstring msa = L"MicrosoftAccount\\" + cred.username;
                return LookupAccountToSidString(msa.c_str(), outSid);
            }
            return false;
        }
        catch (...)
        {
            outSid.clear();
            return false;
        }
    }

    IpcDecodeError DecodeIpcFrame(
        const uint8_t* key, size_t keyLen,
        const uint8_t* frame, size_t frameLen,
        IpcDecodedMessage& outMsg) noexcept
    {
        outMsg = {};
        if (!key || keyLen != kIpcKeyLen || !frame) return IpcDecodeError::BadLength;
        if (frameLen < kHeaderLen + kMacLen) return IpcDecodeError::BadLength;
        if (frame[0] != kIpcVer) return IpcDecodeError::BadVersion;

        uint16_t payloadLen = ReadBE16(frame + 14);
        if (payloadLen > kMaxPayload) return IpcDecodeError::TooLarge;
        if (frameLen != kHeaderLen + payloadLen + kMacLen) return IpcDecodeError::BadLength;

        uint8_t expected[32]{};
        bool macOk = ComputeHmacSha256(key, keyLen, frame, kHeaderLen + payloadLen, expected);
        bool eq = macOk && ConstantTimeEquals32(expected, frame + kHeaderLen + payloadLen);
        SecureZeroMemory(expected, sizeof(expected));
        if (!eq) return IpcDecodeError::BadMac;

        outMsg.type = frame[1];
        outMsg.seq = ReadBE32(frame + 2);
        outMsg.timestampMs = static_cast<int64_t>(ReadBE64(frame + 6));
        if (payloadLen > 0)
        {
            try { outMsg.payload.assign(frame + kHeaderLen, frame + kHeaderLen + payloadLen); }
            catch (...) { return IpcDecodeError::BadLength; }
        }
        return IpcDecodeError::None;
    }

    IpcDecodeError IpcReplayGuard::Check(uint32_t seq, int64_t timestampMs, int64_t nowMs) noexcept
    {
        if (_windowMs < 0) return IpcDecodeError::Stale;
        uint64_t diff = (nowMs >= timestampMs)
            ? (static_cast<uint64_t>(nowMs) - static_cast<uint64_t>(timestampMs))
            : (static_cast<uint64_t>(timestampMs) - static_cast<uint64_t>(nowMs));
        if (diff > static_cast<uint64_t>(_windowMs)) return IpcDecodeError::Stale;
        if (static_cast<int64_t>(seq) <= _lastSeq) return IpcDecodeError::Replay;
        _lastSeq = static_cast<int64_t>(seq);
        return IpcDecodeError::None;
    }

    bool VerifyPipeServerPrivileged(HANDLE hPipe) noexcept
    {
        if (hPipe == INVALID_HANDLE_VALUE || !hPipe) return false;
        if (GetFileType(hPipe) != FILE_TYPE_PIPE) return false;

        ULONG serverPid = 0;
        if (!GetNamedPipeServerProcessId(hPipe, &serverPid) || serverPid == 0)
            return false;

        try
        {
            ScopedHandle hProc(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, serverPid));
            if (!hProc.h) return false;

            HANDLE rawToken = nullptr;
            if (!OpenProcessToken(hProc.h, TOKEN_QUERY, &rawToken) || !rawToken)
                return false;
            ScopedHandle hToken(rawToken);

            // 1. LocalSystem is always accepted.
            std::vector<BYTE> buf;
            if (!QueryTokenInfo(hToken.h, TokenUser, buf) || buf.size() < sizeof(TOKEN_USER))
                return false;
            auto* tu = reinterpret_cast<const TOKEN_USER*>(buf.data());
            if (tu->User.Sid && IsValidSid(tu->User.Sid) && IsWellKnownSid(tu->User.Sid, WinLocalSystemSid))
                return true;

            // 2. Otherwise require unrestricted, High+ integrity, enabled BUILTIN\Administrators.
            if (IsTokenRestricted(hToken.h))
                return false;

            if (!QueryTokenInfo(hToken.h, TokenIntegrityLevel, buf) || buf.size() < sizeof(TOKEN_MANDATORY_LABEL))
                return false;
            auto* tml = reinterpret_cast<const TOKEN_MANDATORY_LABEL*>(buf.data());
            if (!tml->Label.Sid || !IsValidSid(tml->Label.Sid))
                return false;
            UCHAR subCount = *GetSidSubAuthorityCount(tml->Label.Sid);
            if (subCount == 0) return false;
            DWORD ilRid = *GetSidSubAuthority(tml->Label.Sid, static_cast<DWORD>(subCount - 1));
            if (ilRid < SECURITY_MANDATORY_HIGH_RID)
                return false;

            if (!QueryTokenInfo(hToken.h, TokenGroups, buf) || buf.size() < sizeof(TOKEN_GROUPS))
                return false;
            auto* tg = reinterpret_cast<const TOKEN_GROUPS*>(buf.data());
            for (DWORD i = 0; i < tg->GroupCount; ++i)
            {
                const SID_AND_ATTRIBUTES& g = tg->Groups[i];
                if (g.Sid && IsValidSid(g.Sid) &&
                    IsWellKnownSid(g.Sid, WinBuiltinAdministratorsSid) &&
                    (g.Attributes & SE_GROUP_ENABLED) != 0 &&
                    (g.Attributes & SE_GROUP_USE_FOR_DENY_ONLY) == 0)
                {
                    return true;
                }
            }
            return false;
        }
        catch (...)
        {
            return false;
        }
    }

    HANDLE ConnectIpcPipe(
        const wchar_t* pipePath,
        HANDLE stopEvent,
        DWORD waitMs,
        bool requirePrivilegedServer) noexcept
    {
        if (!pipePath) return INVALID_HANDLE_VALUE;
        ULONGLONG deadline = GetTickCount64() + waitMs;
        while (true)
        {
            if (stopEvent && WaitForSingleObject(stopEvent, 0) == WAIT_OBJECT_0)
                return INVALID_HANDLE_VALUE;

            // Read-only + overlapped + anonymous SQOS (prevents pipe server from impersonating SYSTEM).
            HANDLE h = CreateFileW(
                pipePath,
                GENERIC_READ,
                0,
                nullptr,
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS,
                nullptr);
            if (h != INVALID_HANDLE_VALUE)
            {
                if (GetFileType(h) != FILE_TYPE_PIPE ||
                    (requirePrivilegedServer && !VerifyPipeServerPrivileged(h)))
                {
                    CloseHandle(h);
                    return INVALID_HANDLE_VALUE;
                }
                return h;
            }

            DWORD err = GetLastError();
            if (err != ERROR_PIPE_BUSY && err != ERROR_FILE_NOT_FOUND)
                return INVALID_HANDLE_VALUE;

            ULONGLONG now = GetTickCount64();
            if (now >= deadline)
                return INVALID_HANDLE_VALUE;

            DWORD slice = static_cast<DWORD>((std::min<ULONGLONG>)(100ULL, deadline - now));
            if (err == ERROR_PIPE_BUSY)
            {
                WaitNamedPipeW(pipePath, slice);
            }
            else if (stopEvent)
            {
                if (WaitForSingleObject(stopEvent, slice) == WAIT_OBJECT_0)
                    return INVALID_HANDLE_VALUE;
            }
            else
            {
                Sleep(slice);
            }
        }
    }

    bool ReadExact(
        HANDLE hPipe,
        uint8_t* buf,
        size_t len,
        HANDLE stopEvent,
        DWORD timeoutMs) noexcept
    {
        bool hasDeadline = (timeoutMs != INFINITE);
        ULONGLONG deadline = hasDeadline ? (GetTickCount64() + timeoutMs) : 0;
        return ReadExactDeadline(hPipe, buf, len, stopEvent, hasDeadline, deadline) == ReadResult::Ok;
    }

    IpcDecodeError ReadFramedPacket(
        HANDLE hPipe,
        std::vector<uint8_t>& outFrame,
        HANDLE stopEvent,
        DWORD timeoutMs) noexcept
    {
        outFrame.clear();
        bool hasDeadline = (timeoutMs != INFINITE);
        ULONGLONG deadline = hasDeadline ? (GetTickCount64() + timeoutMs) : 0;

        uint8_t lenBuf[4]{};
        ReadResult r = ReadExactDeadline(hPipe, lenBuf, 4, stopEvent, hasDeadline, deadline);
        if (r == ReadResult::Timeout) return IpcDecodeError::Timeout;
        if (r != ReadResult::Ok) return IpcDecodeError::Disconnected;

        uint32_t len = ReadBE32(lenBuf);
        if (len < kHeaderLen + kMacLen) return IpcDecodeError::BadLength;
        if (len > kIpcFrameMax) return IpcDecodeError::TooLarge;

        try { outFrame.resize(len); }
        catch (...) { return IpcDecodeError::BadLength; }

        r = ReadExactDeadline(hPipe, outFrame.data(), len, stopEvent, hasDeadline, deadline);
        if (r != ReadResult::Ok)
        {
            outFrame.clear();
            return (r == ReadResult::Timeout) ? IpcDecodeError::Timeout : IpcDecodeError::Disconnected;
        }
        return IpcDecodeError::None;
    }
}
