// ipc_cp_selftest.cpp
// Standalone C++ test harness for IpcClient (CNG HMAC-SHA256, DecodeIpcFrame, IpcReplayGuard,
// DecodeCredentialPlain, overlapped pipe I/O + CancelIoEx, heartbeat timeout, anonymous SQOS)
// and optional live named pipe client test mode:
//   ipc_cp_selftest.exe
//   ipc_cp_selftest.exe --pipe-client <pipeName> <keyHex64> <expectCount>

#include "IpcClient.h"
#include <wincrypt.h>
#include <climits>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <thread>
#include <vector>

using namespace BtProximity::CP;

static std::wstring EncodeBase64W(const std::vector<uint8_t>& data)
{
    static constexpr wchar_t kTbl[] = L"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::wstring out;
    out.reserve(((data.size() + 2) / 3) * 4);
    for (size_t i = 0; i < data.size(); i += 3)
    {
        uint32_t v = static_cast<uint32_t>(data[i]) << 16;
        bool has1 = (i + 1 < data.size());
        bool has2 = (i + 2 < data.size());
        if (has1) v |= static_cast<uint32_t>(data[i + 1]) << 8;
        if (has2) v |= static_cast<uint32_t>(data[i + 2]);
        out.push_back(kTbl[(v >> 18) & 0x3F]);
        out.push_back(kTbl[(v >> 12) & 0x3F]);
        out.push_back(has1 ? kTbl[(v >> 6) & 0x3F] : L'=');
        out.push_back(has2 ? kTbl[v & 0x3F] : L'=');
    }
    return out;
}

static void WriteBE16(uint8_t* p, uint16_t v)
{
    p[0] = static_cast<uint8_t>(v >> 8);
    p[1] = static_cast<uint8_t>(v);
}

static void WriteBE32(uint8_t* p, uint32_t v)
{
    p[0] = static_cast<uint8_t>(v >> 24);
    p[1] = static_cast<uint8_t>(v >> 16);
    p[2] = static_cast<uint8_t>(v >> 8);
    p[3] = static_cast<uint8_t>(v);
}

static void WriteBE64(uint8_t* p, uint64_t v)
{
    WriteBE32(p, static_cast<uint32_t>(v >> 32));
    WriteBE32(p + 4, static_cast<uint32_t>(v));
}

static std::vector<uint8_t> EncodeFrame(const uint8_t key[32], uint8_t type, uint32_t seq, int64_t tsMs, const std::vector<uint8_t>& payload)
{
    std::vector<uint8_t> f(16 + payload.size() + 32);
    f[0] = 1;
    f[1] = type;
    WriteBE32(f.data() + 2, seq);
    WriteBE64(f.data() + 6, static_cast<uint64_t>(tsMs));
    WriteBE16(f.data() + 14, static_cast<uint16_t>(payload.size()));
    if (!payload.empty()) std::memcpy(f.data() + 16, payload.data(), payload.size());
    ComputeHmacSha256(key, 32, f.data(), 16 + payload.size(), f.data() + 16 + payload.size());
    return f;
}

static std::vector<uint8_t> EncodeCred(const std::wstring& d, const std::wstring& u, const std::wstring& p)
{
    uint16_t dLen = static_cast<uint16_t>(d.size() * sizeof(wchar_t));
    uint16_t uLen = static_cast<uint16_t>(u.size() * sizeof(wchar_t));
    uint16_t pLen = static_cast<uint16_t>(p.size() * sizeof(wchar_t));
    std::vector<uint8_t> b(7 + dLen + uLen + pLen);
    b[0] = 1;
    WriteBE16(b.data() + 1, dLen);
    WriteBE16(b.data() + 3, uLen);
    WriteBE16(b.data() + 5, pLen);
    size_t off = 7;
    if (dLen) { std::memcpy(b.data() + off, d.data(), dLen); off += dLen; }
    if (uLen) { std::memcpy(b.data() + off, u.data(), uLen); off += uLen; }
    if (pLen) { std::memcpy(b.data() + off, p.data(), pLen); }
    return b;
}

static bool ParseHexKey(const char* hex, uint8_t outKey[32])
{
    if (!hex || std::strlen(hex) != 64) return false;
    auto Nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (int i = 0; i < 32; ++i)
    {
        int hi = Nibble(hex[i * 2]), lo = Nibble(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0) return false;
        outKey[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    return true;
}

static int RunPipeClientTest(const char* pipeNameA, const char* keyHex, int expectCount)
{
    uint8_t key[32]{};
    struct KeyWiper { uint8_t* k; ~KeyWiper() noexcept { SecureZeroMemory(k, 32); } } wiper{ key };

    if (!ParseHexKey(keyHex, key)) { std::printf("FAIL: bad keyHex\n"); return 2; }
    std::wstring pipePath = L"\\\\.\\pipe\\";
    for (const char* p = pipeNameA; *p; ++p)
        pipePath.push_back(static_cast<wchar_t>(static_cast<unsigned char>(*p)));

    HANDLE hPipe = ConnectIpcPipe(pipePath.c_str(), nullptr, 5000, true);
    if (hPipe == INVALID_HANDLE_VALUE) { std::printf("FAIL: connect pipe\n"); return 3; }

    IpcReplayGuard guard(5000);
    std::vector<uint8_t> frame;
    int okCount = 0;
    while (okCount < expectCount)
    {
        if (ReadFramedPacket(hPipe, frame, nullptr, kIpcHeartbeatTimeoutMs) != IpcDecodeError::None) break;
        IpcDecodedMessage msg;
        if (DecodeIpcFrame(key, 32, frame.data(), frame.size(), msg) != IpcDecodeError::None) continue;
        if (guard.Check(msg.seq, msg.timestampMs, NowUnixMs()) != IpcDecodeError::None) continue;
        std::printf("RECV type=%u seq=%u payloadLen=%zu\n", msg.type, msg.seq, msg.payload.size());
        ++okCount;
    }
    CloseHandle(hPipe);
    std::printf("PIPE_CLIENT_OK=%d EXPECT=%d\n", okCount, expectCount);
    return okCount == expectCount ? 0 : 4;
}

static bool IsCurrentProcessElevatedOrSystem()
{
    HANDLE hToken = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hToken) || !hToken) return false;
    DWORD needed = 0;
    GetTokenInformation(hToken, TokenElevation, nullptr, 0, &needed);
    TOKEN_ELEVATION elev{};
    bool elevated = GetTokenInformation(hToken, TokenElevation, &elev, sizeof(elev), &needed) && elev.TokenIsElevated != 0;
    CloseHandle(hToken);
    return elevated;
}

int main(int argc, char** argv)
{
    if (argc == 5 && std::strcmp(argv[1], "--pipe-client") == 0)
    {
        return RunPipeClientTest(argv[2], argv[3], std::atoi(argv[4]));
    }

    int passed = 0, failed = 0;
    auto Check = [&](bool cond, const char* name) {
        if (cond) { ++passed; std::printf("PASS: %s\n", name); }
        else      { ++failed; std::printf("FAIL: %s\n", name); }
    };

    uint8_t key[32]{};
    for (int i = 0; i < 32; ++i) key[i] = static_cast<uint8_t>(i);
    int64_t now = NowUnixMs();

    auto f = EncodeFrame(key, 1, 7, now, { 1, 2, 3 });
    IpcDecodedMessage msg{};
    Check(DecodeIpcFrame(key, 32, f.data(), f.size(), msg) == IpcDecodeError::None, "Decode valid frame");
    Check(msg.type == 1 && msg.seq == 7 && msg.timestampMs == now && msg.payload.size() == 3, "Decoded fields match");

    auto bad = f; bad[10] ^= 0x01;
    Check(DecodeIpcFrame(key, 32, bad.data(), bad.size(), msg) == IpcDecodeError::BadMac, "Tampered frame rejected");

    uint8_t key2[32]{}; key2[0] = 99;
    Check(DecodeIpcFrame(key2, 32, f.data(), f.size(), msg) == IpcDecodeError::BadMac, "Wrong key rejected");

    auto badVer = f; badVer[0] = 2;
    Check(DecodeIpcFrame(key, 32, badVer.data(), badVer.size(), msg) == IpcDecodeError::BadVersion, "Bad version rejected");

    Check(DecodeIpcFrame(key, 32, f.data(), f.size() - 1, msg) == IpcDecodeError::BadLength, "Truncated frame rejected");

    IpcReplayGuard g(5000);
    Check(g.Check(1, now, now) == IpcDecodeError::None, "Seq 1 accepted");
    Check(g.Check(1, now, now) == IpcDecodeError::Replay, "Seq 1 replay rejected");
    Check(g.Check(0, now, now) == IpcDecodeError::Replay, "Seq 0 regression rejected");
    Check(g.Check(2, now - 6000, now) == IpcDecodeError::Stale, "Stale timestamp rejected");
    Check(g.Check(3, now + 6000, now) == IpcDecodeError::Stale, "Future timestamp rejected");
    Check(g.Check(5, INT64_MIN, now) == IpcDecodeError::Stale, "Extreme INT64_MIN timestamp rejected safely");
    Check(g.Check(4, now, now) == IpcDecodeError::None, "Seq 4 accepted after rejections");

    // Negative replay window must clamp to 0 (never wrap unsigned).
    IpcReplayGuard negGuard(-100);
    Check(negGuard.Check(1, now - 1, now) == IpcDecodeError::Stale, "Negative replay window clamped to 0");
    Check(negGuard.Check(2, now, now) == IpcDecodeError::None, "Negative replay window allows exact now");

    // Credential plain decode tests (unaligned buffer + empty username wipes fields)
    auto cb = EncodeCred(L"DOM", L"alice", L"P@ss中文");
    UnlockCredential cred;
    Check(DecodeCredentialPlain(cb.data(), cb.size(), cred), "Decode valid credential");
    Check(cred.domain == L"DOM" && cred.username == L"alice" && cred.password == L"P@ss中文", "Credential fields match");
    cred.Clear();
    Check(cred.domain.empty() && cred.username.empty() && cred.password.empty(), "Credential Clear wipes fields");

    auto emptyUser = EncodeCred(L"DOM", L"", L"SecretPass");
    Check(!DecodeCredentialPlain(emptyUser.data(), emptyUser.size(), cred), "Empty username rejected");
    Check(cred.domain.empty() && cred.username.empty() && cred.password.empty(), "Empty username clears domain and password");

    auto badCredVer = cb; badCredVer[0] = 2;
    Check(!DecodeCredentialPlain(badCredVer.data(), badCredVer.size(), cred), "Bad credential version rejected");
    auto oddCredLen = cb; oddCredLen[5] = 0; oddCredLen[6] = 3;
    Check(!DecodeCredentialPlain(oddCredLen.data(), oddCredLen.size(), cred), "Odd UTF-16 byte len rejected");
    Check(!DecodeCredentialPlain(cb.data(), cb.size() - 1, cred), "Truncated credential rejected");

    // Embedded NUL in credential field must be rejected and wiped.
    std::wstring badPass = L"abc";
    badPass.push_back(L'\0');
    badPass.append(L"def");
    auto nulCred = EncodeCred(L"DOM", L"alice", badPass);
    Check(!DecodeCredentialPlain(nulCred.data(), nulCred.size(), cred), "Embedded NUL credential rejected");
    Check(cred.domain.empty() && cred.username.empty() && cred.password.empty(), "Embedded NUL clears fields");

    // Base64-LSA payload decode tests (0, 1, and 2 '=' padding lengths + malformed inputs)
    {
        auto c0 = EncodeCred(L"PC", L"u", L"p123"); // 7 + 4 + 2 + 8 = 21 bytes (mod 3 == 0, no '=')
        auto b0 = EncodeBase64W(c0);
        Check(b0.back() != L'=' && DecodeCredentialLsaBase64(b0.data(), b0.size(), cred) &&
              cred.domain == L"PC" && cred.username == L"u" && cred.password == L"p123",
              "LSA Base64 decode (0-pad) succeeds");

        auto c1 = EncodeCred(L"DOM", L"alice", L"P@ss中文"); // 7 + 6 + 10 + 12 = 35 bytes (mod 3 == 2, single '=')
        auto b1 = EncodeBase64W(c1);
        Check(b1.size() >= 2 && b1.back() == L'=' && b1[b1.size() - 2] != L'=' &&
              DecodeCredentialLsaBase64(b1.data(), b1.size(), cred) &&
              cred.domain == L"DOM" && cred.username == L"alice" && cred.password == L"P@ss中文",
              "LSA Base64 decode (1-pad Unicode) succeeds");

        auto c2 = EncodeCred(L"D", L"bob", L"pw123"); // 7 + 2 + 6 + 10 = 25 bytes (25 % 3 == 1 -> "==")
        auto b2 = EncodeBase64W(c2);
        Check(b2.size() >= 2 && b2[b2.size() - 1] == L'=' && b2[b2.size() - 2] == L'=' &&
              DecodeCredentialLsaBase64(b2.data(), b2.size(), cred) &&
              cred.domain == L"D" && cred.username == L"bob" && cred.password == L"pw123",
              "LSA Base64 decode (2-pad) succeeds");

        // Malformed base64 cases
        Check(!DecodeCredentialLsaBase64(L"", 0, cred), "LSA Base64 empty rejected");
        Check(!DecodeCredentialLsaBase64(L"ABC", 3, cred), "LSA Base64 non-multiple-of-4 rejected");
        std::wstring badChar = b1; badChar[0] = L'!';
        Check(!DecodeCredentialLsaBase64(badChar.data(), badChar.size(), cred), "LSA Base64 invalid char rejected");
        std::wstring nonAscii = b1; nonAscii[0] = L'中';
        Check(!DecodeCredentialLsaBase64(nonAscii.data(), nonAscii.size(), cred), "LSA Base64 non-ASCII rejected");
        std::wstring badPad = b1; badPad[2] = L'=';
        Check(!DecodeCredentialLsaBase64(badPad.data(), badPad.size(), cred), "LSA Base64 mid-string '=' rejected");
        // Non-canonical trailing padding bits before "==" (change second-to-last non-'=' char's low 4 bits)
        std::wstring nonCanon = b2;
        nonCanon[nonCanon.size() - 3] = (nonCanon[nonCanon.size() - 3] == L'A') ? L'B' : L'Z';
        Check(!DecodeCredentialLsaBase64(nonCanon.data(), nonCanon.size(), cred), "LSA Base64 non-canonical padding bits rejected");

        // Valid base64 wrapping empty username -> rejected & cleared
        auto bEmptyUser = EncodeBase64W(emptyUser);
        Check(!DecodeCredentialLsaBase64(bEmptyUser.data(), bEmptyUser.size(), cred) &&
              cred.domain.empty() && cred.username.empty() && cred.password.empty(),
              "LSA Base64 empty username rejected and cleared");

        // LSA key name validation & graceful absent-secret fallback to DPAPI credentials.bin
        Check(!LoadUnlockCredentialFromLsa(cred, nullptr), "LSA load rejects null keyName");
        Check(!LoadUnlockCredentialFromLsa(cred, L"BadPrefix.v1"), "LSA load rejects keyName without L$");
        Check(!LoadUnlockCredentialFromLsa(cred, L"L$   "), "LSA load rejects whitespace-only keyName");
        Check(!LoadUnlockCredentialFromLsa(cred, L"L$BtProximity.Selftest.NonExistent.v1"),
              "LSA load safely returns false when secret absent");

        // DPAPI fallback test: write temp DPAPI credential file and verify LoadUnlockCredential
        // tries absent LSA secret first and seamlessly falls back to DPAPI file.
        wchar_t tempDir[MAX_PATH]{};
        if (GetTempPathW(MAX_PATH, tempDir) > 0)
        {
            std::wstring tmpFile = std::wstring(tempDir) + L"btp_cp_selftest_" + std::to_wstring(GetCurrentProcessId()) + L".bin";
            constexpr char kCredEnt[] = "BtProximity.cred.v1";
            DATA_BLOB inBlob{ static_cast<DWORD>(c1.size()), c1.data() };
            DATA_BLOB entBlob{ static_cast<DWORD>(sizeof(kCredEnt) - 1), reinterpret_cast<BYTE*>(const_cast<char*>(kCredEnt)) };
            DATA_BLOB outBlob{};
            if (CryptProtectData(&inBlob, nullptr, &entBlob, nullptr, nullptr, CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN, &outBlob))
            {
                HANDLE hTmp = CreateFileW(tmpFile.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
                if (hTmp != INVALID_HANDLE_VALUE)
                {
                    DWORD wr = 0;
                    WriteFile(hTmp, outBlob.pbData, outBlob.cbData, &wr, nullptr);
                    CloseHandle(hTmp);

                    // Fallback works when LSA secret is absent
                    Check(LoadUnlockCredential(tmpFile.c_str(), cred, false, L"L$BtProximity.Selftest.NonExistent.v1") &&
                          cred.domain == L"DOM" && cred.username == L"alice" && cred.password == L"P@ss中文",
                          "LoadUnlockCredential falls back to DPAPI file when LSA secret absent");
                    cred.Clear();
                    // Restricted ACL check rejects permissive %TEMP% file
                    Check(!LoadUnlockCredential(tmpFile.c_str(), cred, true, L"L$BtProximity.Selftest.NonExistent.v1"),
                          "LoadUnlockCredential rejects permissive-ACL fallback file");
                    DeleteFileW(tmpFile.c_str());
                }
                LocalFree(outBlob.pbData);
            }
        }
    }

    // ProgramData path resolution
    std::wstring dataPath;
    Check(GetBtProximityDataPath(kIpcKeyFileName, dataPath) &&
          dataPath.find(L"\\BtProximity\\ipc.bin") != std::wstring::npos,
          "GetBtProximityDataPath resolves ProgramData\\BtProximity\\ipc.bin");

    // Overlapped named pipe loopback tests: GENERIC_READ, SECURITY_ANONYMOUS, timeout, stopEvent/CancelIoEx
    std::wstring testPipe = L"\\\\.\\pipe\\BtProximity.Selftest." + std::to_wstring(GetCurrentProcessId());
    HANDLE hServer = CreateNamedPipeW(
        testPipe.c_str(),
        PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
        1,
        4096,
        4096,
        0,
        nullptr);
    Check(hServer != INVALID_HANDLE_VALUE, "Create loopback overlapped pipe server");

    if (hServer != INVALID_HANDLE_VALUE)
    {
        OVERLAPPED connOv{};
        connOv.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        BOOL cOk = ConnectNamedPipe(hServer, &connOv);
        DWORD cErr = GetLastError();
        Check(cOk || cErr == ERROR_IO_PENDING || cErr == ERROR_PIPE_CONNECTED, "Pipe server waiting for connection");

        HANDLE hStop = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        HANDLE hClient = ConnectIpcPipe(testPipe.c_str(), hStop, 2000, false);
        Check(hClient != INVALID_HANDLE_VALUE, "ConnectIpcPipe overlapped loopback succeeded");

        if (hClient != INVALID_HANDLE_VALUE)
        {
            if (!cOk && cErr == ERROR_IO_PENDING)
            {
                WaitForSingleObject(connOv.hEvent, 2000);
            }

            // 1. Verify privilege check reflects current process token.
            bool privOk = VerifyPipeServerPrivileged(hClient);
            bool expectPriv = IsCurrentProcessElevatedOrSystem();
            Check(privOk == expectPriv, "VerifyPipeServerPrivileged matches current process privilege");

            // 2. Verify GENERIC_READ only: WriteFile on client handle must fail with ACCESS_DENIED.
            OVERLAPPED wOv{};
            wOv.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
            uint8_t dummyByte = 0x42;
            BOOL wOk = WriteFile(hClient, &dummyByte, 1, nullptr, &wOv);
            DWORD wErr = GetLastError();
            Check(!wOk && wErr == ERROR_ACCESS_DENIED, "Client pipe handle is GENERIC_READ only");
            CloseHandle(wOv.hEvent);

            // 3. Verify SECURITY_ANONYMOUS: server cannot impersonate client.
            // Note: on Windows, ImpersonateNamedPipeClient on an anonymous SQOS pipe either returns FALSE
            // or impersonates at SecurityAnonymous level (cannot open thread token for TokenUser).
            BOOL impOk = ImpersonateNamedPipeClient(hServer);
            bool impersonationBlocked = !impOk;
            if (impOk)
            {
                HANDLE hImpTok = nullptr;
                if (!OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &hImpTok))
                {
                    impersonationBlocked = (GetLastError() == ERROR_CANT_OPEN_ANONYMOUS);
                }
                else
                {
                    SECURITY_IMPERSONATION_LEVEL lvl = SecurityDelegation;
                    DWORD retLen = 0;
                    if (GetTokenInformation(hImpTok, TokenImpersonationLevel, &lvl, sizeof(lvl), &retLen))
                    {
                        impersonationBlocked = (lvl == SecurityAnonymous);
                    }
                    CloseHandle(hImpTok);
                }
                RevertToSelf();
            }
            Check(impersonationBlocked, "SECURITY_ANONYMOUS blocks server impersonation");

            // 4. Verify valid frame round-trip over overlapped pipe.
            auto wireFrame = EncodeFrame(key, 1, 10, NowUnixMs(), { 0xAA, 0xBB });
            std::vector<uint8_t> packet(4 + wireFrame.size());
            WriteBE32(packet.data(), static_cast<uint32_t>(wireFrame.size()));
            std::memcpy(packet.data() + 4, wireFrame.data(), wireFrame.size());

            OVERLAPPED swOv{};
            swOv.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
            DWORD written = 0;
            BOOL swOk = WriteFile(hServer, packet.data(), static_cast<DWORD>(packet.size()), nullptr, &swOv);
            if (!swOk && GetLastError() == ERROR_IO_PENDING)
            {
                WaitForSingleObject(swOv.hEvent, 2000);
                GetOverlappedResult(hServer, &swOv, &written, FALSE);
            }
            CloseHandle(swOv.hEvent);

            std::vector<uint8_t> rxFrame;
            IpcDecodeError rxErr = ReadFramedPacket(hClient, rxFrame, hStop, 2000);
            Check(rxErr == IpcDecodeError::None && rxFrame == wireFrame, "Overlapped ReadFramedPacket round-trip");

            // 5. Verify heartbeat timeout on silent pipe.
            ULONGLONG t0 = GetTickCount64();
            IpcDecodeError toErr = ReadFramedPacket(hClient, rxFrame, hStop, 150);
            ULONGLONG dt = GetTickCount64() - t0;
            Check(toErr == IpcDecodeError::Timeout && dt >= 100 && dt < 2000, "Overlapped ReadFramedPacket enforces heartbeat timeout");

            // 6. Verify prompt cancellation via stopEvent + CancelIoEx.
            std::thread stopper([hStop]() {
                Sleep(60);
                SetEvent(hStop);
            });
            ULONGLONG t1 = GetTickCount64();
            IpcDecodeError stopErr = ReadFramedPacket(hClient, rxFrame, hStop, 5000);
            ULONGLONG dtStop = GetTickCount64() - t1;
            stopper.join();
            Check(stopErr == IpcDecodeError::Disconnected && dtStop < 1500, "Overlapped ReadFramedPacket cancels promptly via stopEvent+CancelIoEx");

            CloseHandle(hClient);
        }

        CloseHandle(hStop);
        CloseHandle(connOv.hEvent);
        DisconnectNamedPipe(hServer);
        CloseHandle(hServer);
    }

    SecureZeroMemory(key, sizeof(key));
    SecureZeroMemory(key2, sizeof(key2));
    std::printf("=== SUMMARY: passed=%d failed=%d ===\n", passed, failed);
    return failed == 0 ? 0 : 1;
}
