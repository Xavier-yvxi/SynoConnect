#include <windows.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mftransform.h>
#include <mferror.h>
#include <codecapi.h>
#include <wmcodecdsp.h>
#include <emmintrin.h>
#include <stdint.h>
#include <algorithm>
#include <vector>

#pragma comment(lib, "mfplat.lib")
#pragma comment(lib, "mfuuid.lib")
#pragma comment(lib, "mf.lib")
#pragma comment(lib, "wmcodecdspuuid.lib")
#pragma comment(lib, "ole32.lib")

constexpr UINT32 kMaxVideoDim = 4096;

enum class DecoderOp
{
    None = 0,
    Decode = 1,
    Destroy = 2
};

struct H264DecoderCtx
{
    IMFTransform* mft = nullptr;
    UINT32 codedWidth = 720;
    UINT32 codedHeight = 1560;
    UINT32 dispWidth = 720;
    UINT32 dispHeight = 1560;
    UINT32 cropX = 0;
    UINT32 cropY = 0;
    INT32 stride = 720;
    UINT32 outBufSize = 0;
    LONGLONG pts = 0;

    // 专用解码线程：在同一 OS 线程上配对执行 CoInitializeEx/MFStartup/CoCreateInstance/Decode/MFShutdown/CoUninitialize
    HANDLE hThread = nullptr;
    HANDLE hReqEvent = nullptr;
    HANDLE hDoneEvent = nullptr;
    bool initOk = false;

    DecoderOp pendingOp = DecoderOp::None;
    const uint8_t* reqNal = nullptr;
    int reqNalLen = 0;
    uint8_t* reqOutBgra = nullptr;
    int reqMaxOutBytes = 0;
    int* reqOutW = nullptr;
    int* reqOutH = nullptr;
    int reqResult = -1;
};

static inline uint8_t ClampByte(int v)
{
    return static_cast<uint8_t>(v < 0 ? 0 : (v > 255 ? 255 : v));
}

static void Nv12ToBgra(
    const uint8_t* yPlane,
    const uint8_t* uvPlane,
    INT32 stride,
    UINT32 cropX,
    UINT32 cropY,
    UINT32 w,
    UINT32 h,
    uint8_t* dst)
{
    const __m128i k16 = _mm_set1_epi16(16);
    const __m128i k128_16 = _mm_set1_epi16(128);
    const __m128i k128_32 = _mm_set1_epi32(128);
    const __m128i kZero = _mm_setzero_si128();
    const __m128i kAlpha = _mm_set1_epi8(-1);
    const __m128i kCoefR = _mm_set_epi16(409, 298, 409, 298, 409, 298, 409, 298);
    const __m128i kCoefB = _mm_set_epi16(516, 298, 516, 298, 516, 298, 516, 298);
    const __m128i kCoefG = _mm_set_epi16(-208, -100, -208, -100, -208, -100, -208, -100);
    const __m128i kCoefY = _mm_set1_epi32(298);

    const UINT32 uvCropX = (cropX & ~1u);

    for (UINT32 y = 0; y < h; ++y)
    {
        const UINT32 srcY = y + cropY;
        const uint8_t* yRow = yPlane + static_cast<ptrdiff_t>(srcY) * stride + cropX;
        const uint8_t* uvRow = uvPlane + static_cast<ptrdiff_t>(srcY >> 1) * stride + uvCropX;
        uint8_t* outRow = dst + static_cast<size_t>(y) * w * 4;

        UINT32 x = 0;
        // Process 8 pixels per iteration using SSE2 when cropX is even (standard aligned NV12)
        if ((cropX & 1u) == 0)
        {
            for (; x + 8 <= w; x += 8)
            {
                // Load 8 Y bytes and 8 UV bytes (U0,V0, U1,V1, U2,V2, U3,V3)
                __m128i y8 = _mm_loadl_epi64(reinterpret_cast<const __m128i*>(yRow + x));
                __m128i uv8 = _mm_loadl_epi64(reinterpret_cast<const __m128i*>(uvRow + x));

                __m128i y16 = _mm_subs_epu16(_mm_unpacklo_epi8(y8, kZero), k16);
                __m128i uv16 = _mm_sub_epi16(_mm_unpacklo_epi8(uv8, kZero), k128_16);

                // Extract U and V pairs: uv16 = [U0, V0, U1, V1, U2, V2, U3, V3]
                // Duplicate each 32-bit (U,V) pair for 2 adjacent Y pixels
                __m128i uvLo = _mm_unpacklo_epi32(uv16, uv16); // [U0,V0, U0,V0, U1,V1, U1,V1]
                __m128i uvHi = _mm_unpackhi_epi32(uv16, uv16); // [U2,V2, U2,V2, U3,V3, U3,V3]

                // Pixels 0..3
                __m128i yLo = _mm_unpacklo_epi16(y16, kZero); // 32-bit Y0..Y3
                __m128i cLo = _mm_add_epi32(_mm_madd_epi16(yLo, kCoefY), k128_32);
                __m128i uvG_Lo = _mm_madd_epi16(uvLo, kCoefG);
                __m128i gLo = _mm_srai_epi32(_mm_add_epi32(cLo, uvG_Lo), 8);

                __m128i vLoEven = _mm_srai_epi32(uvLo, 16);
                __m128i uLoEven = _mm_srai_epi32(_mm_slli_epi32(uvLo, 16), 16);
                __m128i yvPairLo = _mm_unpacklo_epi16(_mm_packs_epi32(yLo, kZero), _mm_packs_epi32(vLoEven, kZero));
                __m128i yuPairLo = _mm_unpacklo_epi16(_mm_packs_epi32(yLo, kZero), _mm_packs_epi32(uLoEven, kZero));
                __m128i rLo = _mm_srai_epi32(_mm_add_epi32(_mm_madd_epi16(yvPairLo, kCoefR), k128_32), 8);
                __m128i bLo = _mm_srai_epi32(_mm_add_epi32(_mm_madd_epi16(yuPairLo, kCoefB), k128_32), 8);

                // Pixels 4..7
                __m128i yHi = _mm_unpackhi_epi16(y16, kZero); // 32-bit Y4..Y7
                __m128i cHi = _mm_add_epi32(_mm_madd_epi16(yHi, kCoefY), k128_32);
                __m128i uvG_Hi = _mm_madd_epi16(uvHi, kCoefG);
                __m128i gHi = _mm_srai_epi32(_mm_add_epi32(cHi, uvG_Hi), 8);

                __m128i vHiEven = _mm_srai_epi32(uvHi, 16);
                __m128i uHiEven = _mm_srai_epi32(_mm_slli_epi32(uvHi, 16), 16);
                __m128i yvPairHi = _mm_unpacklo_epi16(_mm_packs_epi32(yHi, kZero), _mm_packs_epi32(vHiEven, kZero));
                __m128i yuPairHi = _mm_unpacklo_epi16(_mm_packs_epi32(yHi, kZero), _mm_packs_epi32(uHiEven, kZero));
                __m128i rHi = _mm_srai_epi32(_mm_add_epi32(_mm_madd_epi16(yvPairHi, kCoefR), k128_32), 8);
                __m128i bHi = _mm_srai_epi32(_mm_add_epi32(_mm_madd_epi16(yuPairHi, kCoefB), k128_32), 8);

                // Pack 32-bit -> 16-bit -> 8-bit saturated [0, 255]
                __m128i b8 = _mm_packus_epi16(_mm_packs_epi32(bLo, bHi), kZero);
                __m128i g8 = _mm_packus_epi16(_mm_packs_epi32(gLo, gHi), kZero);
                __m128i r8 = _mm_packus_epi16(_mm_packs_epi32(rLo, rHi), kZero);

                __m128i bg = _mm_unpacklo_epi8(b8, g8);
                __m128i ra = _mm_unpacklo_epi8(r8, kAlpha);
                __m128i bgra03 = _mm_unpacklo_epi16(bg, ra);
                __m128i bgra47 = _mm_unpackhi_epi16(bg, ra);

                _mm_storeu_si128(reinterpret_cast<__m128i*>(outRow), bgra03);
                _mm_storeu_si128(reinterpret_cast<__m128i*>(outRow + 16), bgra47);
                outRow += 32;
            }
        }

        for (; x < w; ++x)
        {
            int Y = static_cast<int>(yRow[x]) - 16;
            if (Y < 0) Y = 0;
            UINT32 uvIdx = ((x + (cropX & 1u)) & ~1u);
            int U = static_cast<int>(uvRow[uvIdx]) - 128;
            int V = static_cast<int>(uvRow[uvIdx + 1]) - 128;

            int C = 298 * Y;
            int R = (C + 409 * V + 128) >> 8;
            int G = (C - 100 * U - 208 * V + 128) >> 8;
            int B = (C + 516 * U + 128) >> 8;

            outRow[0] = ClampByte(B);
            outRow[1] = ClampByte(G);
            outRow[2] = ClampByte(R);
            outRow[3] = 255;
            outRow += 4;
        }
    }
}

static bool ConfigureNv12Output(H264DecoderCtx* ctx)
{
    for (DWORD i = 0; ; ++i)
    {
        IMFMediaType* outType = nullptr;
        HRESULT hr = ctx->mft->GetOutputAvailableType(0, i, &outType);
        if (FAILED(hr)) break;

        GUID sub = GUID_NULL;
        outType->GetGUID(MF_MT_SUBTYPE, &sub);
        if (sub == MFVideoFormat_NV12)
        {
            hr = ctx->mft->SetOutputType(0, outType, 0);
            if (SUCCEEDED(hr))
            {
                UINT32 cw = 0, ch = 0;
                if (SUCCEEDED(MFGetAttributeSize(outType, MF_MT_FRAME_SIZE, &cw, &ch)) &&
                    cw > 0 && ch > 0 && cw <= kMaxVideoDim && ch <= kMaxVideoDim)
                {
                    ctx->codedWidth = cw;
                    ctx->codedHeight = ch;
                }

                ctx->cropX = 0;
                ctx->cropY = 0;
                ctx->dispWidth = ctx->codedWidth;
                ctx->dispHeight = ctx->codedHeight;

                MFVideoArea area{};
                UINT32 blobSz = 0;
                if (SUCCEEDED(outType->GetBlob(MF_MT_MINIMUM_DISPLAY_APERTURE, reinterpret_cast<UINT8*>(&area), sizeof(area), &blobSz)) &&
                    blobSz >= sizeof(MFVideoArea) &&
                    area.Area.cx > 0 && area.Area.cy > 0 &&
                    area.OffsetX.value >= 0 && area.OffsetY.value >= 0 &&
                    static_cast<uint64_t>(area.OffsetX.value) + static_cast<uint64_t>(area.Area.cx) <= ctx->codedWidth &&
                    static_cast<uint64_t>(area.OffsetY.value) + static_cast<uint64_t>(area.Area.cy) <= ctx->codedHeight)
                {
                    ctx->cropX = static_cast<UINT32>(area.OffsetX.value);
                    ctx->cropY = static_cast<UINT32>(area.OffsetY.value);
                    ctx->dispWidth = static_cast<UINT32>(area.Area.cx);
                    ctx->dispHeight = static_cast<UINT32>(area.Area.cy);
                }

                UINT32 rawStride = 0;
                if (SUCCEEDED(outType->GetUINT32(MF_MT_DEFAULT_STRIDE, &rawStride)) &&
                    static_cast<INT32>(rawStride) >= static_cast<INT32>(ctx->codedWidth) &&
                    static_cast<UINT32>(rawStride) <= kMaxVideoDim * 4u)
                    ctx->stride = static_cast<INT32>(rawStride);
                else
                    ctx->stride = static_cast<INT32>(ctx->codedWidth);

                MFT_OUTPUT_STREAM_INFO osi{};
                if (SUCCEEDED(ctx->mft->GetOutputStreamInfo(0, &osi)))
                    ctx->outBufSize = osi.cbSize;
                uint64_t fallbackSize = static_cast<uint64_t>(ctx->codedWidth) * static_cast<uint64_t>(ctx->codedHeight) * 2ULL;
                if (ctx->outBufSize == 0 && fallbackSize <= UINT32_MAX)
                    ctx->outBufSize = static_cast<UINT32>(fallbackSize);

                outType->Release();
                return true;
            }
        }
        outType->Release();
    }
    return false;
}

static int DrainOutputFrames(H264DecoderCtx* ctx, uint8_t* outBgra, int maxOutBytes, int* outW, int* outH)
{
    int decoded = 0;
    for (int attempt = 0; attempt < 8; ++attempt)
    {
        MFT_OUTPUT_DATA_BUFFER outData{};
        IMFMediaBuffer* outBuf = nullptr;
        IMFSample* outSample = nullptr;

        MFT_OUTPUT_STREAM_INFO osi{};
        ctx->mft->GetOutputStreamInfo(0, &osi);
        bool mftProvides = (osi.dwFlags & (MFT_OUTPUT_STREAM_PROVIDES_SAMPLES | MFT_OUTPUT_STREAM_CAN_PROVIDE_SAMPLES)) != 0;

        if (!mftProvides)
        {
            uint64_t minSz64 = static_cast<uint64_t>(ctx->codedWidth) * static_cast<uint64_t>(ctx->codedHeight) * 2ULL;
            if (minSz64 == 0 || minSz64 > UINT32_MAX) break;
            DWORD sz = (std::max)(static_cast<DWORD>(ctx->outBufSize), static_cast<DWORD>(minSz64));
            if (FAILED(MFCreateMemoryBuffer(sz, &outBuf))) break;
            if (FAILED(MFCreateSample(&outSample))) { outBuf->Release(); break; }
            outSample->AddBuffer(outBuf);
            outBuf->Release();
            outData.pSample = outSample;
        }

        DWORD status = 0;
        HRESULT hr = ctx->mft->ProcessOutput(0, 1, &outData, &status);
        if (hr == MF_E_TRANSFORM_STREAM_CHANGE)
        {
            if (outData.pSample) outData.pSample->Release();
            if (outData.pEvents) outData.pEvents->Release();
            ConfigureNv12Output(ctx);
            continue;
        }
        if (hr == MF_E_TRANSFORM_NEED_MORE_INPUT || FAILED(hr))
        {
            if (outData.pSample) outData.pSample->Release();
            if (outData.pEvents) outData.pEvents->Release();
            break;
        }

        bool needResize = false;
        if (outData.pSample)
        {
            IMFMediaBuffer* pBuf = nullptr;
            if (SUCCEEDED(outData.pSample->ConvertToContiguousBuffer(&pBuf)))
            {
                bool dimsValid =
                    ctx->dispWidth > 0 && ctx->dispHeight > 0 &&
                    ctx->dispWidth <= kMaxVideoDim && ctx->dispHeight <= kMaxVideoDim &&
                    ctx->codedWidth > 0 && ctx->codedHeight > 0 &&
                    ctx->codedWidth <= kMaxVideoDim && ctx->codedHeight <= kMaxVideoDim &&
                    static_cast<uint64_t>(ctx->cropX) + ctx->dispWidth <= ctx->codedWidth &&
                    static_cast<uint64_t>(ctx->cropY) + ctx->dispHeight <= ctx->codedHeight;
                uint64_t needed64 = dimsValid
                    ? static_cast<uint64_t>(ctx->dispWidth) * static_cast<uint64_t>(ctx->dispHeight) * 4ULL
                    : 0ULL;

                if (!dimsValid || needed64 == 0 || needed64 > static_cast<uint64_t>(INT32_MAX))
                {
                    decoded = -1;
                }
                else if (maxOutBytes >= 0 && static_cast<uint64_t>(maxOutBytes) >= needed64)
                {
                    IMF2DBuffer* p2d = nullptr;
                    if (SUCCEEDED(pBuf->QueryInterface(IID_PPV_ARGS(&p2d))))
                    {
                        BYTE* scanline0 = nullptr;
                        LONG pitch = 0;
                        if (SUCCEEDED(p2d->Lock2D(&scanline0, &pitch)))
                        {
                            // 严格拒绝负 pitch 或小于编码宽度的 pitch，避免越界/负偏移访问
                            if (scanline0 != nullptr && pitch >= static_cast<LONG>(ctx->codedWidth))
                            {
                                const uint8_t* yPtr = scanline0;
                                const uint8_t* uvPtr = scanline0 + static_cast<ptrdiff_t>(ctx->codedHeight) * pitch;
                                Nv12ToBgra(yPtr, uvPtr, pitch, ctx->cropX, ctx->cropY, ctx->dispWidth, ctx->dispHeight, outBgra);
                                *outW = static_cast<int>(ctx->dispWidth);
                                *outH = static_cast<int>(ctx->dispHeight);
                                decoded = 1;
                            }
                            p2d->Unlock2D();
                        }
                        p2d->Release();
                    }
                    else
                    {
                        BYTE* pData = nullptr;
                        DWORD curLen = 0;
                        if (SUCCEEDED(pBuf->Lock(&pData, nullptr, &curLen)))
                        {
                            UINT32 stride = ctx->stride >= static_cast<INT32>(ctx->codedWidth)
                                ? static_cast<UINT32>(ctx->stride)
                                : ctx->codedWidth;
                            uint64_t minNv12 = static_cast<uint64_t>(stride) * static_cast<uint64_t>(ctx->codedHeight) * 3ULL / 2ULL;
                            if (pData != nullptr && static_cast<uint64_t>(curLen) >= minNv12)
                            {
                                Nv12ToBgra(pData, pData + static_cast<ptrdiff_t>(stride) * ctx->codedHeight, static_cast<INT32>(stride), ctx->cropX, ctx->cropY, ctx->dispWidth, ctx->dispHeight, outBgra);
                                *outW = static_cast<int>(ctx->dispWidth);
                                *outH = static_cast<int>(ctx->dispHeight);
                                decoded = 1;
                            }
                            pBuf->Unlock();
                        }
                    }
                }
                else
                {
                    *outW = static_cast<int>(ctx->dispWidth);
                    *outH = static_cast<int>(ctx->dispHeight);
                    decoded = -2;
                    needResize = true;
                }
                pBuf->Release();
            }
            outData.pSample->Release();
        }
        if (outData.pEvents) outData.pEvents->Release();
        if (needResize) break;
    }
    return decoded;
}

static int DecodeOnWorkerThread(H264DecoderCtx* ctx)
{
    if (!ctx || !ctx->mft || !ctx->reqNal || ctx->reqNalLen <= 0 || !ctx->reqOutBgra || !ctx->reqOutW || !ctx->reqOutH)
        return -1;

    IMFMediaBuffer* inBuf = nullptr;
    IMFSample* inSample = nullptr;
    if (FAILED(MFCreateMemoryBuffer(static_cast<DWORD>(ctx->reqNalLen), &inBuf))) return -1;
    BYTE* dst = nullptr;
    if (FAILED(inBuf->Lock(&dst, nullptr, nullptr)))
    {
        inBuf->Release();
        return -1;
    }
    memcpy(dst, ctx->reqNal, static_cast<size_t>(ctx->reqNalLen));
    inBuf->Unlock();
    inBuf->SetCurrentLength(static_cast<DWORD>(ctx->reqNalLen));

    if (FAILED(MFCreateSample(&inSample)))
    {
        inBuf->Release();
        return -1;
    }
    inSample->AddBuffer(inBuf);
    inSample->SetSampleTime(ctx->pts);
    ctx->pts += 166666; // ~60fps tick
    inBuf->Release();

    int decoded = 0;
    HRESULT hr = ctx->mft->ProcessInput(0, inSample, 0);
    if (hr == MF_E_NOTACCEPTING)
    {
        decoded = DrainOutputFrames(ctx, ctx->reqOutBgra, ctx->reqMaxOutBytes, ctx->reqOutW, ctx->reqOutH);
        hr = ctx->mft->ProcessInput(0, inSample, 0);
    }
    inSample->Release();
    if (FAILED(hr) && hr != MF_E_NOTACCEPTING)
        return -1;

    int more = DrainOutputFrames(ctx, ctx->reqOutBgra, ctx->reqMaxOutBytes, ctx->reqOutW, ctx->reqOutH);
    return more != 0 ? more : decoded;
}

static DWORD WINAPI DecoderThreadProc(LPVOID param)
{
    auto* ctx = static_cast<H264DecoderCtx*>(param);
    bool comInit = false;
    bool mfInit = false;

    HRESULT hr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    if (SUCCEEDED(hr)) comInit = true;

    if (SUCCEEDED(MFStartup(MF_VERSION)))
    {
        mfInit = true;
        if (SUCCEEDED(CoCreateInstance(CLSID_CMSH264DecoderMFT, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&ctx->mft))))
        {
            ICodecAPI* codecApi = nullptr;
            if (SUCCEEDED(ctx->mft->QueryInterface(IID_PPV_ARGS(&codecApi))))
            {
                VARIANT v{};
                v.vt = VT_BOOL;
                v.boolVal = VARIANT_TRUE;
                codecApi->SetValue(&CODECAPI_AVLowLatencyMode, &v);
                codecApi->Release();
            }

            IMFMediaType* inType = nullptr;
            if (SUCCEEDED(MFCreateMediaType(&inType)))
            {
                inType->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Video);
                inType->SetGUID(MF_MT_SUBTYPE, MFVideoFormat_H264);
                inType->SetUINT32(MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive);
                MFSetAttributeSize(inType, MF_MT_FRAME_SIZE, ctx->codedWidth, ctx->codedHeight);
                ctx->mft->SetInputType(0, inType, 0);
                inType->Release();
            }

            ConfigureNv12Output(ctx);
            ctx->mft->ProcessMessage(MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, 0);
            ctx->mft->ProcessMessage(MFT_MESSAGE_NOTIFY_START_OF_STREAM, 0);
            ctx->initOk = true;
        }
    }

    SetEvent(ctx->hDoneEvent);
    if (ctx->initOk)
    {
        while (WaitForSingleObject(ctx->hReqEvent, INFINITE) == WAIT_OBJECT_0)
        {
            if (ctx->pendingOp == DecoderOp::Destroy)
                break;
            if (ctx->pendingOp == DecoderOp::Decode)
            {
                ctx->reqResult = DecodeOnWorkerThread(ctx);
                ctx->pendingOp = DecoderOp::None;
                SetEvent(ctx->hDoneEvent);
            }
        }
    }

    if (ctx->mft)
    {
        ctx->mft->ProcessMessage(MFT_MESSAGE_NOTIFY_END_OF_STREAM, 0);
        ctx->mft->Release();
        ctx->mft = nullptr;
    }
    if (mfInit) MFShutdown();
    if (comInit) CoUninitialize();
    return 0;
}

extern "C" __declspec(dllexport) void* __stdcall H264DecoderCreate()
{
    auto* ctx = new H264DecoderCtx();
    ctx->hReqEvent = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    ctx->hDoneEvent = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    if (!ctx->hReqEvent || !ctx->hDoneEvent)
    {
        if (ctx->hReqEvent) CloseHandle(ctx->hReqEvent);
        if (ctx->hDoneEvent) CloseHandle(ctx->hDoneEvent);
        delete ctx;
        return nullptr;
    }

    ctx->hThread = CreateThread(nullptr, 0, DecoderThreadProc, ctx, 0, nullptr);
    if (!ctx->hThread)
    {
        CloseHandle(ctx->hReqEvent);
        CloseHandle(ctx->hDoneEvent);
        delete ctx;
        return nullptr;
    }

    WaitForSingleObject(ctx->hDoneEvent, INFINITE);
    if (!ctx->initOk)
    {
        WaitForSingleObject(ctx->hThread, INFINITE);
        CloseHandle(ctx->hThread);
        CloseHandle(ctx->hReqEvent);
        CloseHandle(ctx->hDoneEvent);
        delete ctx;
        return nullptr;
    }

    return ctx;
}

extern "C" __declspec(dllexport) int __stdcall H264DecoderDecode(
    void* handle,
    const uint8_t* nal,
    int nalLen,
    uint8_t* outBgra,
    int maxOutBytes,
    int* outW,
    int* outH)
{
    auto* ctx = static_cast<H264DecoderCtx*>(handle);
    if (!ctx || !ctx->hThread || !nal || nalLen <= 0 || !outBgra || maxOutBytes < 0 || !outW || !outH)
        return -1;

    ctx->reqNal = nal;
    ctx->reqNalLen = nalLen;
    ctx->reqOutBgra = outBgra;
    ctx->reqMaxOutBytes = maxOutBytes;
    ctx->reqOutW = outW;
    ctx->reqOutH = outH;
    ctx->reqResult = -1;
    ctx->pendingOp = DecoderOp::Decode;

    SetEvent(ctx->hReqEvent);
    WaitForSingleObject(ctx->hDoneEvent, INFINITE);
    return ctx->reqResult;
}

extern "C" __declspec(dllexport) void __stdcall H264DecoderDestroy(void* handle)
{
    auto* ctx = static_cast<H264DecoderCtx*>(handle);
    if (!ctx) return;
    if (ctx->hThread)
    {
        ctx->pendingOp = DecoderOp::Destroy;
        SetEvent(ctx->hReqEvent);
        WaitForSingleObject(ctx->hThread, INFINITE);
        CloseHandle(ctx->hThread);
        ctx->hThread = nullptr;
    }
    if (ctx->hReqEvent) CloseHandle(ctx->hReqEvent);
    if (ctx->hDoneEvent) CloseHandle(ctx->hDoneEvent);
    delete ctx;
}
