// NVENC 最薄 C shim。
//
// 为什么用 C：nvEncodeAPI.h 有几十个带版本字段的结构体，在 Rust 里手抄一遍
// 只要错一个字段偏移就是崩溃。让头文件负责布局，Rust 只绑 4 个函数。
//
// 只用同步编码（enableEncodeAsync = 0），先把「能出 H.264 码流」跑通，
// 后面要流水线再改成异步 + completionEvent。

#include <windows.h>
#include <stdint.h>
#include <string.h>
#include <stdio.h>

#include "ffnvcodec/nvEncodeAPI.h"

typedef struct {
    HMODULE lib;
    NV_ENCODE_API_FUNCTION_LIST fn;
    void *enc;
    NV_ENC_OUTPUT_PTR bitstream;
    NV_ENC_CONFIG cfg;
    uint32_t width;
    uint32_t height;
    uint32_t fps;
    int codec; // 0 = H.264, 1 = HEVC
    char err[512];
    // 注册缓存：DXGI 输出纹理是轮转的少数几张，注册/注销是一次驱动往返，
    // 每帧都做的话很贵。按指针缓存，只在销毁时统一注销。
    int nv12_in; // 1 = 输入是 NV12 纹理（省掉编码器内部的 RGB 转换）
    void *reg_tex[8];
    NV_ENC_REGISTERED_PTR reg_ptr[8];
    int reg_n;
} nvenc_ctx;

static void set_err(nvenc_ctx *c, const char *what, int st) {
    if (!c) return;
    snprintf(c->err, sizeof(c->err), "%s (status=%d)", what, st);
}

const char *nvenc_error(void *ctx) {
    nvenc_ctx *c = (nvenc_ctx *)ctx;
    return c ? c->err : "null ctx";
}

void nvenc_set_input_nv12(void *ctx, int on) {
    nvenc_ctx *c = (nvenc_ctx *)ctx;
    if (c) c->nv12_in = on;
}

void nvenc_close(void *ctx) {
    nvenc_ctx *c = (nvenc_ctx *)ctx;
    if (!c) return;
    if (c->enc) {
        if (c->bitstream) c->fn.nvEncDestroyBitstreamBuffer(c->enc, c->bitstream);
        c->fn.nvEncDestroyEncoder(c->enc);
    }
    if (c->lib) FreeLibrary(c->lib);
    free(c);
}

// 返回 0 成功；非 0 走 nvenc_error() 取原因。
int nvenc_open(void *d3d_device, uint32_t width, uint32_t height, uint32_t fps,
               uint32_t bitrate_bps, int codec, uint32_t gop, void **out_ctx) {
    nvenc_ctx *c = (nvenc_ctx *)calloc(1, sizeof(nvenc_ctx));
    if (!c) return -1;
    c->width = width;
    c->height = height;
    c->fps = fps ? fps : 60;
    c->codec = codec;
    *out_ctx = c;

    c->lib = LoadLibraryA("nvEncodeAPI64.dll");
    if (!c->lib) {
        set_err(c, "LoadLibrary(nvEncodeAPI64.dll) 失败（没装 NVIDIA 驱动？）", 0);
        return -2;
    }

    void *create_fn = (void *)GetProcAddress(c->lib, "NvEncodeAPICreateInstance");
    if (!create_fn) {
        set_err(c, "GetProcAddress(NvEncodeAPICreateInstance) 失败", 0);
        return -3;
    }

    c->fn.version = NV_ENCODE_API_FUNCTION_LIST_VER;
    NVENCSTATUS st = ((NVENCSTATUS(__stdcall *)(NV_ENCODE_API_FUNCTION_LIST *))create_fn)(&c->fn);
    if (st != NV_ENC_SUCCESS) {
        set_err(c, "NvEncodeAPICreateInstance", st);
        return -4;
    }

    NV_ENC_OPEN_ENCODE_SESSION_EX_PARAMS sp = {0};
    sp.version = NV_ENC_OPEN_ENCODE_SESSION_EX_PARAMS_VER;
    sp.device = d3d_device;
    sp.deviceType = NV_ENC_DEVICE_TYPE_DIRECTX;
    sp.apiVersion = NVENCAPI_VERSION;
    st = c->fn.nvEncOpenEncodeSessionEx(&sp, &c->enc);
    if (st != NV_ENC_SUCCESS) {
        set_err(c, "nvEncOpenEncodeSessionEx(DIRECTX)", st);
        return -5;
    }

    NV_ENC_PRESET_CONFIG preset;
    memset(&preset, 0, sizeof(preset));
    preset.version = NV_ENC_PRESET_CONFIG_VER;
    preset.presetCfg.version = NV_ENC_CONFIG_VER;
    GUID codec_guid = codec ? NV_ENC_CODEC_HEVC_GUID : NV_ENC_CODEC_H264_GUID;
    st = c->fn.nvEncGetEncodePresetConfigEx(c->enc, codec_guid, NV_ENC_PRESET_P1_GUID,
                                            NV_ENC_TUNING_INFO_ULTRA_LOW_LATENCY, &preset);
    if (st != NV_ENC_SUCCESS) {
        set_err(c, "nvEncGetEncodePresetConfigEx", st);
        return -6;
    }
    c->cfg = preset.presetCfg;

    // 低延迟三件套：无 B 帧、无 lookahead、CBR。
    c->cfg.frameIntervalP = 1;
    // GOP 由调用方决定；关键帧主要靠接收端按需请求（避免定期 IDR 的码率尖峰）
    c->cfg.gopLength = gop ? gop : (c->fps * 2);
    c->cfg.frameFieldMode = NV_ENC_PARAMS_FRAME_FIELD_MODE_FRAME;
    c->cfg.rcParams.rateControlMode = NV_ENC_PARAMS_RC_CBR;
    c->cfg.rcParams.averageBitRate = bitrate_bps;
    c->cfg.rcParams.maxBitRate = bitrate_bps;
    c->cfg.rcParams.vbvBufferSize = bitrate_bps / c->fps * 2;
    c->cfg.rcParams.vbvInitialDelay = c->cfg.rcParams.vbvBufferSize;
    c->cfg.rcParams.zeroReorderDelay = 1;
    c->cfg.rcParams.enableLookahead = 0;
    if (codec == 0) {
        c->cfg.profileGUID = NV_ENC_H264_PROFILE_HIGH_GUID;
        c->cfg.encodeCodecConfig.h264Config.idrPeriod = c->cfg.gopLength;
        // 切片并行：单帧切成多片，NVENC 可以并行编码，降低单帧延迟
        c->cfg.encodeCodecConfig.h264Config.sliceMode = 3;
        c->cfg.encodeCodecConfig.h264Config.sliceModeData = 4;
        c->cfg.encodeCodecConfig.h264Config.repeatSPSPPS = 1;
    } else {
        c->cfg.profileGUID = NV_ENC_HEVC_PROFILE_MAIN_GUID;
        c->cfg.encodeCodecConfig.hevcConfig.idrPeriod = c->cfg.gopLength;
        c->cfg.encodeCodecConfig.hevcConfig.repeatSPSPPS = 1;
    }

    NV_ENC_INITIALIZE_PARAMS ip;
    memset(&ip, 0, sizeof(ip));
    ip.version = NV_ENC_INITIALIZE_PARAMS_VER;
    ip.encodeGUID = codec_guid;
    ip.presetGUID = NV_ENC_PRESET_P1_GUID;
    ip.tuningInfo = NV_ENC_TUNING_INFO_ULTRA_LOW_LATENCY;
    ip.encodeWidth = width;
    ip.encodeHeight = height;
    ip.darWidth = width;
    ip.darHeight = height;
    ip.frameRateNum = c->fps;
    ip.frameRateDen = 1;
    ip.enablePTD = 1;
    ip.enableEncodeAsync = 0; // 同步编码：先跑通，后面再流水线化
    ip.encodeConfig = &c->cfg;

    st = c->fn.nvEncInitializeEncoder(c->enc, &ip);
    if (st != NV_ENC_SUCCESS) {
        set_err(c, "nvEncInitializeEncoder", st);
        return -7;
    }

    NV_ENC_CREATE_BITSTREAM_BUFFER cb;
    memset(&cb, 0, sizeof(cb));
    cb.version = NV_ENC_CREATE_BITSTREAM_BUFFER_VER;
    st = c->fn.nvEncCreateBitstreamBuffer(c->enc, &cb);
    if (st != NV_ENC_SUCCESS) {
        set_err(c, "nvEncCreateBitstreamBuffer", st);
        return -8;
    }
    c->bitstream = cb.bitstreamBuffer;
    return 0;
}

// 编一帧。texture 是 BGRA8 的 ID3D11Texture2D。
// 返回 0 成功；out_len 写入码流字节数；is_key 标记是否 IDR/I 帧。
int nvenc_encode(void *ctx, void *texture, uint8_t *out, uint32_t cap,
                 uint32_t *out_len, int force_key, int *is_key) {
    nvenc_ctx *c = (nvenc_ctx *)ctx;
    if (!c || !c->enc) return -1;
    *out_len = 0;
    *is_key = 0;

    NV_ENC_REGISTERED_PTR cached = NULL;
    for (int i = 0; i < c->reg_n; i++) {
        if (c->reg_tex[i] == texture) {
            cached = c->reg_ptr[i];
            break;
        }
    }
    NV_ENC_REGISTER_RESOURCE rr;
    memset(&rr, 0, sizeof(rr));
    rr.version = NV_ENC_REGISTER_RESOURCE_VER;
    rr.resourceType = NV_ENC_INPUT_RESOURCE_TYPE_DIRECTX;
    rr.width = c->width;
    rr.height = c->height;
    rr.pitch = 0;
    rr.resourceToRegister = texture;
    rr.bufferFormat = c->nv12_in ? NV_ENC_BUFFER_FORMAT_NV12 : NV_ENC_BUFFER_FORMAT_ARGB;
    rr.bufferUsage = NV_ENC_INPUT_IMAGE;

    NVENCSTATUS st = NV_ENC_SUCCESS;
    if (cached == NULL) {
        st = c->fn.nvEncRegisterResource(c->enc, &rr);
        if (st != NV_ENC_SUCCESS) {
            set_err(c, "nvEncRegisterResource", st);
            return -10;
        }
        cached = rr.registeredResource;
        if (c->reg_n < 8) {
            c->reg_tex[c->reg_n] = texture;
            c->reg_ptr[c->reg_n] = cached;
            c->reg_n++;
        }
    }

    NV_ENC_MAP_INPUT_RESOURCE mr;
    memset(&mr, 0, sizeof(mr));
    mr.version = NV_ENC_MAP_INPUT_RESOURCE_VER;
    mr.registeredResource = cached;
    st = c->fn.nvEncMapInputResource(c->enc, &mr);
    if (st != NV_ENC_SUCCESS) {
        set_err(c, "nvEncMapInputResource", st);
        return -11;
    }

    NV_ENC_PIC_PARAMS pp;
    memset(&pp, 0, sizeof(pp));
    pp.version = NV_ENC_PIC_PARAMS_VER;
    pp.inputBuffer = mr.mappedResource;
    pp.bufferFmt = mr.mappedBufferFmt;
    pp.inputWidth = c->width;
    pp.inputHeight = c->height;
    pp.pictureStruct = NV_ENC_PIC_STRUCT_FRAME;
    pp.outputBitstream = c->bitstream;
    pp.encodePicFlags = force_key ? (NV_ENC_PIC_FLAG_FORCEIDR | NV_ENC_PIC_FLAG_OUTPUT_SPSPPS) : 0;

    st = c->fn.nvEncEncodePicture(c->enc, &pp);
    c->fn.nvEncUnmapInputResource(c->enc, mr.mappedResource);
    if (st != NV_ENC_SUCCESS) {
        set_err(c, "nvEncEncodePicture", st);
        return -12;
    }

    NV_ENC_LOCK_BITSTREAM lb;
    memset(&lb, 0, sizeof(lb));
    lb.version = NV_ENC_LOCK_BITSTREAM_VER;
    lb.outputBitstream = c->bitstream;
    lb.doNotWait = 0;
    st = c->fn.nvEncLockBitstream(c->enc, &lb);
    if (st != NV_ENC_SUCCESS) {
        set_err(c, "nvEncLockBitstream", st);
        return -13;
    }

    uint32_t n = lb.bitstreamSizeInBytes;
    if (n > cap) {
        c->fn.nvEncUnlockBitstream(c->enc, c->bitstream);
        set_err(c, "输出缓冲太小", (int)n);
        return -14;
    }
    memcpy(out, lb.bitstreamBufferPtr, n);
    *out_len = n;
    *is_key = (lb.pictureType == NV_ENC_PIC_TYPE_IDR || lb.pictureType == NV_ENC_PIC_TYPE_I);
    c->fn.nvEncUnlockBitstream(c->enc, c->bitstream);
    return 0;
}
