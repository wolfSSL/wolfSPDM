/* spdm_internal.h
 *
 * Copyright (C) 2006-2026 wolfSSL Inc.
 *
 * This file is part of wolfSPDM.
 *
 * wolfSPDM is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 3 of the License, or
 * (at your option) any later version.
 *
 * wolfSPDM is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1335, USA
 */

#ifndef WOLFSPDM_INTERNAL_H
#define WOLFSPDM_INTERNAL_H

/* Include autoconf generated config.h for feature detection */
#ifdef HAVE_CONFIG_H
    #include <config.h>
#endif

#include <wolfspdm/spdm.h>
#include <wolfspdm/spdm_types.h>
#include <wolfspdm/spdm_error.h>

/* wolfCrypt includes - verify required algorithms */
#ifndef HAVE_ECC
    /* cppcheck-suppress preprocessorErrorDirective */
    #error "wolfSPDM requires ECC (--enable-ecc in wolfSSL)"
#endif
#ifndef WOLFSSL_SHA384
    /* cppcheck-suppress preprocessorErrorDirective */
    #error "wolfSPDM requires SHA-384 (--enable-sha384 in wolfSSL)"
#endif
/* A peer can make these builds sign with a long-term identity key */
#if (defined(WOLFSPDM_RESPONDER) || defined(WOLFSPDM_MUTUAL_AUTH)) && \
    !defined(ECC_TIMING_RESISTANT)
    /* cppcheck-suppress preprocessorErrorDirective */
    #error "wolfSPDM signing requires ECC_TIMING_RESISTANT (--enable-harden in wolfSSL)"
#endif
#include <wolfssl/wolfcrypt/ecc.h>
#include <wolfssl/wolfcrypt/random.h>
#include <wolfssl/wolfcrypt/sha512.h>
#include <wolfssl/wolfcrypt/hmac.h>
#include <wolfssl/wolfcrypt/kdf.h>
#include <wolfssl/wolfcrypt/aes.h>
#include <wolfssl/wolfcrypt/memory.h>
#include <wolfssl/version.h>
#ifdef WOLFSPDM_HAVE_MLDSA
    #include <wolfssl/wolfcrypt/wc_mldsa.h>
#endif
#ifdef WOLFSPDM_HAVE_MLKEM
    #include <wolfssl/wolfcrypt/wc_mlkem.h>
#endif

#if defined(LIBWOLFSSL_VERSION_HEX) && LIBWOLFSSL_VERSION_HEX < 0x05008004
/* wc_ForceZero added in wolfSSL v5.8.4 */
static WC_INLINE void wc_ForceZero(void* mem, word32 len)
{
    volatile byte* z = (volatile byte*)mem;
    while (len--) {
        *z++ = 0;
    }
}
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* ----- State Machine Constants ----- */

#define WOLFSPDM_STATE_INIT         0   /* Initial state */
#define WOLFSPDM_STATE_VERSION      1   /* GET_VERSION complete */
#define WOLFSPDM_STATE_CERT         2   /* GET_CERTIFICATE / GET_PUB_KEY complete */
#define WOLFSPDM_STATE_KEY_EX       3   /* KEY_EXCHANGE complete */
#define WOLFSPDM_STATE_FINISH       4   /* FINISH complete */
#define WOLFSPDM_STATE_CONNECTED    5   /* Session established */
#define WOLFSPDM_STATE_ERROR        6   /* Error state */

/* ----- Supported SPDM Version Range ----- */

/* Maximum SPDM version we support. Supports SPDM 1.2 through 1.4.
 * Override with -DWOLFSPDM_MAX_SPDM_VERSION at compile time to cap
 * at a lower version. */
#ifndef WOLFSPDM_MAX_SPDM_VERSION
#define WOLFSPDM_MAX_SPDM_VERSION  SPDM_VERSION_14
#endif

/* Minimum SPDM version we require. Our key derivation uses BinConcat
 * format ("spdm1.2 " prefix) which is a 1.2+ feature. SPDM 1.1 uses
 * a different HKDF label format and would require separate key
 * derivation code. Override at compile time if 1.1 support is added. */
#ifndef WOLFSPDM_MIN_SPDM_VERSION
#define WOLFSPDM_MIN_SPDM_VERSION  SPDM_VERSION_12
#endif

/* ----- Internal Context Structure ----- */

struct WOLFSPDM_CTX {
    /* State machine */
    int state;

    /* Protocol mode */
    WOLFSPDM_MODE mode;

    /* I/O callback */
    WOLFSPDM_IO_CB ioCb;
    void* ioUserCtx;

#ifdef WOLFSPDM_TCG
    /* TCG binding fields (shared by Nuvoton + Nations) */
    word32 connectionHandle;    /* Connection handle (usually 0) */
    word16 fipsIndicator;       /* FIPS service indicator */

    /* Host's public key in TPMT_PUBLIC format */
    byte reqPubKeyTPMT[WOLFSPDM_PUBKEY_BUF_SZ / 2]; /* TPMT_PUBLIC (~120 bytes) */
    word32 reqPubKeyTPMTLen;
#endif

#ifdef WOLFSPDM_PSK
    /* PSK fields */
    byte psk[WOLFSPDM_PSK_MAX_SIZE];
    word32 pskSz;               /* pskSz > 0 means PSK is set */
    byte pskHint[WOLFSPDM_PSK_HINT_MAX];
    word32 pskHintSz;
#endif

    /* Random number generator */
    WC_RNG rng;

    /* Negotiated parameters */
    byte maxVersion;            /* Runtime max version cap (0 = use compile-time default) */
    byte spdmVersion;           /* Negotiated SPDM version */
    byte lastPeerErrorCode;     /* Last SPDM ERROR Param1 (0 = none) */

    /* Ephemeral key for KEY_EXCHANGE: ECDHE P-384, or ML-KEM when negotiated */
#ifdef WOLFSPDM_HAVE_MLKEM
    union {
        ecc_key ecc;
        MlKemKey mlkem;
    } ephemeral;
#else
    ecc_key ephemeralKey;
#endif

    /* ECDH shared secret (P-384 X-coordinate = 48 bytes, ML-KEM 32) */
    byte sharedSecret[WOLFSPDM_ECC_KEY_SIZE];
    word32 sharedSecretSz;

    /* Transcript hash for TH1/TH2 computation */
    byte transcript[WOLFSPDM_MAX_TRANSCRIPT];
    word32 transcriptLen;

    /* Computed hashes */
    byte certChainHash[WOLFSPDM_HASH_SIZE]; /* Ct = Hash(cert_chain) */
    byte th1[WOLFSPDM_HASH_SIZE];           /* TH1 after KEY_EXCHANGE_RSP */
    byte th2[WOLFSPDM_HASH_SIZE];           /* TH2 after FINISH */

    /* Derived keys */
    byte handshakeSecret[WOLFSPDM_HASH_SIZE];
    byte reqHsSecret[WOLFSPDM_HASH_SIZE];
    byte rspHsSecret[WOLFSPDM_HASH_SIZE];
    byte reqFinishedKey[WOLFSPDM_HASH_SIZE];
    byte rspFinishedKey[WOLFSPDM_HASH_SIZE];

    /* Session encryption keys (AES-256-GCM) */
    byte reqDataKey[WOLFSPDM_AEAD_KEY_SIZE];   /* Outgoing encryption key */
    byte rspDataKey[WOLFSPDM_AEAD_KEY_SIZE];   /* Incoming decryption key */
    byte reqDataIv[WOLFSPDM_AEAD_IV_SIZE];     /* Base IV for outgoing */
    byte rspDataIv[WOLFSPDM_AEAD_IV_SIZE];     /* Base IV for incoming */
#ifndef WOLFSPDM_NO_KEY_UPDATE
    byte reqAppSecret[WOLFSPDM_HASH_SIZE];
    byte rspAppSecret[WOLFSPDM_HASH_SIZE];
#endif

    /* Sequence numbers for IV generation */
    word64 reqSeqNum;           /* Outgoing message sequence */
    word64 rspSeqNum;           /* Incoming message sequence (expected) */

    /* Session IDs */
    word16 reqSessionId;        /* Our session ID (chosen by us) */
    word16 rspSessionId;        /* Responder's session ID */
    word32 sessionId;           /* Combined: reqSessionId | (rspSessionId << 16) */

    /* Responder's identity public key: raw P-384 X||Y, or an ML-DSA key */
    byte rspPubKey[WOLFSPDM_RSP_PUBKEY_SZ];
    word32 rspPubKeyLen;

    /* Mutual auth fields from KEY_EXCHANGE_RSP */
    byte mutAuthRequested;      /* MutAuthRequested from KEY_EXCHANGE_RSP */
    byte reqSlotIdParam;        /* ReqSlotIDParam from KEY_EXCHANGE_RSP */

#ifdef WOLFSPDM_MUTUAL_AUTH
    /* Requester's identity key pair (TCG GIVE_PUB mutual auth) */
    byte reqPrivKey[WOLFSPDM_ECC_KEY_SIZE];
    word32 reqPrivKeyLen;
    byte reqPubKey[WOLFSPDM_ECC_POINT_SIZE];
#endif

#ifndef WOLFSPDM_NO_CERT
    /* Standard requester: negotiated limits and responder cert chain */
    word32 rspCaps;
    word32 vcaLen;              /* transcript length after ALGORITHMS */
    word32 dataTransferSize;
    word32 maxSpdmMsgSize;
    word32 certChainLen;
    word32 trustedCASz;
    byte   slotMask;
    byte   currentSlotId;
#ifndef WOLFSPDM_NO_CHUNK
    byte   chunkHandle;         /* next CHUNK_SEND handle */
#endif
#ifdef WOLFSPDM_HAVE_MLDSA
    word32 pqcAsymSel;          /* negotiated ML-DSA set, 0 for ECDSA P-384 */
#endif
#ifdef WOLFSPDM_HAVE_MLKEM
    word16 kemAlgSel;           /* negotiated ML-KEM set, 0 for ECDHE */
    word16 kexAdvKem;           /* ML-KEM sets offered at SPDM 1.4 */
    byte   kexAdvDhe;           /* offer ECDHE P-384 */
#endif
    byte   certChain[WOLFSPDM_MAX_CERT_CHAIN + 8]; /* + one response header */
    byte   trustedCA[WOLFSPDM_MAX_TRUSTED_CA];
#endif
#ifndef WOLFSPDM_NO_MEAS
    wc_Sha384 l1l2Hash;         /* running L1/L2 over unsigned measurements */
    word32 measRecordLen;
    byte   measBlockCount;
    byte   l1l2State;           /* WOLFSPDM_RUN_* */
    byte   measRecord[WOLFSPDM_MAX_MEAS_RECORD];
#endif
#ifndef WOLFSPDM_NO_CHALLENGE
    wc_Sha384 m1Hash;           /* running M1: VCA, DIGESTS, CERTIFICATE */
    byte   m1State;             /* WOLFSPDM_RUN_* */
#endif

    /* Boolean flag bit field (at end for better struct packing) */
    struct {
        unsigned int debug              : 1;
        unsigned int initialized        : 1;
        unsigned int isDynamic          : 1;  /* Set by wolfSPDM_New(), checked by Free */
        unsigned int rngInitialized     : 1;
        unsigned int ephemeralKeyInit   : 1;
#ifdef WOLFSPDM_HAVE_MLKEM
        unsigned int ephemeralIsKem     : 1;  /* live union member is mlkem */
#endif
        unsigned int hasRspPubKey       : 1;
#ifdef WOLFSPDM_MUTUAL_AUTH
        unsigned int hasReqKeyPair      : 1;
#endif
#ifndef WOLFSPDM_NO_CERT
        unsigned int allowUntrustedCert : 1;
        unsigned int rspKeyFromCert     : 1;
#endif

    } flags;
};

/* The vendor modes select TCG binding framing and pinned-key identity */
/* Constant-time compare of secrets: 0 when equal */
static WC_INLINE int wolfSPDM_ConstCompare(const byte* a, const byte* b,
    word32 sz)
{
    volatile byte diff = 0;
    word32 i;

    for (i = 0; i < sz; i++) {
        diff |= (byte)(a[i] ^ b[i]);
    }
    return (int)diff;
}

static WC_INLINE int wolfSPDM_IsTcgMode(const WOLFSPDM_CTX* ctx)
{
#ifdef WOLFSPDM_TCG
    return ctx->mode == WOLFSPDM_MODE_TCG ||
           ctx->mode == WOLFSPDM_MODE_NUVOTON ||
           ctx->mode == WOLFSPDM_MODE_NATIONS ||
           ctx->mode == WOLFSPDM_MODE_NATIONS_PSK;
#else
    (void)ctx;
    return 0;
#endif
}

#ifndef WOLFSPDM_NO_CHUNK
/* Chunking applies once both sides set CHUNK_CAP; TCG profiles never chunk */
static WC_INLINE int wolfSPDM_ChunkOn(const WOLFSPDM_CTX* ctx)
{
    return !wolfSPDM_IsTcgMode(ctx) &&
           (ctx->rspCaps & SPDM_CAP_CHUNK_CAP) != 0;
}
#endif

#ifdef WOLFSPDM_HAVE_MLKEM
    #define WOLFSPDM_EPH_ECC(ctx)   (&(ctx)->ephemeral.ecc)
#else
    #define WOLFSPDM_EPH_ECC(ctx)   (&(ctx)->ephemeralKey)
#endif

#ifdef WOLFSPDM_HAVE_MLDSA
/* Offer only the ML-DSA sets this wolfSSL was built with */
#ifndef WOLFSSL_NO_ML_DSA_44
    #define WOLFSPDM_MLDSA_44_SET   SPDM_PQC_ASYM_ALGO_ML_DSA_44
#else
    #define WOLFSPDM_MLDSA_44_SET   0
#endif
#ifndef WOLFSSL_NO_ML_DSA_65
    #define WOLFSPDM_MLDSA_65_SET   SPDM_PQC_ASYM_ALGO_ML_DSA_65
#else
    #define WOLFSPDM_MLDSA_65_SET   0
#endif
#ifndef WOLFSSL_NO_ML_DSA_87
    #define WOLFSPDM_MLDSA_87_SET   SPDM_PQC_ASYM_ALGO_ML_DSA_87
#else
    #define WOLFSPDM_MLDSA_87_SET   0
#endif
#define WOLFSPDM_MLDSA_SETS (WOLFSPDM_MLDSA_44_SET | WOLFSPDM_MLDSA_65_SET | \
                             WOLFSPDM_MLDSA_87_SET)

/* wolfCrypt level of an ML-DSA set, 0 if not one this build supports */
static WC_INLINE byte wolfSPDM_MlDsaLevel(word32 pqcAsymSel)
{
    if ((pqcAsymSel & WOLFSPDM_MLDSA_SETS) == 0) {
        return 0;
    }
    switch (pqcAsymSel) {
        case SPDM_PQC_ASYM_ALGO_ML_DSA_44: return WC_ML_DSA_44;
        case SPDM_PQC_ASYM_ALGO_ML_DSA_65: return WC_ML_DSA_65;
        case SPDM_PQC_ASYM_ALGO_ML_DSA_87: return WC_ML_DSA_87;
        default:                           return 0;
    }
}
#endif /* WOLFSPDM_HAVE_MLDSA */

#ifdef WOLFSPDM_HAVE_MLKEM
#ifdef WOLFSSL_WC_ML_KEM_512
    #define WOLFSPDM_MLKEM_512_SET  SPDM_KEM_ALGO_ML_KEM_512
#else
    #define WOLFSPDM_MLKEM_512_SET  0
#endif
#ifdef WOLFSSL_WC_ML_KEM_768
    #define WOLFSPDM_MLKEM_768_SET  SPDM_KEM_ALGO_ML_KEM_768
#else
    #define WOLFSPDM_MLKEM_768_SET  0
#endif
#ifdef WOLFSSL_WC_ML_KEM_1024
    #define WOLFSPDM_MLKEM_1024_SET SPDM_KEM_ALGO_ML_KEM_1024
#else
    #define WOLFSPDM_MLKEM_1024_SET 0
#endif
#define WOLFSPDM_MLKEM_SETS ((word16)(WOLFSPDM_MLKEM_512_SET | \
                             WOLFSPDM_MLKEM_768_SET | WOLFSPDM_MLKEM_1024_SET))
#endif /* WOLFSPDM_HAVE_MLKEM */

/* wolfCrypt ML-DSA level of the responder key, 0 for ECDSA P-384 */
static WC_INLINE byte wolfSPDM_RspMlDsaLevel(const WOLFSPDM_CTX* ctx)
{
#ifdef WOLFSPDM_HAVE_MLDSA
    if (!wolfSPDM_IsTcgMode(ctx)) {
        return wolfSPDM_MlDsaLevel(ctx->pqcAsymSel);
    }
#endif
    (void)ctx;
    return 0;
}

/* SigLen of the negotiated responder signature */
static WC_INLINE word32 wolfSPDM_SigSize(const WOLFSPDM_CTX* ctx)
{
#ifdef WOLFSPDM_HAVE_MLDSA
    switch (wolfSPDM_RspMlDsaLevel(ctx)) {
        case WC_ML_DSA_44: return WOLFSPDM_MLDSA44_SIG_SIZE;
        case WC_ML_DSA_65: return WOLFSPDM_MLDSA65_SIG_SIZE;
        case WC_ML_DSA_87: return WOLFSPDM_MLDSA87_SIG_SIZE;
        default:           break;
    }
#endif
    (void)ctx;
    return WOLFSPDM_ECC_SIG_SIZE;
}

/* ----- Byte-Order Helpers ----- */

static WC_INLINE void SPDM_Set16LE(byte* buf, word16 val) {
    buf[0] = (byte)(val & 0xFF); buf[1] = (byte)(val >> 8);
}
static WC_INLINE word16 SPDM_Get16LE(const byte* buf) {
    return (word16)(buf[0] | (buf[1] << 8));
}
static WC_INLINE void SPDM_Set16BE(byte* buf, word16 val) {
    buf[0] = (byte)(val >> 8); buf[1] = (byte)(val & 0xFF);
}
static WC_INLINE word16 SPDM_Get16BE(const byte* buf) {
    return (word16)((buf[0] << 8) | buf[1]);
}
static WC_INLINE void SPDM_Set32LE(byte* buf, word32 val) {
    buf[0] = (byte)(val & 0xFF);       buf[1] = (byte)((val >> 8) & 0xFF);
    buf[2] = (byte)((val >> 16) & 0xFF); buf[3] = (byte)((val >> 24) & 0xFF);
}
static WC_INLINE word32 SPDM_Get32LE(const byte* buf) {
    return (word32)buf[0] | ((word32)buf[1] << 8) |
           ((word32)buf[2] << 16) | ((word32)buf[3] << 24);
}
static WC_INLINE void SPDM_Set32BE(byte* buf, word32 val) {
    buf[0] = (byte)(val >> 24);         buf[1] = (byte)((val >> 16) & 0xFF);
    buf[2] = (byte)((val >> 8) & 0xFF); buf[3] = (byte)(val & 0xFF);
}
static WC_INLINE word32 SPDM_Get32BE(const byte* buf) {
    return ((word32)buf[0] << 24) | ((word32)buf[1] << 16) |
           ((word32)buf[2] << 8) | (word32)buf[3];
}
static WC_INLINE void SPDM_Set64LE(byte* buf, word64 val) {
    buf[0] = (byte)(val & 0xFF);         buf[1] = (byte)((val >> 8) & 0xFF);
    buf[2] = (byte)((val >> 16) & 0xFF); buf[3] = (byte)((val >> 24) & 0xFF);
    buf[4] = (byte)((val >> 32) & 0xFF); buf[5] = (byte)((val >> 40) & 0xFF);
    buf[6] = (byte)((val >> 48) & 0xFF); buf[7] = (byte)((val >> 56) & 0xFF);
}
static WC_INLINE word64 SPDM_Get64LE(const byte* buf) {
    return (word64)buf[0] | ((word64)buf[1] << 8) |
           ((word64)buf[2] << 16) | ((word64)buf[3] << 24) |
           ((word64)buf[4] << 32) | ((word64)buf[5] << 40) |
           ((word64)buf[6] << 48) | ((word64)buf[7] << 56);
}

/* ----- Write TCG SPDM Binding header ----- */
/* tag(2/BE) + size(4/BE) +
 * connHandle(4/BE) + fips(2/BE) + reserved(4) */
#ifdef WOLFSPDM_TCG
static WC_INLINE void wolfSPDM_WriteTcgHeader(byte* buf, word16 tag,
    word32 totalSz, word32 connHandle, word16 fips)
{
    SPDM_Set16BE(buf, tag);
    SPDM_Set32BE(buf + 2, totalSz);
    SPDM_Set32BE(buf + 6, connHandle);
    SPDM_Set16BE(buf + 10, fips);
    XMEMSET(buf + 12, 0, 4);  /* Reserved */
}
#endif

/* ----- Build IV ----- */
static WC_INLINE void wolfSPDM_BuildIV(byte* iv, const byte* baseIv,
    word64 seqNum)
{
    byte seq[8]; int i;
    XMEMCPY(iv, baseIv, WOLFSPDM_AEAD_IV_SIZE);
    SPDM_Set64LE(seq, seqNum);
    for (i = 0; i < 8; i++) iv[i] ^= seq[i];
}

/* ----- Connect Step Macro ----- */

#define SPDM_CONNECT_STEP(ctx, msg, func) do { \
    wolfSPDM_DebugPrint(ctx, msg); \
    rc = func; \
    if (rc != WOLFSPDM_SUCCESS) { ctx->state = WOLFSPDM_STATE_ERROR; return rc; } \
} while (0)

/* ----- Argument Validation Macros ----- */

#define SPDM_CHECK_BUILD_ARGS(ctx, buf, bufSz, minSz) \
    do { \
        if ((ctx) == NULL || (buf) == NULL || (bufSz) == NULL) \
            return WOLFSPDM_E_INVALID_ARG; \
        if (*(bufSz) < (minSz)) \
            return WOLFSPDM_E_BUFFER_SMALL; \
    } while(0)

/* A 4-byte SPDM ERROR passes so the response check can report it */
#define SPDM_CHECK_PARSE_OR_ERROR_ARGS(ctx, buf, bufSz, minSz) \
    do { \
        if ((ctx) == NULL || (buf) == NULL || (bufSz) < 4 || \
                ((bufSz) < (minSz) && (buf)[1] != SPDM_ERROR)) \
            return WOLFSPDM_E_INVALID_ARG; \
    } while(0)

#define SPDM_CHECK_PARSE_ARGS(ctx, buf, bufSz, minSz) \
    do { \
        if ((ctx) == NULL || (buf) == NULL || (bufSz) < (minSz)) \
            return WOLFSPDM_E_INVALID_ARG; \
    } while(0)

/* ----- Response Code Check Macro ----- */

WOLFSPDM_LOCAL int wolfSPDM_CheckResponse(WOLFSPDM_CTX* ctx, const byte* buf,
    word32 bufSz, byte expected, int fallbackErr);
#define SPDM_CHECK_RESPONSE(ctx, buf, bufSz, expected, fallbackErr) \
    do { \
        int _crc = wolfSPDM_CheckResponse((ctx), (buf), (bufSz), \
            (expected), (fallbackErr)); \
        if (_crc != WOLFSPDM_SUCCESS) { \
            return _crc; \
        } \
    } while (0)

/* ----- Internal Function Declarations - Transcript ----- */

WOLFSPDM_API void wolfSPDM_TranscriptReset(WOLFSPDM_CTX* ctx);
WOLFSPDM_API int wolfSPDM_TranscriptAdd(WOLFSPDM_CTX* ctx, const byte* data, word32 len);
WOLFSPDM_API int wolfSPDM_TranscriptHash(WOLFSPDM_CTX* ctx, byte* hash);
WOLFSPDM_API int wolfSPDM_Sha384Hash(byte* out,
    const byte* d1, word32 d1Sz,
    const byte* d2, word32 d2Sz,
    const byte* d3, word32 d3Sz);

/* ----- Internal Function Declarations - Crypto ----- */

WOLFSPDM_API int wolfSPDM_GenerateEphemeralKey(WOLFSPDM_CTX* ctx);
WOLFSPDM_API int wolfSPDM_ExportEphemeralPubKey(WOLFSPDM_CTX* ctx,
    byte* pubKeyX, word32* pubKeyXSz,
    byte* pubKeyY, word32* pubKeyYSz);
WOLFSPDM_API int wolfSPDM_ComputeSharedSecret(WOLFSPDM_CTX* ctx,
    const byte* peerPubKeyX, const byte* peerPubKeyY);
WOLFSPDM_API int wolfSPDM_GetRandom(WOLFSPDM_CTX* ctx, byte* out, word32 outSz);
#ifdef WOLFSPDM_MUTUAL_AUTH
WOLFSPDM_API int wolfSPDM_SignHash(WOLFSPDM_CTX* ctx, const byte* hash, word32 hashSz,
    byte* sig, word32* sigSz);
#endif
WOLFSPDM_TEST_API int wolfSPDM_ExtractEccPoint(const byte* pubKey,
    word32 pubKeySz, const byte** pubKeyX, const byte** pubKeyY);
WOLFSPDM_API int wolfSPDM_VerifySignature(WOLFSPDM_CTX* ctx,
    const byte* hash, word32 hashSz,
    const byte* sig, word32 sigSz);
WOLFSPDM_API void wolfSPDM_FreeEphemeralKey(WOLFSPDM_CTX* ctx);
WOLFSPDM_LOCAL void wolfSPDM_ResetSession(WOLFSPDM_CTX* ctx);
#ifdef WOLFSPDM_HAVE_MLDSA
WOLFSPDM_API int wolfSPDM_MlDsaVerify(byte level, const byte* pub,
    word32 pubSz, const byte* context, word32 contextSz,
    const byte* msg, word32 msgSz, const byte* sig, word32 sigSz);
#endif
#ifdef WOLFSPDM_HAVE_MLKEM
WOLFSPDM_API int wolfSPDM_GenerateMlKemKey(WOLFSPDM_CTX* ctx, byte* ek,
    word32* ekSz);
WOLFSPDM_API int wolfSPDM_MlKemDecapsulate(WOLFSPDM_CTX* ctx, const byte* ct,
    word32 ctSz);
#endif

/* ----- Internal Function Declarations - Key Derivation ----- */

WOLFSPDM_API int wolfSPDM_DeriveHandshakeKeys(WOLFSPDM_CTX* ctx, const byte* th1Hash);
WOLFSPDM_API int wolfSPDM_DeriveFromHandshakeSecret(WOLFSPDM_CTX* ctx, const byte* th1Hash);
WOLFSPDM_LOCAL void wolfSPDM_ClearHandshakeSecrets(WOLFSPDM_CTX* ctx);
WOLFSPDM_LOCAL void wolfSPDM_ClearTrafficKeys(WOLFSPDM_CTX* ctx);
WOLFSPDM_LOCAL void wolfSPDM_RetireSession(WOLFSPDM_CTX* ctx);
WOLFSPDM_LOCAL int wolfSPDM_FinishRspLen(WOLFSPDM_CTX* ctx, const byte* buf,
    word32 bufSz, word32* rspMsgLen);
WOLFSPDM_API int wolfSPDM_DeriveAppDataKeys(WOLFSPDM_CTX* ctx);
WOLFSPDM_API int wolfSPDM_HkdfExpandLabel(byte spdmVersion, const byte* secret, word32 secretSz,
    const char* label, const byte* context, word32 contextSz,
    byte* out, word32 outSz);
WOLFSPDM_API int wolfSPDM_ComputeVerifyData(const byte* finishedKey, const byte* thHash,
    byte* verifyData);
/* Cross-TU helper, not a shipped API - WOLFSPDM_LOCAL keeps it out of the
 * shared-library export table in wolfTPM builds. spdm_internal.h is private
 * to wolfSPDM. */
WOLFSPDM_LOCAL int wolfSPDM_BuildSignedHash(byte spdmVersion,
    const char* contextStr, word32 contextStrLen,
    const byte* inputDigest, byte* outputDigest);
/* Verify a responder signature over messageHash with the negotiated
 * algorithm; sigSz must be wolfSPDM_SigSize(ctx) */
WOLFSPDM_API int wolfSPDM_VerifyRspSig(WOLFSPDM_CTX* ctx,
    const char* contextStr, word32 contextStrLen, const byte* messageHash,
    const byte* sig, word32 sigSz);

/* ----- Internal Function Declarations - Message Building ----- */

WOLFSPDM_API int wolfSPDM_BuildGetVersion(byte* buf, word32* bufSz);
WOLFSPDM_API int wolfSPDM_BuildKeyExchange(WOLFSPDM_CTX* ctx, byte* buf, word32* bufSz);
WOLFSPDM_API int wolfSPDM_BuildFinish(WOLFSPDM_CTX* ctx, byte* buf, word32* bufSz);
WOLFSPDM_API int wolfSPDM_BuildEndSession(WOLFSPDM_CTX* ctx, byte* buf, word32* bufSz);
/* PSK message builders/parsers declared in spdm_psk.h */

/* ----- Internal Function Declarations - Message Parsing ----- */

WOLFSPDM_API int wolfSPDM_ParseVersion(WOLFSPDM_CTX* ctx, const byte* buf, word32 bufSz);
WOLFSPDM_API int wolfSPDM_ParseKeyExchangeRsp(WOLFSPDM_CTX* ctx, const byte* buf, word32 bufSz);
WOLFSPDM_API int wolfSPDM_ParseFinishRsp(WOLFSPDM_CTX* ctx, const byte* buf, word32 bufSz);
WOLFSPDM_API int wolfSPDM_CheckError(const byte* buf, word32 bufSz, int* errorCode);

/* ----- Internal Function Declarations - Secured Messaging ----- */

WOLFSPDM_API int wolfSPDM_EncryptInternal(WOLFSPDM_CTX* ctx,
    const byte* plain, word32 plainSz,
    byte* enc, word32* encSz);
WOLFSPDM_API int wolfSPDM_DecryptInternal(WOLFSPDM_CTX* ctx,
    const byte* enc, word32 encSz,
    byte* plain, word32* plainSz);
WOLFSPDM_LOCAL int wolfSPDM_ClearPeerError(WOLFSPDM_CTX* ctx,
    const byte* rx, word32 rxSz);
#ifdef WOLFSPDM_RESPONDER
WOLFSPDM_LOCAL int wolfSPDM_DecryptRequest(WOLFSPDM_CTX* ctx,
    const byte* enc, word32 encSz,
    byte* plain, word32* plainSz);
#endif

/* ----- Internal Utility Functions ----- */

typedef int (*wolfSPDM_BuildFn)(WOLFSPDM_CTX*, byte*, word32*);
typedef int (*wolfSPDM_ParseFn)(WOLFSPDM_CTX*, const byte*, word32);

/* build -> transcript(tx) -> send/receive -> transcript(rx) -> parse */
WOLFSPDM_LOCAL int wolfSPDM_ExchangeMsg(WOLFSPDM_CTX* ctx,
    wolfSPDM_BuildFn buildFn, wolfSPDM_ParseFn parseFn,
    byte* txBuf, word32 txBufSz, byte* rxBuf, word32 rxBufSz);

#ifndef WOLFSPDM_NO_CERT
WOLFSPDM_TEST_API int wolfSPDM_BuildGetCapabilities(WOLFSPDM_CTX* ctx,
    byte* buf, word32* bufSz);
WOLFSPDM_TEST_API int wolfSPDM_ParseCapabilities(WOLFSPDM_CTX* ctx,
    const byte* buf, word32 bufSz);
WOLFSPDM_TEST_API int wolfSPDM_BuildNegotiateAlgorithms(WOLFSPDM_CTX* ctx,
    byte* buf, word32* bufSz);
WOLFSPDM_TEST_API int wolfSPDM_ParseAlgorithms(WOLFSPDM_CTX* ctx,
    const byte* buf, word32 bufSz);
WOLFSPDM_TEST_API int wolfSPDM_ParseDigests(WOLFSPDM_CTX* ctx,
    const byte* buf, word32 bufSz);
WOLFSPDM_TEST_API int wolfSPDM_ParseCertificate(WOLFSPDM_CTX* ctx,
    const byte* buf, word32 bufSz, word16* portionLen, word16* remainderLen);
WOLFSPDM_LOCAL int wolfSPDM_ConnectStandard(WOLFSPDM_CTX* ctx);
WOLFSPDM_LOCAL int wolfSPDM_KeyExchangeValidated(WOLFSPDM_CTX* ctx);
#endif

#if !defined(WOLFSPDM_NO_MEAS) || !defined(WOLFSPDM_NO_CHALLENGE)
/* Running transcript hash states. M1 can still append in RUN_LIVE.
 * L1/L2 continues across GET_MEASUREMENTS exchanges only in RUN_OPEN. */
#define WOLFSPDM_RUN_NONE   0
#define WOLFSPDM_RUN_LIVE   1   /* hash initialized */
#define WOLFSPDM_RUN_OPEN   2   /* L1/L2 measurement run open */
WOLFSPDM_LOCAL void wolfSPDM_AttestFree(WOLFSPDM_CTX* ctx);
#endif
#ifndef WOLFSPDM_NO_MEAS
WOLFSPDM_TEST_API int wolfSPDM_BuildGetMeasurements(WOLFSPDM_CTX* ctx,
    byte* buf, word32* bufSz, byte operation, int requestSig);
WOLFSPDM_TEST_API int wolfSPDM_ParseMeasurements(WOLFSPDM_CTX* ctx,
    const byte* req, word32 reqSz, const byte* buf, word32 bufSz,
    word32* sigOff);
#endif
#ifndef WOLFSPDM_NO_CHALLENGE
WOLFSPDM_LOCAL int wolfSPDM_M1Start(WOLFSPDM_CTX* ctx);
WOLFSPDM_LOCAL int wolfSPDM_M1Add(WOLFSPDM_CTX* ctx, const byte* req,
    word32 reqSz, const byte* rsp, word32 rspSz);
WOLFSPDM_TEST_API int wolfSPDM_BuildChallenge(WOLFSPDM_CTX* ctx, byte* buf,
    word32* bufSz, int slotId, byte measHashType);
WOLFSPDM_TEST_API int wolfSPDM_ParseChallengeAuth(WOLFSPDM_CTX* ctx,
    const byte* req, word32 reqSz, const byte* buf, word32 bufSz,
    word32* sigOff);
#endif

#ifndef WOLFSPDM_NO_HEARTBEAT
WOLFSPDM_TEST_API int wolfSPDM_BuildHeartbeat(WOLFSPDM_CTX* ctx,
    byte* buf, word32* bufSz);
WOLFSPDM_TEST_API int wolfSPDM_ParseHeartbeatAck(WOLFSPDM_CTX* ctx,
    const byte* buf, word32 bufSz);
#endif
#ifndef WOLFSPDM_NO_KEY_UPDATE
WOLFSPDM_TEST_API int wolfSPDM_BuildKeyUpdate(WOLFSPDM_CTX* ctx,
    byte* buf, word32* bufSz, byte operation, byte* tag);
WOLFSPDM_TEST_API int wolfSPDM_ParseKeyUpdateAck(WOLFSPDM_CTX* ctx,
    const byte* buf, word32 bufSz, byte operation, byte tag);
WOLFSPDM_TEST_API int wolfSPDM_DeriveUpdatedKeys(WOLFSPDM_CTX* ctx,
    int updateAll);
#endif

WOLFSPDM_API int wolfSPDM_SendReceive(WOLFSPDM_CTX* ctx,
    const byte* txBuf, word32 txSz,
    byte* rxBuf, word32* rxSz);
/* One secured message each way, never chunked */
WOLFSPDM_LOCAL int wolfSPDM_SecuredXfer(WOLFSPDM_CTX* ctx,
    const byte* cmdPlain, word32 cmdSz, byte* rspPlain, word32* rspSz);

#ifndef WOLFSPDM_NO_CHUNK
/* Request/response that chunks with CHUNK_SEND and CHUNK_GET as needed */
WOLFSPDM_TEST_API int wolfSPDM_ChunkExchange(WOLFSPDM_CTX* ctx, int secured,
    const byte* req, word32 reqSz, byte* rsp, word32* rspSz);
#endif
#ifndef WOLFSPDM_NO_CERT
WOLFSPDM_LOCAL int wolfSPDM_ClearExchange(WOLFSPDM_CTX* ctx,
    const byte* req, word32 reqSz, byte* rsp, word32* rspSz);
#else
#define wolfSPDM_ClearExchange(ctx, req, reqSz, rsp, rspSz) \
    wolfSPDM_SendReceive(ctx, req, reqSz, rsp, rspSz)
#endif

#ifdef WOLFSPDM_DEBUG
WOLFSPDM_API void wolfSPDM_DebugPrint(WOLFSPDM_CTX* ctx, const char* fmt, ...)
#ifdef __GNUC__
    __attribute__((format(printf, 2, 3)))
#endif
    ;

WOLFSPDM_API void wolfSPDM_DebugHex(WOLFSPDM_CTX* ctx, const char* label,
    const byte* data, word32 len);
#else
#define wolfSPDM_DebugPrint(ctx, fmt, ...) do { (void)(ctx); (void)fmt; } while(0)
#define wolfSPDM_DebugHex(ctx, label, data, len) do { (void)(ctx); (void)(label); (void)(data); (void)(len); } while(0)
#endif

#ifdef __cplusplus
}
#endif

#endif /* WOLFSPDM_INTERNAL_H */
