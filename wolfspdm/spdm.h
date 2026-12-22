/* spdm.h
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

#ifndef WOLFSPDM_SPDM_H
#define WOLFSPDM_SPDM_H

#include <wolfspdm/spdm_types.h>
#include <wolfspdm/spdm_error.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Protocol modes depend on the enabled build features.
 * AUTO selects the standard DMTF certificate requester over MCTP.
 * TCG selects the TPM binding. NUVOTON and NATIONS select vendor profiles.
 * PSK selects the pre-shared key handshake when PSK support is enabled. */
typedef enum {
    WOLFSPDM_MODE_AUTO        = 0,
    WOLFSPDM_MODE_NUVOTON     = 1,
    WOLFSPDM_MODE_NATIONS     = 2,
    WOLFSPDM_MODE_NATIONS_PSK = 3,
    /* PSK is not specific to one vendor; the name above is kept so existing
     * callers still compile. */
    WOLFSPDM_MODE_PSK         = WOLFSPDM_MODE_NATIONS_PSK,
    /* TCG binding with no vendor commands, which is what a part using only
     * the TCG "TPM Communication over SPDM" identity flow needs. */
    WOLFSPDM_MODE_TCG         = 4
} WOLFSPDM_MODE;

/* wolfSPDM: Lightweight SPDM requester using wolfCrypt.
 * Algorithm Set B fixed: P-384/SHA-384/AES-256-GCM.
 *
 * Usage (static, zero-malloc):
 *   WOLFSPDM_CTX ctx;
 *   wolfSPDM_Init(&ctx);
 *   wolfSPDM_SetIO(&ctx, callback, userPtr);
 *   wolfSPDM_SetResponderPubKey(&ctx, trustedPubKey, trustedPubKeySz);
 *   wolfSPDM_Connect(&ctx);
 *   wolfSPDM_SecuredExchange(&ctx, ...);
 *   wolfSPDM_Disconnect(&ctx);
 *   wolfSPDM_Free(&ctx);
 *
 * Dynamic (requires --enable-dynamic-mem):
 *   ctx = wolfSPDM_New();
 *   // ... same as above ...
 *   wolfSPDM_Free(ctx);
 *
 * WOLFSPDM_CTX is ~17KB (~60KB with ML-DSA). Use static global on
 * small-stack systems. SecuredExchange call chain uses ~20KB stack for
 * message buffers. */

/* Compile-time buffer size for static allocation (runtime-verified); ML-DSA
 * chains and transcripts, and MlKemKey with WOLFSSL_MLKEM_CACHE_A, need more */
#if defined(WOLFSPDM_HAVE_MLDSA)
    #define WOLFSPDM_CTX_STATIC_SIZE  73728
#elif defined(WOLFSPDM_HAVE_MLKEM)
    #define WOLFSPDM_CTX_STATIC_SIZE  40960
#else
    #define WOLFSPDM_CTX_STATIC_SIZE  32768
#endif

struct WOLFSPDM_CTX;
typedef struct WOLFSPDM_CTX WOLFSPDM_CTX;

#ifdef WOLFSPDM_TCG
    #include <wolfspdm/spdm_tcg.h>
#endif
#ifdef WOLFSPDM_NUVOTON
    #include <wolfspdm/spdm_nuvoton.h>
#endif
#ifdef WOLFSPDM_NATIONS
    #include <wolfspdm/spdm_nations.h>
#endif
#ifdef WOLFSPDM_INFINEON
    #include <wolfspdm/spdm_infineon.h>
#endif
#ifdef WOLFSPDM_PSK
    #include <wolfspdm/spdm_psk.h>
#endif

/* I/O callback: transport-agnostic send/receive.
 * Returns 0 on success, negative on error.
 * rxSz: [in] buffer size, [out] actual received size, never more than [in].
 * wolfSPDM_SendData calls it send only (rxBuf NULL, *rxSz 0) and
 * wolfSPDM_ReceiveData receive only (txBuf NULL, txSz 0). */
typedef int (*WOLFSPDM_IO_CB)(
    WOLFSPDM_CTX* ctx,
    const byte* txBuf, word32 txSz,
    byte* rxBuf, word32* rxSz,
    void* userCtx
);

/* Context management */
WOLFSPDM_API int wolfSPDM_Init(WOLFSPDM_CTX* ctx);
#ifdef WOLFSPDM_DYNAMIC_MEMORY
WOLFSPDM_API WOLFSPDM_CTX* wolfSPDM_New(void);
#endif
WOLFSPDM_API void wolfSPDM_Free(WOLFSPDM_CTX* ctx);
WOLFSPDM_API int wolfSPDM_GetCtxSize(void);
WOLFSPDM_API int wolfSPDM_InitStatic(WOLFSPDM_CTX* ctx, int size);

/* Configuration */
WOLFSPDM_API int wolfSPDM_HasIO(WOLFSPDM_CTX* ctx);
WOLFSPDM_API int wolfSPDM_SetIO(WOLFSPDM_CTX* ctx, WOLFSPDM_IO_CB ioCb,
    void* userCtx);
WOLFSPDM_API int wolfSPDM_SetMode(WOLFSPDM_CTX* ctx, WOLFSPDM_MODE mode);
WOLFSPDM_API WOLFSPDM_MODE wolfSPDM_GetMode(WOLFSPDM_CTX* ctx);
/* Pin the responder key for cert-less operation (96 bytes P-384 X||Y).
 * Required before a TCG identity-key connection. */
WOLFSPDM_API int wolfSPDM_SetResponderPubKey(WOLFSPDM_CTX* ctx,
    const byte* pubKey, word32 pubKeySz);
#ifdef WOLFSPDM_MUTUAL_AUTH
/* Set requester key pair for TCG mutual auth (privKey=48, pubKey=96 bytes).
 * WOLFSPDM_E_NOT_AVAILABLE when wolfSSL lacks ECC_TIMING_RESISTANT. */
WOLFSPDM_API int wolfSPDM_SetRequesterKeyPair(WOLFSPDM_CTX* ctx,
    const byte* privKey, word32 privKeySz,
    const byte* pubKey, word32 pubKeySz);
#endif
/* Cap the negotiated version (0x12-0x14, 0 = build default) */
WOLFSPDM_API int wolfSPDM_SetMaxVersion(WOLFSPDM_CTX* ctx, byte maxVersion);
/* ReqSessionID for KEY_EXCHANGE and PSK_EXCHANGE (default 0x0001); rejects
 * 0x0000, 0xFFFF and low bytes 0x10-0x1F */
WOLFSPDM_API int wolfSPDM_SetRequesterSessionId(WOLFSPDM_CTX* ctx,
    word16 reqSessionId);

#ifndef WOLFSPDM_NO_CERT
/* Standard (certificate) mode, used by Connect when no vendor mode is set.
 * The trust anchor is one root CA (DER), a pinned responder key, or an
 * explicit opt-in to untrusted certificates. */
WOLFSPDM_API int wolfSPDM_SetTrustedCAs(WOLFSPDM_CTX* ctx,
    const byte* derCerts, word32 derCertsSz);
WOLFSPDM_API int wolfSPDM_AllowUntrustedCerts(WOLFSPDM_CTX* ctx, int allow);
/* Key exchanges offered in NEGOTIATE_ALGORITHMS: ECDHE P-384 when advDhe is
 * set, plus the SPDM_KEM_ALGO_ML_KEM_* sets in kemMask at SPDM 1.4. The
 * default offers ECDHE and every ML-KEM set built in; a KEM-only preference
 * fails below 1.4 rather than falling back. */
WOLFSPDM_API int wolfSPDM_SetKeyExchangePref(WOLFSPDM_CTX* ctx, int advDhe,
    word16 kemMask);
#endif

/* Session establishment */
WOLFSPDM_API int wolfSPDM_Connect(WOLFSPDM_CTX* ctx);
WOLFSPDM_API int wolfSPDM_IsConnected(WOLFSPDM_CTX* ctx);
WOLFSPDM_API int wolfSPDM_Disconnect(WOLFSPDM_CTX* ctx);

/* Individual handshake steps (for fine-grained control) */
/* Start a fresh negotiation and retire any previous session. */
WOLFSPDM_API int wolfSPDM_GetVersion(WOLFSPDM_CTX* ctx);
#ifndef WOLFSPDM_NO_CERT
WOLFSPDM_API int wolfSPDM_GetCapabilities(WOLFSPDM_CTX* ctx);
WOLFSPDM_API int wolfSPDM_NegotiateAlgorithms(WOLFSPDM_CTX* ctx);
WOLFSPDM_API int wolfSPDM_GetDigests(WOLFSPDM_CTX* ctx);
/* Fetch the certificate chain before starting a session. */
WOLFSPDM_API int wolfSPDM_GetCertificate(WOLFSPDM_CTX* ctx, int slotId);
/* Verify the fetched chain against the trust anchor and install its leaf as
 * the responder key; call between GetCertificate and KeyExchange */
WOLFSPDM_API int wolfSPDM_ValidateCertChain(WOLFSPDM_CTX* ctx);
#endif
WOLFSPDM_API int wolfSPDM_KeyExchange(WOLFSPDM_CTX* ctx);
WOLFSPDM_API int wolfSPDM_Finish(WOLFSPDM_CTX* ctx);

/* Secured messaging: encrypt, send, receive, decrypt in one call */
WOLFSPDM_API int wolfSPDM_SecuredExchange(WOLFSPDM_CTX* ctx,
    const byte* cmdPlain, word32 cmdSz,
    byte* rspPlain, word32* rspSz);

#ifndef WOLFSPDM_NO_APP_DATA
#define WOLFSPDM_HAS_APP_DATA
/* Seal or open one SPDM message as a secured record for a caller-driven
 * transport; at most WOLFSPDM_XFER_MSG_SIZE bytes of message */
WOLFSPDM_API int wolfSPDM_EncryptMessage(WOLFSPDM_CTX* ctx,
    const byte* plain, word32 plainSz, byte* enc, word32* encSz);
WOLFSPDM_API int wolfSPDM_DecryptMessage(WOLFSPDM_CTX* ctx,
    const byte* enc, word32 encSz, byte* plain, word32* plainSz);
/* One MCTP application message per call, starting with its own MCTP message
 * type (0x01 for PLDM, never 0x05). SendData calls the I/O callback with
 * rxBuf NULL and *rxSz 0 (send only); ReceiveData calls it with txBuf NULL
 * and txSz 0 (receive only). An SPDM ERROR in place of application data
 * returns WOLFSPDM_E_PEER_ERROR. */
WOLFSPDM_API int wolfSPDM_SendData(WOLFSPDM_CTX* ctx, const byte* data,
    word32 dataSz);
WOLFSPDM_API int wolfSPDM_ReceiveData(WOLFSPDM_CTX* ctx, byte* data,
    word32* dataSz);
#endif

#ifndef WOLFSPDM_NO_MEAS
#define WOLFSPDM_HAS_MEASUREMENTS
/* Fetch measurements over the session; a signed request is verified against
 * the responder key before the blocks are exposed */
WOLFSPDM_API int wolfSPDM_GetMeasurements(WOLFSPDM_CTX* ctx,
    byte measOperation, int requestSignature);
WOLFSPDM_API int wolfSPDM_GetMeasurementCount(WOLFSPDM_CTX* ctx);
/* valueSz is in/out; measType is the DMTF value type, 0 for raw blocks.
 * measIndex, measType and value may be NULL; a NULL or short value returns
 * WOLFSPDM_E_BUFFER_SMALL with the needed size in *valueSz. */
WOLFSPDM_API int wolfSPDM_GetMeasurementBlock(WOLFSPDM_CTX* ctx, int blockIdx,
    byte* measIndex, byte* measType, byte* value, word32* valueSz);
#endif
#ifndef WOLFSPDM_NO_CHALLENGE
#define WOLFSPDM_HAS_CHALLENGE
/* Sessionless CHALLENGE after GET_CERTIFICATE for slotId; validates the
 * chain and verifies CHALLENGE_AUTH over M1 */
WOLFSPDM_API int wolfSPDM_Challenge(WOLFSPDM_CTX* ctx, int slotId,
    byte measHashType);
#endif
#ifndef WOLFSPDM_NO_HEARTBEAT
#define WOLFSPDM_HAS_HEARTBEAT
WOLFSPDM_API int wolfSPDM_Heartbeat(WOLFSPDM_CTX* ctx);
#endif
#ifndef WOLFSPDM_NO_KEY_UPDATE
#define WOLFSPDM_HAS_KEY_UPDATE
/* Rotate the requester key, or both directions when updateAll is set */
WOLFSPDM_API int wolfSPDM_KeyUpdate(WOLFSPDM_CTX* ctx, int updateAll);
#endif

/* Session info */
WOLFSPDM_API word32 wolfSPDM_GetSessionId(WOLFSPDM_CTX* ctx);
WOLFSPDM_API byte wolfSPDM_GetNegotiatedVersion(WOLFSPDM_CTX* ctx);
/* Older name for wolfSPDM_GetNegotiatedVersion */
WOLFSPDM_API byte wolfSPDM_GetVersion_Negotiated(WOLFSPDM_CTX* ctx);
/* Param1 of the last SPDM ERROR from the responder, 0 if none */
WOLFSPDM_API byte wolfSPDM_GetLastPeerError(WOLFSPDM_CTX* ctx);
#ifdef WOLFSPDM_TCG
WOLFSPDM_API word32 wolfSPDM_GetConnectionHandle(WOLFSPDM_CTX* ctx);
/* From the last response's TCG header, which no SPDM key authenticates */
WOLFSPDM_API word16 wolfSPDM_GetFipsIndicator(WOLFSPDM_CTX* ctx);
#endif

/* wolfSPDM_SetPSK declared in spdm_psk.h */

/* Debug output exists only in WOLFSPDM_DEBUG (--enable-debug) builds */
WOLFSPDM_API void wolfSPDM_SetDebug(WOLFSPDM_CTX* ctx, int enable);

#ifdef __cplusplus
}
#endif

#endif /* WOLFSPDM_SPDM_H */
