/* spdm_context.c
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

#ifdef HAVE_CONFIG_H
    #include <config.h>
#endif

#include "spdm_internal.h"
#include <stdarg.h>
#include <stdio.h>

typedef char wolfSPDM_ctx_size_check_[
    (sizeof(struct WOLFSPDM_CTX) <= WOLFSPDM_CTX_STATIC_SIZE) ? 1 : -1];

/* ----- Context Management ----- */

int wolfSPDM_Init(WOLFSPDM_CTX* ctx)
{
    int rc;

    if (ctx == NULL) {
        return WOLFSPDM_E_INVALID_ARG;
    }

    /* Clean slate, dont read fields before this */
    XMEMSET(ctx, 0, sizeof(WOLFSPDM_CTX));
    ctx->state = WOLFSPDM_STATE_INIT;

    /* Initialize RNG */
    rc = wc_InitRng(&ctx->rng);
    if (rc != 0) {
        return WOLFSPDM_E_CRYPTO_FAIL;
    }
    ctx->flags.rngInitialized = 1;

    /* Set default session ID (0x0001 is valid; 0x0000/0xFFFF are reserved) */
    ctx->reqSessionId = 0x0001;
#ifdef WOLFSPDM_HAVE_MLKEM
    /* Offer ECDHE and every built ML-KEM set; the responder picks one */
    ctx->kexAdvDhe = 1;
    ctx->kexAdvKem = WOLFSPDM_MLKEM_SETS;
#endif

    ctx->flags.initialized = 1;
    /* isDynamic remains 0, only wolfSPDM_New sets it */

    return WOLFSPDM_SUCCESS;
}

#ifdef WOLFSPDM_DYNAMIC_MEMORY
WOLFSPDM_CTX* wolfSPDM_New(void)
{
    WOLFSPDM_CTX* ctx;

    ctx = (WOLFSPDM_CTX*)XMALLOC(sizeof(WOLFSPDM_CTX), NULL,
                                  DYNAMIC_TYPE_TMP_BUFFER);
    if (ctx == NULL) {
        return NULL;
    }

    if (wolfSPDM_Init(ctx) != WOLFSPDM_SUCCESS) {
        XFREE(ctx, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        return NULL;
    }
    ctx->flags.isDynamic = 1;  /* Tag AFTER Init so it isn't wiped */

    return ctx;
}
#endif /* WOLFSPDM_DYNAMIC_MEMORY */

void wolfSPDM_Free(WOLFSPDM_CTX* ctx)
{
    int wasDynamic;

    if (ctx == NULL) {
        return;
    }

    wasDynamic = ctx->flags.isDynamic;

    /* Free RNG */
    if (ctx->flags.rngInitialized) {
        wc_FreeRng(&ctx->rng);
    }

    wolfSPDM_FreeEphemeralKey(ctx);
#if !defined(WOLFSPDM_NO_MEAS) || !defined(WOLFSPDM_NO_CHALLENGE)
    wolfSPDM_AttestFree(ctx);
#endif

    /* Zero entire struct (covers all sensitive key material) */
    wc_ForceZero(ctx, sizeof(WOLFSPDM_CTX));

#ifdef WOLFSPDM_DYNAMIC_MEMORY
    if (wasDynamic) {
        XFREE(ctx, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    }
#else
    (void)wasDynamic;
#endif
}

int wolfSPDM_GetCtxSize(void)
{
    return (int)sizeof(WOLFSPDM_CTX);
}

int wolfSPDM_InitStatic(WOLFSPDM_CTX* ctx, int size)
{
    if (ctx == NULL) {
        return WOLFSPDM_E_INVALID_ARG;
    }

    if (size < (int)sizeof(WOLFSPDM_CTX)) {
        return WOLFSPDM_E_BUFFER_SMALL;
    }

    return wolfSPDM_Init(ctx);
}

/* ----- Configuration ----- */

int wolfSPDM_SetIO(WOLFSPDM_CTX* ctx, WOLFSPDM_IO_CB ioCb, void* userCtx)
{
    if (ctx == NULL || ioCb == NULL) {
        return WOLFSPDM_E_INVALID_ARG;
    }

    ctx->ioCb = ioCb;
    ctx->ioUserCtx = userCtx;

    return WOLFSPDM_SUCCESS;
}

/* Whether a transport is already installed. A caller that wants to supply a
 * default transport needs to know, so it can leave an I/O callback the
 * application set alone rather than replacing it. */
int wolfSPDM_HasIO(WOLFSPDM_CTX* ctx)
{
    return ctx != NULL && ctx->ioCb != NULL;
}

int wolfSPDM_SetResponderPubKey(WOLFSPDM_CTX* ctx,
    const byte* pubKey, word32 pubKeySz)
{
    if (ctx == NULL || pubKey == NULL) {
        return WOLFSPDM_E_INVALID_ARG;
    }

    if (pubKeySz != WOLFSPDM_ECC_POINT_SIZE) {
        return WOLFSPDM_E_INVALID_ARG;
    }
    if (pubKeySz > sizeof(ctx->rspPubKey)) {
        return WOLFSPDM_E_BUFFER_SMALL;
    }

    XMEMCPY(ctx->rspPubKey, pubKey, pubKeySz);
    ctx->rspPubKeyLen = pubKeySz;
    ctx->flags.hasRspPubKey = 1;
#ifndef WOLFSPDM_NO_CERT
    ctx->flags.rspKeyFromCert = 0;
#endif

    return WOLFSPDM_SUCCESS;
}

#ifdef WOLFSPDM_MUTUAL_AUTH
int wolfSPDM_SetRequesterKeyPair(WOLFSPDM_CTX* ctx,
    const byte* privKey, word32 privKeySz,
    const byte* pubKey, word32 pubKeySz)
{
    if (ctx == NULL || privKey == NULL || pubKey == NULL) {
        return WOLFSPDM_E_INVALID_ARG;
    }

    if (privKeySz != WOLFSPDM_ECC_KEY_SIZE ||
        pubKeySz != WOLFSPDM_ECC_POINT_SIZE) {
        return WOLFSPDM_E_INVALID_ARG;
    }

#ifdef ECC_TIMING_RESISTANT
    XMEMCPY(ctx->reqPrivKey, privKey, privKeySz);
    ctx->reqPrivKeyLen = privKeySz;
    XMEMCPY(ctx->reqPubKey, pubKey, pubKeySz);
    ctx->flags.hasReqKeyPair = 1;

    return WOLFSPDM_SUCCESS;
#else
    return WOLFSPDM_E_NOT_AVAILABLE;
#endif
}
#endif

#ifdef WOLFSPDM_TCG
int wolfSPDM_SetRequesterKeyTPMT(WOLFSPDM_CTX* ctx,
    const byte* tpmtPub, word32 tpmtPubSz)
{
    if (ctx == NULL || tpmtPub == NULL) {
        return WOLFSPDM_E_INVALID_ARG;
    }
    if (tpmtPubSz > sizeof(ctx->reqPubKeyTPMT)) {
        return WOLFSPDM_E_INVALID_ARG;
    }
    XMEMCPY(ctx->reqPubKeyTPMT, tpmtPub, tpmtPubSz);
    ctx->reqPubKeyTPMTLen = tpmtPubSz;
    return WOLFSPDM_SUCCESS;
}
#endif /* WOLFSPDM_TCG */

/* wolfSPDM_SetPSK moved to spdm_psk.c */

int wolfSPDM_SetMaxVersion(WOLFSPDM_CTX* ctx, byte maxVersion)
{
    if (ctx == NULL) {
        return WOLFSPDM_E_INVALID_ARG;
    }
    if (maxVersion != 0 && (maxVersion < WOLFSPDM_MIN_SPDM_VERSION ||
            maxVersion > WOLFSPDM_MAX_SPDM_VERSION)) {
        return WOLFSPDM_E_INVALID_ARG;
    }
    ctx->maxVersion = maxVersion;
    return WOLFSPDM_SUCCESS;
}

int wolfSPDM_SetRequesterSessionId(WOLFSPDM_CTX* ctx, word16 reqSessionId)
{
    if (ctx == NULL) {
        return WOLFSPDM_E_INVALID_ARG;
    }
    /* 0x0000/0xFFFF are reserved (DSP0277); a low byte of 0x10-0x1F would
     * make a secured record look like a clear SPDM message to the TCG
     * binding */
    if (reqSessionId == 0x0000 || reqSessionId == 0xFFFF ||
            ((reqSessionId & 0xFF) >= 0x10 && (reqSessionId & 0xFF) <= 0x1F)) {
        return WOLFSPDM_E_INVALID_ARG;
    }
    ctx->reqSessionId = reqSessionId;
    return WOLFSPDM_SUCCESS;
}

byte wolfSPDM_GetLastPeerError(WOLFSPDM_CTX* ctx)
{
    return (ctx == NULL) ? 0 : ctx->lastPeerErrorCode;
}

void wolfSPDM_SetDebug(WOLFSPDM_CTX* ctx, int enable)
{
    if (ctx != NULL) {
        ctx->flags.debug = (enable != 0);
    }
}

int wolfSPDM_SetMode(WOLFSPDM_CTX* ctx, WOLFSPDM_MODE mode)
{
    if (ctx == NULL) {
        return WOLFSPDM_E_INVALID_ARG;
    }

#if !defined(WOLFSPDM_NUVOTON) && !defined(WOLFSPDM_NATIONS) && \
    !defined(WOLFSPDM_PSK) && !defined(WOLFSPDM_TCG)
    (void)mode;
#endif

#ifdef WOLFSPDM_TCG
    /* The TCG binding with no vendor commands, for a part that uses only the
     * identity flow of "TPM Communication over SPDM". */
    if (mode == WOLFSPDM_MODE_TCG) {
        ctx->mode = WOLFSPDM_MODE_TCG;
        ctx->connectionHandle = 0;
        ctx->fipsIndicator = WOLFSPDM_FIPS_NON_FIPS;
        return WOLFSPDM_SUCCESS;
    }
#endif

#ifdef WOLFSPDM_NUVOTON
    if (mode == WOLFSPDM_MODE_NUVOTON) {
        ctx->mode = WOLFSPDM_MODE_NUVOTON;
        ctx->connectionHandle = WOLFSPDM_NUVOTON_CONN_HANDLE_DEFAULT;
        ctx->fipsIndicator = WOLFSPDM_NUVOTON_FIPS_DEFAULT;
        return WOLFSPDM_SUCCESS;
    }
#endif
#ifdef WOLFSPDM_NATIONS
    if (mode == WOLFSPDM_MODE_NATIONS) {
        ctx->mode = WOLFSPDM_MODE_NATIONS;
        ctx->connectionHandle = 0;
        /* Default to NON_FIPS; overridden by auto-detect if FIPS configured */
        ctx->fipsIndicator = WOLFSPDM_FIPS_NON_FIPS;
        return WOLFSPDM_SUCCESS;
    }
#endif
#ifdef WOLFSPDM_PSK
    /* Spec-pure PSK mode - DSP0274 handshake. Available whenever the PSK
     * feature is built, independent of any vendor adapter. */
    if (mode == WOLFSPDM_MODE_NATIONS_PSK) {
        ctx->mode = WOLFSPDM_MODE_NATIONS_PSK;
        ctx->connectionHandle = 0;
        ctx->fipsIndicator = WOLFSPDM_FIPS_NON_FIPS;
        return WOLFSPDM_SUCCESS;
    }
#endif
#ifndef WOLFSPDM_NO_CERT
    /* Back to the standard requester */
    if (mode == WOLFSPDM_MODE_AUTO) {
        ctx->mode = WOLFSPDM_MODE_AUTO;
        return WOLFSPDM_SUCCESS;
    }
#endif

    return WOLFSPDM_E_INVALID_ARG;  /* Unsupported mode */
}

WOLFSPDM_MODE wolfSPDM_GetMode(WOLFSPDM_CTX* ctx)
{
    if (ctx == NULL) {
        return WOLFSPDM_MODE_AUTO;
    }
    return ctx->mode;
}

/* ----- Session Status ----- */

int wolfSPDM_IsConnected(WOLFSPDM_CTX* ctx)
{
    if (ctx == NULL) {
        return 0;
    }
    return (ctx->state == WOLFSPDM_STATE_CONNECTED) ? 1 : 0;
}

/* Valid from KEY_EXCHANGE_RSP on: transports need it to frame FINISH */
word32 wolfSPDM_GetSessionId(WOLFSPDM_CTX* ctx)
{
    if (ctx == NULL || ctx->state < WOLFSPDM_STATE_KEY_EX ||
            ctx->state == WOLFSPDM_STATE_ERROR) {
        return 0;
    }
    return ctx->sessionId;
}

byte wolfSPDM_GetNegotiatedVersion(WOLFSPDM_CTX* ctx)
{
    if (ctx == NULL || ctx->state < WOLFSPDM_STATE_VERSION) {
        return 0;
    }
    return ctx->spdmVersion;
}

byte wolfSPDM_GetVersion_Negotiated(WOLFSPDM_CTX* ctx)
{
    return wolfSPDM_GetNegotiatedVersion(ctx);
}

#ifdef WOLFSPDM_TCG
word32 wolfSPDM_GetConnectionHandle(WOLFSPDM_CTX* ctx)
{
    if (ctx == NULL) {
        return 0;
    }
    return ctx->connectionHandle;
}

word16 wolfSPDM_GetFipsIndicator(WOLFSPDM_CTX* ctx)
{
    if (ctx == NULL) {
        return 0;
    }
    return ctx->fipsIndicator;
}
#endif

/* ----- Session Establishment - Connect (Full Handshake) ----- */

int wolfSPDM_Connect(WOLFSPDM_CTX* ctx)
{
    if (ctx == NULL) {
        return WOLFSPDM_E_INVALID_ARG;
    }

    if (!ctx->flags.initialized) {
        return WOLFSPDM_E_BAD_STATE;
    }

    if (ctx->ioCb == NULL) {
        return WOLFSPDM_E_IO_FAIL;
    }

    /* A retry or reconnect starts from sequence number 0 and fresh keys */
    wolfSPDM_ResetSession(ctx);

#ifdef WOLFSPDM_TCG
    if (ctx->mode == WOLFSPDM_MODE_TCG ||
        ctx->mode == WOLFSPDM_MODE_NUVOTON ||
        ctx->mode == WOLFSPDM_MODE_NATIONS) {
        return wolfSPDM_ConnectTCG(ctx);
    }
#endif
#ifdef WOLFSPDM_PSK
    if (ctx->mode == WOLFSPDM_MODE_NATIONS_PSK) {
        return wolfSPDM_ConnectPsk(ctx);
    }
#endif
#ifndef WOLFSPDM_NO_CERT
    if (ctx->mode == WOLFSPDM_MODE_AUTO) {
        return wolfSPDM_ConnectStandard(ctx);
    }
#endif

    return WOLFSPDM_E_INVALID_ARG;
}

/* Drop session state and wipe session-scoped secrets. Configured identity
 * keys, trust anchors and an unused PSK stay in the context. Set the PSK again
 * with wolfSPDM_SetPSK when key derivation has consumed it. */
void wolfSPDM_ResetSession(WOLFSPDM_CTX* ctx)
{
    ctx->state = WOLFSPDM_STATE_INIT;
    ctx->sessionId = 0;
    ctx->rspSessionId = 0;
    ctx->reqSeqNum = 0;
    ctx->rspSeqNum = 0;
    ctx->mutAuthRequested = 0;
    ctx->reqSlotIdParam = 0;
    /* App data keys */
    wolfSPDM_ClearTrafficKeys(ctx);
#ifndef WOLFSPDM_NO_KEY_UPDATE
    wc_ForceZero(ctx->reqAppSecret, sizeof(ctx->reqAppSecret));
    wc_ForceZero(ctx->rspAppSecret, sizeof(ctx->rspAppSecret));
#endif
    wolfSPDM_ClearHandshakeSecrets(ctx);
    wc_ForceZero(ctx->th1, sizeof(ctx->th1));
    wc_ForceZero(ctx->th2, sizeof(ctx->th2));
#ifndef WOLFSPDM_NO_CERT
    ctx->rspCaps = 0;
    ctx->dataTransferSize = 0;
    ctx->maxSpdmMsgSize = 0;
#endif
#ifndef WOLFSPDM_NO_MEAS
    ctx->measBlockCount = 0;
    ctx->measRecordLen = 0;
    wc_ForceZero(ctx->measRecord, sizeof(ctx->measRecord));
#endif
#if !defined(WOLFSPDM_NO_MEAS) || !defined(WOLFSPDM_NO_CHALLENGE)
    wolfSPDM_AttestFree(ctx);
#endif
}

void wolfSPDM_RetireSession(WOLFSPDM_CTX* ctx)
{
    wolfSPDM_ResetSession(ctx);
    ctx->state = WOLFSPDM_STATE_ERROR;
}

int wolfSPDM_Disconnect(WOLFSPDM_CTX* ctx)
{
    int rc = WOLFSPDM_E_NOT_CONNECTED;

    if (ctx == NULL) {
        return WOLFSPDM_E_INVALID_ARG;
    }

    /* END_SESSION only for a live session; the wipe always runs */
    if (ctx->state == WOLFSPDM_STATE_CONNECTED) {
        byte txBuf[8];
        byte rxBuf[16];   /* END_SESSION_ACK: 4 bytes */
        word32 txSz = sizeof(txBuf);
        word32 rxSz;
        int peerError = 0;

        rc = wolfSPDM_BuildEndSession(ctx, txBuf, &txSz);
        if (rc == WOLFSPDM_SUCCESS) {
            rxSz = sizeof(rxBuf);
            rc = wolfSPDM_SecuredExchange(ctx, txBuf, txSz, rxBuf, &rxSz);
        }
        if (rc == WOLFSPDM_SUCCESS) {
            if (rxSz < 4) {
                rc = WOLFSPDM_E_BUFFER_SMALL;
            }
            else if (wolfSPDM_CheckError(rxBuf, rxSz, &peerError)) {
                ctx->lastPeerErrorCode = (byte)peerError;
                rc = WOLFSPDM_E_PEER_ERROR;
            }
            else if (rxSz != 4 || rxBuf[0] != ctx->spdmVersion ||
                     rxBuf[1] != SPDM_END_SESSION_ACK) {
                rc = WOLFSPDM_E_PEER_ERROR;
            }
        }
    }

    wolfSPDM_ResetSession(ctx);
    return rc;
}

/* ----- I/O Helper ----- */

#ifdef WOLFSPDM_TCG
/* One exchange in TCG binding framing: a clear (0x8101) or secured (0x8201)
 * header around the message */
static int wolfSPDM_TcgSendReceive(WOLFSPDM_CTX* ctx,
    const byte* txBuf, word32 txSz, byte* rxBuf, word32* rxSz)
{
    byte tcgTx[WOLFSPDM_MAX_MSG_SIZE + WOLFSPDM_AEAD_OVERHEAD +
               WOLFSPDM_TCG_HEADER_SIZE];
    byte tcgRx[WOLFSPDM_MAX_MSG_SIZE + WOLFSPDM_AEAD_OVERHEAD +
               WOLFSPDM_TCG_HEADER_SIZE];
    word32 tcgRxSz = sizeof(tcgRx);
    int tcgTxSz = 0;
    word32 msgSize;
    word32 payloadSz;
    word16 tag;
    int rc = WOLFSPDM_SUCCESS;

    /* Detect message type: SPDM version byte 0x10-0x1F = clear message.
     * Secured records start with SessionID (LE, typically 0x01 0x00...),
     * which is never in the SPDM version range. */
    if (txSz > 0 && txBuf[0] >= 0x10 && txBuf[0] <= 0x1F) {
        /* Clear SPDM message - wrap with TCG clear header (0x8101) */
        tcgTxSz = wolfSPDM_BuildTcgClearMessage(ctx, txBuf, txSz,
            tcgTx, sizeof(tcgTx));
        if (tcgTxSz < 0) {
            rc = tcgTxSz;
        }
    }
    else if (txSz > sizeof(tcgTx) - WOLFSPDM_TCG_HEADER_SIZE) {
        rc = WOLFSPDM_E_BUFFER_SMALL;
    }
    else {
        /* Secured record - prepend TCG secured header (0x8201) */
        tcgTxSz = (int)(WOLFSPDM_TCG_HEADER_SIZE + txSz);
        wolfSPDM_WriteTcgHeader(tcgTx, WOLFSPDM_TCG_TAG_SECURED,
            (word32)tcgTxSz, ctx->connectionHandle, ctx->fipsIndicator);
        XMEMCPY(tcgTx + WOLFSPDM_TCG_HEADER_SIZE, txBuf, txSz);
    }

    if (rc == WOLFSPDM_SUCCESS) {
        wolfSPDM_DebugHex(ctx, "TCG TX", tcgTx, (word32)tcgTxSz);

        /* Send/receive via I/O callback (raw transport) */
        if (ctx->ioCb(ctx, tcgTx, (word32)tcgTxSz, tcgRx, &tcgRxSz,
                ctx->ioUserCtx) != 0 || tcgRxSz > sizeof(tcgRx)) {
            wolfSPDM_DebugPrint(ctx, "TCG I/O failed\n");
            rc = WOLFSPDM_E_IO_FAIL;
        }
    }

    /* Strip TCG binding header from response */
    if (rc == WOLFSPDM_SUCCESS && tcgRxSz < WOLFSPDM_TCG_HEADER_SIZE) {
        wolfSPDM_DebugPrint(ctx, "SendReceive: response too short (%u)\n",
            tcgRxSz);
        rc = WOLFSPDM_E_BUFFER_SMALL;
    }
    if (rc == WOLFSPDM_SUCCESS) {
        wolfSPDM_DebugHex(ctx, "TCG RX", tcgRx, tcgRxSz);
        tag = SPDM_Get16BE(tcgRx);
        if (tag != WOLFSPDM_TCG_TAG_CLEAR && tag != WOLFSPDM_TCG_TAG_SECURED) {
            wolfSPDM_DebugPrint(ctx, "SendReceive: unexpected TCG tag "
                "0x%04x\n", tag);
            rc = WOLFSPDM_E_PEER_ERROR;
        }
    }
    if (rc == WOLFSPDM_SUCCESS) {
        /* Extract payload (everything after 16-byte TCG header) */
        msgSize = SPDM_Get32BE(tcgRx + 2);
        if (msgSize < WOLFSPDM_TCG_HEADER_SIZE || msgSize > tcgRxSz) {
            wolfSPDM_DebugPrint(ctx, "SendReceive: TCG size %u invalid "
                "(min=%u, received=%u)\n", msgSize,
                WOLFSPDM_TCG_HEADER_SIZE, tcgRxSz);
            rc = WOLFSPDM_E_BUFFER_SMALL;
        }
    }
    if (rc == WOLFSPDM_SUCCESS) {
        payloadSz = msgSize - WOLFSPDM_TCG_HEADER_SIZE;
        if (payloadSz > *rxSz) {
            rc = WOLFSPDM_E_BUFFER_SMALL;
        }
        else {
            XMEMCPY(rxBuf, tcgRx + WOLFSPDM_TCG_HEADER_SIZE, payloadSz);
            *rxSz = payloadSz;
        }
    }
    /* Each exchange replaces the indicator; only an exact APPROVED counts */
    ctx->fipsIndicator = WOLFSPDM_FIPS_NON_FIPS;
    if (rc == WOLFSPDM_SUCCESS &&
            SPDM_Get16BE(tcgRx + 10) == WOLFSPDM_FIPS_APPROVED) {
        ctx->fipsIndicator = WOLFSPDM_FIPS_APPROVED;
    }

    /* Clear vendor messages carry PSK material */
    wc_ForceZero(tcgTx, sizeof(tcgTx));
    wc_ForceZero(tcgRx, sizeof(tcgRx));
    return rc;
}
#endif /* WOLFSPDM_TCG */

int wolfSPDM_SendReceive(WOLFSPDM_CTX* ctx,
    const byte* txBuf, word32 txSz,
    byte* rxBuf, word32* rxSz)
{
    word32 cap;

    if (ctx == NULL || ctx->ioCb == NULL || rxSz == NULL) {
        return WOLFSPDM_E_IO_FAIL;
    }

#ifdef WOLFSPDM_TCG
    if (wolfSPDM_IsTcgMode(ctx)) {
        return wolfSPDM_TcgSendReceive(ctx, txBuf, txSz, rxBuf, rxSz);
    }
#endif

    /* The callback may not report more than the buffer holds */
    cap = *rxSz;
    if (ctx->ioCb(ctx, txBuf, txSz, rxBuf, rxSz, ctx->ioUserCtx) != 0 ||
            *rxSz > cap) {
        return WOLFSPDM_E_IO_FAIL;
    }

    return WOLFSPDM_SUCCESS;
}

/* ----- Debug Utilities ----- */
#ifdef WOLFSPDM_DEBUG
void wolfSPDM_DebugPrint(WOLFSPDM_CTX* ctx, const char* fmt, ...)
{
    va_list args;

    if (ctx == NULL || !ctx->flags.debug) {
        return;
    }

    printf("[wolfSPDM] ");
    va_start(args, fmt);
    vprintf(fmt, args);
    va_end(args);
    fflush(stdout);
}

void wolfSPDM_DebugHex(WOLFSPDM_CTX* ctx, const char* label,
    const byte* data, word32 len)
{
    word32 i;

    if (ctx == NULL || !ctx->flags.debug || data == NULL) {
        return;
    }

    printf("[wolfSPDM] %s (%u bytes): ", label, len);
    for (i = 0; i < len && i < 32; i++) {
        printf("%02x", data[i]);
    }
    if (len > 32) {
        printf("...");
    }
    printf("\n");
    fflush(stdout);
}
#endif

/* ----- Error String ----- */
const char* wolfSPDM_GetErrorString(int error)
{
    switch (error) {
        case WOLFSPDM_SUCCESS:            return "Success";
        case WOLFSPDM_E_INVALID_ARG:      return "Invalid argument";
        case WOLFSPDM_E_BUFFER_SMALL:     return "Buffer too small";
        case WOLFSPDM_E_BAD_STATE:        return "Invalid state";
        case WOLFSPDM_E_VERSION_MISMATCH: return "Version mismatch";
        case WOLFSPDM_E_CRYPTO_FAIL:      return "Crypto operation failed";
        case WOLFSPDM_E_BAD_SIGNATURE:    return "Bad signature";
        case WOLFSPDM_E_BAD_HMAC:         return "HMAC verification failed";
        case WOLFSPDM_E_IO_FAIL:          return "I/O failure";
        case WOLFSPDM_E_TIMEOUT:          return "Timeout";
        case WOLFSPDM_E_PEER_ERROR:       return "Peer error response";
        case WOLFSPDM_E_DECRYPT_FAIL:     return "Decryption failed";
        case WOLFSPDM_E_SEQUENCE:         return "Sequence number error";
        case WOLFSPDM_E_NOT_CONNECTED:    return "Not connected";
        case WOLFSPDM_E_ALREADY_INIT:     return "Already initialized";
        case WOLFSPDM_E_NO_MEMORY:        return "Memory allocation failed";
        case WOLFSPDM_E_SESSION_INVALID:  return "Invalid session";
        case WOLFSPDM_E_KEY_EXCHANGE:     return "Key exchange failed";
        case WOLFSPDM_E_NOT_AVAILABLE:    return "Feature not compiled in";
        case WOLFSPDM_E_FRAMING:          return "Framing violation";
        case WOLFSPDM_E_NOT_IMPL:         return "Not implemented";
        case WOLFSPDM_E_CERT_FAIL:        return "Certificate check failed";
        case WOLFSPDM_E_CAPS_MISMATCH:    return "Capability mismatch";
        case WOLFSPDM_E_ALGO_MISMATCH:    return "Algorithm mismatch";
        case WOLFSPDM_E_CERT_PARSE:       return "Certificate parse failed";
        case WOLFSPDM_E_KEY_UPDATE:       return "Key update failed";
        case WOLFSPDM_E_MEASUREMENT:      return "Measurement response invalid";
        case WOLFSPDM_E_CHALLENGE:        return "Challenge response invalid";
        case WOLFSPDM_E_CHUNK:            return "Chunked transfer failed";
        case WOLFSPDM_E_MEAS_NOT_VERIFIED:
            return "Measurements not verified (legacy, never returned)";
        default:                          return "Unknown error";
    }
}
