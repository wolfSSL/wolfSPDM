/* spdm_session.c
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

/* Exchange helper: build -> transcript(tx) -> sendrecv -> transcript(rx) -> parse */
int wolfSPDM_ExchangeMsg(WOLFSPDM_CTX* ctx,
    wolfSPDM_BuildFn buildFn, wolfSPDM_ParseFn parseFn,
    byte* txBuf, word32 txBufSz, byte* rxBuf, word32 rxBufSz)
{
    word32 txSz = txBufSz;
    word32 rxSz = rxBufSz;
    word32 mark = (ctx != NULL) ? ctx->transcriptLen : 0;
    int rc;

    rc = buildFn(ctx, txBuf, &txSz);
    if (rc == WOLFSPDM_SUCCESS) {
        rc = wolfSPDM_TranscriptAdd(ctx, txBuf, txSz);
    }
    if (rc == WOLFSPDM_SUCCESS) {
        rc = wolfSPDM_ClearExchange(ctx, txBuf, txSz, rxBuf, &rxSz);
    }
    if (rc == WOLFSPDM_SUCCESS) {
        rc = wolfSPDM_TranscriptAdd(ctx, rxBuf, rxSz);
    }
    if (rc == WOLFSPDM_SUCCESS) {
        rc = parseFn(ctx, rxBuf, rxSz);
    }
    /* A failed exchange leaves no half message for a retry to build on */
    if (rc != WOLFSPDM_SUCCESS && ctx != NULL && ctx->transcriptLen > mark) {
        ctx->transcriptLen = mark;
    }

    return rc;
}

/* Adapter: BuildGetVersion doesn't take ctx */
static int wolfSPDM_BuildGetVersionAdapter(WOLFSPDM_CTX* ctx, byte* buf,
    word32* bufSz)
{
    (void)ctx;
    return wolfSPDM_BuildGetVersion(buf, bufSz);
}

int wolfSPDM_GetVersion(WOLFSPDM_CTX* ctx)
{
    byte txBuf[8];
    byte rxBuf[SPDM_MIN_DATA_TRANSFER_SIZE];

    if (ctx == NULL) {
        return WOLFSPDM_E_INVALID_ARG;
    }
    if (!ctx->flags.initialized) {
        return WOLFSPDM_E_BAD_STATE;
    }
    if (ctx->ioCb == NULL) {
        return WOLFSPDM_E_IO_FAIL;
    }

    /* GET_VERSION starts a new negotiation and ends any prior session. */
    wolfSPDM_ResetSession(ctx);
    wolfSPDM_TranscriptReset(ctx);
    ctx->spdmVersion = 0;
    ctx->lastPeerErrorCode = 0;
#ifndef WOLFSPDM_NO_CERT
    ctx->vcaLen = 0;
    ctx->certChainLen = 0;
    ctx->slotMask = 0;
    ctx->currentSlotId = 0;
    if (ctx->flags.rspKeyFromCert) {
        ctx->flags.hasRspPubKey = 0;
        ctx->flags.rspKeyFromCert = 0;
        ctx->rspPubKeyLen = 0;
        wc_ForceZero(ctx->rspPubKey, sizeof(ctx->rspPubKey));
    }
    #ifndef WOLFSPDM_NO_CHUNK
    ctx->chunkHandle = 0;
    #endif
    #ifdef WOLFSPDM_HAVE_MLDSA
    ctx->pqcAsymSel = 0;
    #endif
    #ifdef WOLFSPDM_HAVE_MLKEM
    ctx->kemAlgSel = 0;
    #endif
#endif

    return wolfSPDM_ExchangeMsg(ctx, wolfSPDM_BuildGetVersionAdapter,
        wolfSPDM_ParseVersion, txBuf, sizeof(txBuf), rxBuf, sizeof(rxBuf));
}

static int wolfSPDM_KeyExchangeEx(WOLFSPDM_CTX* ctx, int revalidate)
{
    byte txBuf[WOLFSPDM_KEY_EX_TX_SZ];
    byte rxBuf[WOLFSPDM_KEY_EX_RX_SZ];
    word32 txSz = sizeof(txBuf);
    word32 rxSz = sizeof(rxBuf);
    word32 mark = (ctx != NULL) ? ctx->transcriptLen : 0;
    int rc;

    /* The signature in KEY_EXCHANGE_RSP can only be checked against a
     * trusted responder key: ValidateCertChain or SetResponderPubKey */
    if (ctx == NULL) {
        rc = WOLFSPDM_E_INVALID_ARG;
    }
    else if (!ctx->flags.hasRspPubKey) {
        rc = WOLFSPDM_E_BAD_STATE;
    }
    else {
        rc = WOLFSPDM_SUCCESS;
    #ifndef WOLFSPDM_NO_CERT
        if (ctx->flags.rspKeyFromCert) {
            if (wolfSPDM_IsTcgMode(ctx)) {
                rc = WOLFSPDM_E_BAD_STATE;
            }
            else if (revalidate) {
                rc = wolfSPDM_ValidateCertChain(ctx);
            }
        }
    #else
        (void)revalidate;
    #endif
    }
    if (rc != WOLFSPDM_SUCCESS) {
        return rc;
    }
    rc = wolfSPDM_BuildKeyExchange(ctx, txBuf, &txSz);
#ifndef WOLFSPDM_NO_CHALLENGE
    /* KEY_EXCHANGE drops DIGESTS and CERTIFICATE from M1 */
    if (rc == WOLFSPDM_SUCCESS && ctx->m1State != WOLFSPDM_RUN_NONE) {
        rc = wolfSPDM_M1Start(ctx);
    }
#endif
    if (rc == WOLFSPDM_SUCCESS) {
        rc = wolfSPDM_TranscriptAdd(ctx, txBuf, txSz);
    }
    if (rc == WOLFSPDM_SUCCESS) {
        rc = wolfSPDM_ClearExchange(ctx, txBuf, txSz, rxBuf, &rxSz);
        if (rc != WOLFSPDM_SUCCESS) {
            wolfSPDM_DebugPrint(ctx, "KEY_EXCHANGE: SendReceive failed: %d\n", rc);
        }
    }
    if (rc == WOLFSPDM_SUCCESS) {
        wolfSPDM_DebugPrint(ctx, "KEY_EXCHANGE_RSP: received %u bytes\n", rxSz);
        rc = wolfSPDM_ParseKeyExchangeRsp(ctx, rxBuf, rxSz);
    }
    else if (ctx->flags.ephemeralKeyInit) {
        wolfSPDM_ClearHandshakeSecrets(ctx);
    }
    if (rc != WOLFSPDM_SUCCESS && ctx->transcriptLen > mark) {
        ctx->transcriptLen = mark;
    }

    return rc;
}

int wolfSPDM_KeyExchange(WOLFSPDM_CTX* ctx)
{
    return wolfSPDM_KeyExchangeEx(ctx, 1);
}

#ifndef WOLFSPDM_NO_CERT
/* For a caller that ran ValidateCertChain immediately before */
int wolfSPDM_KeyExchangeValidated(WOLFSPDM_CTX* ctx)
{
    return wolfSPDM_KeyExchangeEx(ctx, 0);
}
#endif

/* FINISH must be sent encrypted (HANDSHAKE_IN_THE_CLEAR not negotiated) */
static int wolfSPDM_FinishXfer(WOLFSPDM_CTX* ctx, const byte* finishBuf,
    word32 finishSz, byte* decBuf, word32* decSz)
{
    byte encBuf[WOLFSPDM_VENDOR_BUF_SZ];
    byte rxBuf[WOLFSPDM_FINISH_RSP_MAX + 128]; /* + record and TCG framing */
    word32 encSz = sizeof(encBuf);
    word32 rxSz = sizeof(rxBuf);
    int rc;

#ifndef WOLFSPDM_NO_CHUNK
    if (wolfSPDM_ChunkOn(ctx)) {
        return wolfSPDM_ChunkExchange(ctx, 1, finishBuf, finishSz, decBuf,
            decSz);
    }
#endif

    rc = wolfSPDM_EncryptInternal(ctx, finishBuf, finishSz, encBuf, &encSz);
    if (rc == WOLFSPDM_SUCCESS) {
        rc = wolfSPDM_SendReceive(ctx, encBuf, encSz, rxBuf, &rxSz);
    }

    if (rc == WOLFSPDM_SUCCESS && wolfSPDM_ClearPeerError(ctx, rxBuf, rxSz)) {
        rc = WOLFSPDM_E_PEER_ERROR;
    }

    if (rc == WOLFSPDM_SUCCESS) {
        rc = wolfSPDM_DecryptInternal(ctx, rxBuf, rxSz, decBuf, decSz);
    }

    return rc;
}

int wolfSPDM_Finish(WOLFSPDM_CTX* ctx)
{
    byte finishBuf[WOLFSPDM_FINISH_BUF_SZ];
    byte decBuf[WOLFSPDM_FINISH_RSP_MAX];
    word32 finishSz = sizeof(finishBuf);
    word32 decSz = sizeof(decBuf);
    word32 mark;
    int rc;

    /* FINISH is only valid after a successful KEY_EXCHANGE; otherwise the
     * session keys are unestablished (zero-entropy). */
    if (ctx == NULL || ctx->state != WOLFSPDM_STATE_KEY_EX) {
        return WOLFSPDM_E_BAD_STATE;
    }

    mark = ctx->transcriptLen;
    rc = wolfSPDM_BuildFinish(ctx, finishBuf, &finishSz);
    if (rc == WOLFSPDM_SUCCESS) {
        rc = wolfSPDM_FinishXfer(ctx, finishBuf, finishSz, decBuf, &decSz);
    }
    if (rc == WOLFSPDM_SUCCESS) {
        rc = wolfSPDM_ParseFinishRsp(ctx, decBuf, decSz);
    }

    /* Derive application data keys (transition from handshake to app phase) */
    if (rc == WOLFSPDM_SUCCESS) {
        rc = wolfSPDM_DeriveAppDataKeys(ctx);
    }

    if (rc == WOLFSPDM_SUCCESS) {
        ctx->state = WOLFSPDM_STATE_CONNECTED;
    }
    else {
        ctx->transcriptLen = mark;
    }

    /* Always zero sensitive stack buffers */
    wc_ForceZero(finishBuf, sizeof(finishBuf));
    wc_ForceZero(decBuf, sizeof(decBuf));
    return rc;
}

#if !defined(WOLFSPDM_NO_HEARTBEAT) || !defined(WOLFSPDM_NO_KEY_UPDATE)
/* Standard mode checks the responder's CAPABILITIES; TCG profiles fix them */
static int wolfSPDM_CheckSessionCap(const WOLFSPDM_CTX* ctx, word32 cap)
{
    if (ctx == NULL) {
        return WOLFSPDM_E_INVALID_ARG;
    }
    if (ctx->state != WOLFSPDM_STATE_CONNECTED) {
        return WOLFSPDM_E_NOT_CONNECTED;
    }
#ifndef WOLFSPDM_NO_CERT
    if (!wolfSPDM_IsTcgMode(ctx) && (ctx->rspCaps & cap) == 0) {
        return WOLFSPDM_E_CAPS_MISMATCH;
    }
#else
    (void)cap;
#endif
    return WOLFSPDM_SUCCESS;
}
#endif

#ifndef WOLFSPDM_NO_HEARTBEAT
int wolfSPDM_Heartbeat(WOLFSPDM_CTX* ctx)
{
    byte txBuf[4];
    byte rxBuf[32];
    word32 txSz = sizeof(txBuf);
    word32 rxSz = sizeof(rxBuf);
    int rc;

    rc = wolfSPDM_CheckSessionCap(ctx, SPDM_CAP_HBEAT_CAP);
    if (rc == WOLFSPDM_SUCCESS) {
        rc = wolfSPDM_BuildHeartbeat(ctx, txBuf, &txSz);
    }
    if (rc == WOLFSPDM_SUCCESS) {
        rc = wolfSPDM_SecuredExchange(ctx, txBuf, txSz, rxBuf, &rxSz);
    }
    if (rc == WOLFSPDM_SUCCESS) {
        rc = wolfSPDM_ParseHeartbeatAck(ctx, rxBuf, rxSz);
    }
    return rc;
}
#endif /* !WOLFSPDM_NO_HEARTBEAT */

#ifndef WOLFSPDM_NO_KEY_UPDATE
static void wolfSPDM_KeySnap(byte* snap, byte* key, word32 sz, int save)
{
    if (save) {
        XMEMCPY(snap, key, sz);
    }
    else {
        XMEMCPY(key, snap, sz);
    }
}

/* Copy the traffic keys, app secrets and sequence numbers out (save) or
 * back in */
static void wolfSPDM_SaveTrafficKeys(WOLFSPDM_CTX* ctx, byte* snap,
    word64* reqSeq, word64* rspSeq, int save)
{
    word32 off = 0;

    wolfSPDM_KeySnap(snap + off, ctx->reqDataKey, WOLFSPDM_AEAD_KEY_SIZE,
        save);
    off += WOLFSPDM_AEAD_KEY_SIZE;
    wolfSPDM_KeySnap(snap + off, ctx->rspDataKey, WOLFSPDM_AEAD_KEY_SIZE,
        save);
    off += WOLFSPDM_AEAD_KEY_SIZE;
    wolfSPDM_KeySnap(snap + off, ctx->reqDataIv, WOLFSPDM_AEAD_IV_SIZE, save);
    off += WOLFSPDM_AEAD_IV_SIZE;
    wolfSPDM_KeySnap(snap + off, ctx->rspDataIv, WOLFSPDM_AEAD_IV_SIZE, save);
    off += WOLFSPDM_AEAD_IV_SIZE;
    wolfSPDM_KeySnap(snap + off, ctx->reqAppSecret, WOLFSPDM_HASH_SIZE, save);
    off += WOLFSPDM_HASH_SIZE;
    wolfSPDM_KeySnap(snap + off, ctx->rspAppSecret, WOLFSPDM_HASH_SIZE, save);
    if (save) {
        *reqSeq = ctx->reqSeqNum;
        *rspSeq = ctx->rspSeqNum;
    }
    else {
        ctx->reqSeqNum = *reqSeq;
        ctx->rspSeqNum = *rspSeq;
    }
}

int wolfSPDM_KeyUpdate(WOLFSPDM_CTX* ctx, int updateAll)
{
    byte txBuf[4];
    byte rxBuf[32];
    byte encBuf[64];
    byte rawBuf[64];
    word32 txSz = sizeof(txBuf);
    word32 rxSz = sizeof(rxBuf);
    word32 encSz = sizeof(encBuf);
    word32 rawSz = sizeof(rawBuf);
    byte saved[2 * WOLFSPDM_AEAD_KEY_SIZE + 2 * WOLFSPDM_AEAD_IV_SIZE +
               2 * WOLFSPDM_HASH_SIZE];
    word64 savedReqSeq = 0;
    word64 savedRspSeq = 0;
    byte op;
    byte tag = 0;
    int rotated = 0;
    int verifying = 0;
    int rc;

    op = updateAll ? SPDM_KEY_UPDATE_OP_UPDATE_ALL_KEYS :
                     SPDM_KEY_UPDATE_OP_UPDATE_KEY;

    rc = wolfSPDM_CheckSessionCap(ctx, SPDM_CAP_KEY_UPD_CAP);
    if (rc == WOLFSPDM_SUCCESS) {
        rc = wolfSPDM_BuildKeyUpdate(ctx, txBuf, &txSz, op, &tag);
    }
    if (rc == WOLFSPDM_SUCCESS) {
        rc = wolfSPDM_EncryptInternal(ctx, txBuf, txSz, encBuf, &encSz);
    }
    if (rc == WOLFSPDM_SUCCESS) {
        rc = wolfSPDM_SendReceive(ctx, encBuf, encSz, rawBuf, &rawSz);
    }
    if (rc == WOLFSPDM_SUCCESS && wolfSPDM_ClearPeerError(ctx, rawBuf, rawSz)) {
        rc = WOLFSPDM_E_PEER_ERROR;
    }
    /* A rejection arrives under the current keys, an UpdateAllKeys ACK under
     * the new ones, so keys rotate only once the response proves it */
    if (rc == WOLFSPDM_SUCCESS) {
        rc = wolfSPDM_DecryptInternal(ctx, rawBuf, rawSz, rxBuf, &rxSz);
        if (rc != WOLFSPDM_SUCCESS && updateAll) {
            wolfSPDM_SaveTrafficKeys(ctx, saved, &savedReqSeq, &savedRspSeq,
                1);
            rotated = 1;
            rc = wolfSPDM_DeriveUpdatedKeys(ctx, 1);
            ctx->reqSeqNum = 0;
            ctx->rspSeqNum = 0;
            rxSz = sizeof(rxBuf);
            if (rc == WOLFSPDM_SUCCESS) {
                rc = wolfSPDM_DecryptInternal(ctx, rawBuf, rawSz, rxBuf,
                    &rxSz);
            }
            /* Not sealed under the new keys either: the responder did not
             * rotate, so neither do we */
            if (rc != WOLFSPDM_SUCCESS) {
                wolfSPDM_SaveTrafficKeys(ctx, saved, &savedReqSeq,
                    &savedRspSeq, 0);
                rotated = 0;
            }
        }
    }
    if (rc == WOLFSPDM_SUCCESS) {
        rc = wolfSPDM_ParseKeyUpdateAck(ctx, rxBuf, rxSz, op, tag);
    }
    if (rc == WOLFSPDM_SUCCESS && updateAll && !rotated) {
        rc = WOLFSPDM_E_KEY_UPDATE;
    }
    if (rc == WOLFSPDM_SUCCESS && !updateAll) {
        rc = wolfSPDM_DeriveUpdatedKeys(ctx, 0);
        if (rc == WOLFSPDM_SUCCESS) {
            ctx->reqSeqNum = 0;
        }
        else {
            /* The peer acknowledged the update. Retire the session when
             * we cannot install the new keys. */
            wolfSPDM_RetireSession(ctx);
        }
    }

    if (rc == WOLFSPDM_SUCCESS) {
        verifying = 1;
        txSz = sizeof(txBuf);
        rc = wolfSPDM_BuildKeyUpdate(ctx, txBuf, &txSz,
            SPDM_KEY_UPDATE_OP_VERIFY_NEW_KEY, &tag);
    }
    if (rc == WOLFSPDM_SUCCESS) {
        rxSz = sizeof(rxBuf);
        rc = wolfSPDM_SecuredExchange(ctx, txBuf, txSz, rxBuf, &rxSz);
    }
    if (rc == WOLFSPDM_SUCCESS) {
        rc = wolfSPDM_ParseKeyUpdateAck(ctx, rxBuf, rxSz,
            SPDM_KEY_UPDATE_OP_VERIFY_NEW_KEY, tag);
    }
    /* DSP0274: an unconfirmed new key is retried or ends the session */
    if (rc != WOLFSPDM_SUCCESS && verifying) {
        wolfSPDM_RetireSession(ctx);
    }

    wc_ForceZero(saved, sizeof(saved));
    return rc;
}
#endif /* !WOLFSPDM_NO_KEY_UPDATE */
