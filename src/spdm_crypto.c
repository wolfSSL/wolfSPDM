/* spdm_crypto.c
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

/* Left-pad a buffer in-place to targetSz with leading zeros */
static void wolfSPDM_LeftPadToSize(byte* buf, word32 currentSz, word32 targetSz)
{
    if (currentSz < targetSz) {
        word32 padLen = targetSz - currentSz;
        XMEMMOVE(buf + padLen, buf, currentSz);
        XMEMSET(buf, 0, padLen);
    }
}

/* ----- Random Number Generation ----- */

int wolfSPDM_GetRandom(WOLFSPDM_CTX* ctx, byte* out, word32 outSz)
{
    int rc;

    if (ctx == NULL || out == NULL || outSz == 0) {
        return WOLFSPDM_E_INVALID_ARG;
    }

    if (!ctx->flags.rngInitialized) {
        return WOLFSPDM_E_BAD_STATE;
    }

    rc = wc_RNG_GenerateBlock(&ctx->rng, out, outSz);
    if (rc != 0) {
        return WOLFSPDM_E_CRYPTO_FAIL;
    }

    return WOLFSPDM_SUCCESS;
}

/* ----- Ephemeral Key Exchange ----- */

void wolfSPDM_FreeEphemeralKey(WOLFSPDM_CTX* ctx)
{
    if (ctx == NULL || !ctx->flags.ephemeralKeyInit) {
        return;
    }
#ifdef WOLFSPDM_HAVE_MLKEM
    if (ctx->flags.ephemeralIsKem) {
        wc_MlKemKey_Free(&ctx->ephemeral.mlkem);
        ctx->flags.ephemeralIsKem = 0;
    }
    else
#endif
    {
        wc_ecc_free(WOLFSPDM_EPH_ECC(ctx));
    }
    ctx->flags.ephemeralKeyInit = 0;
}

int wolfSPDM_GenerateEphemeralKey(WOLFSPDM_CTX* ctx)
{
    int rc;

    if (ctx == NULL) {
        return WOLFSPDM_E_INVALID_ARG;
    }

    if (!ctx->flags.rngInitialized) {
        return WOLFSPDM_E_BAD_STATE;
    }

    wolfSPDM_FreeEphemeralKey(ctx);

    /* Initialize new key */
    rc = wc_ecc_init(WOLFSPDM_EPH_ECC(ctx));
    if (rc != 0) {
        return WOLFSPDM_E_CRYPTO_FAIL;
    }

    /* Generate P-384 key pair */
    rc = wc_ecc_make_key(&ctx->rng, WOLFSPDM_ECC_KEY_SIZE,
        WOLFSPDM_EPH_ECC(ctx));
    if (rc != 0) {
        wc_ecc_free(WOLFSPDM_EPH_ECC(ctx));
        return WOLFSPDM_E_CRYPTO_FAIL;
    }

    /* Attach RNG so timing-resistant scalar-mul inside wc_ecc_shared_secret
     * doesn't fail with MISSING_RNG_E in builds that enable hardening. */
    rc = wc_ecc_set_rng(WOLFSPDM_EPH_ECC(ctx), &ctx->rng);
    if (rc != 0) {
        wc_ecc_free(WOLFSPDM_EPH_ECC(ctx));
        return WOLFSPDM_E_CRYPTO_FAIL;
    }

    ctx->flags.ephemeralKeyInit = 1;
    wolfSPDM_DebugPrint(ctx, "Generated P-384 ephemeral key\n");

    return WOLFSPDM_SUCCESS;
}

int wolfSPDM_ExportEphemeralPubKey(WOLFSPDM_CTX* ctx,
    byte* pubKeyX, word32* pubKeyXSz,
    byte* pubKeyY, word32* pubKeyYSz)
{
    int rc;

    if (ctx == NULL || pubKeyX == NULL || pubKeyXSz == NULL ||
        pubKeyY == NULL || pubKeyYSz == NULL) {
        return WOLFSPDM_E_INVALID_ARG;
    }

    if (!ctx->flags.ephemeralKeyInit) {
        return WOLFSPDM_E_BAD_STATE;
    }
#ifdef WOLFSPDM_HAVE_MLKEM
    if (ctx->flags.ephemeralIsKem) {
        return WOLFSPDM_E_BAD_STATE;
    }
#endif

    if (*pubKeyXSz < WOLFSPDM_ECC_KEY_SIZE ||
        *pubKeyYSz < WOLFSPDM_ECC_KEY_SIZE) {
        return WOLFSPDM_E_BUFFER_SMALL;
    }

    rc = wc_ecc_export_public_raw(WOLFSPDM_EPH_ECC(ctx),
        pubKeyX, pubKeyXSz, pubKeyY, pubKeyYSz);
    if (rc != 0) {
        return WOLFSPDM_E_CRYPTO_FAIL;
    }

    /* Left-pad coordinates to full size (wolfSSL may strip leading zeros) */
    wolfSPDM_LeftPadToSize(pubKeyX, *pubKeyXSz, WOLFSPDM_ECC_KEY_SIZE);
    *pubKeyXSz = WOLFSPDM_ECC_KEY_SIZE;
    wolfSPDM_LeftPadToSize(pubKeyY, *pubKeyYSz, WOLFSPDM_ECC_KEY_SIZE);
    *pubKeyYSz = WOLFSPDM_ECC_KEY_SIZE;

    return WOLFSPDM_SUCCESS;
}

/* ----- ECDH Shared Secret Computation ----- */

/* Range and on-curve check; P-384 has cofactor 1, so no order check */
static int wolfSPDM_EccCheckPub(ecc_key* key)
{
#if defined(USE_ECC_B_PARAM) || \
    (defined(LIBWOLFSSL_VERSION_HEX) && LIBWOLFSSL_VERSION_HEX >= 0x05009001)
    return wc_ecc_point_is_on_curve(&key->pubkey, key->idx);
#else
    /* Before v5.9.1 the point check needs USE_ECC_B_PARAM */
    return wc_ecc_check_key(key);
#endif
}

int wolfSPDM_ComputeSharedSecret(WOLFSPDM_CTX* ctx,
    const byte* peerPubKeyX, const byte* peerPubKeyY)
{
    ecc_key peerKey;
    int rc;
    int peerKeyInit = 0;

    if (ctx == NULL || peerPubKeyX == NULL || peerPubKeyY == NULL) {
        return WOLFSPDM_E_INVALID_ARG;
    }

    if (!ctx->flags.ephemeralKeyInit) {
        return WOLFSPDM_E_BAD_STATE;
    }
#ifdef WOLFSPDM_HAVE_MLKEM
    if (ctx->flags.ephemeralIsKem) {
        return WOLFSPDM_E_BAD_STATE;
    }
#endif

    rc = wc_ecc_init(&peerKey);
    if (rc == 0) {
        peerKeyInit = 1;
        rc = wc_ecc_import_unsigned(&peerKey, peerPubKeyX, peerPubKeyY,
            NULL, ECC_SECP384R1);
        if (rc != 0) {
            wolfSPDM_DebugPrint(ctx, "Failed to import peer public key: %d\n", rc);
        }
    }
    /* Validate peer's public key is on the curve (prevents invalid-curve attacks) */
    if (rc == 0) {
        rc = wolfSPDM_EccCheckPub(&peerKey);
        if (rc != 0) {
            wolfSPDM_DebugPrint(ctx, "Peer public key invalid (not on curve): %d\n", rc);
        }
    }
    /* Compute ECDH shared secret */
    if (rc == 0) {
        ctx->sharedSecretSz = sizeof(ctx->sharedSecret);
        PRIVATE_KEY_UNLOCK();
        rc = wc_ecc_shared_secret(WOLFSPDM_EPH_ECC(ctx), &peerKey,
            ctx->sharedSecret, &ctx->sharedSecretSz);
        PRIVATE_KEY_LOCK();
        if (rc != 0) {
            wolfSPDM_DebugPrint(ctx, "ECDH shared_secret failed: %d\n", rc);
        }
    }
    if (rc == 0) {
        wolfSPDM_LeftPadToSize(ctx->sharedSecret, ctx->sharedSecretSz,
            WOLFSPDM_ECC_KEY_SIZE);
        ctx->sharedSecretSz = WOLFSPDM_ECC_KEY_SIZE;
        wolfSPDM_DebugPrint(ctx, "ECDH shared secret computed (%u bytes)\n",
            ctx->sharedSecretSz);
    } else {
        wc_ForceZero(ctx->sharedSecret, sizeof(ctx->sharedSecret));
        ctx->sharedSecretSz = 0;
    }

    if (peerKeyInit) {
        wc_ecc_free(&peerKey);
    }

    return (rc == 0) ? WOLFSPDM_SUCCESS : WOLFSPDM_E_CRYPTO_FAIL;
}

#ifdef WOLFSPDM_HAVE_MLKEM
/* ----- ML-KEM Key Exchange (DSP0274 1.4) ----- */

static int wolfSPDM_MlKemType(word16 kemAlgSel, int* type)
{
    switch (kemAlgSel & WOLFSPDM_MLKEM_SETS) {
        case SPDM_KEM_ALGO_ML_KEM_512:  *type = WC_ML_KEM_512;  break;
        case SPDM_KEM_ALGO_ML_KEM_768:  *type = WC_ML_KEM_768;  break;
        case SPDM_KEM_ALGO_ML_KEM_1024: *type = WC_ML_KEM_1024; break;
        default: return WOLFSPDM_E_ALGO_MISMATCH;
    }
    return WOLFSPDM_SUCCESS;
}

/* Generate the ephemeral ML-KEM key pair and export the encapsulation key */
int wolfSPDM_GenerateMlKemKey(WOLFSPDM_CTX* ctx, byte* ek, word32* ekSz)
{
    word32 pubSz = 0;
    int type = 0;
    int rc;

    if (ctx == NULL || ek == NULL || ekSz == NULL) {
        return WOLFSPDM_E_INVALID_ARG;
    }
    if (!ctx->flags.rngInitialized) {
        return WOLFSPDM_E_BAD_STATE;
    }
    rc = wolfSPDM_MlKemType(ctx->kemAlgSel, &type);
    if (rc != WOLFSPDM_SUCCESS) {
        return rc;
    }

    wolfSPDM_FreeEphemeralKey(ctx);
    if (wc_MlKemKey_Init(&ctx->ephemeral.mlkem, type, NULL,
            INVALID_DEVID) != 0) {
        return WOLFSPDM_E_CRYPTO_FAIL;
    }
    ctx->flags.ephemeralKeyInit = 1;
    ctx->flags.ephemeralIsKem = 1;

    if (wc_MlKemKey_MakeKey(&ctx->ephemeral.mlkem, &ctx->rng) != 0 ||
            wc_MlKemKey_PublicKeySize(&ctx->ephemeral.mlkem, &pubSz) != 0) {
        rc = WOLFSPDM_E_CRYPTO_FAIL;
    }
    else if (pubSz > *ekSz) {
        rc = WOLFSPDM_E_BUFFER_SMALL;
    }
    else if (wc_MlKemKey_EncodePublicKey(&ctx->ephemeral.mlkem, ek,
            pubSz) != 0) {
        rc = WOLFSPDM_E_CRYPTO_FAIL;
    }
    if (rc == WOLFSPDM_SUCCESS) {
        *ekSz = pubSz;
        wolfSPDM_DebugPrint(ctx, "Generated ML-KEM key (ek %u bytes)\n",
            pubSz);
    }
    else {
        wolfSPDM_FreeEphemeralKey(ctx);
    }
    return rc;
}

/* Recover the shared secret from the responder's ciphertext. After FIPS 203
 * implicit rejection, the secret mismatch is detected when verifying
 * ResponderVerifyData in KEY_EXCHANGE_RSP. */
int wolfSPDM_MlKemDecapsulate(WOLFSPDM_CTX* ctx, const byte* ct, word32 ctSz)
{
    word32 expCtSz = 0;
    word32 ssSz = 0;
    int rc = WOLFSPDM_SUCCESS;

    if (ctx == NULL || ct == NULL) {
        return WOLFSPDM_E_INVALID_ARG;
    }
    if (!ctx->flags.ephemeralKeyInit || !ctx->flags.ephemeralIsKem) {
        return WOLFSPDM_E_BAD_STATE;
    }

    if (wc_MlKemKey_CipherTextSize(&ctx->ephemeral.mlkem, &expCtSz) != 0 ||
            wc_MlKemKey_SharedSecretSize(&ctx->ephemeral.mlkem, &ssSz) != 0 ||
            ssSz > sizeof(ctx->sharedSecret)) {
        rc = WOLFSPDM_E_CRYPTO_FAIL;
    }
    else if (ctSz != expCtSz) {
        rc = WOLFSPDM_E_KEY_EXCHANGE;
    }
    else {
        PRIVATE_KEY_UNLOCK();
        if (wc_MlKemKey_Decapsulate(&ctx->ephemeral.mlkem, ctx->sharedSecret,
                ct, ctSz) != 0) {
            rc = WOLFSPDM_E_CRYPTO_FAIL;
        }
        PRIVATE_KEY_LOCK();
    }
    if (rc == WOLFSPDM_SUCCESS) {
        ctx->sharedSecretSz = ssSz;
        wolfSPDM_DebugPrint(ctx, "ML-KEM shared secret (%u bytes)\n", ssSz);
    }
    else {
        wc_ForceZero(ctx->sharedSecret, sizeof(ctx->sharedSecret));
        ctx->sharedSecretSz = 0;
    }
    return rc;
}
#endif /* WOLFSPDM_HAVE_MLKEM */

#ifdef WOLFSPDM_HAVE_MLDSA
/* ----- ML-DSA Signature Verification (DSP0274 1.4) ----- */

/* Pure ML-DSA verify of msg under a raw public key of the given level */
int wolfSPDM_MlDsaVerify(byte level, const byte* pub, word32 pubSz,
    const byte* context, word32 contextSz, const byte* msg, word32 msgSz,
    const byte* sig, word32 sigSz)
{
#ifdef WOLFSPDM_DYNAMIC_MEMORY
    MlDsaKey* key;
#else
    MlDsaKey keyBuf;
    MlDsaKey* key = &keyBuf;
#endif
    int keyInit = 0;
    int verified = 0;
    int rc;

    if (pub == NULL || msg == NULL || sig == NULL || contextSz > 255 ||
            (context == NULL && contextSz != 0)) {
        return WOLFSPDM_E_INVALID_ARG;
    }
#ifdef WOLFSPDM_DYNAMIC_MEMORY
    key = (MlDsaKey*)XMALLOC(sizeof(MlDsaKey), NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (key == NULL) {
        return WOLFSPDM_E_NO_MEMORY;
    }
#endif

    rc = wc_MlDsaKey_Init(key, NULL, INVALID_DEVID);
    if (rc == 0) {
        keyInit = 1;
        rc = wc_MlDsaKey_SetParams(key, level);
    }
    if (rc == 0) {
        rc = wc_MlDsaKey_ImportPubRaw(key, pub, pubSz);
    }
    if (rc == 0) {
        rc = wc_MlDsaKey_VerifyCtx(key, sig, sigSz, context, (byte)contextSz,
            msg, msgSz, &verified);
    }
    if (keyInit) {
        wc_MlDsaKey_Free(key);
    }
#ifdef WOLFSPDM_DYNAMIC_MEMORY
    XFREE(key, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif

    return (rc == 0 && verified == 1) ? WOLFSPDM_SUCCESS :
        WOLFSPDM_E_BAD_SIGNATURE;
}
#endif /* WOLFSPDM_HAVE_MLDSA */

/* ----- ECDSA Signature Verification (P-384) ----- */

int wolfSPDM_ExtractEccPoint(const byte* pubKey, word32 pubKeySz,
    const byte** pubKeyX, const byte** pubKeyY)
{
    if (pubKey == NULL || pubKeyX == NULL || pubKeyY == NULL) {
        return WOLFSPDM_E_INVALID_ARG;
    }

    if (pubKeySz == WOLFSPDM_ECC_POINT_SIZE) {
        *pubKeyX = pubKey;
        *pubKeyY = pubKey + WOLFSPDM_ECC_KEY_SIZE;
    }
    else if (pubKeySz >= WOLFSPDM_ECC_POINT_SIZE + 4) {
        word32 pointOffset = pubKeySz - (WOLFSPDM_ECC_POINT_SIZE + 4);
        if (SPDM_Get16BE(pubKey + pointOffset) !=
                WOLFSPDM_ECC_KEY_SIZE ||
            SPDM_Get16BE(pubKey + pointOffset + 2 +
                WOLFSPDM_ECC_KEY_SIZE) != WOLFSPDM_ECC_KEY_SIZE) {
            return WOLFSPDM_E_INVALID_ARG;
        }
        *pubKeyX = pubKey + pointOffset + 2;
        *pubKeyY = pubKey + pointOffset + 4 + WOLFSPDM_ECC_KEY_SIZE;
    }
    else {
        return WOLFSPDM_E_INVALID_ARG;
    }

    return WOLFSPDM_SUCCESS;
}

int wolfSPDM_VerifySignature(WOLFSPDM_CTX* ctx, const byte* hash, word32 hashSz,
    const byte* sig, word32 sigSz)
{
    ecc_key verifyKey;
    int rc;
    int keyInit = 0;
    byte derSig[ECC_MAX_SIG_SIZE];
    word32 derSigSz = sizeof(derSig);
    int verified = 0;
    const byte* pubKeyX;
    const byte* pubKeyY;

    if (ctx == NULL || hash == NULL || sig == NULL) {
        return WOLFSPDM_E_INVALID_ARG;
    }

    if (!ctx->flags.hasRspPubKey || ctx->rspPubKeyLen < WOLFSPDM_ECC_POINT_SIZE) {
        wolfSPDM_DebugPrint(ctx, "No responder public key for verification\n");
        return WOLFSPDM_E_BAD_STATE;
    }

    if (sigSz != WOLFSPDM_ECC_SIG_SIZE) {
        return WOLFSPDM_E_INVALID_ARG;
    }

    rc = wolfSPDM_ExtractEccPoint(ctx->rspPubKey, ctx->rspPubKeyLen,
        &pubKeyX, &pubKeyY);
    if (rc != WOLFSPDM_SUCCESS) {
        return rc;
    }

    rc = wc_ecc_init(&verifyKey);
    if (rc == 0) {
        keyInit = 1;
        rc = wc_ecc_import_unsigned(&verifyKey, pubKeyX, pubKeyY,
            NULL, ECC_SECP384R1);
        if (rc != 0) {
            wolfSPDM_DebugPrint(ctx, "Failed to import rsp pub key for verify: %d\n", rc);
        }
    }
    if (rc == 0) {
        rc = wolfSPDM_EccCheckPub(&verifyKey);
        if (rc != 0) {
            wolfSPDM_DebugPrint(ctx, "Responder pub key invalid (not on curve): %d\n", rc);
        }
    }
    /* Convert raw R||S signature to DER format for wolfCrypt */
    if (rc == 0) {
        rc = wc_ecc_rs_raw_to_sig(sig, WOLFSPDM_ECC_KEY_SIZE,
            sig + WOLFSPDM_ECC_KEY_SIZE, WOLFSPDM_ECC_KEY_SIZE,
            derSig, &derSigSz);
        if (rc != 0) {
            wolfSPDM_DebugPrint(ctx, "wc_ecc_rs_raw_to_sig failed: %d\n", rc);
        }
    }
    if (rc == 0) {
        rc = wc_ecc_verify_hash(derSig, derSigSz, hash, hashSz,
            &verified, &verifyKey);
        if (rc != 0) {
            wolfSPDM_DebugPrint(ctx, "wc_ecc_verify_hash failed: %d\n", rc);
        }
    }
    if (rc == 0 && !verified) {
        wolfSPDM_DebugPrint(ctx, "Responder signature verification FAILED\n");
        rc = -1;
    }
    if (rc == 0) {
        wolfSPDM_DebugPrint(ctx, "Responder signature VERIFIED OK\n");
    }

    if (keyInit) {
        wc_ecc_free(&verifyKey);
    }

    return (rc == 0) ? WOLFSPDM_SUCCESS : WOLFSPDM_E_BAD_SIGNATURE;
}

/* ----- ECDSA Signing (P-384) ----- */

#ifdef WOLFSPDM_MUTUAL_AUTH
#ifdef ECC_TIMING_RESISTANT
int wolfSPDM_SignHash(WOLFSPDM_CTX* ctx, const byte* hash, word32 hashSz,
    byte* sig, word32* sigSz)
{
    ecc_key sigKey;
    int rc;
    int keyInit = 0;
    byte derSig[ECC_MAX_SIG_SIZE];
    word32 derSigSz = sizeof(derSig);
    word32 rLen, sLen;

    if (ctx == NULL || hash == NULL || sig == NULL || sigSz == NULL) {
        return WOLFSPDM_E_INVALID_ARG;
    }

    if (!ctx->flags.hasReqKeyPair || ctx->reqPrivKeyLen == 0) {
        wolfSPDM_DebugPrint(ctx, "No requester key pair for signing\n");
        return WOLFSPDM_E_BAD_STATE;
    }

    if (*sigSz < WOLFSPDM_ECC_POINT_SIZE) {
        return WOLFSPDM_E_BUFFER_SMALL;
    }

    rc = wc_ecc_init(&sigKey);
    if (rc == 0) {
        keyInit = 1;
        rc = wc_ecc_import_unsigned(&sigKey,
            ctx->reqPubKey,
            ctx->reqPubKey + WOLFSPDM_ECC_KEY_SIZE,
            ctx->reqPrivKey,
            ECC_SECP384R1);
        if (rc != 0) {
            wolfSPDM_DebugPrint(ctx, "wc_ecc_import_unsigned failed: %d\n", rc);
        }
    } else {
        wolfSPDM_DebugPrint(ctx, "wc_ecc_init failed: %d\n", rc);
    }
    if (rc == 0) {
        rc = wc_ecc_sign_hash(hash, hashSz, derSig, &derSigSz,
            &ctx->rng, &sigKey);
        if (rc != 0) {
            wolfSPDM_DebugPrint(ctx, "wc_ecc_sign_hash failed: %d\n", rc);
        }
    }
    /* Convert DER signature to raw R||S format (96 bytes for P-384) */
    if (rc == 0) {
        rLen = WOLFSPDM_ECC_KEY_SIZE;
        sLen = WOLFSPDM_ECC_KEY_SIZE;
        rc = wc_ecc_sig_to_rs(derSig, derSigSz, sig, &rLen,
                              sig + WOLFSPDM_ECC_KEY_SIZE, &sLen);
        if (rc != 0) {
            wolfSPDM_DebugPrint(ctx, "wc_ecc_sig_to_rs failed: %d\n", rc);
        }
    }
    if (rc == 0) {
        wolfSPDM_LeftPadToSize(sig, rLen, WOLFSPDM_ECC_KEY_SIZE);
        wolfSPDM_LeftPadToSize(sig + WOLFSPDM_ECC_KEY_SIZE, sLen,
            WOLFSPDM_ECC_KEY_SIZE);
        *sigSz = WOLFSPDM_ECC_POINT_SIZE;
        wolfSPDM_DebugPrint(ctx, "Signed hash with P-384 key (sig=%u bytes)\n",
            *sigSz);
    }

    if (keyInit) {
        wc_ecc_free(&sigKey);
    }

    return (rc == 0) ? WOLFSPDM_SUCCESS : WOLFSPDM_E_CRYPTO_FAIL;
}
#else
/* An identity key never signs without timing resistance */
int wolfSPDM_SignHash(WOLFSPDM_CTX* ctx, const byte* hash, word32 hashSz,
    byte* sig, word32* sigSz)
{
    (void)hashSz;

    if (ctx == NULL || hash == NULL || sig == NULL || sigSz == NULL) {
        return WOLFSPDM_E_INVALID_ARG;
    }
    return WOLFSPDM_E_NOT_AVAILABLE;
}
#endif /* ECC_TIMING_RESISTANT */
#endif /* WOLFSPDM_MUTUAL_AUTH */
