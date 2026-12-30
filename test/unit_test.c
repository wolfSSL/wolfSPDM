/* unit_test.c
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

#include <wolfspdm/spdm.h>
#ifdef WOLFSPDM_RESPONDER
    #include <wolfspdm/spdm_responder.h>
#endif
#include "spdm_internal.h"
#ifndef WOLFSPDM_NO_CERT
    #include <wolfssl/wolfcrypt/asn_public.h>
    #include "test_certs.h"
#endif
#ifdef WOLFSPDM_HAVE_MLDSA
    #include "test_certs_mldsa.h"
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_testsPassed = 0;
static int g_testsFailed = 0;

#if !defined(WOLFSPDM_NO_CERT) && !defined(NO_ASN_TIME) && \
    !defined(NO_ASN_TIME_CHECK)
/* Keep the certificate fixtures inside their validity periods. */
static time_t g_certificateTime = 1798761600; /* 2027-01-01 UTC */

static time_t test_certificate_clock(time_t* now)
{
    if (now != NULL) {
        *now = g_certificateTime;
    }
    return g_certificateTime;
}
#endif

#define TEST_ASSERT(cond, msg) do { \
    if (!(cond)) { \
        printf("  FAIL: %s (line %d)\n", msg, __LINE__); \
        g_testsFailed++; \
        return -1; \
    } \
} while(0)

#define TEST_PASS() do { \
    g_testsPassed++; \
    return 0; \
} while(0)

#define ASSERT_SUCCESS(expr) do { int _r = (expr); if (_r != 0) { \
    printf("  FAIL %s:%d: %s returned %d\n", __FILE__, __LINE__, #expr, _r); \
    g_testsFailed++; return -1; } } while(0)

#define ASSERT_EQ(a, b, msg) TEST_ASSERT((a) == (b), msg)
#define ASSERT_NE(a, b, msg) TEST_ASSERT((a) != (b), msg)

/* Test context setup/cleanup macros */
#define TEST_CTX_SETUP() \
    WOLFSPDM_CTX ctxBuf; \
    WOLFSPDM_CTX* ctx = &ctxBuf; \
    wolfSPDM_Init(ctx)

#define TEST_CTX_SETUP_V12() \
    TEST_CTX_SETUP(); \
    ctx->spdmVersion = SPDM_VERSION_12

#define TEST_CTX_FREE() \
    wolfSPDM_Free(ctx)

static int test_handshake_secrets_cleared(const WOLFSPDM_CTX* ctx)
{
    static const byte zero[WOLFSPDM_HASH_SIZE];

    return ctx->sharedSecretSz == 0 && !ctx->flags.ephemeralKeyInit &&
        XMEMCMP(ctx->sharedSecret, zero, sizeof(ctx->sharedSecret)) == 0 &&
        XMEMCMP(ctx->handshakeSecret, zero, sizeof(ctx->handshakeSecret)) == 0 &&
        XMEMCMP(ctx->reqHsSecret, zero, sizeof(ctx->reqHsSecret)) == 0 &&
        XMEMCMP(ctx->rspHsSecret, zero, sizeof(ctx->rspHsSecret)) == 0 &&
        XMEMCMP(ctx->reqFinishedKey, zero, sizeof(ctx->reqFinishedKey)) == 0 &&
        XMEMCMP(ctx->rspFinishedKey, zero, sizeof(ctx->rspFinishedKey)) == 0;
}

/* Dummy I/O callback for testing */
static int dummy_io_cb(WOLFSPDM_CTX* ctx, const byte* txBuf, word32 txSz,
    byte* rxBuf, word32* rxSz, void* userCtx)
{
    (void)ctx; (void)txBuf; (void)txSz;
    (void)rxBuf; (void)rxSz; (void)userCtx;
    return -1;
}

/* Raw r||s ECDSA P-384 signature, as a responder produces it */
static int test_ecc_sign(WC_RNG* rng, const byte* priv, const byte* pub,
    const byte* hash, byte* sig)
{
    ecc_key key;
    byte der[ECC_MAX_SIG_SIZE];
    byte r[WOLFSPDM_ECC_KEY_SIZE];
    byte s[WOLFSPDM_ECC_KEY_SIZE];
    word32 derSz = sizeof(der);
    word32 rSz = sizeof(r);
    word32 sSz = sizeof(s);
    int rc;

    rc = wc_ecc_init(&key);
    if (rc == 0) {
        rc = wc_ecc_import_unsigned(&key, pub, pub + WOLFSPDM_ECC_KEY_SIZE,
            priv, ECC_SECP384R1);
    }
    if (rc == 0) {
        rc = wc_ecc_sign_hash(hash, WOLFSPDM_HASH_SIZE, der, &derSz, rng,
            &key);
    }
    if (rc == 0) {
        rc = wc_ecc_sig_to_rs(der, derSz, r, &rSz, s, &sSz);
    }
    if (rc == 0) {
        XMEMSET(sig, 0, WOLFSPDM_ECC_SIG_SIZE);
        XMEMCPY(sig + WOLFSPDM_ECC_KEY_SIZE - rSz, r, rSz);
        XMEMCPY(sig + WOLFSPDM_ECC_SIG_SIZE - sSz, s, sSz);
    }
    wc_ecc_free(&key);
    return rc;
}

/* Scoped unlocks: a global one would hide a missing unlock in the library */
static int test_ecc_export_private(ecc_key* key, byte* priv, word32* privSz)
{
    int rc;

    PRIVATE_KEY_UNLOCK();
    rc = wc_ecc_export_private_only(key, priv, privSz);
    PRIVATE_KEY_LOCK();
    return rc;
}

static int test_ecc_shared_secret(ecc_key* key, ecc_key* peer, byte* secret,
    word32* secretSz)
{
    int rc;

    PRIVATE_KEY_UNLOCK();
    rc = wc_ecc_shared_secret(key, peer, secret, secretSz);
    PRIVATE_KEY_LOCK();
    return rc;
}

/* ----- Context Tests ----- */

#ifdef WOLFSPDM_DYNAMIC_MEMORY
static int test_context_new_free(void)
{
    WOLFSPDM_CTX* ctx;

    printf("test_context_new_free...\n");

    ctx = wolfSPDM_New();
    TEST_ASSERT(ctx != NULL, "wolfSPDM_New returned NULL");
    ASSERT_EQ(ctx->state, WOLFSPDM_STATE_INIT, "Initial state wrong");
    ASSERT_EQ(ctx->flags.initialized, 1, "Should be initialized by New()");

    wolfSPDM_Free(ctx);
    wolfSPDM_Free(NULL); /* Should not crash */

    TEST_PASS();
}
#endif /* WOLFSPDM_DYNAMIC_MEMORY */

static int test_context_init(void)
{
    TEST_CTX_SETUP();

    printf("test_context_init...\n");
    ASSERT_EQ(ctx->flags.initialized, 1, "Not marked initialized");
    ASSERT_EQ(ctx->flags.rngInitialized, 1, "RNG not initialized");

    TEST_CTX_FREE();
    TEST_PASS();
}

static int test_context_static_alloc(void)
{
    byte buffer[sizeof(WOLFSPDM_CTX) + 64];
    WOLFSPDM_CTX* ctx = (WOLFSPDM_CTX*)buffer;

    printf("test_context_static_alloc...\n");

    ASSERT_EQ(wolfSPDM_GetCtxSize(), (int)sizeof(WOLFSPDM_CTX),
        "GetCtxSize mismatch");
    ASSERT_EQ(wolfSPDM_InitStatic(ctx, 10), WOLFSPDM_E_BUFFER_SMALL,
        "Should fail on small buffer");
    ASSERT_SUCCESS(wolfSPDM_InitStatic(ctx, sizeof(buffer)));
    ASSERT_EQ(ctx->flags.initialized, 1, "Static ctx not initialized");

    wolfSPDM_Free(ctx);
    TEST_PASS();
}

static int test_context_set_io(void)
{
    int dummy = 42;
    TEST_CTX_SETUP();

    printf("test_context_set_io...\n");

    ASSERT_EQ(wolfSPDM_HasIO(NULL), 0, "NULL ctx has no IO");
    ASSERT_EQ(wolfSPDM_HasIO(ctx), 0, "fresh ctx has no IO");
    ASSERT_SUCCESS(wolfSPDM_SetIO(ctx, dummy_io_cb, &dummy));
    ASSERT_EQ(ctx->ioCb, dummy_io_cb, "IO callback not set");
    ASSERT_EQ(ctx->ioUserCtx, &dummy, "User context not set");
    ASSERT_EQ(wolfSPDM_HasIO(ctx), 1, "IO must be reported after SetIO");
    ASSERT_EQ(wolfSPDM_SetIO(ctx, NULL, NULL), WOLFSPDM_E_INVALID_ARG,
        "NULL callback should fail");
    ASSERT_EQ(wolfSPDM_HasIO(ctx), 1, "a refused SetIO must not clear IO");

    TEST_CTX_FREE();
    TEST_PASS();
}

/* ----- Transcript Tests ----- */

static int test_transcript_add_reset(void)
{
    byte data1[] = {0x01, 0x02, 0x03, 0x04};
    byte data2[] = {0x05, 0x06, 0x07, 0x08};
    TEST_CTX_SETUP();

    printf("test_transcript_add_reset...\n");
    ASSERT_EQ(ctx->transcriptLen, 0, "Transcript should start empty");

    ASSERT_SUCCESS(wolfSPDM_TranscriptAdd(ctx, data1, sizeof(data1)));
    ASSERT_EQ(ctx->transcriptLen, 4, "Length should be 4");
    ASSERT_EQ(memcmp(ctx->transcript, data1, 4), 0, "Data mismatch");

    ASSERT_SUCCESS(wolfSPDM_TranscriptAdd(ctx, data2, sizeof(data2)));
    ASSERT_EQ(ctx->transcriptLen, 8, "Length should be 8");
    ASSERT_EQ(memcmp(ctx->transcript + 4, data2, 4), 0, "Data2 mismatch");

    wolfSPDM_TranscriptReset(ctx);
    ASSERT_EQ(ctx->transcriptLen, 0, "Reset should clear length");

    TEST_CTX_FREE();
    TEST_PASS();
}

static int test_transcript_hash(void)
{
    byte data[] = "test data for hashing";
    byte hash[WOLFSPDM_HASH_SIZE];
    byte zeros[WOLFSPDM_HASH_SIZE];
    TEST_CTX_SETUP();

    printf("test_transcript_hash...\n");
    wolfSPDM_TranscriptAdd(ctx, data, sizeof(data) - 1);
    ASSERT_SUCCESS(wolfSPDM_TranscriptHash(ctx, hash));
    XMEMSET(zeros, 0, sizeof(zeros));
    ASSERT_NE(memcmp(hash, zeros, WOLFSPDM_HASH_SIZE), 0,
        "Hash should be non-zero");

    TEST_CTX_FREE();
    TEST_PASS();
}

/* ----- Crypto Tests ----- */

static int test_random_generation(void)
{
    byte buf1[32], buf2[32];
    TEST_CTX_SETUP();

    printf("test_random_generation...\n");
    ASSERT_SUCCESS(wolfSPDM_GetRandom(ctx, buf1, sizeof(buf1)));
    ASSERT_SUCCESS(wolfSPDM_GetRandom(ctx, buf2, sizeof(buf2)));
    ASSERT_NE(memcmp(buf1, buf2, sizeof(buf1)), 0,
        "Random outputs should differ");

    TEST_CTX_FREE();
    TEST_PASS();
}

static int test_ephemeral_key_generation(void)
{
    byte pubKeyX[WOLFSPDM_ECC_KEY_SIZE];
    byte pubKeyY[WOLFSPDM_ECC_KEY_SIZE];
    byte zeros[WOLFSPDM_ECC_KEY_SIZE];
    word32 xSz = sizeof(pubKeyX);
    word32 ySz = sizeof(pubKeyY);
    TEST_CTX_SETUP();

    printf("test_ephemeral_key_generation...\n");
    ASSERT_SUCCESS(wolfSPDM_GenerateEphemeralKey(ctx));
    ASSERT_EQ(ctx->flags.ephemeralKeyInit, 1, "Key not marked initialized");
    ASSERT_SUCCESS(wolfSPDM_ExportEphemeralPubKey(ctx, pubKeyX, &xSz, pubKeyY, &ySz));
    ASSERT_EQ(xSz, WOLFSPDM_ECC_KEY_SIZE, "X coordinate wrong size");
    ASSERT_EQ(ySz, WOLFSPDM_ECC_KEY_SIZE, "Y coordinate wrong size");
    XMEMSET(zeros, 0, sizeof(zeros));
    ASSERT_NE(memcmp(pubKeyX, zeros, WOLFSPDM_ECC_KEY_SIZE), 0,
        "Public key X should be non-zero");

    TEST_CTX_FREE();
    TEST_PASS();
}

#if FIPS_VERSION_GE(5,1) && !defined(WOLFSSL_FIPS_DEV_NO_POST)
#define TEST_LOCK_DEPTH() \
    wolfCrypt_GetPrivateKeyReadEnable_fips(WC_KEYTYPE_ALL)

/* Every derivation leaves the private key read depth as it found it */
static int test_lock_depth_kept(WOLFSPDM_CTX* ctx, int depth)
{
    static byte tooLong[255 * WOLFSPDM_HASH_SIZE + 1];
    byte x[WOLFSPDM_ECC_KEY_SIZE];
    byte y[WOLFSPDM_ECC_KEY_SIZE];
    byte th1[WOLFSPDM_HASH_SIZE];
    word32 xSz = sizeof(x);
    word32 ySz = sizeof(y);
#if defined(WOLFSPDM_HAVE_MLKEM) && defined(WOLFSSL_WC_ML_KEM_768)
    static byte ek[1184];
    static const byte ct[1088];
    word32 ekSz = sizeof(ek);
#endif
#ifdef WOLFSPDM_PSK
    byte psk[WOLFSPDM_HASH_SIZE];
#endif

    XMEMSET(th1, 0x11, sizeof(th1));
    ASSERT_SUCCESS(wolfSPDM_GenerateEphemeralKey(ctx));
    ASSERT_SUCCESS(wolfSPDM_ExportEphemeralPubKey(ctx, x, &xSz, y, &ySz));
    ASSERT_SUCCESS(wolfSPDM_ComputeSharedSecret(ctx, x, y));
    ASSERT_EQ(TEST_LOCK_DEPTH(), depth, "ECDH restores the lock");
    ASSERT_SUCCESS(wolfSPDM_DeriveHandshakeKeys(ctx, th1));
    ASSERT_SUCCESS(wolfSPDM_DeriveAppDataKeys(ctx));
    ASSERT_EQ(TEST_LOCK_DEPTH(), depth, "HKDF restores the lock");
    ASSERT_EQ(wolfSPDM_HkdfExpandLabel(SPDM_VERSION_12, th1, sizeof(th1),
        SPDM_LABEL_KEY, NULL, 0, tooLong, sizeof(tooLong)),
        WOLFSPDM_E_CRYPTO_FAIL, "HKDF output past 255 blocks");
    ASSERT_EQ(TEST_LOCK_DEPTH(), depth, "Failed HKDF restores the lock");
#if defined(WOLFSPDM_HAVE_MLKEM) && defined(WOLFSSL_WC_ML_KEM_768)
    /* Implicit rejection still derives a secret from a bogus ciphertext */
    ctx->kemAlgSel = SPDM_KEM_ALGO_ML_KEM_768;
    ASSERT_SUCCESS(wolfSPDM_GenerateMlKemKey(ctx, ek, &ekSz));
    ASSERT_SUCCESS(wolfSPDM_MlKemDecapsulate(ctx, ct, sizeof(ct)));
    ASSERT_EQ(TEST_LOCK_DEPTH(), depth, "ML-KEM restores the lock");
#endif
#ifdef WOLFSPDM_PSK
    XMEMSET(psk, 0x22, sizeof(psk));
    ASSERT_SUCCESS(wolfSPDM_SetPSK(ctx, psk, sizeof(psk), NULL, 0));
    ASSERT_SUCCESS(wolfSPDM_DeriveHandshakeKeysPsk(ctx, th1));
    ASSERT_EQ(TEST_LOCK_DEPTH(), depth, "PSK restores the lock");
#endif
    return 0;
}

static int test_private_key_lock_balance(void)
{
    int rc;
    TEST_CTX_SETUP_V12();

    printf("test_private_key_lock_balance...\n");
    rc = test_lock_depth_kept(ctx, 0);
    if (rc == 0) {
        PRIVATE_KEY_UNLOCK();
        rc = test_lock_depth_kept(ctx, 1);
    }
    /* Relock fully so a failure here cannot hide one in a later test */
    while (TEST_LOCK_DEPTH() > 0) {
        PRIVATE_KEY_LOCK();
    }
    TEST_CTX_FREE();
    if (rc != 0) {
        return rc;
    }
    TEST_PASS();
}
#endif

/* ----- KDF Tests ----- */

static int test_hkdf_expand_label(void)
{
    byte secret[48];
    byte output[32];
    byte context[48];
    byte zeros[32];

    printf("test_hkdf_expand_label...\n");

    memset(secret, 0x5A, sizeof(secret));
    memset(context, 0x00, sizeof(context));

    ASSERT_SUCCESS(wolfSPDM_HkdfExpandLabel(0x13, secret, sizeof(secret),
        SPDM_LABEL_KEY, context, sizeof(context), output, sizeof(output)));
    XMEMSET(zeros, 0, sizeof(zeros));
    ASSERT_NE(memcmp(output, zeros, sizeof(output)), 0,
        "HKDF output should be non-zero");

    TEST_PASS();
}

static int test_compute_verify_data(void)
{
    byte finishedKey[WOLFSPDM_HASH_SIZE];
    byte thHash[WOLFSPDM_HASH_SIZE];
    byte verifyData[WOLFSPDM_HASH_SIZE];
    byte zeros[WOLFSPDM_HASH_SIZE];

    printf("test_compute_verify_data...\n");

    memset(finishedKey, 0xAB, sizeof(finishedKey));
    memset(thHash, 0xCD, sizeof(thHash));

    ASSERT_SUCCESS(wolfSPDM_ComputeVerifyData(finishedKey, thHash, verifyData));
    XMEMSET(zeros, 0, sizeof(zeros));
    ASSERT_NE(memcmp(verifyData, zeros, WOLFSPDM_HASH_SIZE), 0,
        "VerifyData should be non-zero");

    TEST_PASS();
}

/* ----- Message Builder Tests ----- */

static int test_build_get_version(void)
{
    byte buf[16];
    word32 bufSz = sizeof(buf);

    printf("test_build_get_version...\n");

    ASSERT_SUCCESS(wolfSPDM_BuildGetVersion(buf, &bufSz));
    ASSERT_EQ(bufSz, 4, "GET_VERSION should be 4 bytes");
    ASSERT_EQ(buf[0], SPDM_VERSION_10, "Version should be 0x10");
    ASSERT_EQ(buf[1], SPDM_GET_VERSION, "Code should be 0x84");

    bufSz = 2;
    ASSERT_EQ(wolfSPDM_BuildGetVersion(buf, &bufSz), WOLFSPDM_E_BUFFER_SMALL,
        "Should fail on small buffer");

    TEST_PASS();
}

static int test_build_end_session(void)
{
    byte buf[16];
    word32 bufSz = sizeof(buf);
    TEST_CTX_SETUP_V12();

    printf("test_build_end_session...\n");
    ASSERT_SUCCESS(wolfSPDM_BuildEndSession(ctx, buf, &bufSz));
    ASSERT_EQ(bufSz, 4, "END_SESSION should be 4 bytes");
    ASSERT_EQ(buf[1], SPDM_END_SESSION, "END_SESSION code mismatch");

    TEST_CTX_FREE();
    TEST_PASS();
}

/* ----- Error Check Tests ----- */

static int test_check_error(void)
{
    byte errorMsg[] = {0x12, SPDM_ERROR, 0x06, 0x00};
    byte okMsg[] = {0x12, SPDM_VERSION, 0x00, 0x00};
    int errorCode = 0;

    printf("test_check_error...\n");

    TEST_ASSERT(wolfSPDM_CheckError(errorMsg, sizeof(errorMsg), &errorCode) == 1,
        "Should detect error");
    TEST_ASSERT(errorCode == SPDM_ERROR_DECRYPT_ERROR, "Error code wrong");

    TEST_ASSERT(wolfSPDM_CheckError(okMsg, sizeof(okMsg), NULL) == 0,
        "Should not detect error on OK message");

    TEST_PASS();
}

/* After negotiation every response must carry the negotiated SPDMVersion */
static int test_response_version_matches(void)
{
    byte buf[160];
    word32 start;
#ifndef WOLFSPDM_NO_CERT
    word16 portionLen;
    word16 remainderLen;
#endif
    TEST_CTX_SETUP_V12();

    printf("test_response_version_matches...\n");
    XMEMSET(buf, 0, sizeof(buf));
    buf[0] = SPDM_VERSION_13;

    buf[1] = SPDM_FINISH_RSP;
    start = ctx->transcriptLen;
    TEST_ASSERT(wolfSPDM_ParseFinishRsp(ctx, buf, 4) != WOLFSPDM_SUCCESS,
        "FINISH_RSP version");
    ASSERT_EQ(ctx->transcriptLen, start, "FINISH_RSP not added");

    buf[1] = SPDM_KEY_EXCHANGE_RSP;
    ASSERT_EQ(wolfSPDM_ParseKeyExchangeRsp(ctx, buf, sizeof(buf)),
        WOLFSPDM_E_KEY_EXCHANGE, "KEY_EXCHANGE_RSP version");
    ASSERT_EQ(ctx->transcriptLen, start, "KEY_EXCHANGE_RSP not added");

#ifdef WOLFSPDM_PSK
    buf[1] = SPDM_PSK_EXCHANGE_RSP;
    ASSERT_EQ(wolfSPDM_ParsePskExchangeRsp(ctx, buf, 12 + WOLFSPDM_HASH_SIZE),
        WOLFSPDM_E_KEY_EXCHANGE, "PSK_EXCHANGE_RSP version");
    ASSERT_EQ(ctx->transcriptLen, start, "PSK_EXCHANGE_RSP not added");

    buf[1] = SPDM_PSK_FINISH_RSP;
    TEST_ASSERT(wolfSPDM_ParsePskFinishRsp(ctx, buf, 4) != WOLFSPDM_SUCCESS,
        "PSK_FINISH_RSP version");
    ASSERT_EQ(ctx->transcriptLen, start, "PSK_FINISH_RSP not added");
#endif

#ifndef WOLFSPDM_NO_CERT
    buf[1] = SPDM_DIGESTS;
    ASSERT_EQ(wolfSPDM_ParseDigests(ctx, buf, 4), WOLFSPDM_E_CERT_FAIL,
        "DIGESTS version");
    buf[1] = SPDM_CERTIFICATE;
    ASSERT_EQ(wolfSPDM_ParseCertificate(ctx, buf, 8, &portionLen,
        &remainderLen), WOLFSPDM_E_CERT_FAIL, "CERTIFICATE version");

    buf[0] = SPDM_VERSION_12;
    buf[1] = SPDM_DIGESTS;
    ASSERT_SUCCESS(wolfSPDM_ParseDigests(ctx, buf, 4));
    buf[1] = SPDM_CERTIFICATE;
    ASSERT_SUCCESS(wolfSPDM_ParseCertificate(ctx, buf, 8, &portionLen,
        &remainderLen));
#endif
    buf[0] = SPDM_VERSION_12;
    buf[1] = SPDM_FINISH_RSP;
    ASSERT_SUCCESS(wolfSPDM_ParseFinishRsp(ctx, buf, 4));

    TEST_CTX_FREE();
    TEST_PASS();
}

static int test_error_strings(void)
{
    printf("test_error_strings...\n");

    TEST_ASSERT(strcmp(wolfSPDM_GetErrorString(WOLFSPDM_SUCCESS), "Success") == 0,
        "SUCCESS string wrong");
    TEST_ASSERT(strcmp(wolfSPDM_GetErrorString(WOLFSPDM_E_INVALID_ARG),
        "Invalid argument") == 0, "INVALID_ARG string wrong");
    TEST_ASSERT(strcmp(wolfSPDM_GetErrorString(WOLFSPDM_E_CRYPTO_FAIL),
        "Crypto operation failed") == 0, "CRYPTO_FAIL string wrong");
    TEST_ASSERT(strcmp(wolfSPDM_GetErrorString(WOLFSPDM_E_MEAS_NOT_VERIFIED),
        "Measurements not verified (legacy, never returned)") == 0,
        "legacy MEAS_NOT_VERIFIED string");

    TEST_PASS();
}

/* ----- Multi-Version Tests ----- */

static int test_kdf_version_prefix(void)
{
    byte secret[48];
    byte context[48];
    byte out12[32], out13[32], out14[32];

    printf("test_kdf_version_prefix...\n");

    memset(secret, 0x5A, sizeof(secret));
    memset(context, 0x00, sizeof(context));

    ASSERT_SUCCESS(wolfSPDM_HkdfExpandLabel(SPDM_VERSION_12, secret,
        sizeof(secret), SPDM_LABEL_KEY, context, sizeof(context),
        out12, sizeof(out12)));
    ASSERT_SUCCESS(wolfSPDM_HkdfExpandLabel(SPDM_VERSION_13, secret,
        sizeof(secret), SPDM_LABEL_KEY, context, sizeof(context),
        out13, sizeof(out13)));
    ASSERT_SUCCESS(wolfSPDM_HkdfExpandLabel(SPDM_VERSION_14, secret,
        sizeof(secret), SPDM_LABEL_KEY, context, sizeof(context),
        out14, sizeof(out14)));

    /* All three outputs should differ due to different BinConcat prefixes */
    ASSERT_NE(memcmp(out12, out13, sizeof(out12)), 0,
        "1.2 and 1.3 outputs should differ");
    ASSERT_NE(memcmp(out13, out14, sizeof(out13)), 0,
        "1.3 and 1.4 outputs should differ");
    ASSERT_NE(memcmp(out12, out14, sizeof(out12)), 0,
        "1.2 and 1.4 outputs should differ");

    TEST_PASS();
}

static int test_hmac_mismatch_negative(void)
{
    byte finishedKeyA[WOLFSPDM_HASH_SIZE];
    byte finishedKeyB[WOLFSPDM_HASH_SIZE];
    byte thHash[WOLFSPDM_HASH_SIZE];
    byte verifyA[WOLFSPDM_HASH_SIZE];
    byte verifyB[WOLFSPDM_HASH_SIZE];

    printf("test_hmac_mismatch_negative...\n");

    memset(finishedKeyA, 0xAB, sizeof(finishedKeyA));
    memset(finishedKeyB, 0xAC, sizeof(finishedKeyB));  /* Differs by 1 bit */
    memset(thHash, 0xCD, sizeof(thHash));

    ASSERT_SUCCESS(wolfSPDM_ComputeVerifyData(finishedKeyA, thHash, verifyA));
    ASSERT_SUCCESS(wolfSPDM_ComputeVerifyData(finishedKeyB, thHash, verifyB));

    /* Single-bit change in key must produce different verify data */
    ASSERT_NE(memcmp(verifyA, verifyB, WOLFSPDM_HASH_SIZE), 0,
        "Different keys should produce different verify data");

    TEST_PASS();
}

static int test_transcript_overflow(void)
{
    byte chunk[256];
    word32 i, needed;
    TEST_CTX_SETUP();

    printf("test_transcript_overflow...\n");

    memset(chunk, 0x42, sizeof(chunk));

    /* Fill transcript to capacity */
    needed = WOLFSPDM_MAX_TRANSCRIPT / sizeof(chunk);
    for (i = 0; i < needed; i++) {
        ASSERT_SUCCESS(wolfSPDM_TranscriptAdd(ctx, chunk, sizeof(chunk)));
    }
    ASSERT_EQ(ctx->transcriptLen, (word32)(needed * sizeof(chunk)),
        "Transcript should be full");

    /* Next add should fail with BUFFER_SMALL */
    ASSERT_EQ(wolfSPDM_TranscriptAdd(ctx, chunk, sizeof(chunk)),
        WOLFSPDM_E_BUFFER_SMALL, "Overflow should return BUFFER_SMALL");

    TEST_CTX_FREE();
    TEST_PASS();
}

static int test_version_fallback(void)
{
    /* Fake VERSION response with versions 1.0, 1.1, 1.2, 1.3 */
    byte rsp[] = {
        0x10, SPDM_VERSION, 0x00, 0x00,    /* header */
        0x04, 0x00,                        /* entryCount = 4 */
        0x00, 0x10,                        /* 1.0 */
        0x00, 0x11,                        /* 1.1 */
        0x00, 0x12,                        /* 1.2 */
        0x00, 0x13                         /* 1.3 */
    };
    TEST_CTX_SETUP();

    printf("test_version_fallback...\n");

#ifdef WOLFSPDM_PROFILE_TPM
    /* The TPM profile speaks only TCG, even before a mode is set */
    ASSERT_SUCCESS(wolfSPDM_ParseVersion(ctx, rsp, sizeof(rsp)));
    ASSERT_EQ(ctx->spdmVersion, SPDM_VERSION_13, "TPM profile legacy count");
    ctx->state = WOLFSPDM_STATE_INIT;
    ctx->spdmVersion = 0;
#elif !defined(WOLFSPDM_NO_MCTP)
    ASSERT_EQ(wolfSPDM_ParseVersion(ctx, rsp, sizeof(rsp)),
        WOLFSPDM_E_VERSION_MISMATCH, "Standard VERSION needs its entry count");
    ASSERT_EQ(ctx->state, WOLFSPDM_STATE_INIT, "No version was negotiated");
#endif

#ifdef WOLFSPDM_TCG
    ASSERT_SUCCESS(wolfSPDM_SetMode(ctx, WOLFSPDM_MODE_TCG));
#else
    rsp[5] = 4;
#endif

    /* With no maxVersion set, should select 1.3 (highest mutual) */
    ASSERT_SUCCESS(wolfSPDM_ParseVersion(ctx, rsp, sizeof(rsp)));
    ASSERT_EQ(ctx->spdmVersion, SPDM_VERSION_13,
        "Should select 1.3 as highest mutual");

    /* Reset state and set maxVersion to 1.2 */
    ctx->state = WOLFSPDM_STATE_INIT;
    ctx->spdmVersion = 0;
    ctx->maxVersion = SPDM_VERSION_12;
    ASSERT_SUCCESS(wolfSPDM_ParseVersion(ctx, rsp, sizeof(rsp)));
    ASSERT_EQ(ctx->spdmVersion, SPDM_VERSION_12,
        "Should fall back to 1.2 with maxVersion cap");

    TEST_CTX_FREE();
    TEST_PASS();
}

/* ----- Session State Tests ----- */

static int test_session_state(void)
{
    TEST_CTX_SETUP();

    printf("test_session_state...\n");
    ASSERT_EQ(wolfSPDM_IsConnected(ctx), 0, "Should not be connected");
    ASSERT_EQ(wolfSPDM_GetSessionId(ctx), 0, "SessionId should be 0");

    /* The ID is visible from KEY_EXCHANGE on, but not after an error */
    ctx->sessionId = 0xAABBCCDD;
    ctx->state = WOLFSPDM_STATE_KEY_EX;
    ASSERT_EQ(wolfSPDM_GetSessionId(ctx), (word32)0xAABBCCDD,
        "SessionId must be visible before FINISH");
    ctx->state = WOLFSPDM_STATE_ERROR;
    ASSERT_EQ(wolfSPDM_GetSessionId(ctx), 0, "SessionId hidden on error");

    /* Simulate connected state */
    ctx->state = WOLFSPDM_STATE_CONNECTED;
    ctx->spdmVersion = SPDM_VERSION_12;
    ASSERT_EQ(wolfSPDM_IsConnected(ctx), 1, "Should be connected");
    ASSERT_EQ(wolfSPDM_GetSessionId(ctx), (word32)0xAABBCCDD, "SessionId wrong");
    ASSERT_EQ(wolfSPDM_GetNegotiatedVersion(ctx), SPDM_VERSION_12, "Version wrong");
    ASSERT_EQ(wolfSPDM_GetVersion_Negotiated(ctx), SPDM_VERSION_12,
        "Old version getter");

    /* Reserved IDs, and low bytes that read as an SPDM version on the wire */
    ASSERT_EQ(wolfSPDM_SetRequesterSessionId(NULL, 0x0002),
        WOLFSPDM_E_INVALID_ARG, "NULL ctx");
    ASSERT_EQ(wolfSPDM_SetRequesterSessionId(ctx, 0x0000),
        WOLFSPDM_E_INVALID_ARG, "Reserved 0x0000");
    ASSERT_EQ(wolfSPDM_SetRequesterSessionId(ctx, 0xFFFF),
        WOLFSPDM_E_INVALID_ARG, "Reserved 0xFFFF");
    ASSERT_EQ(wolfSPDM_SetRequesterSessionId(ctx, 0x0012),
        WOLFSPDM_E_INVALID_ARG, "Low byte 0x12");
    ASSERT_EQ(wolfSPDM_SetRequesterSessionId(ctx, 0xAB1F),
        WOLFSPDM_E_INVALID_ARG, "Low byte 0x1F");
    ASSERT_SUCCESS(wolfSPDM_SetRequesterSessionId(ctx, 0x1020));
    ASSERT_EQ(ctx->reqSessionId, 0x1020, "ReqSessionID stored");

    TEST_CTX_FREE();
    TEST_PASS();
}

/* ----- Security Tests ----- */

/* Test Fix 1: MITM rejection — a KEY_EXCHANGE_RSP with a forged signature
 * (signed by an attacker's key, not the real responder) must be rejected. */
static int test_mitm_signature_rejected(void)
{
    ecc_key realKey, attackerKey;
    byte realPubX[WOLFSPDM_ECC_KEY_SIZE], realPubY[WOLFSPDM_ECC_KEY_SIZE];
    byte atkPubX[WOLFSPDM_ECC_KEY_SIZE], atkPubY[WOLFSPDM_ECC_KEY_SIZE];
    word32 xSz, ySz;
    byte rspPubKey[WOLFSPDM_ECC_POINT_SIZE];
    byte keRsp[300]; /* KEY_EXCHANGE_RSP: 282 bytes with opaqueLen=0 */
    int rc;
    TEST_CTX_SETUP_V12();

    printf("test_mitm_signature_rejected...\n");

    /* Generate "real responder" key and "attacker" key */
    wc_ecc_init(&realKey);
    wc_ecc_init(&attackerKey);
    wc_ecc_make_key(&ctx->rng, WOLFSPDM_ECC_KEY_SIZE, &realKey);
    wc_ecc_make_key(&ctx->rng, WOLFSPDM_ECC_KEY_SIZE, &attackerKey);

    /* Export real responder public key and set it on ctx */
    xSz = ySz = WOLFSPDM_ECC_KEY_SIZE;
    wc_ecc_export_public_raw(&realKey, realPubX, &xSz, realPubY, &ySz);
    memcpy(rspPubKey, realPubX, WOLFSPDM_ECC_KEY_SIZE);
    memcpy(rspPubKey + WOLFSPDM_ECC_KEY_SIZE, realPubY, WOLFSPDM_ECC_KEY_SIZE);
    wolfSPDM_SetResponderPubKey(ctx, rspPubKey, WOLFSPDM_ECC_POINT_SIZE);

    /* Export attacker's ephemeral public key */
    xSz = ySz = WOLFSPDM_ECC_KEY_SIZE;
    wc_ecc_export_public_raw(&attackerKey, atkPubX, &xSz, atkPubY, &ySz);

    /* Generate our ephemeral key (needed for ECDH later) */
    ASSERT_SUCCESS(wolfSPDM_GenerateEphemeralKey(ctx));

    /* Build a fake KEY_EXCHANGE_RSP:
     * [0]=ver, [1]=0x64, [2-3]=params, [4-5]=rspSessionId,
     * [6-7]=mutAuth, [8-39]=random, [40-87]=pubX, [88-135]=pubY,
     * [136-137]=opaqueLen=0, [138-233]=signature, [234-281]=verifyData */
    memset(keRsp, 0, sizeof(keRsp));
    keRsp[0] = SPDM_VERSION_12;
    keRsp[1] = SPDM_KEY_EXCHANGE_RSP;
    SPDM_Set16LE(&keRsp[4], 0x0002); /* rspSessionId */
    wolfSPDM_GetRandom(ctx, &keRsp[8], 32); /* random */
    memcpy(&keRsp[40], atkPubX, WOLFSPDM_ECC_KEY_SIZE);
    memcpy(&keRsp[88], atkPubY, WOLFSPDM_ECC_KEY_SIZE);
    SPDM_Set16LE(&keRsp[136], 0); /* opaqueLen = 0 */
    /* Signature at [138]: fill with garbage (attacker can't sign with real key) */
    wolfSPDM_GetRandom(ctx, &keRsp[138], WOLFSPDM_ECC_SIG_SIZE);
    /* VerifyData at [234]: garbage */
    memset(&keRsp[234], 0xAA, WOLFSPDM_HASH_SIZE);

    /* Parse should reject: signature doesn't match real responder's key */
    rc = wolfSPDM_ParseKeyExchangeRsp(ctx, keRsp, 282);
    ASSERT_EQ(rc, WOLFSPDM_E_BAD_SIGNATURE, "MITM forged sig must be rejected");
    ASSERT_EQ(ctx->sessionId, (word32)0,
        "forged response must not set the session ID");

    wc_ecc_free(&realKey);
    wc_ecc_free(&attackerKey);
    TEST_CTX_FREE();
    TEST_PASS();
}

/* Drive wolfSPDM_ParseKeyExchangeRsp past the signature check and exercise
 * the ResponderVerifyData HMAC compare. The fixture reuses a single P-384
 * key pair as both requester and responder identity so the test can
 * produce a signature that the parse path will accept; everything after
 * (ECDH, KDF, HMAC) then runs on real inputs. */
static int test_key_exchange_rsp_hmac_check(void)
{
    byte keRsp[300];
    const word32 keRspLen = 282;
    const word32 keRspPartialLen = 138;
    ecc_key ltKey;
    ecc_key respEphem;
    ecc_key ourPubKey;
    byte ltPriv[48], ltPubX[48], ltPubY[48], ltPub[96];
    word32 ltPrivSz = 48, ltPubXSz = 48, ltPubYSz = 48;
    byte respPubX[48], respPubY[48];
    word32 respPubXSz = 48, respPubYSz = 48;
    byte ourPubX[48], ourPubY[48];
    word32 ourXSz = 48, ourYSz = 48;
    byte sharedSecret[64];
    word32 sharedSz = sizeof(sharedSecret);
    byte signMsg[160];
    word32 signMsgLen = 0;
    byte th1SigHash[WOLFSPDM_HASH_SIZE];
    byte signMsgHash[WOLFSPDM_HASH_SIZE];
    byte th1[WOLFSPDM_HASH_SIZE];
    byte sigRaw[WOLFSPDM_ECC_SIG_SIZE];
    byte expectedHmac[WOLFSPDM_HASH_SIZE];
    const char* ctxStr = "responder-key_exchange_rsp signing";
    const word32 ctxStrLen = 34;
    word32 zeroPadLen;
    int i, rc;
    WOLFSPDM_CTX helperBuf;
    WOLFSPDM_CTX* helper = &helperBuf;
    TEST_CTX_SETUP_V12();

    printf("test_key_exchange_rsp_hmac_check...\n");

    /* Long-term P-384 key, shared between requester (for test signing)
     * and responder (for parse verification) */
    ASSERT_SUCCESS(wc_ecc_init(&ltKey));
    ASSERT_SUCCESS(wc_ecc_make_key(&ctx->rng, 48, &ltKey));
    ASSERT_SUCCESS(test_ecc_export_private(&ltKey, ltPriv, &ltPrivSz));
    ASSERT_SUCCESS(wc_ecc_export_public_raw(&ltKey,
        ltPubX, &ltPubXSz, ltPubY, &ltPubYSz));
    if (ltPrivSz < 48) {
        XMEMMOVE(ltPriv + (48 - ltPrivSz), ltPriv, ltPrivSz);
        XMEMSET(ltPriv, 0, 48 - ltPrivSz);
    }
    if (ltPubXSz < 48) {
        XMEMMOVE(ltPubX + (48 - ltPubXSz), ltPubX, ltPubXSz);
        XMEMSET(ltPubX, 0, 48 - ltPubXSz);
    }
    if (ltPubYSz < 48) {
        XMEMMOVE(ltPubY + (48 - ltPubYSz), ltPubY, ltPubYSz);
        XMEMSET(ltPubY, 0, 48 - ltPubYSz);
    }
    XMEMCPY(ltPub, ltPubX, 48);
    XMEMCPY(ltPub + 48, ltPubY, 48);
    ASSERT_SUCCESS(wolfSPDM_SetResponderPubKey(ctx, ltPub, 96));

    /* Our ephemeral ECDH key (requester side). Some wolfSSL builds
     * (e.g. ECC_TIMING_RESISTANT) require an RNG on the ECDH private
     * key for blinding; ensure one is attached for wc_ecc_shared_secret. */
    ASSERT_SUCCESS(wolfSPDM_GenerateEphemeralKey(ctx));
    ASSERT_SUCCESS(wc_ecc_set_rng(WOLFSPDM_EPH_ECC(ctx), &ctx->rng));
    ASSERT_SUCCESS(wolfSPDM_ExportEphemeralPubKey(ctx,
        ourPubX, &ourXSz, ourPubY, &ourYSz));

    /* Responder ephemeral ECDH key (simulated responder side) */
    ASSERT_SUCCESS(wc_ecc_init(&respEphem));
    ASSERT_SUCCESS(wc_ecc_make_key(&ctx->rng, 48, &respEphem));
    ASSERT_SUCCESS(wc_ecc_set_rng(&respEphem, &ctx->rng));
    ASSERT_SUCCESS(wc_ecc_export_public_raw(&respEphem,
        respPubX, &respPubXSz, respPubY, &respPubYSz));
    if (respPubXSz < 48) {
        XMEMMOVE(respPubX + (48 - respPubXSz), respPubX, respPubXSz);
        XMEMSET(respPubX, 0, 48 - respPubXSz);
    }
    if (respPubYSz < 48) {
        XMEMMOVE(respPubY + (48 - respPubYSz), respPubY, respPubYSz);
        XMEMSET(respPubY, 0, 48 - respPubYSz);
    }

    /* Build partial KE_RSP (bytes 0..137) */
    XMEMSET(keRsp, 0, sizeof(keRsp));
    keRsp[0] = SPDM_VERSION_12;
    keRsp[1] = SPDM_KEY_EXCHANGE_RSP;
    SPDM_Set16LE(&keRsp[4], 0x1234);
    XMEMSET(&keRsp[8], 0x5A, 32);
    XMEMCPY(&keRsp[40], respPubX, 48);
    XMEMCPY(&keRsp[88], respPubY, 48);
    SPDM_Set16LE(&keRsp[136], 0);

    /* th1SigHash = Hash(transcript + partial KE_RSP); transcript starts empty */
    ASSERT_SUCCESS(wolfSPDM_Sha384Hash(th1SigHash,
        keRsp, keRspPartialLen, NULL, 0, NULL, 0));

    /* Replicate wolfSPDM_BuildSignedHash for SPDM 1.2 over th1SigHash */
    signMsgLen = 0;
    for (i = 0; i < 4; i++) {
        XMEMCPY(&signMsg[signMsgLen], "dmtf-spdm-v1.2.*", 16);
        signMsgLen += 16;
    }
    zeroPadLen = 36 - ctxStrLen;
    XMEMSET(&signMsg[signMsgLen], 0, zeroPadLen);
    signMsgLen += zeroPadLen;
    XMEMCPY(&signMsg[signMsgLen], ctxStr, ctxStrLen);
    signMsgLen += ctxStrLen;
    XMEMCPY(&signMsg[signMsgLen], th1SigHash, WOLFSPDM_HASH_SIZE);
    signMsgLen += WOLFSPDM_HASH_SIZE;
    ASSERT_SUCCESS(wolfSPDM_Sha384Hash(signMsgHash,
        signMsg, signMsgLen, NULL, 0, NULL, 0));

    /* Sign with the long-term key as R||S, 96 bytes */
    ASSERT_SUCCESS(test_ecc_sign(&ctx->rng, ltPriv, ltPub, signMsgHash,
        sigRaw));
    XMEMCPY(&keRsp[138], sigRaw, WOLFSPDM_ECC_SIG_SIZE);

    /* TH1 = Hash(partial || signature) */
    ASSERT_SUCCESS(wolfSPDM_Sha384Hash(th1,
        keRsp, keRspPartialLen + WOLFSPDM_ECC_SIG_SIZE, NULL, 0, NULL, 0));

    /* Shared secret from responder ephemeral and our public key (mirrors
     * ECDH(our_priv, resp_pub) that parse will compute on ctx) */
    ASSERT_SUCCESS(wc_ecc_init(&ourPubKey));
    ASSERT_SUCCESS(wc_ecc_import_unsigned(&ourPubKey,
        ourPubX, ourPubY, NULL, ECC_SECP384R1));
    ASSERT_SUCCESS(test_ecc_shared_secret(&respEphem, &ourPubKey,
        sharedSecret, &sharedSz));
    wc_ecc_free(&ourPubKey);
    if (sharedSz < 48) {
        XMEMMOVE(sharedSecret + (48 - sharedSz), sharedSecret, sharedSz);
        XMEMSET(sharedSecret, 0, 48 - sharedSz);
    }
    sharedSz = 48;

    /* Derive rspFinishedKey via a throwaway helper ctx */
    ASSERT_SUCCESS(wolfSPDM_Init(helper));
    helper->spdmVersion = SPDM_VERSION_12;
    XMEMCPY(helper->sharedSecret, sharedSecret, 48);
    helper->sharedSecretSz = 48;
    ASSERT_SUCCESS(wolfSPDM_DeriveHandshakeKeys(helper, th1));
    ASSERT_SUCCESS(wolfSPDM_ComputeVerifyData(
        helper->rspFinishedKey, th1, expectedHmac));
    wolfSPDM_Free(helper);

    /* Positive: valid HMAC must succeed and advance state to KEY_EX */
    XMEMCPY(&keRsp[234], expectedHmac, WOLFSPDM_HASH_SIZE);
    rc = wolfSPDM_ParseKeyExchangeRsp(ctx, keRsp, keRspLen);
    ASSERT_EQ(rc, WOLFSPDM_SUCCESS, "valid HMAC should succeed");
    ASSERT_EQ(ctx->state, WOLFSPDM_STATE_KEY_EX,
        "state should advance to KEY_EX on valid parse");

    /* Negative: a single bit flip in rspVerifyData must be rejected.
     * Reset transcript/state only; keep ephemeral key so ECDH reproduces. */
    wolfSPDM_TranscriptReset(ctx);
    ctx->state = WOLFSPDM_STATE_INIT;
    keRsp[234] ^= 0x01;
    rc = wolfSPDM_ParseKeyExchangeRsp(ctx, keRsp, keRspLen);
    ASSERT_EQ(rc, WOLFSPDM_E_BAD_HMAC,
        "flipped rspVerifyData byte must return BAD_HMAC");
    TEST_ASSERT(test_handshake_secrets_cleared(ctx),
        "Rejected key exchange must retire handshake material");

    wc_ecc_free(&ltKey);
    wc_ecc_free(&respEphem);
    TEST_CTX_FREE();
    TEST_PASS();
}

/* Test Fix 4: Invalid curve point must be rejected by ComputeSharedSecret */
static int test_invalid_curve_point(void)
{
    byte badX[WOLFSPDM_ECC_KEY_SIZE];
    byte badY[WOLFSPDM_ECC_KEY_SIZE];
    byte zeros[WOLFSPDM_ECC_KEY_SIZE];
    int rc;
    TEST_CTX_SETUP_V12();

    printf("test_invalid_curve_point...\n");

    ASSERT_SUCCESS(wolfSPDM_GenerateEphemeralKey(ctx));

    /* Point (1, 1) is not on P-384 */
    memset(badX, 0, sizeof(badX));
    memset(badY, 0, sizeof(badY));
    badX[WOLFSPDM_ECC_KEY_SIZE - 1] = 0x01;
    badY[WOLFSPDM_ECC_KEY_SIZE - 1] = 0x01;

    rc = wolfSPDM_ComputeSharedSecret(ctx, badX, badY);
    ASSERT_EQ(rc, WOLFSPDM_E_CRYPTO_FAIL, "Off-curve point must be rejected");

    /* Verify shared secret was zeroed on failure */
    memset(zeros, 0, sizeof(zeros));
    ASSERT_EQ(memcmp(ctx->sharedSecret, zeros, sizeof(ctx->sharedSecret)), 0,
        "sharedSecret must be zeroed on failure");
    ASSERT_EQ(ctx->sharedSecretSz, 0, "sharedSecretSz must be 0 on failure");

    TEST_CTX_FREE();
    TEST_PASS();
}

static int test_extract_ecc_point(void)
{
    byte point[WOLFSPDM_ECC_POINT_SIZE];
    const byte* pointX = NULL;
    const byte* pointY = NULL;

    printf("test_extract_ecc_point...\n");

    XMEMSET(point, 0xA5, sizeof(point));
    ASSERT_EQ(wolfSPDM_ExtractEccPoint(NULL, sizeof(point), &pointX,
        &pointY), WOLFSPDM_E_INVALID_ARG, "NULL public key must fail");
    ASSERT_EQ(wolfSPDM_ExtractEccPoint(point, sizeof(point), NULL,
        &pointY), WOLFSPDM_E_INVALID_ARG, "NULL X output must fail");
    ASSERT_EQ(wolfSPDM_ExtractEccPoint(point, sizeof(point), &pointX,
        NULL), WOLFSPDM_E_INVALID_ARG, "NULL Y output must fail");
    ASSERT_EQ(wolfSPDM_ExtractEccPoint(point, sizeof(point) - 1, &pointX,
        &pointY), WOLFSPDM_E_INVALID_ARG, "short point must fail");
    ASSERT_SUCCESS(wolfSPDM_ExtractEccPoint(point, sizeof(point), &pointX,
        &pointY));
    TEST_ASSERT(pointX == point, "raw point X offset mismatch");
    TEST_ASSERT(pointY == point + WOLFSPDM_ECC_KEY_SIZE,
        "raw point Y offset mismatch");

    TEST_PASS();
}

#ifdef WOLFSPDM_TCG
#define SPDM_TEST_VENDOR_DEFINED_RSP 0x7E
#define SPDM_TEST_GET_CAPABILITIES   0xE1
#define SPDM_TEST_CAPABILITIES       0x61

typedef struct TCG_GET_PUB_KEY_IO_CTX {
    const byte* pubKey;
    word32 pubKeySz;
    int versionReqs;
    int pubKeyReqs;
    int versionFails;
} TCG_GET_PUB_KEY_IO_CTX;

/* Mimics Nuvoton: GET_PUBK before GET_VERSION gets UnexpectedRequest */
static int tcg_get_pub_key_io_cb(WOLFSPDM_CTX* ctx, const byte* txBuf,
    word32 txSz, byte* rxBuf, word32* rxSz, void* userCtx)
{
    TCG_GET_PUB_KEY_IO_CTX* ioCtx = (TCG_GET_PUB_KEY_IO_CTX*)userCtx;
    static const byte versionRsp[] = {
        SPDM_VERSION_10, SPDM_VERSION, 0x00, 0x00, 0x00, 0x01,
        0x00, SPDM_VERSION_13
    };
    static const byte unexpectedRsp[] = {
        SPDM_VERSION_13, SPDM_ERROR, SPDM_ERROR_UNEXPECTED_REQUEST, 0x00
    };
    byte spdmRsp[WOLFSPDM_VENDOR_BUF_SZ];
    word32 totalSz;
    int spdmRspSz;

    if (ctx == NULL || txBuf == NULL || rxBuf == NULL || rxSz == NULL ||
            ioCtx == NULL || txSz < WOLFSPDM_TCG_HEADER_SIZE + 2) {
        return -1;
    }

    if (txBuf[WOLFSPDM_TCG_HEADER_SIZE + 1] == SPDM_GET_VERSION) {
        ioCtx->versionReqs++;
        if (ioCtx->versionFails > 0) {
            ioCtx->versionFails--;
            return -1;
        }
        XMEMCPY(spdmRsp, versionRsp, sizeof(versionRsp));
        spdmRspSz = (int)sizeof(versionRsp);
    }
    else if (ioCtx->versionReqs == 0) {
        ioCtx->pubKeyReqs++;
        XMEMCPY(spdmRsp, unexpectedRsp, sizeof(unexpectedRsp));
        spdmRspSz = (int)sizeof(unexpectedRsp);
    }
    else {
        ioCtx->pubKeyReqs++;
        spdmRspSz = wolfSPDM_BuildVendorDefined(SPDM_VERSION_13,
            WOLFSPDM_VDCODE_GET_PUBK, ioCtx->pubKey, ioCtx->pubKeySz,
            spdmRsp, sizeof(spdmRsp));
        if (spdmRspSz < 0) {
            return -1;
        }
        spdmRsp[1] = SPDM_TEST_VENDOR_DEFINED_RSP;
    }

    totalSz = WOLFSPDM_TCG_HEADER_SIZE + (word32)spdmRspSz;
    if (*rxSz < totalSz) {
        return -1;
    }
    wolfSPDM_WriteTcgHeader(rxBuf, WOLFSPDM_TCG_TAG_CLEAR, totalSz,
        ctx->connectionHandle, ctx->fipsIndicator);
    XMEMCPY(rxBuf + WOLFSPDM_TCG_HEADER_SIZE, spdmRsp,
        (word32)spdmRspSz);
    *rxSz = totalSz;

    return 0;
}

typedef struct TEST_FIPS_IO {
    word32 sizeAdjust;
    word16 indicator;
} TEST_FIPS_IO;

static int test_fips_io_cb(WOLFSPDM_CTX* ctx, const byte* txBuf,
    word32 txSz, byte* rxBuf, word32* rxSz, void* userCtx)
{
    const TEST_FIPS_IO* io = (const TEST_FIPS_IO*)userCtx;
    static const byte versionRsp[] = {
        SPDM_VERSION_10, SPDM_VERSION, 0x00, 0x00, 0x00, 0x01,
        0x00, SPDM_VERSION_13
    };
    word32 totalSz = WOLFSPDM_TCG_HEADER_SIZE + (word32)sizeof(versionRsp);

    (void)txBuf;
    (void)txSz;
    if (*rxSz < totalSz) {
        return -1;
    }
    wolfSPDM_WriteTcgHeader(rxBuf, WOLFSPDM_TCG_TAG_CLEAR,
        totalSz + io->sizeAdjust, ctx->connectionHandle, io->indicator);
    XMEMCPY(rxBuf + WOLFSPDM_TCG_HEADER_SIZE, versionRsp, sizeof(versionRsp));
    *rxSz = totalSz;
    return 0;
}

/* The cached FIPS indicator follows the last well-framed response */
static int test_tcg_fips_indicator_tracks_response(void)
{
    byte getVersion[4] = { SPDM_VERSION_10, SPDM_GET_VERSION, 0, 0 };
    byte rx[64];
    word32 rxSz;
    static TEST_FIPS_IO io;
    TEST_CTX_SETUP();

    printf("test_tcg_fips_indicator_tracks_response...\n");
    XMEMSET(&io, 0, sizeof(io));
    ASSERT_SUCCESS(wolfSPDM_SetMode(ctx, WOLFSPDM_MODE_TCG));
    ASSERT_SUCCESS(wolfSPDM_SetIO(ctx, test_fips_io_cb, &io));

    io.indicator = WOLFSPDM_FIPS_APPROVED;
    rxSz = sizeof(rx);
    ASSERT_SUCCESS(wolfSPDM_SendReceive(ctx, getVersion, sizeof(getVersion),
        rx, &rxSz));
    ASSERT_EQ(wolfSPDM_GetFipsIndicator(ctx), WOLFSPDM_FIPS_APPROVED,
        "Approved response");

    io.indicator = WOLFSPDM_FIPS_NON_FIPS;
    rxSz = sizeof(rx);
    ASSERT_SUCCESS(wolfSPDM_SendReceive(ctx, getVersion, sizeof(getVersion),
        rx, &rxSz));
    ASSERT_EQ(wolfSPDM_GetFipsIndicator(ctx), WOLFSPDM_FIPS_NON_FIPS,
        "Zero replaces an earlier approval");

    io.indicator = WOLFSPDM_FIPS_APPROVED;
    io.sizeAdjust = 1;
    rxSz = sizeof(rx);
    TEST_ASSERT(wolfSPDM_SendReceive(ctx, getVersion, sizeof(getVersion),
        rx, &rxSz) != WOLFSPDM_SUCCESS, "Oversized TCG length");
    ASSERT_EQ(wolfSPDM_GetFipsIndicator(ctx), WOLFSPDM_FIPS_NON_FIPS,
        "Malformed framing sets no approval");

    io.indicator = 0x0003;
    io.sizeAdjust = 0;
    rxSz = sizeof(rx);
    ASSERT_SUCCESS(wolfSPDM_SendReceive(ctx, getVersion, sizeof(getVersion),
        rx, &rxSz));
    ASSERT_EQ(wolfSPDM_GetFipsIndicator(ctx), WOLFSPDM_FIPS_NON_FIPS,
        "Reserved bits are not an approval");

    TEST_CTX_FREE();
    TEST_PASS();
}

static int test_tcg_get_pub_key_preserves_pin(void)
{
    byte trustedKey[WOLFSPDM_ECC_POINT_SIZE];
    byte differentKey[WOLFSPDM_ECC_POINT_SIZE];
    byte tpmtPublic[120];
    byte pubKey[sizeof(tpmtPublic)];
    word32 pubKeySz;
    int rc;
    static TCG_GET_PUB_KEY_IO_CTX ioCtx;
    TEST_CTX_SETUP();

    printf("test_tcg_get_pub_key_preserves_pin...\n");

    XMEMSET(&ioCtx, 0, sizeof(ioCtx));
    XMEMSET(trustedKey, 0xA5, sizeof(trustedKey));
    XMEMSET(differentKey, 0x5A, sizeof(differentKey));
    ctx->mode = WOLFSPDM_MODE_NUVOTON;
    ASSERT_SUCCESS(wolfSPDM_SetIO(ctx, tcg_get_pub_key_io_cb, &ioCtx));
    ASSERT_SUCCESS(wolfSPDM_SetResponderPubKey(ctx, trustedKey,
        sizeof(trustedKey)));

    ioCtx.pubKey = differentKey;
    ioCtx.pubKeySz = sizeof(differentKey);
    XMEMSET(pubKey, 0xCC, sizeof(pubKey));
    pubKeySz = sizeof(pubKey);
    rc = wolfSPDM_TCG_GetPubKey(ctx, pubKey, &pubKeySz);
    ASSERT_EQ(rc, WOLFSPDM_E_PEER_ERROR,
        "mismatched responder key must be rejected");
    ASSERT_EQ(ctx->rspPubKeyLen, sizeof(trustedKey),
        "configured key length changed");
    TEST_ASSERT(XMEMCMP(ctx->rspPubKey, trustedKey, sizeof(trustedKey)) == 0,
        "configured responder key changed");

    ioCtx.pubKey = trustedKey;
    ioCtx.pubKeySz = sizeof(trustedKey);
    pubKeySz = sizeof(pubKey);
    ASSERT_SUCCESS(wolfSPDM_TCG_GetPubKey(ctx, pubKey, &pubKeySz));
    ASSERT_EQ(pubKeySz, sizeof(trustedKey), "raw key size mismatch");
    TEST_ASSERT(XMEMCMP(pubKey, trustedKey, sizeof(trustedKey)) == 0,
        "raw key output mismatch");

    XMEMSET(tpmtPublic, 0, sizeof(tpmtPublic));
    SPDM_Set16BE(tpmtPublic + 20, WOLFSPDM_ECC_KEY_SIZE);
    XMEMCPY(tpmtPublic + 22, trustedKey, WOLFSPDM_ECC_KEY_SIZE);
    SPDM_Set16BE(tpmtPublic + 70, WOLFSPDM_ECC_KEY_SIZE);
    XMEMCPY(tpmtPublic + 72, trustedKey + WOLFSPDM_ECC_KEY_SIZE,
        WOLFSPDM_ECC_KEY_SIZE);
    ioCtx.pubKey = tpmtPublic;
    ioCtx.pubKeySz = sizeof(tpmtPublic);
    pubKeySz = sizeof(pubKey);
    ASSERT_SUCCESS(wolfSPDM_TCG_GetPubKey(ctx, pubKey, &pubKeySz));
    ASSERT_EQ(pubKeySz, sizeof(tpmtPublic), "TPMT_PUBLIC size mismatch");
    TEST_ASSERT(XMEMCMP(pubKey, tpmtPublic, sizeof(tpmtPublic)) == 0,
        "TPMT_PUBLIC output mismatch");
    TEST_ASSERT(XMEMCMP(ctx->rspPubKey, trustedKey, sizeof(trustedKey)) == 0,
        "TPMT_PUBLIC response replaced configured key");

    SPDM_Set16BE(tpmtPublic + 20, WOLFSPDM_ECC_KEY_SIZE - 1);
    pubKeySz = sizeof(pubKey);
    rc = wolfSPDM_TCG_GetPubKey(ctx, pubKey, &pubKeySz);
    ASSERT_EQ(rc, WOLFSPDM_E_PEER_ERROR,
        "malformed TPMT_PUBLIC X size must be rejected");

    SPDM_Set16BE(tpmtPublic + 20, WOLFSPDM_ECC_KEY_SIZE);
    SPDM_Set16BE(tpmtPublic + 70, WOLFSPDM_ECC_KEY_SIZE - 1);
    pubKeySz = sizeof(pubKey);
    rc = wolfSPDM_TCG_GetPubKey(ctx, pubKey, &pubKeySz);
    ASSERT_EQ(rc, WOLFSPDM_E_PEER_ERROR,
        "malformed TPMT_PUBLIC Y size must be rejected");

    ioCtx.pubKeySz = WOLFSPDM_ECC_POINT_SIZE + 1;
    pubKeySz = sizeof(pubKey);
    rc = wolfSPDM_TCG_GetPubKey(ctx, pubKey, &pubKeySz);
    ASSERT_EQ(rc, WOLFSPDM_E_PEER_ERROR,
        "truncated TPMT_PUBLIC point must be rejected");

    TEST_CTX_FREE();
    TEST_PASS();
}

static int test_tcg_get_pub_key_discovery_is_not_trusted(void)
{
    byte discoveredKey[WOLFSPDM_ECC_POINT_SIZE];
    byte pubKey[WOLFSPDM_ECC_POINT_SIZE];
    word32 pubKeySz = sizeof(pubKey);
    TCG_GET_PUB_KEY_IO_CTX ioCtx;
    TEST_CTX_SETUP();

    printf("test_tcg_get_pub_key_discovery_is_not_trusted...\n");

    XMEMSET(&ioCtx, 0, sizeof(ioCtx));
    XMEMSET(discoveredKey, 0x3C, sizeof(discoveredKey));
    ioCtx.pubKey = discoveredKey;
    ioCtx.pubKeySz = sizeof(discoveredKey);
    ctx->mode = WOLFSPDM_MODE_NUVOTON;
    ASSERT_SUCCESS(wolfSPDM_SetIO(ctx, tcg_get_pub_key_io_cb, &ioCtx));
    ASSERT_SUCCESS(wolfSPDM_TCG_GetPubKey(ctx, pubKey, &pubKeySz));
    TEST_ASSERT(XMEMCMP(pubKey, discoveredKey, sizeof(discoveredKey)) == 0,
        "discovered key output mismatch");
    ASSERT_EQ(ctx->flags.hasRspPubKey, 0,
        "cleartext discovery must not configure trust");
    ASSERT_EQ(ctx->rspPubKeyLen, 0,
        "cleartext discovery must not store responder key");

    TEST_CTX_FREE();
    TEST_PASS();
}

static int test_tcg_get_pub_key_negotiates_version(void)
{
    byte rspKey[WOLFSPDM_ECC_POINT_SIZE];
    byte pubKey[WOLFSPDM_ECC_POINT_SIZE];
    word32 pubKeySz = sizeof(pubKey);
    TCG_GET_PUB_KEY_IO_CTX ioCtx;
    TEST_CTX_SETUP();

    printf("test_tcg_get_pub_key_negotiates_version...\n");

    XMEMSET(&ioCtx, 0, sizeof(ioCtx));
    XMEMSET(rspKey, 0x6B, sizeof(rspKey));
    ioCtx.pubKey = rspKey;
    ioCtx.pubKeySz = sizeof(rspKey);
    ctx->mode = WOLFSPDM_MODE_NUVOTON;
    ASSERT_SUCCESS(wolfSPDM_SetIO(ctx, tcg_get_pub_key_io_cb, &ioCtx));
    ASSERT_EQ(ctx->state, WOLFSPDM_STATE_INIT, "fresh context state");

    ASSERT_SUCCESS(wolfSPDM_TCG_GetPubKey(ctx, pubKey, &pubKeySz));
    ASSERT_EQ(ioCtx.versionReqs, 1, "GET_VERSION must precede GET_PUBK");
    ASSERT_EQ(ioCtx.pubKeyReqs, 1, "one GET_PUBK expected");
    ASSERT_EQ(ctx->spdmVersion, SPDM_VERSION_13, "negotiated version");
    ASSERT_EQ(ctx->state, WOLFSPDM_STATE_VERSION, "version state");
    ASSERT_EQ(pubKeySz, sizeof(rspKey), "key size mismatch");
    TEST_ASSERT(XMEMCMP(pubKey, rspKey, sizeof(rspKey)) == 0,
        "key output mismatch");

    pubKeySz = sizeof(pubKey);
    ASSERT_SUCCESS(wolfSPDM_TCG_GetPubKey(ctx, pubKey, &pubKeySz));
    ASSERT_EQ(ioCtx.versionReqs, 1, "negotiated version must be reused");
    ASSERT_EQ(ioCtx.pubKeyReqs, 2, "second GET_PUBK expected");

    TEST_CTX_FREE();
    TEST_PASS();
}

static int test_tcg_get_pub_key_version_failure(void)
{
    int rc;
    byte rspKey[WOLFSPDM_ECC_POINT_SIZE];
    byte pubKey[WOLFSPDM_ECC_POINT_SIZE];
    word32 pubKeySz = sizeof(pubKey);
    TCG_GET_PUB_KEY_IO_CTX ioCtx;
    TEST_CTX_SETUP();

    printf("test_tcg_get_pub_key_version_failure...\n");

    XMEMSET(&ioCtx, 0, sizeof(ioCtx));
    XMEMSET(rspKey, 0x6B, sizeof(rspKey));
    ioCtx.pubKey = rspKey;
    ioCtx.pubKeySz = sizeof(rspKey);
    ioCtx.versionFails = 1;
    ctx->mode = WOLFSPDM_MODE_NUVOTON;
    ASSERT_SUCCESS(wolfSPDM_SetIO(ctx, tcg_get_pub_key_io_cb, &ioCtx));

    rc = wolfSPDM_TCG_GetPubKey(ctx, pubKey, &pubKeySz);
    ASSERT_EQ(rc, WOLFSPDM_E_IO_FAIL, "GET_VERSION error must propagate");
    ASSERT_EQ(ioCtx.versionReqs, 1, "one GET_VERSION attempt expected");
    ASSERT_EQ(ioCtx.pubKeyReqs, 0, "GET_PUBK must not follow a failure");

    pubKeySz = sizeof(pubKey);
    ASSERT_SUCCESS(wolfSPDM_TCG_GetPubKey(ctx, pubKey, &pubKeySz));
    ASSERT_EQ(ioCtx.versionReqs, 2, "retry must renegotiate");
    ASSERT_EQ(ioCtx.pubKeyReqs, 1, "one GET_PUBK expected on retry");
    TEST_ASSERT(XMEMCMP(pubKey, rspKey, sizeof(rspKey)) == 0,
        "key output mismatch");

    TEST_CTX_FREE();
    TEST_PASS();
}

static int test_tcg_reply(const byte* txBuf, word32 txSz, byte* rxBuf,
    word32* rxSz, WOLFSPDM_CTX* peer, const byte* reply, word32 replySz)
{
    word32 payloadSz;
    word16 tag;

    if (txSz < WOLFSPDM_TCG_HEADER_SIZE ||
            *rxSz < WOLFSPDM_TCG_HEADER_SIZE + replySz) {
        return -1;
    }
    tag = SPDM_Get16BE(txBuf);
    if (tag == WOLFSPDM_TCG_TAG_CLEAR) {
        XMEMCPY(rxBuf + WOLFSPDM_TCG_HEADER_SIZE, reply, replySz);
        payloadSz = replySz;
    }
    else if (tag == WOLFSPDM_TCG_TAG_SECURED && peer != NULL) {
        payloadSz = *rxSz - WOLFSPDM_TCG_HEADER_SIZE;
        if (wolfSPDM_EncryptInternal(peer, reply,
                replySz, rxBuf + WOLFSPDM_TCG_HEADER_SIZE,
                &payloadSz) != WOLFSPDM_SUCCESS) {
            return -1;
        }
    }
    else {
        return -1;
    }
    *rxSz = WOLFSPDM_TCG_HEADER_SIZE + payloadSz;
    wolfSPDM_WriteTcgHeader(rxBuf, tag, *rxSz, 0, 0);
    return 0;
}

static int test_tcg_peer_error_io(WOLFSPDM_CTX* ctx, const byte* txBuf,
    word32 txSz, byte* rxBuf, word32* rxSz, void* userCtx)
{
    byte error[] = { ctx->spdmVersion, SPDM_ERROR, SPDM_ERROR_BUSY, 0 };

    return test_tcg_reply(txBuf, txSz, rxBuf, rxSz, (WOLFSPDM_CTX*)userCtx,
        error, sizeof(error));
}

static int test_tcg_vca_reports_peer_error(void)
{
    TEST_CTX_SETUP_V12();
    printf("test_tcg_vca_reports_peer_error...\n");
    ASSERT_SUCCESS(wolfSPDM_SetMode(ctx, WOLFSPDM_MODE_TCG));
    ASSERT_SUCCESS(wolfSPDM_SetIO(ctx, test_tcg_peer_error_io, NULL));

    ASSERT_EQ(wolfSPDM_TCG_GetCapabilities(ctx, WOLFSPDM_TCG_CAPS_FLAGS_DEFAULT),
        WOLFSPDM_E_PEER_ERROR, "CAPABILITIES rejection");
    ASSERT_EQ(wolfSPDM_GetLastPeerError(ctx), SPDM_ERROR_BUSY,
        "CAPABILITIES peer error code");
    ctx->lastPeerErrorCode = 0;
    ASSERT_EQ(wolfSPDM_TCG_NegotiateAlgorithms(ctx), WOLFSPDM_E_PEER_ERROR,
        "ALGORITHMS rejection");
    ASSERT_EQ(wolfSPDM_GetLastPeerError(ctx), SPDM_ERROR_BUSY,
        "ALGORITHMS peer error code");

    TEST_CTX_FREE();
    TEST_PASS();
}

static int test_tcg_setup_session(WOLFSPDM_CTX* ctx, WOLFSPDM_CTX* peer)
{
    ASSERT_SUCCESS(wolfSPDM_Init(peer));
    ASSERT_SUCCESS(wolfSPDM_SetMode(ctx, WOLFSPDM_MODE_TCG));
    ASSERT_SUCCESS(wolfSPDM_SetMode(peer, WOLFSPDM_MODE_TCG));
    ctx->state = WOLFSPDM_STATE_CONNECTED;
    ctx->sessionId = 0x00020001;
    peer->sessionId = ctx->sessionId;
    XMEMSET(ctx->reqDataKey, 0x11, sizeof(ctx->reqDataKey));
    XMEMSET(ctx->reqDataIv, 0x22, sizeof(ctx->reqDataIv));
    XMEMSET(ctx->rspDataKey, 0x33, sizeof(ctx->rspDataKey));
    XMEMSET(ctx->rspDataIv, 0x44, sizeof(ctx->rspDataIv));
    XMEMCPY(peer->reqDataKey, ctx->rspDataKey, sizeof(peer->reqDataKey));
    XMEMCPY(peer->reqDataIv, ctx->rspDataIv, sizeof(peer->reqDataIv));
    return 0;
}

static int test_tcg_secured_vendor_reports_peer_error(void)
{
    WOLFSPDM_CTX peer;
    TEST_CTX_SETUP_V12();
    printf("test_tcg_secured_vendor_reports_peer_error...\n");
    ASSERT_SUCCESS(test_tcg_setup_session(ctx, &peer));
    ASSERT_SUCCESS(wolfSPDM_SetIO(ctx, test_tcg_peer_error_io, &peer));

    ASSERT_EQ(wolfSPDM_TCG_VendorCmdSecured(ctx, WOLFSPDM_VDCODE_GET_STS,
        NULL, 0), WOLFSPDM_E_PEER_ERROR, "Secured vendor command rejection");
    ASSERT_EQ(wolfSPDM_GetLastPeerError(ctx), SPDM_ERROR_BUSY,
        "Secured vendor command peer error code");

    wolfSPDM_Free(&peer);
    TEST_CTX_FREE();
    TEST_PASS();
}

typedef struct TEST_TCG_VENDOR_REPLY {
    WOLFSPDM_CTX* peer;
    const char* vdCode;
} TEST_TCG_VENDOR_REPLY;

static int test_tcg_vendor_reply_io(WOLFSPDM_CTX* ctx, const byte* txBuf,
    word32 txSz, byte* rxBuf, word32* rxSz, void* userCtx)
{
    const TEST_TCG_VENDOR_REPLY* reply = (const TEST_TCG_VENDOR_REPLY*)userCtx;
    byte msg[WOLFSPDM_VENDOR_BUF_SZ];
    int sz;

    sz = wolfSPDM_BuildVendorDefined(ctx->spdmVersion, reply->vdCode,
        NULL, 0, msg, sizeof(msg));
    if (sz < 0) {
        return sz;
    }
    msg[1] = SPDM_TEST_VENDOR_DEFINED_RSP;
    return test_tcg_reply(txBuf, txSz, rxBuf, rxSz, reply->peer,
        msg, (word32)sz);
}

static int test_tcg_clear_vendor_ack(void)
{
    TEST_TCG_VENDOR_REPLY reply = { NULL, WOLFSPDM_VDCODE_GET_STS };
    TEST_CTX_SETUP_V12();

    printf("test_tcg_clear_vendor_ack...\n");
    ASSERT_SUCCESS(wolfSPDM_SetMode(ctx, WOLFSPDM_MODE_TCG));
    ASSERT_SUCCESS(wolfSPDM_SetIO(ctx, test_tcg_vendor_reply_io, &reply));
    ASSERT_SUCCESS(wolfSPDM_TCG_VendorCmdClear(ctx, reply.vdCode, NULL, 0,
        NULL));
    ASSERT_EQ(wolfSPDM_TCG_VendorCmdClear(ctx, WOLFSPDM_VDCODE_GET_PUBK,
        NULL, 0, NULL), WOLFSPDM_E_PEER_ERROR, "Unrelated reply is rejected");
    TEST_CTX_FREE();
    TEST_PASS();
}

static int test_tcg_secured_vendor_ack(void)
{
    WOLFSPDM_CTX peer;
    TEST_TCG_VENDOR_REPLY reply = { &peer, WOLFSPDM_VDCODE_GET_STS };
    TEST_CTX_SETUP_V12();

    printf("test_tcg_secured_vendor_ack...\n");
    ASSERT_SUCCESS(test_tcg_setup_session(ctx, &peer));
    ASSERT_SUCCESS(wolfSPDM_SetIO(ctx, test_tcg_vendor_reply_io, &reply));
    ASSERT_SUCCESS(wolfSPDM_TCG_VendorCmdSecured(ctx, reply.vdCode, NULL, 0));
    ASSERT_EQ(wolfSPDM_TCG_VendorCmdSecured(ctx, WOLFSPDM_VDCODE_GET_PUBK,
        NULL, 0), WOLFSPDM_E_PEER_ERROR, "Unrelated reply is rejected");

    reply.vdCode = WOLFSPDM_VDCODE_TPM2_CMD;
    ASSERT_SUCCESS(wolfSPDM_TCG_VendorCmdSecured(ctx,
        WOLFSPDM_VDCODE_TPM2_CMD, NULL, 0));
    ASSERT_SUCCESS(wolfSPDM_TCG_VendorCmdSecured(ctx,
        WOLFSPDM_VDCODE_TPM2CMD0, NULL, 0));
    ASSERT_SUCCESS(wolfSPDM_TCG_VendorCmdSecured(ctx,
        WOLFSPDM_VDCODE_TPM2CMD4, NULL, 0));
    ASSERT_EQ(wolfSPDM_TCG_VendorCmdSecured(ctx, WOLFSPDM_VDCODE_GET_STS,
        NULL, 0), WOLFSPDM_E_PEER_ERROR, "TPM reply only answers TPM codes");
    wolfSPDM_Free(&peer);
    TEST_CTX_FREE();
    TEST_PASS();
}

static int test_tcg_record_padding(void)
{
    static byte msg[WOLFSPDM_XFER_MSG_SIZE];
    static byte out[WOLFSPDM_XFER_MSG_SIZE];
    static byte enc[WOLFSPDM_XFER_MSG_SIZE + WOLFSPDM_AEAD_OVERHEAD];
    WOLFSPDM_CTX peer;
    word32 maxSz = (word32)sizeof(msg);
    word32 i, encSz, outSz;
    TEST_CTX_SETUP_V12();

    printf("test_tcg_record_padding...\n");
    ASSERT_SUCCESS(test_tcg_setup_session(ctx, &peer));
    XMEMCPY(peer.rspDataKey, ctx->reqDataKey, sizeof(peer.rspDataKey));
    XMEMCPY(peer.rspDataIv, ctx->reqDataIv, sizeof(peer.rspDataIv));
    XMEMSET(msg, 0x5A, sizeof(msg));
    /* The record Length field is 16 bits */
    if (maxSz > 0xFFF0U - WOLFSPDM_AEAD_TAG_SIZE - 3U) {
        maxSz = 0xFFF0U - WOLFSPDM_AEAD_TAG_SIZE - 3U;
    }

    /* Every alignment, for the smallest and the largest messages */
    for (i = 0; i < 32; i++) {
        word32 msgSz = (i < 16) ? i + 1 : maxSz - (i - 16);
        word32 cipherSz;

        encSz = (word32)sizeof(enc);
        ASSERT_SUCCESS(wolfSPDM_EncryptInternal(ctx, msg, msgSz, enc, &encSz));
        cipherSz = encSz - 14 - WOLFSPDM_AEAD_TAG_SIZE;
        ASSERT_EQ(cipherSz % 16, 0, "Record is a multiple of 16");
        TEST_ASSERT(cipherSz > 2 + msgSz && cipherSz <= 2 + msgSz + 16,
            "Record carries 1 to 16 bytes of padding");
        outSz = (word32)sizeof(out);
        ASSERT_SUCCESS(wolfSPDM_DecryptInternal(&peer, enc, encSz, out,
            &outSz));
        ASSERT_EQ(outSz, msgSz, "Message size without padding");
        ASSERT_EQ(XMEMCMP(out, msg, msgSz), 0, "Message content");
    }

    wolfSPDM_Free(&peer);
    TEST_CTX_FREE();
    TEST_PASS();
}

static int test_tcg_connect_requires_responder_key(void)
{
    int rc;
    TEST_CTX_SETUP();

    printf("test_tcg_connect_requires_responder_key...\n");

    ctx->mode = WOLFSPDM_MODE_NUVOTON;
    ASSERT_SUCCESS(wolfSPDM_SetIO(ctx, dummy_io_cb, NULL));
    rc = wolfSPDM_ConnectTCG(ctx);
    ASSERT_EQ(rc, WOLFSPDM_E_BAD_STATE,
        "identity connection must require a responder key");

    TEST_CTX_FREE();
    TEST_PASS();
}

/* I/O callback that returns a TCG response with msgSize < TCG_HEADER_SIZE */
static int tcg_underflow_io_cb(WOLFSPDM_CTX* ctx, const byte* txBuf, word32 txSz,
    byte* rxBuf, word32* rxSz, void* userCtx)
{
    (void)ctx; (void)txBuf; (void)txSz; (void)userCtx;
    /* Return a 20-byte TCG response with msgSize field = 5 (< 16) */
    if (*rxSz < 20) return -1;
    memset(rxBuf, 0, 20);
    SPDM_Set16BE(rxBuf, 0x8101);     /* tag: clear SPDM */
    SPDM_Set32BE(rxBuf + 2, 5);      /* msgSize = 5 (underflow!) */
    *rxSz = 20;
    return 0;
}

static int test_tcg_underflow(void)
{
    byte txBuf[32];
    byte rxBuf[32];
    word32 rxSz = sizeof(rxBuf);
    int rc;
    TEST_CTX_SETUP();

    printf("test_tcg_underflow...\n");

    /* wolfSPDM_SetMode is vendor-gated; set field directly so the TCG path
     * runs in vendor-neutral builds too. */
#ifdef WOLFSPDM_NUVOTON
    wolfSPDM_SetMode(ctx, WOLFSPDM_MODE_NUVOTON);
#elif defined(WOLFSPDM_NATIONS)
    wolfSPDM_SetMode(ctx, WOLFSPDM_MODE_NATIONS);
#else
    ctx->mode = WOLFSPDM_MODE_NUVOTON;
#endif
    wolfSPDM_SetIO(ctx, tcg_underflow_io_cb, NULL);

    txBuf[0] = 0x10;
    txBuf[1] = SPDM_GET_VERSION;
    txBuf[2] = 0x00;
    txBuf[3] = 0x00;

    rc = wolfSPDM_SendReceive(ctx, txBuf, 4, rxBuf, &rxSz);
    ASSERT_EQ(rc, WOLFSPDM_E_BUFFER_SMALL,
        "msgSize < 16 must return BUFFER_SMALL");

    TEST_CTX_FREE();
    TEST_PASS();
}
#endif /* WOLFSPDM_TCG */

#ifdef WOLFSPDM_NATIONS
static int test_nations_mode(void)
{
    int rc;
    TEST_CTX_SETUP();

    printf("test_nations_mode...\n");

    /* Test Nations mode can be set */
    rc = wolfSPDM_SetMode(ctx, WOLFSPDM_MODE_NATIONS);
    ASSERT_SUCCESS(rc);
    ASSERT_EQ(wolfSPDM_GetMode(ctx), WOLFSPDM_MODE_NATIONS,
        "Mode should be NATIONS");

    /* Verify TCG fields initialized */
    ASSERT_EQ(wolfSPDM_GetConnectionHandle(ctx), 0,
        "connectionHandle should be 0");
    ASSERT_EQ(wolfSPDM_GetFipsIndicator(ctx), WOLFSPDM_FIPS_NON_FIPS,
        "fipsIndicator should be NON_FIPS");

    /* Test Nations PSK mode can be set */
    rc = wolfSPDM_SetMode(ctx, WOLFSPDM_MODE_NATIONS_PSK);
    ASSERT_SUCCESS(rc);
    ASSERT_EQ(wolfSPDM_GetMode(ctx), WOLFSPDM_MODE_NATIONS_PSK,
        "Mode should be NATIONS_PSK");

    TEST_CTX_FREE();
    TEST_PASS();
}

static int test_nations_psk_set(void)
{
    int rc;
    byte psk[48];
    byte hint[] = "test_hint";
    TEST_CTX_SETUP();

    printf("test_nations_psk_set...\n");

    memset(psk, 0xAB, sizeof(psk));

    /* NULL args */
    rc = wolfSPDM_SetPSK(NULL, psk, sizeof(psk), NULL, 0);
    ASSERT_EQ(rc, WOLFSPDM_E_INVALID_ARG, "NULL ctx should fail");
    rc = wolfSPDM_SetPSK(ctx, NULL, sizeof(psk), NULL, 0);
    ASSERT_EQ(rc, WOLFSPDM_E_INVALID_ARG, "NULL psk should fail");
    rc = wolfSPDM_SetPSK(ctx, psk, 0, NULL, 0);
    ASSERT_EQ(rc, WOLFSPDM_E_INVALID_ARG, "Zero pskSz should fail");

    /* Valid PSK without hint */
    rc = wolfSPDM_SetPSK(ctx, psk, sizeof(psk), NULL, 0);
    ASSERT_SUCCESS(rc);
    ASSERT_EQ(ctx->pskSz, sizeof(psk), "pskSz should be 48");
    ASSERT_EQ(ctx->pskHintSz, 0, "hintSz should be 0");

    /* Valid PSK with hint */
    rc = wolfSPDM_SetPSK(ctx, psk, sizeof(psk), hint, sizeof(hint) - 1);
    ASSERT_SUCCESS(rc);
    ASSERT_EQ(ctx->pskHintSz, sizeof(hint) - 1, "hintSz mismatch");

    /* A shorter replacement leaves nothing of the longer PSK behind */
    rc = wolfSPDM_SetPSK(ctx, psk, 16, NULL, 0);
    ASSERT_SUCCESS(rc);
    ASSERT_EQ(ctx->psk[16], 0, "old PSK tail wiped");
    ASSERT_EQ(ctx->psk[sizeof(psk) - 1], 0, "old PSK tail wiped");

    TEST_CTX_FREE();
    TEST_PASS();
}

static int test_nations_psk_kdf(void)
{
    int rc;
    byte psk[48];
    byte th1[WOLFSPDM_HASH_SIZE];
    byte zeros[WOLFSPDM_PSK_MAX_SIZE];
    TEST_CTX_SETUP_V12();

    printf("test_nations_psk_kdf...\n");

    memset(psk, 0xCD, sizeof(psk));
    memset(th1, 0xEF, sizeof(th1));
    memset(zeros, 0, sizeof(zeros));

    /* Set PSK */
    rc = wolfSPDM_SetPSK(ctx, psk, sizeof(psk), NULL, 0);
    ASSERT_SUCCESS(rc);

    /* Derive handshake keys from PSK */
    rc = wolfSPDM_DeriveHandshakeKeysPsk(ctx, th1);
    ASSERT_SUCCESS(rc);

    /* Verify PSK was scrubbed */
    ASSERT_EQ(ctx->pskSz, 0, "pskSz should be 0 after derivation");
    ASSERT_EQ(memcmp(ctx->psk, zeros, WOLFSPDM_PSK_MAX_SIZE), 0,
        "PSK not zeroed after derivation");

    /* Verify handshake secret was derived (non-zero) */
    ASSERT_NE(memcmp(ctx->handshakeSecret, zeros, sizeof(ctx->handshakeSecret)), 0,
        "handshakeSecret should be non-zero");

    /* Verify finished keys were derived (non-zero) */
    ASSERT_NE(memcmp(ctx->reqFinishedKey, zeros, sizeof(ctx->reqFinishedKey)), 0,
        "reqFinishedKey should be non-zero");

    TEST_CTX_FREE();
    TEST_PASS();
}

static int test_nations_psk_message_format(void)
{
    int rc;
    byte psk[48];
    byte buf[128];
    word32 bufSz = sizeof(buf);
    TEST_CTX_SETUP_V12();

    printf("test_nations_psk_message_format...\n");

    memset(psk, 0xAA, sizeof(psk));
    rc = wolfSPDM_SetPSK(ctx, psk, sizeof(psk), NULL, 0);
    ASSERT_SUCCESS(rc);

    /* Build PSK_EXCHANGE */
    rc = wolfSPDM_BuildPskExchange(ctx, buf, &bufSz);
    ASSERT_SUCCESS(rc);

    /* Verify header */
    ASSERT_EQ(buf[0], SPDM_VERSION_12, "Version should be 0x12");
    ASSERT_EQ(buf[1], SPDM_PSK_EXCHANGE, "Code should be PSK_EXCHANGE");

    /* ReqSessionID at offset 4-5 */
    ASSERT_EQ(SPDM_Get16LE(&buf[4]), ctx->reqSessionId,
        "ReqSessionID mismatch");

    /* PSKHintLength at offset 6-7 should be 0 (no hint) */
    ASSERT_EQ(SPDM_Get16LE(&buf[6]), 0, "PSKHintLen should be 0");

    /* RequesterContextLength at offset 8-9 should be 32 */
    ASSERT_EQ(SPDM_Get16LE(&buf[8]), WOLFSPDM_RANDOM_SIZE,
        "ReqCtxLen should be 32");

    TEST_CTX_FREE();
    TEST_PASS();
}
#endif /* WOLFSPDM_NATIONS */

#ifdef WOLFSPDM_INFINEON
/* Mock responder for the Infineon vendor commands. It records the VdCode and
 * payload the requester sent so a test can assert the wire form, and replies
 * with a caller-supplied payload so short and unexpected GET_STS_ responses
 * are reachable without a part. */
typedef struct INFINEON_IO_CTX {
    const byte* rspPayload;
    word32      rspPayloadSz;
    int         failIo;
    char        reqVdCode[WOLFSPDM_VDCODE_LEN + 1];
    byte        reqPayload[160];
    word32      reqPayloadSz;
    int         calls;
} INFINEON_IO_CTX;

static int infineon_io_cb(WOLFSPDM_CTX* ctx, const byte* txBuf,
    word32 txSz, byte* rxBuf, word32* rxSz, void* userCtx)
{
    INFINEON_IO_CTX* ioCtx = (INFINEON_IO_CTX*)userCtx;
    byte spdmRsp[WOLFSPDM_VENDOR_BUF_SZ];
    word32 totalSz;
    int spdmRspSz;

    if (ctx == NULL || rxBuf == NULL || rxSz == NULL || ioCtx == NULL) {
        return -1;
    }
    ioCtx->calls++;
    if (ioCtx->failIo) {
        return -1;
    }

    /* The requester wraps every clear message in a TCG header. */
    if (txSz <= WOLFSPDM_TCG_HEADER_SIZE) {
        return -1;
    }
    ioCtx->reqPayloadSz = sizeof(ioCtx->reqPayload);
    if (wolfSPDM_ParseVendorDefined(txBuf + WOLFSPDM_TCG_HEADER_SIZE,
            txSz - WOLFSPDM_TCG_HEADER_SIZE, ioCtx->reqVdCode,
            ioCtx->reqPayload, &ioCtx->reqPayloadSz) < 0) {
        return -1;
    }

    spdmRspSz = wolfSPDM_BuildVendorDefined(SPDM_VERSION_13,
        ioCtx->reqVdCode, ioCtx->rspPayload, ioCtx->rspPayloadSz,
        spdmRsp, sizeof(spdmRsp));
    if (spdmRspSz < 0) {
        return -1;
    }
    spdmRsp[1] = SPDM_TEST_VENDOR_DEFINED_RSP;

    totalSz = WOLFSPDM_TCG_HEADER_SIZE + (word32)spdmRspSz;
    if (*rxSz < totalSz) {
        return -1;
    }
    wolfSPDM_WriteTcgHeader(rxBuf, WOLFSPDM_TCG_TAG_CLEAR, totalSz,
        ctx->connectionHandle, ctx->fipsIndicator);
    XMEMCPY(rxBuf + WOLFSPDM_TCG_HEADER_SIZE, spdmRsp, (word32)spdmRspSz);
    *rxSz = totalSz;

    return 0;
}

static int test_infineon_get_status(void)
{
    /* TCG Table 15: SpecMajor, SpecMinor, PSKSet, SPDMOnly */
    static const byte stsClear[4]   = { 0x01, 0x00, 0x00, 0x00 };
    static const byte stsSet[4]     = { 0x01, 0x00, 0x01, 0x01 };
    static const byte stsPending[4] = { 0x01, 0x00, 0x01, 0x81 };
    static const byte stsShort[3]   = { 0x01, 0x00, 0x01 };
    WOLFSPDM_INFINEON_STATUS status;
    INFINEON_IO_CTX ioCtx;
    int rc;
    TEST_CTX_SETUP();

    printf("test_infineon_get_status...\n");

    XMEMSET(&ioCtx, 0, sizeof(ioCtx));
    ASSERT_SUCCESS(wolfSPDM_SetMode(ctx, WOLFSPDM_MODE_TCG));
    ASSERT_SUCCESS(wolfSPDM_SetIO(ctx, infineon_io_cb, &ioCtx));

    rc = wolfSPDM_Infineon_GetStatus(NULL, &status);
    ASSERT_EQ(rc, WOLFSPDM_E_INVALID_ARG, "NULL ctx must be refused");
    rc = wolfSPDM_Infineon_GetStatus(ctx, NULL);
    ASSERT_EQ(rc, WOLFSPDM_E_INVALID_ARG, "NULL status must be refused");

    ioCtx.rspPayload = stsClear;
    ioCtx.rspPayloadSz = sizeof(stsClear);
    ASSERT_SUCCESS(wolfSPDM_Infineon_GetStatus(ctx, &status));
    ASSERT_EQ(XMEMCMP(ioCtx.reqVdCode, WOLFSPDM_VDCODE_GET_STS,
        WOLFSPDM_VDCODE_LEN), 0, "request VdCode must be GET_STS_");
    ASSERT_EQ(ioCtx.reqPayloadSz, 0, "GET_STS_ carries no payload");
    ASSERT_EQ(status.pskProvisioned, 0, "PSKSet 0 means not provisioned");
    ASSERT_EQ(status.spdmOnlyLocked, 0, "SPDMOnly 0 means unlocked");
    ASSERT_EQ(status.spdmOnlyPending, 0, "SPDMOnly 0 is not pending");

    ioCtx.rspPayload = stsSet;
    ioCtx.rspPayloadSz = sizeof(stsSet);
    ASSERT_SUCCESS(wolfSPDM_Infineon_GetStatus(ctx, &status));
    ASSERT_EQ(status.pskProvisioned, 1, "PSKSet 1 means provisioned");
    ASSERT_EQ(status.spdmOnlyLocked, 1, "SPDMOnly 1 means locked");
    ASSERT_EQ(status.spdmOnlyPending, 0, "SPDMOnly 1 is not pending");

    /* 0x81 is locked AND pending disable, not a third state */
    ioCtx.rspPayload = stsPending;
    ioCtx.rspPayloadSz = sizeof(stsPending);
    ASSERT_SUCCESS(wolfSPDM_Infineon_GetStatus(ctx, &status));
    ASSERT_EQ(status.spdmOnlyLocked, 1, "SPDMOnly 0x81 is still locked");
    ASSERT_EQ(status.spdmOnlyPending, 1, "SPDMOnly 0x81 is pending");

    /* A truncated report must not be read as a cleared status */
    XMEMSET(&status, 0xFF, sizeof(status));
    ioCtx.rspPayload = stsShort;
    ioCtx.rspPayloadSz = sizeof(stsShort);
    rc = wolfSPDM_Infineon_GetStatus(ctx, &status);
    ASSERT_EQ(rc, WOLFSPDM_E_FRAMING, "short GET_STS_ must be refused");
    ASSERT_EQ(status.pskProvisioned, 0, "status must be cleared on failure");
    ASSERT_EQ(status.spdmOnlyLocked, 0, "status must be cleared on failure");

    ioCtx.failIo = 1;
    rc = wolfSPDM_Infineon_GetStatus(ctx, &status);
    ASSERT_EQ(rc, WOLFSPDM_E_IO_FAIL, "transport failure must propagate");

    TEST_CTX_FREE();
    TEST_PASS();
}

static int test_infineon_set_only_mode(void)
{
    INFINEON_IO_CTX ioCtx;
    int rc;
    TEST_CTX_SETUP();

    printf("test_infineon_set_only_mode...\n");

    XMEMSET(&ioCtx, 0, sizeof(ioCtx));
    ASSERT_SUCCESS(wolfSPDM_SetMode(ctx, WOLFSPDM_MODE_TCG));
    ASSERT_SUCCESS(wolfSPDM_SetIO(ctx, infineon_io_cb, &ioCtx));

    rc = wolfSPDM_Infineon_SetOnlyMode(NULL, 1);
    ASSERT_EQ(rc, WOLFSPDM_E_INVALID_ARG, "NULL ctx must be refused");

    /* SPDMONLY travels in a secured record, so it needs a session first */
    rc = wolfSPDM_Infineon_SetOnlyMode(ctx, 1);
    ASSERT_EQ(rc, WOLFSPDM_E_NOT_CONNECTED,
        "SPDMONLY before a session must be refused");
    ASSERT_EQ(ioCtx.calls, 0, "nothing may go on the wire unconnected");

    TEST_CTX_FREE();
    TEST_PASS();
}

#endif /* WOLFSPDM_INFINEON */

#ifndef WOLFSPDM_NO_MCTP
static int test_decrypt_overflow(void)
{
    /* Static to avoid 4KB+ on stack; cipherLen must exceed
     * sizeof(decrypted) = WOLFSPDM_XFER_MSG_SIZE + WOLFSPDM_SECURED_PAD */
    static byte enc[8 + WOLFSPDM_XFER_MSG_SIZE + WOLFSPDM_SECURED_PAD + 2 +
        WOLFSPDM_AEAD_TAG_SIZE];
    byte plain[64];
    word32 plainSz = sizeof(plain);
    int rc;
    TEST_CTX_SETUP_V12();

    printf("test_decrypt_overflow...\n");

    ctx->sessionId = 0x00010001;
    ctx->rspSeqNum = 0;
    memset(ctx->rspDataKey, 0x42, sizeof(ctx->rspDataKey));
    memset(ctx->rspDataIv, 0x42, sizeof(ctx->rspDataIv));

    /* MCTP header: cipherLen two bytes past the decrypt buffer */
    memset(enc, 0, sizeof(enc));
    SPDM_Set32LE(&enc[0], ctx->sessionId);
    SPDM_Set16LE(&enc[4], 0x0000);
    SPDM_Set16LE(&enc[6], (word16)(sizeof(enc) - 8));

    rc = wolfSPDM_DecryptInternal(ctx, enc, sizeof(enc), plain, &plainSz);
    ASSERT_EQ(rc, WOLFSPDM_E_BUFFER_SMALL, "Overflow cipherLen must be caught");

    TEST_CTX_FREE();
    TEST_PASS();
}
#endif

static int test_oob_read_error(void)
{
    byte shortErr[2] = {0x12, SPDM_ERROR};
    byte fullErr[4] = {0x12, SPDM_ERROR, 0x06, 0x00};
    int rc;
    TEST_CTX_SETUP_V12();

    printf("test_oob_read_error...\n");

    ctx->lastPeerErrorCode = SPDM_ERROR_BUSY;
    rc = wolfSPDM_ParseFinishRsp(ctx, fullErr, sizeof(fullErr));
    ASSERT_EQ(rc, WOLFSPDM_E_PEER_ERROR, "Should return peer error");
    ASSERT_EQ(wolfSPDM_GetLastPeerError(ctx), fullErr[2],
        "FINISH should record the peer error code");

    rc = wolfSPDM_ParseFinishRsp(ctx, shortErr, sizeof(shortErr));
    ASSERT_EQ(rc, WOLFSPDM_E_INVALID_ARG, "Short buffer should fail");

    TEST_CTX_FREE();
    TEST_PASS();
}

static int test_constant_time_hmac(void)
{
    byte finishedKey[WOLFSPDM_HASH_SIZE];
    byte thHash[WOLFSPDM_HASH_SIZE];
    byte verifyData[WOLFSPDM_HASH_SIZE];
    byte fakeVerify[WOLFSPDM_HASH_SIZE];
    byte goodVerify[WOLFSPDM_HASH_SIZE];
    word32 i;
    int diff;

    printf("test_constant_time_hmac...\n");

    memset(finishedKey, 0xAB, sizeof(finishedKey));
    memset(thHash, 0xCD, sizeof(thHash));
    ASSERT_SUCCESS(wolfSPDM_ComputeVerifyData(finishedKey, thHash, verifyData));

    /* 1-byte difference must be detected */
    memcpy(fakeVerify, verifyData, sizeof(fakeVerify));
    fakeVerify[WOLFSPDM_HASH_SIZE - 1] ^= 0x01;

    diff = 0;
    for (i = 0; i < WOLFSPDM_HASH_SIZE; i++)
        diff |= verifyData[i] ^ fakeVerify[i];
    ASSERT_NE(diff, 0, "Should detect 1-byte diff");

    /* Identical must pass */
    ASSERT_SUCCESS(wolfSPDM_ComputeVerifyData(finishedKey, thHash, goodVerify));
    diff = 0;
    for (i = 0; i < WOLFSPDM_HASH_SIZE; i++)
        diff |= verifyData[i] ^ goodVerify[i];
    ASSERT_EQ(diff, 0, "Identical data should match");

    TEST_PASS();
}

static int test_setdebug_truncation(void)
{
    TEST_CTX_SETUP();

    printf("test_setdebug_truncation...\n");

    wolfSPDM_SetDebug(ctx, 2);
    ASSERT_EQ(ctx->flags.debug, 1, "debug=2 should be 1");

    wolfSPDM_SetDebug(ctx, 0);
    ASSERT_EQ(ctx->flags.debug, 0, "debug=0 should be 0");

    wolfSPDM_SetDebug(ctx, 255);
    ASSERT_EQ(ctx->flags.debug, 1, "debug=255 should be 1");

    TEST_CTX_FREE();
    TEST_PASS();
}

static int test_key_zeroing(void)
{
    byte zeros[WOLFSPDM_HASH_SIZE];
    byte zeroKey[WOLFSPDM_AEAD_KEY_SIZE];
    byte zeroIv[WOLFSPDM_AEAD_IV_SIZE];
    TEST_CTX_SETUP_V12();

    printf("test_key_zeroing...\n");

    memset(zeros, 0, sizeof(zeros));
    memset(zeroKey, 0, sizeof(zeroKey));
    memset(zeroIv, 0, sizeof(zeroIv));

    /* Fill key material with non-zero data */
    memset(ctx->reqDataKey, 0xAA, sizeof(ctx->reqDataKey));
    memset(ctx->rspDataKey, 0xBB, sizeof(ctx->rspDataKey));
    memset(ctx->reqDataIv, 0xCC, sizeof(ctx->reqDataIv));
    memset(ctx->rspDataIv, 0xDD, sizeof(ctx->rspDataIv));
    memset(ctx->reqHsSecret, 0x11, sizeof(ctx->reqHsSecret));
    memset(ctx->rspHsSecret, 0x22, sizeof(ctx->rspHsSecret));
    memset(ctx->reqFinishedKey, 0x33, sizeof(ctx->reqFinishedKey));
    memset(ctx->rspFinishedKey, 0x44, sizeof(ctx->rspFinishedKey));
    memset(ctx->handshakeSecret, 0x55, sizeof(ctx->handshakeSecret));
    memset(ctx->sharedSecret, 0x66, sizeof(ctx->sharedSecret));
    memset(ctx->th1, 0x77, sizeof(ctx->th1));
    memset(ctx->th2, 0x88, sizeof(ctx->th2));
    ctx->sharedSecretSz = WOLFSPDM_ECC_KEY_SIZE;

    ctx->state = WOLFSPDM_STATE_CONNECTED;
    ctx->sessionId = 0x00010001;
    ctx->ioCb = dummy_io_cb;

    wolfSPDM_Disconnect(ctx);

    ASSERT_EQ(memcmp(ctx->reqDataKey, zeroKey, sizeof(ctx->reqDataKey)), 0,
        "reqDataKey not zeroed");
    ASSERT_EQ(memcmp(ctx->rspDataKey, zeroKey, sizeof(ctx->rspDataKey)), 0,
        "rspDataKey not zeroed");
    ASSERT_EQ(memcmp(ctx->reqDataIv, zeroIv, sizeof(ctx->reqDataIv)), 0,
        "reqDataIv not zeroed");
    ASSERT_EQ(memcmp(ctx->rspDataIv, zeroIv, sizeof(ctx->rspDataIv)), 0,
        "rspDataIv not zeroed");
    ASSERT_EQ(memcmp(ctx->reqHsSecret, zeros, sizeof(ctx->reqHsSecret)), 0,
        "reqHsSecret not zeroed");
    ASSERT_EQ(memcmp(ctx->rspHsSecret, zeros, sizeof(ctx->rspHsSecret)), 0,
        "rspHsSecret not zeroed");
    ASSERT_EQ(memcmp(ctx->reqFinishedKey, zeros, sizeof(ctx->reqFinishedKey)), 0,
        "reqFinishedKey not zeroed");
    ASSERT_EQ(memcmp(ctx->rspFinishedKey, zeros, sizeof(ctx->rspFinishedKey)), 0,
        "rspFinishedKey not zeroed");
    ASSERT_EQ(memcmp(ctx->handshakeSecret, zeros, sizeof(ctx->handshakeSecret)), 0,
        "handshakeSecret not zeroed");
    ASSERT_EQ(memcmp(ctx->sharedSecret, zeros, sizeof(ctx->sharedSecret)), 0,
        "sharedSecret not zeroed");
    ASSERT_EQ(ctx->sharedSecretSz, 0, "sharedSecretSz not zeroed");
    ASSERT_EQ(memcmp(ctx->th1, zeros, sizeof(ctx->th1)), 0,
        "th1 not zeroed");
    ASSERT_EQ(memcmp(ctx->th2, zeros, sizeof(ctx->th2)), 0,
        "th2 not zeroed");

    TEST_CTX_FREE();
    TEST_PASS();
}

/* ===== NEW COVERAGE TESTS ===== */

/* ----- Group A: Public API Coverage ----- */

#ifdef WOLFSPDM_MUTUAL_AUTH
static int test_set_requester_key_pair(void)
{
    byte privKey[48], pubKey[96];
    TEST_CTX_SETUP();
    printf("test_set_requester_key_pair...\n");
    XMEMSET(privKey, 0xAA, sizeof(privKey));
    XMEMSET(pubKey, 0xBB, sizeof(pubKey));

    /* NULL args */
    TEST_ASSERT(wolfSPDM_SetRequesterKeyPair(NULL, privKey, 48, pubKey, 96)
        != WOLFSPDM_SUCCESS, "NULL ctx should fail");
    TEST_ASSERT(wolfSPDM_SetRequesterKeyPair(ctx, NULL, 48, pubKey, 96)
        != WOLFSPDM_SUCCESS, "NULL privKey should fail");
    TEST_ASSERT(wolfSPDM_SetRequesterKeyPair(ctx, privKey, 48, NULL, 96)
        != WOLFSPDM_SUCCESS, "NULL pubKey should fail");

#ifdef ECC_TIMING_RESISTANT
    /* Valid call */
    ASSERT_SUCCESS(wolfSPDM_SetRequesterKeyPair(ctx, privKey, 48, pubKey, 96));
    ASSERT_EQ(ctx->flags.hasReqKeyPair, 1, "hasReqKeyPair not set");
    ASSERT_EQ(ctx->reqPrivKeyLen, 48, "privKey len wrong");
    TEST_ASSERT(memcmp(ctx->reqPrivKey, privKey, 48) == 0, "privKey mismatch");
#else
    /* No signing without timing resistance: the key is not stored */
    ASSERT_EQ(wolfSPDM_SetRequesterKeyPair(ctx, privKey, 48, pubKey, 96),
        WOLFSPDM_E_NOT_AVAILABLE, "key pair must be refused");
    ASSERT_EQ(ctx->flags.hasReqKeyPair, 0, "hasReqKeyPair set");
    ASSERT_EQ(ctx->reqPrivKeyLen, 0, "privKey stored");
#endif

    TEST_CTX_FREE();
    TEST_PASS();
}
#endif

static int test_connect_null_args(void)
{
    TEST_CTX_SETUP();
    printf("test_connect_null_args...\n");

    TEST_ASSERT(wolfSPDM_Connect(NULL) != WOLFSPDM_SUCCESS,
        "NULL ctx should fail");
    /* No ioCb set */
    TEST_ASSERT(wolfSPDM_Connect(ctx) != WOLFSPDM_SUCCESS,
        "No IO should fail");

    TEST_CTX_FREE();
    TEST_PASS();
}

static int test_get_version_no_io(void)
{
    TEST_CTX_SETUP();
    printf("test_get_version_no_io...\n");
    TEST_ASSERT(wolfSPDM_GetVersion(NULL) != WOLFSPDM_SUCCESS,
        "NULL ctx should fail");
    TEST_ASSERT(wolfSPDM_GetVersion(ctx) != WOLFSPDM_SUCCESS,
        "No IO should fail");
    TEST_CTX_FREE();
    TEST_PASS();
}

#ifndef WOLFSPDM_NO_MCTP
static const byte test_version_reply[] = {
    SPDM_VERSION_10, SPDM_VERSION, 0, 0, 0, 1, 0, SPDM_VERSION_12
};

static int test_version_restart_io(WOLFSPDM_CTX* ctx, const byte* txBuf,
    word32 txSz, byte* rxBuf, word32* rxSz, void* userCtx)
{
    (void)ctx;
    (void)userCtx;
    if (txSz != 4 || txBuf[1] != SPDM_GET_VERSION ||
            *rxSz < sizeof(test_version_reply)) {
        return -1;
    }
    XMEMCPY(rxBuf, test_version_reply, sizeof(test_version_reply));
    *rxSz = sizeof(test_version_reply);
    return 0;
}

static int test_version_min_transfer_io(WOLFSPDM_CTX* ctx, const byte* txBuf,
    word32 txSz, byte* rxBuf, word32* rxSz, void* userCtx)
{
    const word32 count = (SPDM_MIN_DATA_TRANSFER_SIZE - 6) / 2;
    word32 i;

    (void)ctx;
    (void)userCtx;
    if (txSz != 4 || txBuf[1] != SPDM_GET_VERSION ||
            *rxSz < SPDM_MIN_DATA_TRANSFER_SIZE) {
        return -1;
    }

    XMEMSET(rxBuf, 0, SPDM_MIN_DATA_TRANSFER_SIZE);
    rxBuf[0] = SPDM_VERSION_10;
    rxBuf[1] = SPDM_VERSION;
    rxBuf[5] = (byte)count;
    for (i = 0; i < count; i++) {
        rxBuf[6 + i * 2] = (byte)((i % 4) << 4);
        rxBuf[7 + i * 2] = (byte)(SPDM_VERSION_10 + i / 4);
    }
    *rxSz = SPDM_MIN_DATA_TRANSFER_SIZE;
    return 0;
}

static int test_get_version_accepts_minimum_transfer(void)
{
    TEST_CTX_SETUP();

    printf("test_get_version_accepts_minimum_transfer...\n");
    ASSERT_SUCCESS(wolfSPDM_SetIO(ctx, test_version_min_transfer_io, NULL));
    ASSERT_SUCCESS(wolfSPDM_GetVersion(ctx));
    ASSERT_EQ(ctx->spdmVersion, WOLFSPDM_MAX_SPDM_VERSION,
        "Negotiate the highest supported version");
    TEST_CTX_FREE();
    TEST_PASS();
}

static int test_get_version_restarts_connection(void)
{
    static const byte zero[WOLFSPDM_AEAD_KEY_SIZE];
    static const byte previous[] = { SPDM_VERSION_12, SPDM_FINISH, 0, 0 };
    TEST_CTX_SETUP_V12();

    printf("test_get_version_restarts_connection...\n");
    ctx->state = WOLFSPDM_STATE_CONNECTED;
    ctx->sessionId = 0x00020001;
    ctx->reqSeqNum = 3;
    ctx->rspSeqNum = 2;
    XMEMSET(ctx->reqDataKey, 0x5A, sizeof(ctx->reqDataKey));
#ifndef WOLFSPDM_NO_CERT
    ctx->vcaLen = sizeof(previous);
    ctx->certChainLen = sizeof(previous);
    ASSERT_SUCCESS(wolfSPDM_SetResponderPubKey(ctx, test_rsp_leaf_pub,
        sizeof(test_rsp_leaf_pub)));
    ctx->flags.rspKeyFromCert = 1;
#endif
    ASSERT_SUCCESS(wolfSPDM_TranscriptAdd(ctx, previous, sizeof(previous)));
    ASSERT_SUCCESS(wolfSPDM_SetIO(ctx, test_version_restart_io, NULL));
    ASSERT_SUCCESS(wolfSPDM_GetVersion(ctx));
    ASSERT_EQ(ctx->state, WOLFSPDM_STATE_VERSION, "Fresh VERSION state");
    ASSERT_EQ(ctx->transcriptLen, (word32)(4 + sizeof(test_version_reply)),
        "Transcript should contain the fresh VERSION exchange");
    ASSERT_EQ(ctx->transcript[1], SPDM_GET_VERSION, "Fresh transcript start");
    ASSERT_EQ(XMEMCMP(ctx->transcript + 4, test_version_reply,
        sizeof(test_version_reply)), 0, "Fresh transcript reply");
    ASSERT_EQ(ctx->sessionId, 0, "Previous session must be retired");
    ASSERT_EQ(ctx->reqSeqNum, 0, "Previous request sequence must be reset");
    ASSERT_EQ(ctx->rspSeqNum, 0, "Previous response sequence must be reset");
    ASSERT_EQ(XMEMCMP(ctx->reqDataKey, zero, sizeof(ctx->reqDataKey)), 0,
        "Previous traffic key must be retired");
#ifndef WOLFSPDM_NO_CERT
    ASSERT_EQ(ctx->vcaLen, 0, "Prior VCA length must be cleared");
    ASSERT_EQ(ctx->certChainLen, 0, "Prior certificate chain must be cleared");
    ASSERT_EQ(ctx->flags.hasRspPubKey, 0, "Prior leaf key must be invalidated");
    ASSERT_SUCCESS(wolfSPDM_SetResponderPubKey(ctx, test_rsp_leaf_pub,
        sizeof(test_rsp_leaf_pub)));
    ASSERT_SUCCESS(wolfSPDM_GetVersion(ctx));
    ASSERT_EQ(ctx->flags.hasRspPubKey, 1, "The configured pin must survive");
    ASSERT_EQ(XMEMCMP(ctx->rspPubKey, test_rsp_leaf_pub,
        sizeof(test_rsp_leaf_pub)), 0, "The configured pin must stay intact");
#endif

    TEST_CTX_FREE();
    TEST_PASS();
}
#endif /* !WOLFSPDM_NO_MCTP */

static int test_key_exchange_no_io(void)
{
    TEST_CTX_SETUP();
    printf("test_key_exchange_no_io...\n");
    TEST_ASSERT(wolfSPDM_KeyExchange(NULL) != WOLFSPDM_SUCCESS,
        "NULL ctx should fail");
    TEST_ASSERT(wolfSPDM_KeyExchange(ctx) != WOLFSPDM_SUCCESS,
        "No IO should fail");
    TEST_CTX_FREE();
    TEST_PASS();
}

static int test_key_exchange_preserves_transcript_on_io_failure(void)
{
    static const byte transcript[] = { SPDM_VERSION_10, SPDM_GET_VERSION, 0, 0 };
    byte publicKey[WOLFSPDM_ECC_POINT_SIZE];
    word32 xSz = WOLFSPDM_ECC_KEY_SIZE;
    word32 ySz = WOLFSPDM_ECC_KEY_SIZE;
    TEST_CTX_SETUP_V12();

    printf("test_key_exchange_preserves_transcript_on_io_failure...\n");
#ifdef WOLFSPDM_NO_MCTP
    ASSERT_SUCCESS(wolfSPDM_SetMode(ctx, WOLFSPDM_MODE_TCG));
#elif !defined(WOLFSPDM_NO_CERT)
    /* A standard-binding pin is matched against a retrieved chain */
    ctx->certChainLen = WOLFSPDM_CERT_CHAIN_HDR_SZ + 1;
#endif
    ASSERT_SUCCESS(wolfSPDM_GenerateEphemeralKey(ctx));
    ASSERT_SUCCESS(wolfSPDM_ExportEphemeralPubKey(ctx, publicKey, &xSz,
        publicKey + WOLFSPDM_ECC_KEY_SIZE, &ySz));
    ASSERT_SUCCESS(wolfSPDM_SetResponderPubKey(ctx, publicKey,
        sizeof(publicKey)));
    ASSERT_SUCCESS(wolfSPDM_SetIO(ctx, dummy_io_cb, NULL));
    ASSERT_SUCCESS(wolfSPDM_TranscriptAdd(ctx, transcript, sizeof(transcript)));
    ASSERT_EQ(wolfSPDM_KeyExchange(ctx), WOLFSPDM_E_IO_FAIL,
        "Transport failure should be returned");
    ASSERT_EQ(ctx->transcriptLen, (word32)sizeof(transcript),
        "Failed key exchange should preserve the transcript length");
    ASSERT_EQ(XMEMCMP(ctx->transcript, transcript, sizeof(transcript)), 0,
        "Failed key exchange should preserve the transcript bytes");
    TEST_ASSERT(test_handshake_secrets_cleared(ctx),
        "Transport failure releases the handshake keys");

    TEST_CTX_FREE();
    TEST_PASS();
}

static int test_finish_no_io(void)
{
    TEST_CTX_SETUP();
    printf("test_finish_no_io...\n");
    TEST_ASSERT(wolfSPDM_Finish(NULL) != WOLFSPDM_SUCCESS,
        "NULL ctx should fail");
    TEST_ASSERT(wolfSPDM_Finish(ctx) != WOLFSPDM_SUCCESS,
        "No session should fail");
    ctx->state = WOLFSPDM_STATE_CONNECTED;
    ASSERT_EQ(wolfSPDM_Finish(ctx), WOLFSPDM_E_BAD_STATE,
        "FINISH twice");
    ctx->state = WOLFSPDM_STATE_ERROR;
    ASSERT_EQ(wolfSPDM_Finish(ctx), WOLFSPDM_E_BAD_STATE,
        "FINISH after a failure");

    /* No trusted responder key: nothing is sent */
    ctx->state = WOLFSPDM_STATE_INIT;
    wolfSPDM_SetIO(ctx, dummy_io_cb, NULL);
    ASSERT_EQ(wolfSPDM_KeyExchange(ctx), WOLFSPDM_E_BAD_STATE,
        "KEY_EXCHANGE without a responder key");
    TEST_CTX_FREE();
    TEST_PASS();
}

static int test_finish_preserves_transcript_on_io_failure(void)
{
    static const byte transcript[] = { SPDM_VERSION_12, SPDM_KEY_EXCHANGE, 0, 0 };
    byte th1[WOLFSPDM_HASH_SIZE] = {0};
    TEST_CTX_SETUP_V12();

    printf("test_finish_preserves_transcript_on_io_failure...\n");
#ifdef WOLFSPDM_NO_MCTP
    ASSERT_SUCCESS(wolfSPDM_SetMode(ctx, WOLFSPDM_MODE_TCG));
#endif
    ctx->sessionId = 0x00020001;
    ctx->state = WOLFSPDM_STATE_KEY_EX;
    XMEMSET(ctx->sharedSecret, 0x5A, sizeof(ctx->sharedSecret));
    ctx->sharedSecretSz = sizeof(ctx->sharedSecret);
    ASSERT_SUCCESS(wolfSPDM_DeriveHandshakeKeys(ctx, th1));
    ASSERT_SUCCESS(wolfSPDM_SetIO(ctx, dummy_io_cb, NULL));
    ASSERT_SUCCESS(wolfSPDM_TranscriptAdd(ctx, transcript, sizeof(transcript)));
    ASSERT_EQ(wolfSPDM_Finish(ctx), WOLFSPDM_E_IO_FAIL,
        "Transport failure should be returned");
    ASSERT_EQ(ctx->transcriptLen, (word32)sizeof(transcript),
        "Failed FINISH should preserve the transcript length");
    ASSERT_EQ(XMEMCMP(ctx->transcript, transcript, sizeof(transcript)), 0,
        "Failed FINISH should preserve the transcript bytes");
    ASSERT_EQ(ctx->reqSeqNum, 1, "Sealing FINISH consumes a sequence number");

    TEST_CTX_FREE();
    TEST_PASS();
}

static int test_secured_exchange_null_args(void)
{
    byte cmd[4] = {0}, rsp[64];
    word32 rspSz = sizeof(rsp);
    TEST_CTX_SETUP();
    printf("test_secured_exchange_null_args...\n");

    TEST_ASSERT(wolfSPDM_SecuredExchange(NULL, cmd, 4, rsp, &rspSz)
        != WOLFSPDM_SUCCESS, "NULL ctx");
    TEST_ASSERT(wolfSPDM_SecuredExchange(ctx, NULL, 4, rsp, &rspSz)
        != WOLFSPDM_SUCCESS, "NULL cmd");
    TEST_ASSERT(wolfSPDM_SecuredExchange(ctx, cmd, 4, NULL, &rspSz)
        != WOLFSPDM_SUCCESS, "NULL rsp");
    TEST_ASSERT(wolfSPDM_SecuredExchange(ctx, cmd, 4, rsp, NULL)
        != WOLFSPDM_SUCCESS, "NULL rspSz");

    TEST_CTX_FREE();
    TEST_PASS();
}

static int test_disconnect_states(void)
{
    byte cmd[4] = { SPDM_VERSION_12, 0xE8, 0x00, 0x00 };
    byte rsp[16];
    byte err[4] = { SPDM_VERSION_12, SPDM_ERROR, SPDM_ERROR_BUSY, 0x00 };
#ifndef WOLFSPDM_NO_MEAS
    static const byte zeroRecord[WOLFSPDM_MAX_MEAS_RECORD];
#endif
    byte zero[WOLFSPDM_AEAD_KEY_SIZE];
    word32 rspSz = sizeof(rsp);
    TEST_CTX_SETUP();
    printf("test_disconnect_states...\n");

    ASSERT_EQ(wolfSPDM_Disconnect(ctx), WOLFSPDM_E_NOT_CONNECTED,
        "no session to end");
    ASSERT_EQ(wolfSPDM_Disconnect(NULL), WOLFSPDM_E_INVALID_ARG, "NULL ctx");

    /* Nothing is sealed before KEY_EXCHANGE sets up session keys */
    ASSERT_EQ(wolfSPDM_SecuredExchange(ctx, cmd, sizeof(cmd), rsp, &rspSz),
        WOLFSPDM_E_NOT_CONNECTED, "secured message before a session");

    /* A handshake that failed after KEY_EXCHANGE is still wiped */
    XMEMSET(zero, 0, sizeof(zero));
    ctx->state = WOLFSPDM_STATE_ERROR;
    ctx->sessionId = 0x00020001;
    ctx->reqSeqNum = 1;
    XMEMSET(ctx->reqDataKey, 0x11, WOLFSPDM_AEAD_KEY_SIZE);
    XMEMSET(ctx->handshakeSecret, 0x22, WOLFSPDM_HASH_SIZE);
#ifndef WOLFSPDM_NO_CERT
    ctx->dataTransferSize = 3;
#endif
#ifndef WOLFSPDM_NO_MEAS
    ctx->measBlockCount = 2;
    ctx->measRecordLen = sizeof(ctx->measRecord);
    XMEMSET(ctx->measRecord, 0x33, sizeof(ctx->measRecord));
#endif
    ASSERT_EQ(wolfSPDM_SecuredExchange(ctx, cmd, sizeof(cmd), rsp, &rspSz),
        WOLFSPDM_E_NOT_CONNECTED, "secured message after a failure");
    ctx->state = WOLFSPDM_STATE_KEY_EX;
    ASSERT_EQ(wolfSPDM_SecuredExchange(ctx, cmd, sizeof(cmd), rsp, &rspSz),
        WOLFSPDM_E_NOT_CONNECTED, "application request before FINISH");
    ctx->state = WOLFSPDM_STATE_ERROR;
    ASSERT_EQ(wolfSPDM_Disconnect(ctx), WOLFSPDM_E_NOT_CONNECTED,
        "failed handshake");
    ASSERT_EQ(ctx->state, WOLFSPDM_STATE_INIT, "state reset");
    ASSERT_EQ(ctx->reqSeqNum, 0, "sequence reset");
    ASSERT_EQ(ctx->sessionId, 0, "session ID reset");
    ASSERT_EQ(memcmp(ctx->reqDataKey, zero, sizeof(zero)), 0, "keys wiped");
    ASSERT_EQ(memcmp(ctx->handshakeSecret, zero, sizeof(zero)), 0,
        "secrets wiped");
#ifndef WOLFSPDM_NO_CERT
    ASSERT_EQ(ctx->dataTransferSize, 0, "negotiated limits dropped");
#endif
#ifndef WOLFSPDM_NO_MEAS
    ASSERT_EQ(wolfSPDM_GetMeasurementCount(ctx), 0,
        "previous session's measurements dropped");
    ASSERT_EQ(XMEMCMP(ctx->measRecord, zeroRecord, sizeof(zeroRecord)), 0,
        "Previous session's measurement record must be wiped");
#endif

    /* A retry starts from sequence number 0 even if it fails early */
    ctx->reqSeqNum = 5;
    ctx->rspSeqNum = 5;
    wolfSPDM_SetIO(ctx, dummy_io_cb, NULL);
    TEST_ASSERT(wolfSPDM_Connect(ctx) != WOLFSPDM_SUCCESS, "no responder");
    ASSERT_EQ(ctx->reqSeqNum, 0, "request sequence reset on connect");
    ASSERT_EQ(ctx->rspSeqNum, 0, "response sequence reset on connect");

    /* A 4-byte SPDM ERROR is reported as such, not as a short buffer */
    ASSERT_SUCCESS(wolfSPDM_GenerateEphemeralKey(ctx));
    ASSERT_EQ(wolfSPDM_ParseKeyExchangeRsp(ctx, err, sizeof(err)),
        WOLFSPDM_E_PEER_ERROR, "short ERROR to KEY_EXCHANGE");
    ASSERT_EQ(wolfSPDM_GetLastPeerError(ctx), SPDM_ERROR_BUSY,
        "peer error recorded");
    TEST_ASSERT(test_handshake_secrets_cleared(ctx),
        "Rejected key exchange releases the ephemeral key");
    ASSERT_EQ(wolfSPDM_ParseVersion(ctx, err, sizeof(err)),
        WOLFSPDM_E_PEER_ERROR, "short ERROR to GET_VERSION");
    err[1] = SPDM_KEY_EXCHANGE_RSP;
    ASSERT_EQ(wolfSPDM_ParseKeyExchangeRsp(ctx, err, sizeof(err)),
        WOLFSPDM_E_INVALID_ARG, "short non-ERROR response");

    TEST_CTX_FREE();
    TEST_PASS();
}

/* ----- Group B: TCG Message Framing ----- */

#ifdef WOLFSPDM_TCG

static int test_build_tcg_clear_message(void)
{
    static byte bigPayload[WOLFSPDM_MAX_MSG_SIZE + 1];
    static byte bigFrame[WOLFSPDM_TCG_HEADER_SIZE + WOLFSPDM_MAX_MSG_SIZE + 1];
    byte outBuf[64];
    const word32 frameSz = WOLFSPDM_TCG_HEADER_SIZE + 4;
    int rc;
    TEST_CTX_SETUP();
    printf("test_build_tcg_clear_message...\n");

    ctx->connectionHandle = 0;
    ctx->fipsIndicator = 0;

    /* NULL args */
    TEST_ASSERT(wolfSPDM_BuildTcgClearMessage(NULL, (byte*)"AB", 2, outBuf,
        sizeof(outBuf)) < 0, "NULL ctx");
    TEST_ASSERT(wolfSPDM_BuildTcgClearMessage(ctx, NULL, 2, outBuf,
        sizeof(outBuf)) < 0, "NULL payload");
    TEST_ASSERT(wolfSPDM_BuildTcgClearMessage(ctx, (byte*)"AB", 2, NULL,
        sizeof(outBuf)) < 0, "NULL outBuf");

    /* Buffer too small */
    TEST_ASSERT(wolfSPDM_BuildTcgClearMessage(ctx, (byte*)"AB", 2, outBuf,
        4) < 0, "small buffer");
    ASSERT_EQ(wolfSPDM_BuildTcgClearMessage(ctx, (const byte*)"TEST", 4,
        outBuf, frameSz - 1), WOLFSPDM_E_BUFFER_SMALL,
        "Payload must fit after the header");
    ASSERT_EQ(wolfSPDM_BuildTcgClearMessage(ctx, bigPayload,
        WOLFSPDM_MAX_MSG_SIZE + 1, bigFrame, sizeof(bigFrame)),
        WOLFSPDM_E_BUFFER_SMALL, "Payload above the SPDM message limit");
    ASSERT_EQ(wolfSPDM_BuildTcgClearMessage(ctx, bigPayload,
        WOLFSPDM_MAX_MSG_SIZE, bigFrame, sizeof(bigFrame)),
        WOLFSPDM_TCG_HEADER_SIZE + WOLFSPDM_MAX_MSG_SIZE,
        "Largest SPDM message fits a TCG frame");

    /* Valid build: 16 header + 4 payload = 20 bytes */
    rc = wolfSPDM_BuildTcgClearMessage(ctx, (const byte*)"TEST", 4, outBuf,
        frameSz);
    TEST_ASSERT(rc == 20, "expected 20 bytes");
    /* Tag at [0-1] should be 0x8101 big-endian */
    TEST_ASSERT(outBuf[0] == 0x81 && outBuf[1] == 0x01, "wrong tag");
    /* Payload at offset 16 */
    TEST_ASSERT(memcmp(outBuf + 16, "TEST", 4) == 0, "payload mismatch");

    TEST_CTX_FREE();
    TEST_PASS();
}

static int test_parse_tcg_clear_message(void)
{
    byte buf[32], payload[16];
    word32 payloadSz = sizeof(payload);
    WOLFSPDM_TCG_CLEAR_HDR hdr;
    int built;
    int parsed;
    TEST_CTX_SETUP();
    printf("test_parse_tcg_clear_message...\n");

    /* Build a valid message first */
    ctx->connectionHandle = 0;
    ctx->fipsIndicator = 0;
    built = wolfSPDM_BuildTcgClearMessage(ctx, (byte*)"ABCD", 4, buf,
        sizeof(buf));
    TEST_ASSERT(built == 20, "build failed");

    /* NULL args */
    TEST_ASSERT(wolfSPDM_ParseTcgClearMessage(NULL, 20, payload, &payloadSz,
        &hdr) != WOLFSPDM_SUCCESS, "NULL inBuf");
    TEST_ASSERT(wolfSPDM_ParseTcgClearMessage(buf, 20, NULL, &payloadSz,
        &hdr) != WOLFSPDM_SUCCESS, "NULL payload");

    /* Short buffer */
    TEST_ASSERT(wolfSPDM_ParseTcgClearMessage(buf, 8, payload, &payloadSz,
        &hdr) != WOLFSPDM_SUCCESS, "short buffer");

    /* Valid parse (returns payload size on success) */
    payloadSz = sizeof(payload);
    parsed = wolfSPDM_ParseTcgClearMessage(buf, 20, payload,
        &payloadSz, &hdr);
    TEST_ASSERT(parsed >= 0, "parse failed");
    ASSERT_EQ(payloadSz, 4, "payload size wrong");
    TEST_ASSERT(memcmp(payload, "ABCD", 4) == 0, "payload mismatch");

    TEST_CTX_FREE();
    TEST_PASS();
}

static int test_build_vendor_defined(void)
{
    byte outBuf[64];
    int rc;
    printf("test_build_vendor_defined...\n");

    /* NULL args */
    TEST_ASSERT(wolfSPDM_BuildVendorDefined(SPDM_VERSION_12, NULL,
        (byte*)"X", 1, outBuf, sizeof(outBuf)) < 0, "NULL vdCode");
    TEST_ASSERT(wolfSPDM_BuildVendorDefined(SPDM_VERSION_12, "TPM2_CMD",
        (byte*)"X", 1, NULL, sizeof(outBuf)) < 0, "NULL outBuf");
    TEST_ASSERT(wolfSPDM_BuildVendorDefined(SPDM_VERSION_12, "A",
        (byte*)"X", 1, outBuf, sizeof(outBuf)) < 0, "short vdCode");

    /* Buffer too small */
    TEST_ASSERT(wolfSPDM_BuildVendorDefined(SPDM_VERSION_12, "TPM2_CMD",
        (byte*)"X", 1, outBuf, 4) < 0, "small buffer");

    /* Valid build with payload */
    rc = wolfSPDM_BuildVendorDefined(SPDM_VERSION_12, "TPM2_CMD",
        (byte*)"ABCD", 4, outBuf, sizeof(outBuf));
    TEST_ASSERT(rc > 0, "build failed");
    ASSERT_EQ(outBuf[0], SPDM_VERSION_12, "wrong version");
    TEST_ASSERT(outBuf[1] == 0xFE || outBuf[1] == 0x7E,
        "wrong opcode");

    /* Build with no payload */
    rc = wolfSPDM_BuildVendorDefined(SPDM_VERSION_12, "GET_PUBK",
        NULL, 0, outBuf, sizeof(outBuf));
    TEST_ASSERT(rc > 0, "no-payload build failed");

    TEST_PASS();
}

static int test_parse_vendor_defined(void)
{
    byte outBuf[64], payload[32];
    char vdCode[9];
    word32 payloadSz;
    int built;
    int parsed;
    printf("test_parse_vendor_defined...\n");

    /* Build, then parse back */
    built = wolfSPDM_BuildVendorDefined(SPDM_VERSION_12, "TPM2_CMD",
        (byte*)"HELLO", 5, outBuf, sizeof(outBuf));
    TEST_ASSERT(built > 0, "build failed");

    payloadSz = sizeof(payload);
    parsed = wolfSPDM_ParseVendorDefined(outBuf, (word32)built, vdCode,
        payload, &payloadSz);
    TEST_ASSERT(parsed >= 0, "parse failed");
    TEST_ASSERT(memcmp(vdCode, "TPM2_CMD", 8) == 0, "vdCode mismatch");
    ASSERT_EQ(payloadSz, 5, "payload size wrong");
    TEST_ASSERT(memcmp(payload, "HELLO", 5) == 0, "payload mismatch");

    /* NULL args */
    TEST_ASSERT(wolfSPDM_ParseVendorDefined(NULL, (word32)built, vdCode,
        payload, &payloadSz) != WOLFSPDM_SUCCESS, "NULL inBuf");

    /* Short buffer */
    payloadSz = sizeof(payload);
    TEST_ASSERT(wolfSPDM_ParseVendorDefined(outBuf, 4, vdCode,
        payload, &payloadSz) != WOLFSPDM_SUCCESS, "short buffer");

    TEST_PASS();
}

static int test_vendor_defined_roundtrip(void)
{
    static const char* codes[] = {"GET_PUBK", "GIVE_PUB", "TPM2_CMD",
        "GET_STS_", "SPDMONLY"};
    byte outBuf[64], payload[32];
    char vdCode[9];
    word32 payloadSz;
    int i;
    printf("test_vendor_defined_roundtrip...\n");

    for (i = 0; i < 5; i++) {
        byte testData[4] = {(byte)i, 0x11, 0x22, 0x33};
        int built;
        int parsed;

        built = wolfSPDM_BuildVendorDefined(SPDM_VERSION_12, codes[i],
            testData, 4, outBuf, sizeof(outBuf));
        TEST_ASSERT(built > 0, "build failed");
        payloadSz = sizeof(payload);
        parsed = wolfSPDM_ParseVendorDefined(outBuf, (word32)built,
            vdCode, payload, &payloadSz);
        TEST_ASSERT(parsed >= 0, "parse failed");
        TEST_ASSERT(memcmp(vdCode, codes[i], 8) == 0, "vdCode mismatch");
        ASSERT_EQ(payloadSz, 4, "payload size");
        TEST_ASSERT(memcmp(payload, testData, 4) == 0, "payload mismatch");
    }

    TEST_PASS();
}

static int test_tcg_get_pub_key_null_args(void)
{
    byte pubKey[256];
    word32 pubKeySz = sizeof(pubKey);
    TEST_CTX_SETUP();
    printf("test_tcg_get_pub_key_null_args...\n");
    TEST_ASSERT(wolfSPDM_TCG_GetPubKey(NULL, pubKey, &pubKeySz)
        != WOLFSPDM_SUCCESS, "NULL ctx");
    TEST_ASSERT(wolfSPDM_TCG_GetPubKey(ctx, NULL, &pubKeySz)
        != WOLFSPDM_SUCCESS, "NULL pubKey");
    TEST_ASSERT(wolfSPDM_TCG_GetPubKey(ctx, pubKey, NULL)
        != WOLFSPDM_SUCCESS, "NULL pubKeySz");
    TEST_CTX_FREE();
    TEST_PASS();
}

static int test_tcg_give_pub_key_null_args(void)
{
    byte pubKey[128];
    TEST_CTX_SETUP();
    printf("test_tcg_give_pub_key_null_args...\n");
    XMEMSET(pubKey, 0xAA, sizeof(pubKey));
    TEST_ASSERT(wolfSPDM_TCG_GivePubKey(NULL, pubKey, 120)
        != WOLFSPDM_SUCCESS, "NULL ctx");
    TEST_ASSERT(wolfSPDM_TCG_GivePubKey(ctx, NULL, 120)
        != WOLFSPDM_SUCCESS, "NULL pubKey");
    TEST_CTX_FREE();
    TEST_PASS();
}

static int test_set_requester_key_tpmt(void)
{
    byte tpmt[128];
    TEST_CTX_SETUP();
    printf("test_set_requester_key_tpmt...\n");
    XMEMSET(tpmt, 0x55, sizeof(tpmt));

    TEST_ASSERT(wolfSPDM_SetRequesterKeyTPMT(NULL, tpmt, 120)
        != WOLFSPDM_SUCCESS, "NULL ctx");
    TEST_ASSERT(wolfSPDM_SetRequesterKeyTPMT(ctx, NULL, 120)
        != WOLFSPDM_SUCCESS, "NULL tpmtPub");

    /* Valid 120-byte TPMT */
    ASSERT_SUCCESS(wolfSPDM_SetRequesterKeyTPMT(ctx, tpmt, 120));
    ASSERT_EQ(ctx->reqPubKeyTPMTLen, 120, "tpmt len wrong");
    TEST_ASSERT(memcmp(ctx->reqPubKeyTPMT, tpmt, 120) == 0, "tpmt mismatch");

    TEST_CTX_FREE();
    TEST_PASS();
}

static int test_connect_tcg_null_args(void)
{
    TEST_CTX_SETUP();
    printf("test_connect_tcg_null_args...\n");
    TEST_ASSERT(wolfSPDM_ConnectTCG(NULL) != WOLFSPDM_SUCCESS,
        "NULL ctx should fail");
    /* No IO set */
    TEST_ASSERT(wolfSPDM_ConnectTCG(ctx) != WOLFSPDM_SUCCESS,
        "No IO should fail");
    TEST_CTX_FREE();
    TEST_PASS();
}

#endif /* WOLFSPDM_TCG */

/* ----- Group C: Nuvoton ----- */

#ifdef WOLFSPDM_NUVOTON

static int test_nuvoton_get_status_null_args(void)
{
    WOLFSPDM_NUVOTON_STATUS status;
    TEST_CTX_SETUP();
    printf("test_nuvoton_get_status_null_args...\n");
    TEST_ASSERT(wolfSPDM_Nuvoton_GetStatus(NULL, &status)
        != WOLFSPDM_SUCCESS, "NULL ctx");
    TEST_ASSERT(wolfSPDM_Nuvoton_GetStatus(ctx, NULL)
        != WOLFSPDM_SUCCESS, "NULL status");
    TEST_CTX_FREE();
    TEST_PASS();
}

static int test_nuvoton_set_only_mode_null_args(void)
{
    TEST_CTX_SETUP();
    printf("test_nuvoton_set_only_mode_null_args...\n");
    TEST_ASSERT(wolfSPDM_Nuvoton_SetOnlyMode(NULL, 1)
        != WOLFSPDM_SUCCESS, "NULL ctx");
    /* Not connected */
    TEST_ASSERT(wolfSPDM_Nuvoton_SetOnlyMode(ctx, 1)
        != WOLFSPDM_SUCCESS, "not connected");
    TEST_CTX_FREE();
    TEST_PASS();
}

#endif /* WOLFSPDM_NUVOTON */

/* ----- Group D: Nations ----- */

#ifdef WOLFSPDM_NATIONS

static int nations_status_io_cb(WOLFSPDM_CTX* ctx, const byte* txBuf,
    word32 txSz, byte* rxBuf, word32* rxSz, void* userCtx)
{
    byte status[] = { 0x01, 0x00, 0x01, *(const byte*)userCtx };
    byte msg[WOLFSPDM_VENDOR_BUF_SZ];
    int sz;

    (void)txBuf;
    (void)txSz;
    sz = wolfSPDM_BuildVendorDefined(SPDM_VERSION_13, WOLFSPDM_VDCODE_GET_STS,
        status, sizeof(status), msg, sizeof(msg));
    if (sz < 0) {
        return sz;
    }
    msg[1] = SPDM_TEST_VENDOR_DEFINED_RSP;
    sz = wolfSPDM_BuildTcgClearMessage(ctx, msg, (word32)sz, rxBuf, *rxSz);
    if (sz < 0) {
        return sz;
    }
    *rxSz = (word32)sz;
    return 0;
}

static int test_nations_get_status_pending_disable(void)
{
    WOLFSPDM_NATIONS_STATUS status;
    byte lockState = 0x81;
    TEST_CTX_SETUP();

    printf("test_nations_get_status_pending_disable...\n");
    ASSERT_SUCCESS(wolfSPDM_SetMode(ctx, WOLFSPDM_MODE_NATIONS_PSK));
    ASSERT_SUCCESS(wolfSPDM_SetIO(ctx, nations_status_io_cb, &lockState));
    ASSERT_SUCCESS(wolfSPDM_Nations_GetStatus(ctx, &status));
    ASSERT_EQ(status.spdmOnlyLocked, 1, "Pending disable stays locked");
    ASSERT_EQ(status.spdmOnlyPending, 1, "Pending disable is reported");

    lockState = 0x01;
    ASSERT_SUCCESS(wolfSPDM_Nations_GetStatus(ctx, &status));
    ASSERT_EQ(status.spdmOnlyLocked, 1, "Enabled stays locked");
    ASSERT_EQ(status.spdmOnlyPending, 0, "Enabled is not pending disable");

    lockState = 0x00;
    ASSERT_SUCCESS(wolfSPDM_Nations_GetStatus(ctx, &status));
    ASSERT_EQ(status.spdmOnlyLocked, 0, "Disabled is unlocked");
    ASSERT_EQ(status.spdmOnlyPending, 0, "Disabled is not pending disable");
    TEST_CTX_FREE();
    TEST_PASS();
}

static int test_nations_get_status_null_args(void)
{
    WOLFSPDM_NATIONS_STATUS status;
    TEST_CTX_SETUP();
    printf("test_nations_get_status_null_args...\n");
    TEST_ASSERT(wolfSPDM_Nations_GetStatus(NULL, &status)
        != WOLFSPDM_SUCCESS, "NULL ctx");
    TEST_ASSERT(wolfSPDM_Nations_GetStatus(ctx, NULL)
        != WOLFSPDM_SUCCESS, "NULL status");
    TEST_CTX_FREE();
    TEST_PASS();
}

static int test_nations_set_only_mode_null_args(void)
{
    TEST_CTX_SETUP();
    printf("test_nations_set_only_mode_null_args...\n");
    TEST_ASSERT(wolfSPDM_Nations_SetOnlyMode(NULL, 1)
        != WOLFSPDM_SUCCESS, "NULL ctx");
    TEST_ASSERT(wolfSPDM_Nations_SetOnlyMode(ctx, 1)
        != WOLFSPDM_SUCCESS, "not connected");
    TEST_CTX_FREE();
    TEST_PASS();
}

static int test_nations_psk_set_null_args(void)
{
    byte psk[64];
    TEST_CTX_SETUP();
    printf("test_nations_psk_set_null_args...\n");
    XMEMSET(psk, 0xAA, sizeof(psk));
    TEST_ASSERT(wolfSPDM_Nations_PskSet(NULL, psk, 64)
        != WOLFSPDM_SUCCESS, "NULL ctx");
    TEST_ASSERT(wolfSPDM_Nations_PskSet(ctx, NULL, 64)
        != WOLFSPDM_SUCCESS, "NULL psk");
    TEST_CTX_FREE();
    TEST_PASS();
}

static int test_nations_psk_clear_null_args(void)
{
    byte auth[32];
    TEST_CTX_SETUP();
    printf("test_nations_psk_clear_null_args...\n");
    XMEMSET(auth, 0xBB, sizeof(auth));
    TEST_ASSERT(wolfSPDM_Nations_PskClear(NULL, auth, 32)
        != WOLFSPDM_SUCCESS, "NULL ctx");
    TEST_ASSERT(wolfSPDM_Nations_PskClear(ctx, NULL, 32)
        != WOLFSPDM_SUCCESS, "NULL auth");
    TEST_CTX_FREE();
    TEST_PASS();
}

static int test_nations_psk_clear_vca_null_args(void)
{
    byte auth[32];
    TEST_CTX_SETUP();
    printf("test_nations_psk_clear_vca_null_args...\n");
    XMEMSET(auth, 0xCC, sizeof(auth));
    TEST_ASSERT(wolfSPDM_Nations_PskClearWithVCA(NULL, auth, 32)
        != WOLFSPDM_SUCCESS, "NULL ctx");
    TEST_ASSERT(wolfSPDM_Nations_PskClearWithVCA(ctx, NULL, 32)
        != WOLFSPDM_SUCCESS, "NULL auth");
    TEST_CTX_FREE();
    TEST_PASS();
}

#endif /* WOLFSPDM_NATIONS */

/* ----- Group E: PSK Messages ----- */

#ifdef WOLFSPDM_PSK

static int test_parse_psk_exchange_rsp_null_args(void)
{
    static const byte error[] = { SPDM_VERSION_12, SPDM_ERROR,
        SPDM_ERROR_BUSY, 0 };
    byte buf[64];
    TEST_CTX_SETUP_V12();
    printf("test_parse_psk_exchange_rsp_null_args...\n");
    XMEMSET(buf, 0, sizeof(buf));
    TEST_ASSERT(wolfSPDM_ParsePskExchangeRsp(NULL, buf, sizeof(buf))
        != WOLFSPDM_SUCCESS, "NULL ctx");
    TEST_ASSERT(wolfSPDM_ParsePskExchangeRsp(ctx, NULL, sizeof(buf))
        != WOLFSPDM_SUCCESS, "NULL buf");
    TEST_ASSERT(wolfSPDM_ParsePskExchangeRsp(ctx, buf, 4)
        != WOLFSPDM_SUCCESS, "short buf");

    buf[0] = SPDM_VERSION_12;
    buf[1] = SPDM_PSK_EXCHANGE_RSP;
    ASSERT_EQ(wolfSPDM_ParsePskExchangeRsp(ctx, buf,
        11 + WOLFSPDM_HASH_SIZE), WOLFSPDM_E_INVALID_ARG,
        "PSK exchange response needs its full header and verify data");
    ASSERT_EQ(wolfSPDM_ParsePskExchangeRsp(ctx, error, sizeof(error)),
        WOLFSPDM_E_PEER_ERROR, "A short peer error can still be returned");
    ASSERT_EQ(wolfSPDM_GetLastPeerError(ctx), SPDM_ERROR_BUSY,
        "Preserve the peer error code");
    TEST_CTX_FREE();
    TEST_PASS();
}

/* Drive wolfSPDM_ParsePskExchangeRsp through key derivation to exercise
 * the PSK ResponderVerifyData HMAC compare. Previously only NULL/short-
 * buffer paths were covered, so mutations of the `if (diff != 0)` block
 * or of `diff |= ...` → `diff &= ...` survived every test. */
static int test_parse_psk_exchange_rsp_hmac_check(void)
{
    byte pskRsp[64];
    const word32 pskRspLen = 60;           /* 12-byte partial + 48 HMAC */
    const word32 pskRspPartialLen = 12;
    byte psk[48];
    byte th1[WOLFSPDM_HASH_SIZE];
    byte expectedHmac[WOLFSPDM_HASH_SIZE];
    int rc;
    WOLFSPDM_CTX helperBuf;
    WOLFSPDM_CTX* helper = &helperBuf;
    TEST_CTX_SETUP_V12();

    printf("test_parse_psk_exchange_rsp_hmac_check...\n");

    XMEMSET(psk, 0xA5, sizeof(psk));

    /* Build PSK_EXCHANGE_RSP partial (12 bytes): rspContextLen=0, opaqueLen=0 */
    XMEMSET(pskRsp, 0, sizeof(pskRsp));
    pskRsp[0] = SPDM_VERSION_12;
    pskRsp[1] = SPDM_PSK_EXCHANGE_RSP;
    SPDM_Set16LE(&pskRsp[4], 0x1234);      /* RspSessionID */
    SPDM_Set16LE(&pskRsp[8], 0);           /* RspContextLength */
    SPDM_Set16LE(&pskRsp[10], 0);          /* OpaqueDataLength */

    /* TH1 = Hash(transcript + partial); transcript starts empty */
    ASSERT_SUCCESS(wolfSPDM_Sha384Hash(th1,
        pskRsp, pskRspPartialLen, NULL, 0, NULL, 0));

    /* Derive rspFinishedKey on a throwaway helper ctx */
    ASSERT_SUCCESS(wolfSPDM_Init(helper));
    helper->spdmVersion = SPDM_VERSION_12;
    ASSERT_SUCCESS(wolfSPDM_SetPSK(helper, psk, sizeof(psk), NULL, 0));
    ASSERT_SUCCESS(wolfSPDM_DeriveHandshakeKeysPsk(helper, th1));
    ASSERT_SUCCESS(wolfSPDM_ComputeVerifyData(
        helper->rspFinishedKey, th1, expectedHmac));
    wolfSPDM_Free(helper);

    /* Positive: correct HMAC must succeed and advance state to KEY_EX */
    XMEMCPY(&pskRsp[12], expectedHmac, WOLFSPDM_HASH_SIZE);
    ASSERT_SUCCESS(wolfSPDM_SetPSK(ctx, psk, sizeof(psk), NULL, 0));
    rc = wolfSPDM_ParsePskExchangeRsp(ctx, pskRsp, pskRspLen);
    ASSERT_EQ(rc, WOLFSPDM_SUCCESS, "valid PSK HMAC should succeed");
    ASSERT_EQ(ctx->state, WOLFSPDM_STATE_KEY_EX,
        "state should advance to KEY_EX on valid PSK parse");
    ASSERT_EQ(ctx->rspSessionId, 0x1234, "session ID after verify");

    /* Negative: flip one byte — must return BAD_HMAC.
     * Parse scrubs ctx->psk after derivation, so re-set it; also reset
     * transcript because the successful parse appended 60 bytes. */
    wolfSPDM_TranscriptReset(ctx);
    ctx->state = WOLFSPDM_STATE_INIT;
    ctx->sessionId = 0;
    ctx->rspSessionId = 0;
    ASSERT_SUCCESS(wolfSPDM_SetPSK(ctx, psk, sizeof(psk), NULL, 0));
    pskRsp[12] ^= 0x01;
    rc = wolfSPDM_ParsePskExchangeRsp(ctx, pskRsp, pskRspLen);
    ASSERT_EQ(rc, WOLFSPDM_E_BAD_HMAC,
        "flipped PSK rspVerifyData byte must return BAD_HMAC");
    ASSERT_EQ(ctx->sessionId, 0, "no session ID from an unverified reply");
    TEST_ASSERT(test_handshake_secrets_cleared(ctx),
        "Rejected PSK exchange must retire handshake material");

    TEST_CTX_FREE();
    TEST_PASS();
}

static int test_build_psk_finish_null_args(void)
{
    byte buf[128];
    word32 bufSz = sizeof(buf);
    TEST_CTX_SETUP_V12();
    printf("test_build_psk_finish_null_args...\n");
    TEST_ASSERT(wolfSPDM_BuildPskFinish(NULL, buf, &bufSz)
        != WOLFSPDM_SUCCESS, "NULL ctx");
    TEST_ASSERT(wolfSPDM_BuildPskFinish(ctx, NULL, &bufSz)
        != WOLFSPDM_SUCCESS, "NULL buf");
    TEST_ASSERT(wolfSPDM_BuildPskFinish(ctx, buf, NULL)
        != WOLFSPDM_SUCCESS, "NULL bufSz");
    bufSz = 4;
    TEST_ASSERT(wolfSPDM_BuildPskFinish(ctx, buf, &bufSz)
        != WOLFSPDM_SUCCESS, "small buffer");
    TEST_CTX_FREE();
    TEST_PASS();
}

static int test_build_psk_finish_format(void)
{
    byte buf[128];
    word32 bufSz = sizeof(buf);
    TEST_CTX_SETUP_V12();
    printf("test_build_psk_finish_format...\n");

    /* Fill reqFinishedKey with test data */
    XMEMSET(ctx->reqFinishedKey, 0x5A, WOLFSPDM_HASH_SIZE);
    /* Need some transcript data for HMAC */
    wolfSPDM_TranscriptAdd(ctx, (byte*)"test transcript data", 20);

    ASSERT_SUCCESS(wolfSPDM_BuildPskFinish(ctx, buf, &bufSz));
    ASSERT_EQ(buf[0], SPDM_VERSION_12, "wrong version");
    ASSERT_EQ(buf[1], 0xE7, "wrong opcode (PSK_FINISH)");
    ASSERT_EQ(bufSz, 52, "expected 4 header + 48 HMAC");

    TEST_CTX_FREE();
    TEST_PASS();
}

static int test_parse_psk_finish_rsp(void)
{
    byte buf[8];
    TEST_CTX_SETUP_V12();
    printf("test_parse_psk_finish_rsp...\n");

    /* NULL args */
    TEST_ASSERT(wolfSPDM_ParsePskFinishRsp(NULL, buf, 4)
        != WOLFSPDM_SUCCESS, "NULL ctx");
    TEST_ASSERT(wolfSPDM_ParsePskFinishRsp(ctx, NULL, 4)
        != WOLFSPDM_SUCCESS, "NULL buf");
    TEST_ASSERT(wolfSPDM_ParsePskFinishRsp(ctx, buf, 2)
        != WOLFSPDM_SUCCESS, "short buf");

    /* Valid PSK_FINISH_RSP */
    buf[0] = SPDM_VERSION_12;
    buf[1] = 0x67; /* PSK_FINISH_RSP */
    buf[2] = 0x00;
    buf[3] = 0x00;
    ASSERT_SUCCESS(wolfSPDM_ParsePskFinishRsp(ctx, buf, 4));

    /* Error response */
    buf[1] = 0x7F; /* SPDM_ERROR */
    buf[2] = 0x01;
    ctx->lastPeerErrorCode = SPDM_ERROR_BUSY;
    ASSERT_EQ(wolfSPDM_ParsePskFinishRsp(ctx, buf, 4), WOLFSPDM_E_PEER_ERROR,
        "PSK_FINISH error response should be reported");
    ASSERT_EQ(wolfSPDM_GetLastPeerError(ctx), buf[2],
        "PSK_FINISH should record the peer error code");

    TEST_CTX_FREE();
    TEST_PASS();
}

/* SPDM 1.4 PSK_FINISH and PSK_FINISH_RSP carry OpaqueDataLength into TH2 */
static int test_psk_finish_v14_opaque(void)
{
    byte buf[WOLFSPDM_FINISH_RSP_MAX + 1];
    word32 bufSz = sizeof(buf);
    word32 start;
    TEST_CTX_SETUP();

    printf("test_psk_finish_v14_opaque...\n");
    ctx->spdmVersion = SPDM_VERSION_14;
    XMEMSET(ctx->reqFinishedKey, 0x5A, WOLFSPDM_HASH_SIZE);
    start = ctx->transcriptLen;
    ASSERT_SUCCESS(wolfSPDM_BuildPskFinish(ctx, buf, &bufSz));
    ASSERT_EQ(bufSz, 6 + WOLFSPDM_HASH_SIZE,
        "1.4 PSK_FINISH includes OpaqueDataLength");
    ASSERT_EQ(SPDM_Get16LE(&buf[4]), 0, "no requester OpaqueData");
    ASSERT_EQ(ctx->transcriptLen - start, bufSz, "request transcript size");
    ASSERT_EQ(memcmp(ctx->transcript + start, buf, bufSz), 0,
        "request transcript contents");

    bufSz = 6 + WOLFSPDM_HASH_SIZE - 1;
    ASSERT_EQ(wolfSPDM_BuildPskFinish(ctx, buf, &bufSz),
        WOLFSPDM_E_BUFFER_SMALL, "1.4 PSK_FINISH output capacity");

    XMEMSET(buf, 0, sizeof(buf));
    buf[0] = SPDM_VERSION_14;
    buf[1] = SPDM_PSK_FINISH_RSP;
    SPDM_Set16LE(&buf[4], 3);
    buf[6] = 0xA1;
    buf[7] = 0xA2;
    buf[8] = 0xA3;
    start = ctx->transcriptLen;
    ASSERT_EQ(wolfSPDM_ParsePskFinishRsp(ctx, buf, 5),
        WOLFSPDM_E_BUFFER_SMALL, "response needs OpaqueDataLength");
    ASSERT_EQ(wolfSPDM_ParsePskFinishRsp(ctx, buf, 8),
        WOLFSPDM_E_BUFFER_SMALL, "response needs all OpaqueData");
    ASSERT_EQ(ctx->transcriptLen, start, "rejected response not added");
    ASSERT_SUCCESS(wolfSPDM_ParsePskFinishRsp(ctx, buf, 9));
    ASSERT_EQ(ctx->transcriptLen - start, 9, "response transcript size");
    ASSERT_EQ(memcmp(ctx->transcript + start, buf, 9), 0,
        "response transcript contents");

    SPDM_Set16LE(&buf[4], WOLFSPDM_FINISH_OPAQUE_MAX + 1);
    start = ctx->transcriptLen;
    TEST_ASSERT(wolfSPDM_ParsePskFinishRsp(ctx, buf, sizeof(buf))
        != WOLFSPDM_SUCCESS, "response OpaqueData limit");
    ASSERT_EQ(ctx->transcriptLen, start, "oversized response not added");

    TEST_CTX_FREE();
    TEST_PASS();
}

static int test_connect_psk_null_args(void)
{
    TEST_CTX_SETUP();
    printf("test_connect_psk_null_args...\n");
    TEST_ASSERT(wolfSPDM_ConnectPsk(NULL) != WOLFSPDM_SUCCESS,
        "NULL ctx should fail");
    /* No PSK set, no IO */
    TEST_ASSERT(wolfSPDM_ConnectPsk(ctx) != WOLFSPDM_SUCCESS,
        "No PSK/IO should fail");
    TEST_CTX_FREE();
    TEST_PASS();
}

#endif /* WOLFSPDM_PSK */

/* ----- Group F: Internal Crypto ----- */

static int test_sha384_hash(void)
{
    byte hash[48], hash2[48];
    printf("test_sha384_hash...\n");

    /* Single block */
    ASSERT_SUCCESS(wolfSPDM_Sha384Hash(hash, (byte*)"abc", 3,
        NULL, 0, NULL, 0));
    /* Result should be non-zero */
    TEST_ASSERT(hash[0] != 0 || hash[1] != 0, "hash is zero");

    /* Multi-block should produce same result as single */
    ASSERT_SUCCESS(wolfSPDM_Sha384Hash(hash2, (byte*)"a", 1,
        (byte*)"b", 1, (byte*)"c", 1));
    TEST_ASSERT(memcmp(hash, hash2, 48) == 0,
        "split hash should match single");

    TEST_PASS();
}

static int test_export_ephemeral_pub_key(void)
{
    byte pubKeyX[48], pubKeyY[48];
    word32 xSz = sizeof(pubKeyX), ySz = sizeof(pubKeyY);
    TEST_CTX_SETUP();
    printf("test_export_ephemeral_pub_key...\n");

    /* NULL args */
    TEST_ASSERT(wolfSPDM_ExportEphemeralPubKey(NULL, pubKeyX, &xSz,
        pubKeyY, &ySz) != WOLFSPDM_SUCCESS, "NULL ctx");
    TEST_ASSERT(wolfSPDM_ExportEphemeralPubKey(ctx, NULL, &xSz,
        pubKeyY, &ySz) != WOLFSPDM_SUCCESS, "NULL pubKeyX");

    /* No key generated yet */
    TEST_ASSERT(wolfSPDM_ExportEphemeralPubKey(ctx, pubKeyX, &xSz,
        pubKeyY, &ySz) != WOLFSPDM_SUCCESS, "no key should fail");

    /* Generate key, then export */
    ASSERT_SUCCESS(wolfSPDM_GenerateEphemeralKey(ctx));
    xSz = sizeof(pubKeyX);
    ySz = sizeof(pubKeyY);
    ASSERT_SUCCESS(wolfSPDM_ExportEphemeralPubKey(ctx, pubKeyX, &xSz,
        pubKeyY, &ySz));
    ASSERT_EQ(xSz, 48, "X size");
    ASSERT_EQ(ySz, 48, "Y size");

    TEST_CTX_FREE();
    TEST_PASS();
}

#ifdef WOLFSPDM_MUTUAL_AUTH
static int test_sign_hash_null_args(void)
{
    byte hash[48], sig[128];
    word32 sigSz = sizeof(sig);
    TEST_CTX_SETUP();
    printf("test_sign_hash_null_args...\n");
    XMEMSET(hash, 0xAA, sizeof(hash));

    TEST_ASSERT(wolfSPDM_SignHash(NULL, hash, 48, sig, &sigSz)
        != WOLFSPDM_SUCCESS, "NULL ctx");
    TEST_ASSERT(wolfSPDM_SignHash(ctx, NULL, 48, sig, &sigSz)
        != WOLFSPDM_SUCCESS, "NULL hash");
    TEST_ASSERT(wolfSPDM_SignHash(ctx, hash, 48, NULL, &sigSz)
        != WOLFSPDM_SUCCESS, "NULL sig");
    TEST_ASSERT(wolfSPDM_SignHash(ctx, hash, 48, sig, NULL)
        != WOLFSPDM_SUCCESS, "NULL sigSz");
#ifndef ECC_TIMING_RESISTANT
    ASSERT_EQ(wolfSPDM_SignHash(ctx, hash, 48, sig, &sigSz),
        WOLFSPDM_E_NOT_AVAILABLE, "signing without timing resistance");
#endif

    TEST_CTX_FREE();
    TEST_PASS();
}
#endif

static int test_verify_signature_null_args(void)
{
    byte hash[48], sig[96];
    TEST_CTX_SETUP();
    printf("test_verify_signature_null_args...\n");
    XMEMSET(hash, 0xAA, sizeof(hash));
    XMEMSET(sig, 0xBB, sizeof(sig));

    TEST_ASSERT(wolfSPDM_VerifySignature(NULL, hash, 48, sig, 96)
        != WOLFSPDM_SUCCESS, "NULL ctx");
    TEST_ASSERT(wolfSPDM_VerifySignature(ctx, NULL, 48, sig, 96)
        != WOLFSPDM_SUCCESS, "NULL hash");
    TEST_ASSERT(wolfSPDM_VerifySignature(ctx, hash, 48, NULL, 96)
        != WOLFSPDM_SUCCESS, "NULL sig");

    TEST_CTX_FREE();
    TEST_PASS();
}

#if defined(WOLFSPDM_MUTUAL_AUTH) && defined(ECC_TIMING_RESISTANT)
static int test_sign_verify_roundtrip(void)
{
    byte hash[48], sig[128];
    word32 sigSz = sizeof(sig);
    byte privKey[48], pubKeyX[48], pubKeyY[48], pubKey[96];
    word32 privSz = 48, xSz = 48, ySz = 48;
    ecc_key ecKey;
    TEST_CTX_SETUP();
    printf("test_sign_verify_roundtrip...\n");

    /* Generate a P-384 key pair */
    ASSERT_SUCCESS(wc_ecc_init(&ecKey));
    ASSERT_SUCCESS(wc_ecc_make_key(&ctx->rng, 48, &ecKey));
    ASSERT_SUCCESS(test_ecc_export_private(&ecKey, privKey, &privSz));
    ASSERT_SUCCESS(wc_ecc_export_public_raw(&ecKey, pubKeyX, &xSz,
        pubKeyY, &ySz));
    wc_ecc_free(&ecKey);

    XMEMCPY(pubKey, pubKeyX, 48);
    XMEMCPY(pubKey + 48, pubKeyY, 48);

    /* Set requester key pair for signing */
    ASSERT_SUCCESS(wolfSPDM_SetRequesterKeyPair(ctx, privKey, 48, pubKey, 96));
    /* Set responder pub key for verification */
    ASSERT_SUCCESS(wolfSPDM_SetResponderPubKey(ctx, pubKey, 96));

    /* Sign */
    XMEMSET(hash, 0x42, sizeof(hash));
    ASSERT_SUCCESS(wolfSPDM_SignHash(ctx, hash, 48, sig, &sigSz));
    ASSERT_EQ(sigSz, 96, "sig should be 96 bytes");

    /* Verify */
    ASSERT_SUCCESS(wolfSPDM_VerifySignature(ctx, hash, 48, sig, sigSz));

    /* Flip a bit - should fail */
    sig[10] ^= 0x01;
    TEST_ASSERT(wolfSPDM_VerifySignature(ctx, hash, 48, sig, sigSz)
        != WOLFSPDM_SUCCESS, "flipped sig should fail");
    sig[10] ^= 0x01;

    /* An off-curve responder key never verifies */
    pubKey[95] ^= 0x01;
    if (wolfSPDM_SetResponderPubKey(ctx, pubKey, 96) == WOLFSPDM_SUCCESS) {
        TEST_ASSERT(wolfSPDM_VerifySignature(ctx, hash, 48, sig, sigSz)
            != WOLFSPDM_SUCCESS, "off-curve responder key must fail");
    }

    wc_ForceZero(privKey, sizeof(privKey));
    TEST_CTX_FREE();
    TEST_PASS();
}
#endif

/* ----- Group G: Internal KDF ----- */

static int test_derive_handshake_keys(void)
{
    byte th1[48];
    byte zeros[48];
    TEST_CTX_SETUP_V12();
    printf("test_derive_handshake_keys...\n");

    XMEMSET(th1, 0xAB, sizeof(th1));
    XMEMSET(zeros, 0, sizeof(zeros));

    /* NULL args */
    TEST_ASSERT(wolfSPDM_DeriveHandshakeKeys(NULL, th1)
        != WOLFSPDM_SUCCESS, "NULL ctx");
    TEST_ASSERT(wolfSPDM_DeriveHandshakeKeys(ctx, NULL)
        != WOLFSPDM_SUCCESS, "NULL th1");

    /* Set up shared secret */
    XMEMSET(ctx->sharedSecret, 0x5A, WOLFSPDM_ECC_KEY_SIZE);
    ctx->sharedSecretSz = WOLFSPDM_ECC_KEY_SIZE;

    ASSERT_SUCCESS(wolfSPDM_DeriveHandshakeKeys(ctx, th1));

    /* Verify derived keys are non-zero */
    TEST_ASSERT(memcmp(ctx->handshakeSecret, zeros, 48) != 0,
        "handshakeSecret is zero");
    TEST_ASSERT(memcmp(ctx->reqHsSecret, zeros, 48) != 0,
        "reqHsSecret is zero");
    TEST_ASSERT(memcmp(ctx->rspHsSecret, zeros, 48) != 0,
        "rspHsSecret is zero");
    TEST_ASSERT(memcmp(ctx->reqDataKey, zeros, 32) != 0,
        "reqDataKey is zero");
    TEST_ASSERT(memcmp(ctx->rspDataKey, zeros, 32) != 0,
        "rspDataKey is zero");
    /* req and rsp keys should differ */
    TEST_ASSERT(memcmp(ctx->reqDataKey, ctx->rspDataKey, 32) != 0,
        "req/rsp keys should differ");

    TEST_CTX_FREE();
    TEST_PASS();
}

static int test_derive_from_handshake_secret(void)
{
    byte th1[48];
    byte zeros[48];
    TEST_CTX_SETUP_V12();
    printf("test_derive_from_handshake_secret...\n");

    XMEMSET(th1, 0xCD, sizeof(th1));
    XMEMSET(zeros, 0, sizeof(zeros));
    XMEMSET(ctx->handshakeSecret, 0x5A, WOLFSPDM_HASH_SIZE);

    ASSERT_SUCCESS(wolfSPDM_DeriveFromHandshakeSecret(ctx, th1));
    TEST_ASSERT(memcmp(ctx->reqHsSecret, zeros, 48) != 0,
        "reqHsSecret is zero");
    TEST_ASSERT(memcmp(ctx->reqFinishedKey, zeros, 48) != 0,
        "reqFinishedKey is zero");
    TEST_ASSERT(memcmp(ctx->rspFinishedKey, zeros, 48) != 0,
        "rspFinishedKey is zero");

    TEST_CTX_FREE();
    TEST_PASS();
}

static int test_derive_app_data_keys(void)
{
    byte zeros[48];
    TEST_CTX_SETUP_V12();
    printf("test_derive_app_data_keys...\n");

    XMEMSET(zeros, 0, sizeof(zeros));
    TEST_ASSERT(wolfSPDM_DeriveAppDataKeys(NULL) != WOLFSPDM_SUCCESS,
        "NULL ctx");

    /* Set up handshake material and a transcript for the key transition. */
    ASSERT_SUCCESS(wolfSPDM_GenerateEphemeralKey(ctx));
    XMEMSET(ctx->sharedSecret, 0x5A, sizeof(ctx->sharedSecret));
    ctx->sharedSecretSz = sizeof(ctx->sharedSecret);
    ASSERT_SUCCESS(wolfSPDM_DeriveHandshakeKeys(ctx, zeros));
    wolfSPDM_TranscriptAdd(ctx, (byte*)"test data for th2", 17);
    ctx->reqSeqNum = 99;
    ctx->rspSeqNum = 99;

    ASSERT_SUCCESS(wolfSPDM_DeriveAppDataKeys(ctx));
    TEST_ASSERT(memcmp(ctx->reqDataKey, zeros, 32) != 0,
        "reqDataKey is zero");
    TEST_ASSERT(memcmp(ctx->rspDataKey, zeros, 32) != 0,
        "rspDataKey is zero");
    ASSERT_EQ(ctx->reqSeqNum, 0, "reqSeqNum not reset");
    ASSERT_EQ(ctx->rspSeqNum, 0, "rspSeqNum not reset");
    TEST_ASSERT(test_handshake_secrets_cleared(ctx),
        "Application key installation must retire handshake material");

    TEST_CTX_FREE();
    TEST_PASS();
}

/* ----- Group H: Internal Message Building ----- */

static int test_build_key_exchange_null_args(void)
{
    byte buf[256];
    word32 bufSz = sizeof(buf);
    TEST_CTX_SETUP_V12();
    printf("test_build_key_exchange_null_args...\n");

    TEST_ASSERT(wolfSPDM_BuildKeyExchange(NULL, buf, &bufSz)
        != WOLFSPDM_SUCCESS, "NULL ctx");
    TEST_ASSERT(wolfSPDM_BuildKeyExchange(ctx, NULL, &bufSz)
        != WOLFSPDM_SUCCESS, "NULL buf");
    TEST_ASSERT(wolfSPDM_BuildKeyExchange(ctx, buf, NULL)
        != WOLFSPDM_SUCCESS, "NULL bufSz");
    bufSz = 4;
    TEST_ASSERT(wolfSPDM_BuildKeyExchange(ctx, buf, &bufSz)
        != WOLFSPDM_SUCCESS, "small buffer");

    TEST_CTX_FREE();
    TEST_PASS();
}

#ifndef WOLFSPDM_NO_MCTP
static int test_build_key_exchange_format(void)
{
    byte buf[256];
    word32 bufSz = sizeof(buf);
    byte zeros[48];
    TEST_CTX_SETUP_V12();
    printf("test_build_key_exchange_format...\n");

    XMEMSET(zeros, 0, sizeof(zeros));
    ctx->reqSessionId = 0x0001;

    ASSERT_SUCCESS(wolfSPDM_BuildKeyExchange(ctx, buf, &bufSz));
    ASSERT_EQ(buf[0], SPDM_VERSION_12, "wrong version");
    ASSERT_EQ(buf[1], 0xE4, "wrong opcode (KEY_EXCHANGE)");
    TEST_ASSERT(bufSz > 100, "message too small");
    /* Ephemeral key should be generated */
    ASSERT_EQ(ctx->flags.ephemeralKeyInit, 1, "ephemeral key not init");

    TEST_CTX_FREE();
    TEST_PASS();
}

#ifndef WOLFSPDM_NO_CERT
/* A standard-binding pin names a slot only through a retrieved chain */
static int test_build_key_exchange_pinned_slot(void)
{
    byte buf[256];
    word32 bufSz = sizeof(buf);
    TEST_CTX_SETUP_V12();
    printf("test_build_key_exchange_pinned_slot...\n");

    ctx->reqSessionId = 0x0001;
    ctx->currentSlotId = 2;
    ASSERT_SUCCESS(wolfSPDM_SetResponderPubKey(ctx, test_rsp_leaf_pub,
        sizeof(test_rsp_leaf_pub)));
    ASSERT_EQ(wolfSPDM_BuildKeyExchange(ctx, buf, &bufSz),
        WOLFSPDM_E_BAD_STATE, "Pinned key without a certificate chain");
    ASSERT_EQ(ctx->flags.ephemeralKeyInit, 0, "No ephemeral key generated");

    ctx->certChainLen = WOLFSPDM_CERT_CHAIN_HDR_SZ + 1;
    bufSz = sizeof(buf);
    ASSERT_SUCCESS(wolfSPDM_BuildKeyExchange(ctx, buf, &bufSz));
    ASSERT_EQ(buf[3], 2, "Chain-backed pin uses the chain's slot");

    TEST_CTX_FREE();
    TEST_PASS();
}
#endif
#endif

#ifdef WOLFSPDM_TCG
/* The plain TCG binding block, asserted whole rather than by length alone: a
 * part that follows the binding rejects the standard version list, and on
 * that path the only symptom is an InvalidRequest from the device. */
static const byte tcgKeyExOpaque[] = {
    0x10, 0x00,             /* OpaqueLength = 16 */
    0x01, 0x00, 0x00, 0x00, /* one element */
    0x00, 0x00, 0x05, 0x00, /* DMTF, no vendor ID */
    0x01, 0x01, 0x01,       /* SMDataVersion, ID, count */
    0x00, 0x10,             /* secured message version 1.0 */
    0x00, 0x00, 0x00        /* alignment */
};
#endif

static int test_build_key_exchange_mode_opaque(void)
{
    byte buf[256];
    word32 bufSz = sizeof(buf);
    TEST_CTX_SETUP_V12();
    printf("test_build_key_exchange_mode_opaque...\n");

#ifndef WOLFSPDM_NO_MCTP
    /* Standard mode: cert slot 0 and the 20-byte version list */
    ASSERT_SUCCESS(wolfSPDM_BuildKeyExchange(ctx, buf, &bufSz));
    ASSERT_EQ(buf[3], 0x00, "standard SlotID must be 0");
    ASSERT_EQ(bufSz, (word32)(136 + 22), "standard KEY_EXCHANGE size");
    ASSERT_EQ(buf[136], 0x14, "standard OpaqueLength must be 20");
#else
    ASSERT_EQ(wolfSPDM_BuildKeyExchange(ctx, buf, &bufSz),
        WOLFSPDM_E_NOT_AVAILABLE, "no standard KEY_EXCHANGE without MCTP");
#endif

#ifdef WOLFSPDM_NUVOTON
    ASSERT_SUCCESS(wolfSPDM_SetMode(ctx, WOLFSPDM_MODE_NUVOTON));
    bufSz = sizeof(buf);
    ASSERT_SUCCESS(wolfSPDM_BuildKeyExchange(ctx, buf, &bufSz));
    ASSERT_EQ(buf[3], 0xFF, "Nuvoton SlotID must be 0xFF");
    ASSERT_EQ(bufSz, (word32)(136 + 14), "Nuvoton KEY_EXCHANGE size");
    ASSERT_EQ(buf[136], 0x0C, "Nuvoton OpaqueLength must be 12");
#endif
#ifdef WOLFSPDM_NATIONS
    ASSERT_SUCCESS(wolfSPDM_SetMode(ctx, WOLFSPDM_MODE_NATIONS));
    bufSz = sizeof(buf);
    ASSERT_SUCCESS(wolfSPDM_BuildKeyExchange(ctx, buf, &bufSz));
    ASSERT_EQ(buf[3], 0xFF, "Nations SlotID must be 0xFF");
    ASSERT_EQ(bufSz, (word32)(136 + 2), "Nations KEY_EXCHANGE size");
    ASSERT_EQ(buf[136] | buf[137], 0, "Nations OpaqueLength must be 0");
#endif
#ifdef WOLFSPDM_TCG
    ASSERT_SUCCESS(wolfSPDM_SetMode(ctx, WOLFSPDM_MODE_TCG));
    bufSz = sizeof(buf);
    ASSERT_SUCCESS(wolfSPDM_BuildKeyExchange(ctx, buf, &bufSz));
    ASSERT_EQ(buf[3], 0xFF, "TCG SlotID must be 0xFF");
    ASSERT_EQ(bufSz, (word32)(136 + 18), "TCG KEY_EXCHANGE size");
    ASSERT_EQ(XMEMCMP(buf + 136, tcgKeyExOpaque, sizeof(tcgKeyExOpaque)), 0,
        "TCG OpaqueData must be the 18-byte binding block");
#endif

    TEST_CTX_FREE();
    TEST_PASS();
}

/* libspdm pads MCTP records with up to 32 random bytes; a full-size message
 * with the most padding must still decrypt */
#ifndef WOLFSPDM_NO_MCTP
static int test_decrypt_mctp_random_padding(void)
{
    static byte inner[3 + WOLFSPDM_XFER_MSG_SIZE + 32];
    static byte rec[8 + sizeof(inner) + WOLFSPDM_AEAD_TAG_SIZE];
    static byte dec[WOLFSPDM_XFER_MSG_SIZE];
    Aes aes;
    byte iv[WOLFSPDM_AEAD_IV_SIZE];
    word32 decSz = sizeof(dec);
    word32 i;
    TEST_CTX_SETUP_V12();
    printf("test_decrypt_mctp_random_padding...\n");

    ctx->sessionId = 0x11223344;
    XMEMSET(ctx->rspDataKey, 0x33, WOLFSPDM_AEAD_KEY_SIZE);
    XMEMSET(ctx->rspDataIv, 0x44, WOLFSPDM_AEAD_IV_SIZE);

    for (i = 0; i < sizeof(inner); i++) {
        inner[i] = (byte)(i * 3);
    }
    SPDM_Set16LE(inner, (word16)(1 + WOLFSPDM_XFER_MSG_SIZE));
    inner[2] = MCTP_MESSAGE_TYPE_SPDM;
    inner[3] = SPDM_VERSION_12;
    SPDM_Set32LE(&rec[0], ctx->sessionId);
    SPDM_Set16LE(&rec[4], 0);
    SPDM_Set16LE(&rec[6], (word16)(sizeof(inner) + WOLFSPDM_AEAD_TAG_SIZE));
    wolfSPDM_BuildIV(iv, ctx->rspDataIv, 0);

    ASSERT_SUCCESS(wc_AesInit(&aes, NULL, INVALID_DEVID));
    ASSERT_SUCCESS(wc_AesGcmSetKey(&aes, ctx->rspDataKey,
        WOLFSPDM_AEAD_KEY_SIZE));
    ASSERT_SUCCESS(wc_AesGcmEncrypt(&aes, &rec[8], inner, sizeof(inner),
        iv, sizeof(iv), &rec[8 + sizeof(inner)], WOLFSPDM_AEAD_TAG_SIZE,
        rec, 8));
    wc_AesFree(&aes);

    ASSERT_SUCCESS(wolfSPDM_DecryptInternal(ctx, rec, sizeof(rec), dec,
        &decSz));
    ASSERT_EQ(decSz, WOLFSPDM_XFER_MSG_SIZE, "whole message recovered");
    ASSERT_EQ(memcmp(dec, inner + 3, decSz), 0, "message matches");

    TEST_CTX_FREE();
    TEST_PASS();
}
#endif

#ifndef WOLFSPDM_NO_MCTP
static int test_build_mctp_record(const WOLFSPDM_CTX* ctx, const byte* inner,
    word32 innerSz, byte* rec, word32 recSz)
{
    Aes aes;
    byte iv[WOLFSPDM_AEAD_IV_SIZE];
    int rc;

    TEST_ASSERT(recSz >= 8 + WOLFSPDM_AEAD_TAG_SIZE &&
        innerSz <= recSz - 8 - WOLFSPDM_AEAD_TAG_SIZE,
        "Record fixture fits the output buffer");
    SPDM_Set32LE(&rec[0], ctx->sessionId);
    SPDM_Set16LE(&rec[4], (word16)ctx->rspSeqNum);
    SPDM_Set16LE(&rec[6], (word16)(innerSz + WOLFSPDM_AEAD_TAG_SIZE));
    wolfSPDM_BuildIV(iv, ctx->rspDataIv, ctx->rspSeqNum);

    ASSERT_SUCCESS(wc_AesInit(&aes, NULL, INVALID_DEVID));
    rc = wc_AesGcmSetKey(&aes, ctx->rspDataKey, WOLFSPDM_AEAD_KEY_SIZE);
    if (rc == 0) {
        rc = wc_AesGcmEncrypt(&aes, &rec[8], inner, innerSz, iv, sizeof(iv),
            &rec[8 + innerSz], WOLFSPDM_AEAD_TAG_SIZE, rec, 8);
    }
    wc_AesFree(&aes);
    wc_ForceZero(&aes, sizeof(aes));
    wc_ForceZero(iv, sizeof(iv));
    return rc;
}

static int test_decrypt_rejects_wrong_mctp_type(void)
{
    /* An authenticated record whose inner MCTP type is not SPDM must be
     * rejected, and the sequence still advances past the verified tag */
    byte inner[4];
    byte rec[8 + sizeof(inner) + WOLFSPDM_AEAD_TAG_SIZE];
    byte dec[64];
    word32 decSz = sizeof(dec);
    TEST_CTX_SETUP_V12();
    printf("test_decrypt_rejects_wrong_mctp_type...\n");

    ctx->sessionId = 0x11223344;
    XMEMSET(ctx->rspDataKey, 0x33, WOLFSPDM_AEAD_KEY_SIZE);
    XMEMSET(ctx->rspDataIv, 0x44, WOLFSPDM_AEAD_IV_SIZE);

    SPDM_Set16LE(inner, 2);
    inner[2] = 0x06;
    inner[3] = SPDM_VERSION_12;
    ASSERT_SUCCESS(test_build_mctp_record(ctx, inner, sizeof(inner), rec,
        sizeof(rec)));

    ASSERT_EQ(wolfSPDM_DecryptInternal(ctx, rec, sizeof(rec), dec, &decSz),
        WOLFSPDM_E_DECRYPT_FAIL, "wrong inner MCTP type must fail");
    ASSERT_EQ(ctx->rspSeqNum, (word64)1,
        "authenticated record must advance rspSeqNum");

    TEST_CTX_FREE();
    TEST_PASS();
}
#endif

static int test_build_finish_null_args(void)
{
    byte buf[256];
    word32 bufSz = sizeof(buf);
    TEST_CTX_SETUP_V12();
    printf("test_build_finish_null_args...\n");

    TEST_ASSERT(wolfSPDM_BuildFinish(NULL, buf, &bufSz)
        != WOLFSPDM_SUCCESS, "NULL ctx");
    TEST_ASSERT(wolfSPDM_BuildFinish(ctx, NULL, &bufSz)
        != WOLFSPDM_SUCCESS, "NULL buf");
    TEST_ASSERT(wolfSPDM_BuildFinish(ctx, buf, NULL)
        != WOLFSPDM_SUCCESS, "NULL bufSz");

    TEST_CTX_FREE();
    TEST_PASS();
}

static int test_build_finish_format(void)
{
    byte buf[256];
    word32 bufSz = sizeof(buf);
    TEST_CTX_SETUP_V12();
    printf("test_build_finish_format...\n");

    ctx->mutAuthRequested = 0; /* No mutual auth */
    XMEMSET(ctx->reqFinishedKey, 0x5A, WOLFSPDM_HASH_SIZE);
    wolfSPDM_TranscriptAdd(ctx, (byte*)"test transcript", 15);

    ASSERT_SUCCESS(wolfSPDM_BuildFinish(ctx, buf, &bufSz));
    ASSERT_EQ(buf[0], SPDM_VERSION_12, "wrong version");
    ASSERT_EQ(buf[1], 0xE5, "wrong opcode (FINISH)");
    ASSERT_EQ(buf[2], 0, "sigIncluded should be 0");
    ASSERT_EQ(bufSz, 52, "expected 4 header + 48 HMAC");

#ifdef WOLFSPDM_MUTUAL_AUTH
    /* Mutual auth requested but no requester key: no unsigned FINISH */
    ctx->mutAuthRequested = 0x01;
    ctx->flags.hasReqKeyPair = 0;
    bufSz = sizeof(buf);
    ASSERT_EQ(wolfSPDM_BuildFinish(ctx, buf, &bufSz), WOLFSPDM_E_BAD_STATE,
        "mutual auth without a requester key");
#endif

    TEST_CTX_FREE();
    TEST_PASS();
}

/* ----- Group I: Internal Encrypt/Decrypt ----- */

static int test_encrypt_internal_null_args(void)
{
    byte plain[16] = {0};
    byte enc[256];
    word32 encSz = sizeof(enc);
    TEST_CTX_SETUP_V12();
    printf("test_encrypt_internal_null_args...\n");

    TEST_ASSERT(wolfSPDM_EncryptInternal(NULL, plain, 16, enc, &encSz)
        != WOLFSPDM_SUCCESS, "NULL ctx");
    TEST_ASSERT(wolfSPDM_EncryptInternal(ctx, NULL, 16, enc, &encSz)
        != WOLFSPDM_SUCCESS, "NULL plain");
    TEST_ASSERT(wolfSPDM_EncryptInternal(ctx, plain, 16, NULL, &encSz)
        != WOLFSPDM_SUCCESS, "NULL enc");
    TEST_ASSERT(wolfSPDM_EncryptInternal(ctx, plain, 16, enc, NULL)
        != WOLFSPDM_SUCCESS, "NULL encSz");

    TEST_CTX_FREE();
    TEST_PASS();
}

#ifndef WOLFSPDM_NO_MCTP
static int test_encrypt_decrypt_roundtrip(void)
{
    byte plain[] = "Hello SPDM test!";
    static byte enc[512];
    static byte dec[256];
    word32 encSz = sizeof(enc);
    word32 decSz = sizeof(dec);
    TEST_CTX_SETUP_V12();
    printf("test_encrypt_decrypt_roundtrip...\n");

    /* Set up session keys (same for req/rsp for self-roundtrip) */
    ctx->sessionId = 0x00020001;
    ctx->reqSeqNum = 0;
    ctx->rspSeqNum = 0;
    XMEMSET(ctx->reqDataKey, 0x11, WOLFSPDM_AEAD_KEY_SIZE);
    XMEMSET(ctx->rspDataKey, 0x11, WOLFSPDM_AEAD_KEY_SIZE);
    XMEMSET(ctx->reqDataIv, 0x22, WOLFSPDM_AEAD_IV_SIZE);
    XMEMSET(ctx->rspDataIv, 0x22, WOLFSPDM_AEAD_IV_SIZE);

    /* Encrypt */
    ASSERT_SUCCESS(wolfSPDM_EncryptInternal(ctx, plain, 16, enc, &encSz));
    TEST_ASSERT(encSz > 16, "encrypted should be larger");

    /* Reset rsp seq to match what was encrypted (req incremented to 1) */
    ctx->rspSeqNum = 0;

    /* Trailing bytes past the record Length must be rejected */
    enc[encSz] = 0x00;
    ASSERT_EQ(wolfSPDM_DecryptInternal(ctx, enc, encSz + 1, dec, &decSz),
        WOLFSPDM_E_BUFFER_SMALL, "trailing byte must be rejected");
    decSz = sizeof(dec);

    /* Decrypt */
    ASSERT_SUCCESS(wolfSPDM_DecryptInternal(ctx, enc, encSz, dec, &decSz));
    ASSERT_EQ(decSz, 16, "decrypted size mismatch");
    TEST_ASSERT(memcmp(dec, plain, 16) == 0, "plaintext mismatch");

    TEST_CTX_FREE();
    TEST_PASS();
}
#endif

#ifdef WOLFSPDM_TCG
static int test_encrypt_decrypt_roundtrip_tcg(void)
{
    byte plain[] = "TCG encrypt tst!";
    static byte enc[512];
    static byte dec[256];
    word32 encSz = sizeof(enc);
    word32 decSz = sizeof(dec);
    TEST_CTX_SETUP_V12();
    printf("test_encrypt_decrypt_roundtrip_tcg...\n");

    ctx->mode = WOLFSPDM_MODE_NATIONS;
    ctx->sessionId = 0x00020001;
    ctx->reqSeqNum = 0;
    ctx->rspSeqNum = 0;
    XMEMSET(ctx->reqDataKey, 0x33, WOLFSPDM_AEAD_KEY_SIZE);
    XMEMSET(ctx->rspDataKey, 0x33, WOLFSPDM_AEAD_KEY_SIZE);
    XMEMSET(ctx->reqDataIv, 0x44, WOLFSPDM_AEAD_IV_SIZE);
    XMEMSET(ctx->rspDataIv, 0x44, WOLFSPDM_AEAD_IV_SIZE);

    ASSERT_SUCCESS(wolfSPDM_EncryptInternal(ctx, plain, 16, enc, &encSz));
    TEST_ASSERT(encSz > 16, "encrypted should be larger");

    ctx->rspSeqNum = 0;
    enc[encSz] = 0;
    ASSERT_EQ(wolfSPDM_DecryptInternal(ctx, enc, encSz + 1, dec, &decSz),
        WOLFSPDM_E_BUFFER_SMALL, "TCG record size must match its header");
    ASSERT_EQ(ctx->rspSeqNum, 0, "Framing rejection keeps the sequence");
    ASSERT_SUCCESS(wolfSPDM_DecryptInternal(ctx, enc, encSz, dec, &decSz));
    ASSERT_EQ(decSz, 16, "decrypted size mismatch");
    TEST_ASSERT(memcmp(dec, plain, 16) == 0, "plaintext mismatch");

    TEST_CTX_FREE();
    TEST_PASS();
}
#endif /* WOLFSPDM_TCG */

#if WOLFSPDM_XFER_MSG_SIZE + 3 + WOLFSPDM_AEAD_TAG_SIZE > 0xFFFF
/* A record too long for the 16-bit Length field is refused, not truncated */
static int test_secured_record_length_limit(void)
{
    static byte plain[WOLFSPDM_XFER_MSG_SIZE];
    static byte enc[WOLFSPDM_XFER_MSG_SIZE + WOLFSPDM_AEAD_OVERHEAD];
    word32 encSz;
    word32 maxSz;
    TEST_CTX_SETUP_V12();

    printf("test_secured_record_length_limit...\n");
    ctx->sessionId = 0x00020001;
    XMEMSET(ctx->reqDataKey, 0x33, WOLFSPDM_AEAD_KEY_SIZE);
    XMEMSET(ctx->reqDataIv, 0x44, WOLFSPDM_AEAD_IV_SIZE);
    XMEMSET(plain, 0x5A, sizeof(plain));
#ifndef WOLFSPDM_NO_MCTP
    /* AppDataLen(2) + MCTP type(1) + message + tag */
    maxSz = 0xFFFFU - 3U - WOLFSPDM_AEAD_TAG_SIZE;
    encSz = sizeof(enc);
    ASSERT_EQ(wolfSPDM_EncryptInternal(ctx, plain, maxSz + 1, enc, &encSz),
        WOLFSPDM_E_BUFFER_SMALL, "MCTP record one byte too long");
    encSz = sizeof(enc);
    ASSERT_SUCCESS(wolfSPDM_EncryptInternal(ctx, plain, maxSz, enc, &encSz));
    ASSERT_EQ(SPDM_Get16LE(&enc[6]), 0xFFFF, "Longest MCTP record");
    ASSERT_EQ(encSz, 8 + 0xFFFF, "MCTP record size");
#endif
#ifdef WOLFSPDM_TCG
    /* AppDataLen(2) + message + at least 1 of padding, to 16 bytes, + tag */
    ctx->mode = WOLFSPDM_MODE_TCG;
    maxSz = 0xFFF0U - WOLFSPDM_AEAD_TAG_SIZE - 3U;
    encSz = sizeof(enc);
    ASSERT_EQ(wolfSPDM_EncryptInternal(ctx, plain, maxSz + 1, enc, &encSz),
        WOLFSPDM_E_BUFFER_SMALL, "TCG record one byte too long");
    encSz = sizeof(enc);
    ASSERT_SUCCESS(wolfSPDM_EncryptInternal(ctx, plain, maxSz, enc, &encSz));
    ASSERT_EQ(SPDM_Get16LE(&enc[12]), 0xFFF0, "Longest TCG record");
    ASSERT_EQ(encSz, 14 + 0xFFF0, "TCG record size");
#endif

    TEST_CTX_FREE();
    TEST_PASS();
}
#endif

#ifndef WOLFSPDM_NO_APP_DATA
/* One-slot mailbox standing in for a message-oriented MCTP link */
static byte g_mbox[WOLFSPDM_XFER_MSG_SIZE + WOLFSPDM_AEAD_OVERHEAD];
static word32 g_mboxSz;

static int test_mbox_io_cb(WOLFSPDM_CTX* ctx, const byte* txBuf, word32 txSz,
    byte* rxBuf, word32* rxSz, void* userCtx)
{
    (void)ctx;
    (void)userCtx;
    if (txBuf != NULL) {
        /* SendData never waits for a reply */
        if (rxBuf != NULL || rxSz == NULL || *rxSz != 0 ||
                txSz > sizeof(g_mbox)) {
            return -1;
        }
        XMEMCPY(g_mbox, txBuf, txSz);
        g_mboxSz = txSz;
        return 0;
    }
    if (txSz != 0 || rxBuf == NULL || g_mboxSz == 0 || g_mboxSz > *rxSz) {
        return -1;
    }
    XMEMCPY(rxBuf, g_mbox, g_mboxSz);
    *rxSz = g_mboxSz;
    g_mboxSz = 0;
    return 0;
}

/* Two connected contexts with mirrored keys sharing the mailbox */
static void test_app_data_pair(WOLFSPDM_CTX* ctx, WOLFSPDM_CTX* p)
{
    wolfSPDM_Init(p);
    ctx->spdmVersion = SPDM_VERSION_12;
    p->spdmVersion = SPDM_VERSION_12;
    ctx->sessionId = 0x00020001;
    p->sessionId = 0x00020001;
    ctx->state = WOLFSPDM_STATE_CONNECTED;
    p->state = WOLFSPDM_STATE_CONNECTED;
    XMEMSET(ctx->reqDataKey, 0x11, WOLFSPDM_AEAD_KEY_SIZE);
    XMEMSET(ctx->rspDataKey, 0x22, WOLFSPDM_AEAD_KEY_SIZE);
    XMEMSET(ctx->reqDataIv, 0x33, WOLFSPDM_AEAD_IV_SIZE);
    XMEMSET(ctx->rspDataIv, 0x44, WOLFSPDM_AEAD_IV_SIZE);
    XMEMCPY(p->reqDataKey, ctx->rspDataKey, WOLFSPDM_AEAD_KEY_SIZE);
    XMEMCPY(p->rspDataKey, ctx->reqDataKey, WOLFSPDM_AEAD_KEY_SIZE);
    XMEMCPY(p->reqDataIv, ctx->rspDataIv, WOLFSPDM_AEAD_IV_SIZE);
    XMEMCPY(p->rspDataIv, ctx->reqDataIv, WOLFSPDM_AEAD_IV_SIZE);
    wolfSPDM_SetIO(ctx, test_mbox_io_cb, NULL);
    wolfSPDM_SetIO(p, test_mbox_io_cb, NULL);
    g_mboxSz = 0;
}

static int test_app_data(void)
{
    /* PLDM GetTID and the reply spdm-emu gives it */
    static const byte getTid[] = { 0x01, 0x80, 0x00, 0x02 };
    static const byte tidRsp[] = { 0x01, 0x00, 0x00, 0x02, 0x00, 0x01 };
    static const byte spdmErr[] = { SPDM_VERSION_12, SPDM_ERROR,
        SPDM_ERROR_UNSUPPORTED_REQUEST, 0x00 };
    static const byte asSpdm[] = { MCTP_MESSAGE_TYPE_SPDM, SPDM_VERSION_12,
        SPDM_ERROR, 0x00, 0x00 };
    static WOLFSPDM_CTX peer;
    static byte big[WOLFSPDM_XFER_MSG_SIZE + 1];
    byte buf[64];
    byte enc[128];
    word32 bufSz = sizeof(buf);
    word32 encSz = sizeof(enc);
    TEST_CTX_SETUP();

    printf("test_app_data...\n");
    XMEMSET(enc, 0, sizeof(enc));
    ASSERT_EQ(wolfSPDM_SendData(NULL, getTid, sizeof(getTid)),
        WOLFSPDM_E_INVALID_ARG, "NULL ctx");
    ASSERT_EQ(wolfSPDM_SendData(ctx, NULL, sizeof(getTid)),
        WOLFSPDM_E_INVALID_ARG, "NULL data");
    ASSERT_EQ(wolfSPDM_ReceiveData(ctx, NULL, &bufSz),
        WOLFSPDM_E_INVALID_ARG, "NULL data");
    ASSERT_EQ(wolfSPDM_ReceiveData(ctx, buf, NULL),
        WOLFSPDM_E_INVALID_ARG, "NULL size");
    ASSERT_EQ(wolfSPDM_EncryptMessage(NULL, spdmErr, sizeof(spdmErr), enc,
        &encSz), WOLFSPDM_E_INVALID_ARG, "NULL ctx");
    ASSERT_EQ(wolfSPDM_DecryptMessage(NULL, enc, 32, buf, &bufSz),
        WOLFSPDM_E_INVALID_ARG, "NULL ctx");

    /* Nothing flows before the session is up */
    wolfSPDM_SetIO(ctx, test_mbox_io_cb, NULL);
    g_mboxSz = 0;
    ASSERT_EQ(wolfSPDM_SendData(ctx, getTid, sizeof(getTid)),
        WOLFSPDM_E_NOT_CONNECTED, "SendData before connect");
    ASSERT_EQ(wolfSPDM_ReceiveData(ctx, buf, &bufSz),
        WOLFSPDM_E_NOT_CONNECTED, "ReceiveData before connect");
    ASSERT_EQ(wolfSPDM_EncryptMessage(ctx, spdmErr, sizeof(spdmErr), enc,
        &encSz), WOLFSPDM_E_NOT_CONNECTED, "EncryptMessage before connect");
    ASSERT_EQ(wolfSPDM_DecryptMessage(ctx, enc, 32, buf, &bufSz),
        WOLFSPDM_E_NOT_CONNECTED, "DecryptMessage before connect");
    ASSERT_EQ(g_mboxSz, 0, "Nothing sent before connect");

    test_app_data_pair(ctx, &peer);

    /* The application message keeps its own MCTP type inside the record */
    ASSERT_SUCCESS(wolfSPDM_SendData(ctx, getTid, sizeof(getTid)));
    ASSERT_EQ(g_mboxSz, 8 + 2 + sizeof(getTid) + WOLFSPDM_AEAD_TAG_SIZE,
        "Record carries no extra type byte");
    ASSERT_EQ(SPDM_Get32LE(g_mbox), 0x00020001, "Session ID in the header");
    bufSz = sizeof(buf);
    ASSERT_SUCCESS(wolfSPDM_ReceiveData(&peer, buf, &bufSz));
    ASSERT_EQ(bufSz, sizeof(getTid), "Request size");
    ASSERT_EQ(memcmp(buf, getTid, sizeof(getTid)), 0, "Request bytes");

    ASSERT_SUCCESS(wolfSPDM_SendData(&peer, tidRsp, sizeof(tidRsp)));
    bufSz = sizeof(buf);
    ASSERT_SUCCESS(wolfSPDM_ReceiveData(ctx, buf, &bufSz));
    ASSERT_EQ(bufSz, sizeof(tidRsp), "Response size");
    ASSERT_EQ(memcmp(buf, tidRsp, sizeof(tidRsp)), 0, "Response bytes");
    ASSERT_EQ(ctx->reqSeqNum, 1, "Request sequence advanced");
    ASSERT_EQ(ctx->rspSeqNum, 1, "Response sequence advanced");

    /* SPDM messages sealed for a caller-driven transport */
    encSz = sizeof(enc);
    ASSERT_SUCCESS(wolfSPDM_EncryptMessage(ctx, spdmErr, sizeof(spdmErr),
        enc, &encSz));
    bufSz = sizeof(buf);
    ASSERT_SUCCESS(wolfSPDM_DecryptMessage(&peer, enc, encSz, buf, &bufSz));
    ASSERT_EQ(bufSz, sizeof(spdmErr), "SPDM message size");
    ASSERT_EQ(memcmp(buf, spdmErr, sizeof(spdmErr)), 0, "SPDM message bytes");

    /* An SPDM ERROR in place of application data */
    encSz = sizeof(g_mbox);
    ASSERT_SUCCESS(wolfSPDM_EncryptMessage(&peer, spdmErr, sizeof(spdmErr),
        g_mbox, &encSz));
    g_mboxSz = encSz;
    bufSz = sizeof(buf);
    ASSERT_EQ(wolfSPDM_ReceiveData(ctx, buf, &bufSz), WOLFSPDM_E_PEER_ERROR,
        "SPDM ERROR surfaces as a peer error");
    ASSERT_EQ(wolfSPDM_GetLastPeerError(ctx), SPDM_ERROR_UNSUPPORTED_REQUEST,
        "Peer error code recorded");

    /* DecryptMessage only opens SPDM messages */
    ASSERT_SUCCESS(wolfSPDM_SendData(&peer, tidRsp, sizeof(tidRsp)));
    bufSz = sizeof(buf);
    ASSERT_EQ(wolfSPDM_DecryptMessage(ctx, g_mbox, g_mboxSz, buf, &bufSz),
        WOLFSPDM_E_DECRYPT_FAIL, "Application message is not SPDM");
    g_mboxSz = 0;

    ASSERT_EQ(wolfSPDM_SendData(ctx, asSpdm, sizeof(asSpdm)),
        WOLFSPDM_E_INVALID_ARG, "MCTP type 0x05 is reserved for SPDM");
    ASSERT_EQ(wolfSPDM_SendData(ctx, getTid, 0), WOLFSPDM_E_INVALID_ARG,
        "Empty message");
    big[0] = 0x01;
    ASSERT_EQ(wolfSPDM_SendData(ctx, big, sizeof(big)),
        WOLFSPDM_E_BUFFER_SMALL, "Oversized message");
    ASSERT_EQ(g_mboxSz, 0, "Rejected messages are not sent");
    bufSz = sizeof(buf);
    ASSERT_EQ(wolfSPDM_ReceiveData(ctx, buf, &bufSz), WOLFSPDM_E_IO_FAIL,
        "Empty link");

    ASSERT_SUCCESS(wolfSPDM_SendData(&peer, tidRsp, sizeof(tidRsp)));
    bufSz = sizeof(tidRsp) - 1;
    ASSERT_EQ(wolfSPDM_ReceiveData(ctx, buf, &bufSz), WOLFSPDM_E_BUFFER_SMALL,
        "Short output buffer");

    ASSERT_SUCCESS(wolfSPDM_SendData(&peer, tidRsp, sizeof(tidRsp)));
    g_mbox[10] ^= 0x01;
    bufSz = sizeof(buf);
    ASSERT_EQ(wolfSPDM_ReceiveData(ctx, buf, &bufSz), WOLFSPDM_E_DECRYPT_FAIL,
        "Tampered record");

#ifdef WOLFSPDM_TCG
    ctx->mode = WOLFSPDM_MODE_NUVOTON;
    ASSERT_EQ(wolfSPDM_SendData(ctx, getTid, sizeof(getTid)),
        WOLFSPDM_E_NOT_AVAILABLE, "No application messages over TCG");
    ctx->mode = WOLFSPDM_MODE_AUTO;
#endif
    ctx->ioCb = NULL;
    ASSERT_EQ(wolfSPDM_SendData(ctx, getTid, sizeof(getTid)),
        WOLFSPDM_E_IO_FAIL, "No transport");

    wolfSPDM_Free(&peer);
    TEST_CTX_FREE();
    TEST_PASS();
}

static int test_app_data_secured_type(void)
{
    static const byte types[] = { 0x06, 0x86 };
    static WOLFSPDM_CTX peer;
    byte inner[3] = { 1, 0, 0 };
    byte buf[8];
    word32 bufSz;
    word32 i;
    TEST_CTX_SETUP();

    printf("test_app_data_secured_type...\n");
    test_app_data_pair(ctx, &peer);
    for (i = 0; i < sizeof(types); i++) {
        int sent;
        int received;

        sent = wolfSPDM_SendData(ctx, &types[i], 1);
        inner[2] = types[i];
        ASSERT_SUCCESS(test_build_mctp_record(ctx, inner, sizeof(inner),
            g_mbox, sizeof(g_mbox)));
        g_mboxSz = 8 + sizeof(inner) + WOLFSPDM_AEAD_TAG_SIZE;
        bufSz = sizeof(buf);
        received = wolfSPDM_ReceiveData(ctx, buf, &bufSz);
        ASSERT_EQ(sent, WOLFSPDM_E_INVALID_ARG,
            "SendData rejects the secured MCTP type");
        ASSERT_EQ(received, WOLFSPDM_E_DECRYPT_FAIL,
            "ReceiveData rejects the secured MCTP type");
        ASSERT_EQ(bufSz, sizeof(buf), "Rejected record delivers no payload");
        ASSERT_EQ(ctx->reqSeqNum, 0, "Invalid send uses no sequence");
        ASSERT_EQ(ctx->rspSeqNum, i + 1, "Authenticated record uses sequence");
    }
    wolfSPDM_Free(&peer);
    TEST_CTX_FREE();
    TEST_PASS();
}
#endif /* !WOLFSPDM_NO_APP_DATA */

#ifdef WOLFSPDM_RESPONDER

static int g_tpmCbInvocations = 0;
static byte g_tpmCbLastCmd[256];
static word32 g_tpmCbLastCmdSz;

static int responder_tpm_stub(void* userCtx,
    const byte* cmd, word32 cmdSz,
    byte* resp, word32 respBufSz, word32* respSz)
{
    (void)userCtx;
    if (respBufSz < 10) {
        return -1;
    }
    g_tpmCbInvocations++;
    if (cmdSz <= sizeof(g_tpmCbLastCmd)) {
        XMEMCPY(g_tpmCbLastCmd, cmd, cmdSz);
        g_tpmCbLastCmdSz = cmdSz;
    }
    /* Return a fixed TPM2 TPM_ST_NO_SESSIONS / size=10 / TPM_RC_SUCCESS reply. */
    resp[0] = 0x80; resp[1] = 0x01;
    resp[2] = 0x00; resp[3] = 0x00; resp[4] = 0x00; resp[5] = 0x0A;
    resp[6] = 0x00; resp[7] = 0x00; resp[8] = 0x00; resp[9] = 0x00;
    *respSz = 10;
    return 0;
}

static int test_responder_init_free(void)
{
    byte rctxBuf[WOLFSPDM_RESP_CTX_STATIC_SIZE];
    WOLFSPDM_RESP_CTX* rctx = (WOLFSPDM_RESP_CTX*)rctxBuf;

    printf("test_responder_init_free...\n");
    ASSERT_SUCCESS(wolfSPDM_RespInit(rctx));
    wolfSPDM_RespFree(rctx);
    /* Idempotent: re-free should be safe. */
    wolfSPDM_RespFree(rctx);
    wolfSPDM_RespFree(NULL);
    TEST_PASS();
}

static int test_responder_setmode_rejects_both_off(void)
{
    byte rctxBuf[WOLFSPDM_RESP_CTX_STATIC_SIZE];
    WOLFSPDM_RESP_CTX* rctx = (WOLFSPDM_RESP_CTX*)rctxBuf;
    int rc;

    printf("test_responder_setmode_rejects_both_off...\n");
    ASSERT_SUCCESS(wolfSPDM_RespInit(rctx));
    rc = wolfSPDM_RespSetMode(rctx, 0, 0);
    TEST_ASSERT(rc != WOLFSPDM_SUCCESS, "Both modes off must error");
    wolfSPDM_RespFree(rctx);
    TEST_PASS();
}

/* Plaintext-bypass regression. With SPDM mode active, a raw TPM2 frame
 * (tag 0x8001, the swtpm-mssim plaintext path) must be rejected with
 * WOLFSPDM_E_FRAMING and never reach the dispatcher. */
static int test_responder_no_plaintext_bypass(void)
{
    byte rctxBuf[WOLFSPDM_RESP_CTX_STATIC_SIZE];
    WOLFSPDM_RESP_CTX* rctx = (WOLFSPDM_RESP_CTX*)rctxBuf;
    /* Use a buffer >= TCG header (16) so the test exercises the tag
     * comparison, not just the length check. */
    byte rawTpm[24];
    byte outBuf[64];
    word32 outSz = sizeof(outBuf);
    int rc;

    printf("test_responder_no_plaintext_bypass...\n");
    ASSERT_SUCCESS(wolfSPDM_RespInit(rctx));
#ifdef WOLFSPDM_TCG
    ASSERT_SUCCESS(wolfSPDM_RespSetMode(rctx, 1, 0));
#else
    ASSERT_SUCCESS(wolfSPDM_RespSetMode(rctx, 0, 1));
#endif
    g_tpmCbInvocations = 0;
    ASSERT_SUCCESS(wolfSPDM_RespSetTpmCallback(rctx, responder_tpm_stub, NULL));

    /* Raw TPM2 frame: tag 0x8001 (TPM_ST_NO_SESSIONS), size 0x18,
     * remainder zero. Length passes the 16-byte gate so the responder
     * proceeds to the tag check and rejects on tag != 0x8101/0x8201. */
    XMEMSET(rawTpm, 0, sizeof(rawTpm));
    rawTpm[0] = 0x80; rawTpm[1] = 0x01;
    rawTpm[5] = 0x18;
    outSz = sizeof(outBuf);
    rc = wolfSPDM_RespHandleMessage(rctx, rawTpm, sizeof(rawTpm),
        outBuf, &outSz);
    TEST_ASSERT(rc == WOLFSPDM_E_FRAMING,
        "Tagged TPM2 frame must be rejected by tag check with E_FRAMING");
    ASSERT_EQ(g_tpmCbInvocations, 0,
        "TPM callback must NOT have been invoked");
    wolfSPDM_RespFree(rctx);
    TEST_PASS();
}

#ifdef WOLFSPDM_TCG
/* A TCG *clear* frame (tag 0x8101) carrying VENDOR_DEFINED TPM2_CMD passes
 * the tag check, so it must be refused by the vendor handler instead. */
static int test_responder_no_clear_tpm2_cmd(void)
{
    byte rctxBuf[WOLFSPDM_RESP_CTX_STATIC_SIZE];
    WOLFSPDM_RESP_CTX* rctx = (WOLFSPDM_RESP_CTX*)rctxBuf;
    byte tpmCmd[12];
    byte spdmMsg[64];
    byte frame[128];
    byte outBuf[256];
    word32 outSz = sizeof(outBuf);
    int spdmMsgSz;
    int rc;
    int v;

    printf("test_responder_no_clear_tpm2_cmd...\n");
    ASSERT_SUCCESS(wolfSPDM_RespInit(rctx));
    ASSERT_SUCCESS(wolfSPDM_RespSetMode(rctx, 1, 0));
    g_tpmCbInvocations = 0;
    ASSERT_SUCCESS(wolfSPDM_RespSetTpmCallback(rctx, responder_tpm_stub, NULL));

    /* TPM2_Startup(SU_CLEAR) */
    XMEMSET(tpmCmd, 0, sizeof(tpmCmd));
    tpmCmd[0] = 0x80; tpmCmd[1] = 0x01;
    tpmCmd[5] = 0x0C;
    tpmCmd[8] = 0x01; tpmCmd[9] = 0x44;

    /* Every vendor code gated to secured frames must be refused here. */
    for (v = 0; v < 3; v++) {
        const char* vd = (v == 0) ? WOLFSPDM_VDCODE_TPM2_CMD :
                         (v == 1) ? WOLFSPDM_VDCODE_GIVE_PUB :
                                    WOLFSPDM_VDCODE_SPDMONLY;
        spdmMsgSz = wolfSPDM_BuildVendorDefined(SPDM_VERSION_13,
            vd, tpmCmd, (word32)sizeof(tpmCmd), spdmMsg, sizeof(spdmMsg));
        TEST_ASSERT(spdmMsgSz > 0, "BuildVendorDefined failed");

        XMEMSET(frame, 0, sizeof(frame));
        frame[0] = 0x81; frame[1] = 0x01;   /* WOLFSPDM_TCG_TAG_CLEAR */
        frame[2] = 0; frame[3] = 0;
        frame[4] = (byte)(((word32)spdmMsgSz + WOLFSPDM_TCG_HEADER_SIZE) >> 8);
        frame[5] = (byte)((word32)spdmMsgSz + WOLFSPDM_TCG_HEADER_SIZE);
        XMEMCPY(frame + WOLFSPDM_TCG_HEADER_SIZE, spdmMsg,
            (size_t)spdmMsgSz);

        outSz = sizeof(outBuf);
        rc = wolfSPDM_RespHandleMessage(rctx, frame,
            (word32)spdmMsgSz + WOLFSPDM_TCG_HEADER_SIZE, outBuf, &outSz);
        TEST_ASSERT(rc != WOLFSPDM_SUCCESS,
            "Clear-frame secured-only vendor code must not succeed");
        ASSERT_EQ(g_tpmCbInvocations, 0,
            "TPM callback must NOT run for a clear frame");
        /* SPDMONLY must not have been able to change the lock state. */
        ASSERT_EQ(wolfSPDM_RespIsLocked(rctx), 0,
            "clear frame must not alter SPDM-only lock");
    }
    wolfSPDM_RespFree(rctx);
    TEST_PASS();
}

/* Secured records are valid only after key exchange establishes session
 * traffic state. Initialization and reset must both reject them before
 * attempting to parse the record. */
static int test_responder_secured_requires_session(void)
{
    byte rctxBuf[WOLFSPDM_RESP_CTX_STATIC_SIZE];
    WOLFSPDM_RESP_CTX* rctx = (WOLFSPDM_RESP_CTX*)rctxBuf;
    byte frame[WOLFSPDM_TCG_HEADER_SIZE + 1];
    byte outBuf[64];
    word32 outSz;
    int rc;

    printf("test_responder_secured_requires_session...\n");
    ASSERT_SUCCESS(wolfSPDM_RespInit(rctx));
    ASSERT_SUCCESS(wolfSPDM_RespSetMode(rctx, 1, 0));
    g_tpmCbInvocations = 0;
    ASSERT_SUCCESS(wolfSPDM_RespSetTpmCallback(rctx, responder_tpm_stub,
        NULL));

    XMEMSET(frame, 0, sizeof(frame));
    wolfSPDM_WriteTcgHeader(frame, WOLFSPDM_TCG_TAG_SECURED,
        sizeof(frame), 0, 0);

    outSz = sizeof(outBuf);
    rc = wolfSPDM_RespHandleMessage(rctx, frame, sizeof(frame), outBuf,
        &outSz);
    ASSERT_EQ(rc, WOLFSPDM_E_BAD_STATE,
        "secured record without a session must return BAD_STATE");
    ASSERT_EQ(g_tpmCbInvocations, 0,
        "record without a session must not reach the TPM callback");

    /* Reset must leave the responder in a sessionless state. */
    wolfSPDM_RespReset(rctx);
    outSz = sizeof(outBuf);
    rc = wolfSPDM_RespHandleMessage(rctx, frame, sizeof(frame), outBuf,
        &outSz);
    ASSERT_EQ(rc, WOLFSPDM_E_BAD_STATE,
        "secured record after reset must return BAD_STATE");
    ASSERT_EQ(g_tpmCbInvocations, 0,
        "reset record must not reach the TPM callback");

    wolfSPDM_RespFree(rctx);
    TEST_PASS();
}

static int test_responder_get_version_reserved(void)
{
    byte rctxBuf[WOLFSPDM_RESP_CTX_STATIC_SIZE];
    WOLFSPDM_RESP_CTX* rctx = (WOLFSPDM_RESP_CTX*)rctxBuf;
    byte request[] = { SPDM_VERSION_10, SPDM_GET_VERSION, 0x42, 0xA5 };
    byte response[64];
    byte frame[WOLFSPDM_TCG_HEADER_SIZE + sizeof(request)];
    word32 responseSz = sizeof(response);

    printf("test_responder_get_version_reserved...\n");
    ASSERT_SUCCESS(wolfSPDM_RespInit(rctx));
    ASSERT_SUCCESS(wolfSPDM_RespSetMode(rctx, 1, 0));
    wolfSPDM_WriteTcgHeader(frame, WOLFSPDM_TCG_TAG_CLEAR,
        sizeof(frame), 0, 0);
    XMEMCPY(frame + WOLFSPDM_TCG_HEADER_SIZE, request, sizeof(request));
    ASSERT_SUCCESS(wolfSPDM_RespHandleMessage(rctx, frame, sizeof(frame),
        response, &responseSz));
    TEST_ASSERT(responseSz >= WOLFSPDM_TCG_HEADER_SIZE + 4,
        "VERSION reply includes its header");
    ASSERT_EQ(response[WOLFSPDM_TCG_HEADER_SIZE + 1], SPDM_VERSION,
        "GET_VERSION ignores reserved fields");
    wolfSPDM_RespFree(rctx);
    TEST_PASS();
}

/* Reset discards the negotiated version with the transcript, so the next
 * connection starts again from GET_VERSION. */
static int test_responder_reset_clears_version(void)
{
    byte rctxBuf[WOLFSPDM_RESP_CTX_STATIC_SIZE];
    WOLFSPDM_RESP_CTX* rctx = (WOLFSPDM_RESP_CTX*)rctxBuf;
    byte getVersion[4] = { SPDM_VERSION_10, SPDM_GET_VERSION, 0, 0 };
    byte getCaps[4] = { SPDM_VERSION_13, SPDM_TEST_GET_CAPABILITIES, 0, 0 };
    byte frame[WOLFSPDM_TCG_HEADER_SIZE + 4];
    byte response[64];
    word32 responseSz;
    int i;

    printf("test_responder_reset_clears_version...\n");
    ASSERT_SUCCESS(wolfSPDM_RespInit(rctx));
    ASSERT_SUCCESS(wolfSPDM_RespSetMode(rctx, 1, 0));
    wolfSPDM_WriteTcgHeader(frame, WOLFSPDM_TCG_TAG_CLEAR,
        sizeof(frame), 0, 0);

    for (i = 0; i < 3; i++) {
        if (i == 1) {
            wolfSPDM_RespReset(rctx);
        }
        if (i != 1) {
            XMEMCPY(frame + WOLFSPDM_TCG_HEADER_SIZE, getVersion,
                sizeof(getVersion));
            responseSz = sizeof(response);
            ASSERT_SUCCESS(wolfSPDM_RespHandleMessage(rctx, frame,
                sizeof(frame), response, &responseSz));
        }
        XMEMCPY(frame + WOLFSPDM_TCG_HEADER_SIZE, getCaps, sizeof(getCaps));
        responseSz = sizeof(response);
        ASSERT_SUCCESS(wolfSPDM_RespHandleMessage(rctx, frame, sizeof(frame),
            response, &responseSz));
        TEST_ASSERT(responseSz >= WOLFSPDM_TCG_HEADER_SIZE + 4,
            "GET_CAPABILITIES reply includes its header");
        if (i == 1) {
            ASSERT_EQ(response[WOLFSPDM_TCG_HEADER_SIZE + 1], SPDM_ERROR,
                "Reset requires a new GET_VERSION");
            ASSERT_EQ(response[WOLFSPDM_TCG_HEADER_SIZE + 2],
                SPDM_ERROR_UNEXPECTED_REQUEST, "Reset request is unexpected");
        }
        else {
            ASSERT_EQ(response[WOLFSPDM_TCG_HEADER_SIZE + 1],
                SPDM_TEST_CAPABILITIES, "Negotiated version is accepted");
        }
    }

    wolfSPDM_RespFree(rctx);
    TEST_PASS();
}

#ifdef WOLFSPDM_NATIONS
/* Send one vendor-defined command in a TCG clear frame. */
static int resp_send_clear_vd(WOLFSPDM_RESP_CTX* rctx, const char* vdCode,
    const byte* payload, word32 payloadSz, byte* out, word32* outSz)
{
    byte spdmMsg[256];
    byte frame[320];
    int spdmMsgSz;

    spdmMsgSz = wolfSPDM_BuildVendorDefined(SPDM_VERSION_13, vdCode,
        payload, payloadSz, spdmMsg, sizeof(spdmMsg));
    if (spdmMsgSz <= 0) {
        return spdmMsgSz;
    }
    XMEMSET(frame, 0, sizeof(frame));
    frame[0] = 0x81; frame[1] = 0x01;
    frame[4] = (byte)(((word32)spdmMsgSz + WOLFSPDM_TCG_HEADER_SIZE) >> 8);
    frame[5] = (byte)((word32)spdmMsgSz + WOLFSPDM_TCG_HEADER_SIZE);
    XMEMCPY(frame + WOLFSPDM_TCG_HEADER_SIZE, spdmMsg, (size_t)spdmMsgSz);
    return wolfSPDM_RespHandleMessage(rctx, frame,
        (word32)spdmMsgSz + WOLFSPDM_TCG_HEADER_SIZE, out, outSz);
}

static int test_responder_pre_negotiation_status_version(void)
{
    byte rctxBuf[WOLFSPDM_RESP_CTX_STATIC_SIZE];
    WOLFSPDM_RESP_CTX* rctx = (WOLFSPDM_RESP_CTX*)rctxBuf;
    byte response[64];
    word32 responseSz = sizeof(response);

    printf("test_responder_pre_negotiation_status_version...\n");
    ASSERT_SUCCESS(wolfSPDM_RespInit(rctx));
    ASSERT_SUCCESS(wolfSPDM_RespSetMode(rctx, 1, 0));
    ASSERT_SUCCESS(resp_send_clear_vd(rctx, WOLFSPDM_VDCODE_GET_STS,
        NULL, 0, response, &responseSz));
    TEST_ASSERT(responseSz >= WOLFSPDM_TCG_HEADER_SIZE + 4,
        "GET_STS reply includes its header");
    ASSERT_EQ(response[WOLFSPDM_TCG_HEADER_SIZE + 1],
        SPDM_TEST_VENDOR_DEFINED_RSP, "GET_STS reply code");
    ASSERT_EQ(response[WOLFSPDM_TCG_HEADER_SIZE], SPDM_VERSION_13,
        "GET_STS reply must use the request version");
    wolfSPDM_RespFree(rctx);
    TEST_PASS();
}

/* A clear SPDM message in a TCG clear frame */
static int resp_send_clear(WOLFSPDM_RESP_CTX* rctx, const byte* msg,
    word32 msgSz, byte* out, word32* outSz)
{
    byte frame[320];

    if (msgSz > sizeof(frame) - WOLFSPDM_TCG_HEADER_SIZE) {
        return -1;
    }
    XMEMSET(frame, 0, sizeof(frame));
    frame[0] = 0x81; frame[1] = 0x01;
    frame[4] = (byte)((msgSz + WOLFSPDM_TCG_HEADER_SIZE) >> 8);
    frame[5] = (byte)(msgSz + WOLFSPDM_TCG_HEADER_SIZE);
    XMEMCPY(frame + WOLFSPDM_TCG_HEADER_SIZE, msg, msgSz);
    return wolfSPDM_RespHandleMessage(rctx, frame,
        msgSz + WOLFSPDM_TCG_HEADER_SIZE, out, outSz);
}

/* The clear channel may register a ClearAuth for a configured PSK but never
 * swap the PSK, and a PSK-only responder refuses KEY_EXCHANGE */
static int test_responder_configured_psk(void)
{
    byte rctxBuf[WOLFSPDM_RESP_CTX_STATIC_SIZE];
    WOLFSPDM_RESP_CTX* rctx = (WOLFSPDM_RESP_CTX*)rctxBuf;
    byte psk[WOLFSPDM_PSK_MAX_SIZE];
    byte setPayload[WOLFSPDM_PSK_MAX_SIZE + WOLFSPDM_HASH_SIZE];
    byte clearAuth[32];
    byte getVer[4] = { SPDM_VERSION_10, SPDM_GET_VERSION, 0x00, 0x00 };
    byte keyEx[160];
    byte outBuf[256];
    word32 outSz;

    printf("test_responder_configured_psk...\n");
    ASSERT_SUCCESS(wolfSPDM_RespInit(rctx));
    ASSERT_SUCCESS(wolfSPDM_RespSetMode(rctx, 0, 1));
    XMEMSET(psk, 0x5C, sizeof(psk));
    ASSERT_SUCCESS(wolfSPDM_RespSetPSK(rctx, psk, sizeof(psk), NULL, 0));

    XMEMSET(clearAuth, 0xC1, sizeof(clearAuth));
    XMEMSET(setPayload, 0xA5, WOLFSPDM_PSK_MAX_SIZE);
    ASSERT_SUCCESS(wolfSPDM_Sha384Hash(setPayload + WOLFSPDM_PSK_MAX_SIZE,
        clearAuth, sizeof(clearAuth), NULL, 0, NULL, 0));
    outSz = sizeof(outBuf);
    TEST_ASSERT(resp_send_clear_vd(rctx, WOLFSPDM_NATIONS_VDCODE_PSK_SET,
        setPayload, (word32)sizeof(setPayload), outBuf, &outSz) !=
        WOLFSPDM_SUCCESS, "a clear frame must not replace a configured PSK");

    /* The same PSK only registers the ClearAuth */
    XMEMCPY(setPayload, psk, sizeof(psk));
    outSz = sizeof(outBuf);
    ASSERT_SUCCESS(resp_send_clear_vd(rctx, WOLFSPDM_NATIONS_VDCODE_PSK_SET,
        setPayload, (word32)sizeof(setPayload), outBuf, &outSz));

    /* PSK only: KEY_EXCHANGE gets ERROR(UnsupportedRequest) */
    outSz = sizeof(outBuf);
    ASSERT_SUCCESS(resp_send_clear(rctx, getVer, sizeof(getVer), outBuf,
        &outSz));
    XMEMSET(keyEx, 0, sizeof(keyEx));
    keyEx[0] = SPDM_VERSION_13;
    keyEx[1] = SPDM_KEY_EXCHANGE;
    outSz = sizeof(outBuf);
    ASSERT_SUCCESS(resp_send_clear(rctx, keyEx, sizeof(keyEx), outBuf,
        &outSz));
    ASSERT_EQ(outBuf[WOLFSPDM_TCG_HEADER_SIZE + 1], SPDM_ERROR,
        "KEY_EXCHANGE refused");
    ASSERT_EQ(outBuf[WOLFSPDM_TCG_HEADER_SIZE + 2],
        SPDM_ERROR_UNSUPPORTED_REQUEST, "unsupported in PSK-only mode");

    wolfSPDM_RespFree(rctx);
    TEST_PASS();
}

/* A provisioned PSK may only be replaced after an authenticated PSK_CLR_. */
static int test_responder_psk_replace_guard(void)
{
    byte rctxBuf[WOLFSPDM_RESP_CTX_STATIC_SIZE];
    WOLFSPDM_RESP_CTX* rctx = (WOLFSPDM_RESP_CTX*)rctxBuf;
    byte setPayload[WOLFSPDM_PSK_MAX_SIZE + WOLFSPDM_HASH_SIZE];
    byte clearAuth[32];
    byte outBuf[256];
    word32 outSz;
    int rc;

    printf("test_responder_psk_replace_guard...\n");
    ASSERT_SUCCESS(wolfSPDM_RespInit(rctx));
    ASSERT_SUCCESS(wolfSPDM_RespSetMode(rctx, 1, 1));

    XMEMSET(clearAuth, 0xC1, sizeof(clearAuth));
    XMEMSET(setPayload, 0xA5, WOLFSPDM_PSK_MAX_SIZE);
    ASSERT_SUCCESS(wolfSPDM_Sha384Hash(setPayload + WOLFSPDM_PSK_MAX_SIZE,
        clearAuth, sizeof(clearAuth), NULL, 0, NULL, 0));

    /* First provisioning succeeds. */
    outSz = sizeof(outBuf);
    rc = resp_send_clear_vd(rctx, WOLFSPDM_NATIONS_VDCODE_PSK_SET,
        setPayload, (word32)sizeof(setPayload), outBuf, &outSz);
    ASSERT_SUCCESS(rc);

    /* A second PSK_SET_ must be refused while one is provisioned. */
    outSz = sizeof(outBuf);
    rc = resp_send_clear_vd(rctx, WOLFSPDM_NATIONS_VDCODE_PSK_SET,
        setPayload, (word32)sizeof(setPayload), outBuf, &outSz);
    TEST_ASSERT(rc != WOLFSPDM_SUCCESS,
        "replacing a provisioned PSK must be refused");

    /* A clear with the wrong ClearAuth leaves it provisioned. */
    XMEMSET(clearAuth, 0x00, sizeof(clearAuth));
    outSz = sizeof(outBuf);
    rc = resp_send_clear_vd(rctx, WOLFSPDM_NATIONS_VDCODE_PSK_CLEAR,
        clearAuth, (word32)sizeof(clearAuth), outBuf, &outSz);
    TEST_ASSERT(rc != WOLFSPDM_SUCCESS, "wrong ClearAuth must fail");

    outSz = sizeof(outBuf);
    rc = resp_send_clear_vd(rctx, WOLFSPDM_NATIONS_VDCODE_PSK_SET,
        setPayload, (word32)sizeof(setPayload), outBuf, &outSz);
    TEST_ASSERT(rc != WOLFSPDM_SUCCESS,
        "PSK must remain provisioned after a failed clear");

    /* The correct ClearAuth releases it and re-provisioning works. */
    XMEMSET(clearAuth, 0xC1, sizeof(clearAuth));
    outSz = sizeof(outBuf);
    rc = resp_send_clear_vd(rctx, WOLFSPDM_NATIONS_VDCODE_PSK_CLEAR,
        clearAuth, (word32)sizeof(clearAuth), outBuf, &outSz);
    ASSERT_SUCCESS(rc);

    outSz = sizeof(outBuf);
    rc = resp_send_clear_vd(rctx, WOLFSPDM_NATIONS_VDCODE_PSK_SET,
        setPayload, (word32)sizeof(setPayload), outBuf, &outSz);
    ASSERT_SUCCESS(rc);

    wolfSPDM_RespFree(rctx);
    TEST_PASS();
}
#endif /* WOLFSPDM_NATIONS */
#endif /* WOLFSPDM_TCG */

#ifdef WOLFSPDM_TCG

/* In-process I/O glue: route the requester's outbound TCG frame to the
 * responder's HandleMessage and copy the response back. */
static int requester_to_responder_iocb(WOLFSPDM_CTX* spdmCtx,
    const byte* txBuf, word32 txSz,
    byte* rxBuf, word32* rxSz,
    void* userCtx)
{
    WOLFSPDM_RESP_CTX* rctx = (WOLFSPDM_RESP_CTX*)userCtx;
    (void)spdmCtx;
    return wolfSPDM_RespHandleMessage(rctx, txBuf, txSz, rxBuf, rxSz);
}

static int test_responder_limited_reply_io(WOLFSPDM_CTX* ctx,
    const byte* txBuf, word32 txSz, byte* rxBuf, word32* rxSz, void* userCtx)
{
    word32 limitedSz = WOLFSPDM_TCG_HEADER_SIZE;
    int rc = requester_to_responder_iocb(ctx, txBuf, txSz, rxBuf,
        &limitedSz, userCtx);

    (void)rxSz;
    ASSERT_EQ(rc, WOLFSPDM_E_BUFFER_SMALL, "Reply needs more space");
    return rc;
}

static int test_responder_reply_capacity_io(WOLFSPDM_CTX* ctx,
    const byte* txBuf, word32 txSz, byte* rxBuf, word32* rxSz, void* userCtx)
{
    if (txSz >= WOLFSPDM_TCG_HEADER_SIZE &&
            SPDM_Get16BE(txBuf) == WOLFSPDM_TCG_TAG_SECURED) {
        return test_responder_limited_reply_io(ctx, txBuf, txSz, rxBuf,
            rxSz, userCtx);
    }
    return requester_to_responder_iocb(ctx, txBuf, txSz, rxBuf, rxSz, userCtx);
}

static int test_tcg_handshake_io_failure(WOLFSPDM_CTX* ctx,
    const byte* txBuf, word32 txSz, byte* rxBuf, word32* rxSz, void* userCtx)
{
    if (txSz >= WOLFSPDM_TCG_HEADER_SIZE &&
            SPDM_Get16BE(txBuf) == WOLFSPDM_TCG_TAG_SECURED) {
        return -1;
    }
    return requester_to_responder_iocb(ctx, txBuf, txSz, rxBuf, rxSz, userCtx);
}

static int test_tcg_connect_releases_session(WOLFSPDM_CTX* ctx)
{
    static const byte zero[WOLFSPDM_HASH_SIZE];

    printf("test_tcg_connect_releases_session (%s requester key)...\n",
        ctx->flags.hasReqKeyPair ? "with" : "without");
    ASSERT_EQ(wolfSPDM_ConnectTCG(ctx), WOLFSPDM_E_IO_FAIL,
        "Secured handshake I/O failure");
    ASSERT_EQ(ctx->state, WOLFSPDM_STATE_ERROR, "Aborted TCG session state");
    TEST_ASSERT(test_handshake_secrets_cleared(ctx),
        "Aborted TCG session must retire handshake material");
    TEST_ASSERT(XMEMCMP(ctx->reqDataKey, zero, sizeof(ctx->reqDataKey)) == 0 &&
        XMEMCMP(ctx->rspDataKey, zero, sizeof(ctx->rspDataKey)) == 0 &&
        XMEMCMP(ctx->reqDataIv, zero, sizeof(ctx->reqDataIv)) == 0 &&
        XMEMCMP(ctx->rspDataIv, zero, sizeof(ctx->rspDataIv)) == 0,
        "Aborted TCG session must retire traffic material");
    ASSERT_EQ(ctx->sessionId, 0, "Aborted TCG session ID");
    ASSERT_EQ(ctx->flags.hasRspPubKey, 1, "Responder pin remains configured");
    return 0;
}

/* Pinned identity handshake + tunneled TPM2_CMD + END_SESSION, end-to-end. */
static int test_responder_identity_roundtrip(int fineGrained)
{
    WOLFSPDM_CTX req;
    byte rctxBuf[WOLFSPDM_RESP_CTX_STATIC_SIZE];
    WOLFSPDM_RESP_CTX* rctx = (WOLFSPDM_RESP_CTX*)rctxBuf;
    ecc_key idKey;
    byte idPriv[WOLFSPDM_ECC_KEY_SIZE];
    byte idPubX[WOLFSPDM_ECC_KEY_SIZE];
    byte idPubY[WOLFSPDM_ECC_KEY_SIZE];
    byte idPub[WOLFSPDM_ECC_POINT_SIZE];
    byte cmd[10];
    word32 idPrivSz = sizeof(idPriv);
    word32 idPubXSz = sizeof(idPubX);
    word32 idPubYSz = sizeof(idPubY);
    int rc;

    printf("%s...\n", fineGrained ? "test_finish_connects" :
        "test_responder_identity_roundtrip");

    ASSERT_SUCCESS(wolfSPDM_Init(&req));
    ASSERT_SUCCESS(wolfSPDM_RespInit(rctx));
    ASSERT_SUCCESS(wc_ecc_init(&idKey));
    ASSERT_SUCCESS(wc_ecc_make_key(&req.rng, WOLFSPDM_ECC_KEY_SIZE,
        &idKey));
    ASSERT_SUCCESS(test_ecc_export_private(&idKey, idPriv, &idPrivSz));
    ASSERT_SUCCESS(wc_ecc_export_public_raw(&idKey, idPubX, &idPubXSz,
        idPubY, &idPubYSz));
    wc_ecc_free(&idKey);
    ASSERT_EQ(idPrivSz, WOLFSPDM_ECC_KEY_SIZE,
        "identity private-key size mismatch");
    ASSERT_EQ(idPubXSz, WOLFSPDM_ECC_KEY_SIZE,
        "identity public X size mismatch");
    ASSERT_EQ(idPubYSz, WOLFSPDM_ECC_KEY_SIZE,
        "identity public Y size mismatch");
    XMEMCPY(idPub, idPubX, sizeof(idPubX));
    XMEMCPY(idPub + sizeof(idPubX), idPubY, sizeof(idPubY));

    /* Use the simplified Nuvoton TCG flow without requiring a vendor adapter
     * in this loopback-only unit build. */
    req.mode = WOLFSPDM_MODE_NUVOTON;
    ASSERT_SUCCESS(wolfSPDM_SetResponderPubKey(&req, idPub,
        sizeof(idPub)));
    ASSERT_SUCCESS(wolfSPDM_RespSetMode(rctx, 1, 0));
    ASSERT_SUCCESS(wolfSPDM_RespSetIdentityKey(rctx, idPriv,
        sizeof(idPriv), idPub, sizeof(idPub)));
    g_tpmCbInvocations = 0;
    ASSERT_SUCCESS(wolfSPDM_RespSetTpmCallback(rctx, responder_tpm_stub,
        NULL));
    ASSERT_SUCCESS(wolfSPDM_SetIO(&req, requester_to_responder_iocb, rctx));

    if (fineGrained) {
        byte wireKey[WOLFSPDM_PUBKEY_BUF_SZ];
        word32 wireKeySz = sizeof(wireKey);
        const byte* publishedKey = NULL;

        ASSERT_SUCCESS(wolfSPDM_SetMaxVersion(&req, WOLFSPDM_MIN_SPDM_VERSION));
        ASSERT_SUCCESS(wolfSPDM_SetIO(&req, test_responder_reply_capacity_io,
            rctx));
        ASSERT_EQ(wolfSPDM_ConnectTCG(&req), WOLFSPDM_E_IO_FAIL,
            "A FINISH reply must fit before the session is established");
        ASSERT_EQ(wolfSPDM_RespIsSessionActive(rctx), 0,
            "A failed FINISH reply leaves no active session");
        ASSERT_EQ(wolfSPDM_RespGetIdentityKey(rctx, &publishedKey), 0,
            "A failed FINISH reply leaves no session identity");
        ASSERT_SUCCESS(wolfSPDM_SetIO(&req, requester_to_responder_iocb,
            rctx));
        ASSERT_SUCCESS(wolfSPDM_GetVersion(&req));
        ASSERT_EQ(req.spdmVersion, WOLFSPDM_MIN_SPDM_VERSION,
            "The fine-grained loopback uses the minimum supported version");
#ifndef WOLFSPDM_NO_CERT
        ASSERT_EQ(wolfSPDM_GetDigests(&req), WOLFSPDM_E_PEER_ERROR,
            "This responder does not support certificate digests");
#endif
        ASSERT_SUCCESS(wolfSPDM_TCG_GetPubKey(&req, wireKey, &wireKeySz));
        ASSERT_SUCCESS(wolfSPDM_Sha384Hash(req.certChainHash, wireKey,
            wireKeySz, NULL, 0, NULL, 0));
        ASSERT_SUCCESS(wolfSPDM_TranscriptAdd(&req, req.certChainHash,
            WOLFSPDM_HASH_SIZE));
        ASSERT_SUCCESS(wolfSPDM_SetIO(&req, test_responder_limited_reply_io,
            rctx));
        ASSERT_EQ(wolfSPDM_KeyExchange(&req), WOLFSPDM_E_IO_FAIL,
            "The first key exchange reply did not fit");
        ASSERT_SUCCESS(wolfSPDM_SetIO(&req, requester_to_responder_iocb,
            rctx));
        ASSERT_SUCCESS(wolfSPDM_KeyExchange(&req));
        ASSERT_EQ(wolfSPDM_IsConnected(&req), 0, "Connected before FINISH");
        ASSERT_SUCCESS(wolfSPDM_Finish(&req));
    }
    else {
        rc = wolfSPDM_ConnectTCG(&req);
        TEST_ASSERT(rc == WOLFSPDM_SUCCESS, "identity ConnectTCG failed");
    }
    ASSERT_EQ(wolfSPDM_IsConnected(&req), 1, "Requester not connected");

    XMEMSET(cmd, 0, sizeof(cmd));
    cmd[0] = 0x80; cmd[1] = 0x01;
    cmd[5] = 0x0A;
    cmd[8] = 0x01; cmd[9] = 0x44;
    rc = wolfSPDM_TCG_VendorCmdSecured(&req, WOLFSPDM_VDCODE_TPM2_CMD,
        cmd, sizeof(cmd));
    TEST_ASSERT(rc == WOLFSPDM_SUCCESS, "TPM2_CMD passthrough failed");
    ASSERT_EQ(g_tpmCbInvocations, 1, "TPM stub must have run once");

    if (fineGrained) {
        byte end[] = { req.spdmVersion, SPDM_END_SESSION, 0x80, 0x42 };
        byte ack[4];
        word32 ackSz = sizeof(ack);

        ASSERT_SUCCESS(wolfSPDM_SecuredExchange(&req, end, sizeof(end),
            ack, &ackSz));
        ASSERT_EQ(ackSz, sizeof(ack), "END_SESSION_ACK header size");
        ASSERT_EQ(ack[1], SPDM_END_SESSION_ACK,
            "END_SESSION ignores reserved fields");
        ASSERT_EQ(wolfSPDM_RespIsSessionActive(rctx), 0,
            "The acknowledged session is closed");
    }
    else {
        ASSERT_SUCCESS(wolfSPDM_Disconnect(&req));
    }

    wc_ForceZero(idPriv, sizeof(idPriv));
    wolfSPDM_RespFree(rctx);
    wolfSPDM_Free(&req);
    TEST_PASS();
}

typedef struct {
    WOLFSPDM_RESP_CTX* rctx;
    int resize;
    byte rspCode;
} TEST_KEX_ENVELOPE;

/* Resizes the clear KEY_EXCHANGE: 1 ends it at ExchangeData, 2 appends a
 * byte, 3 drops its last OpaqueData byte. */
static int test_kex_envelope_io(WOLFSPDM_CTX* ctx, const byte* txBuf,
    word32 txSz, byte* rxBuf, word32* rxSz, void* userCtx)
{
    TEST_KEX_ENVELOPE* t = (TEST_KEX_ENVELOPE*)userCtx;
    byte frame[WOLFSPDM_TCG_HEADER_SIZE + WOLFSPDM_KEY_EX_TX_SZ + 1];
    word32 frameSz = txSz;
    int rc;

    if (t->resize == 0 || txSz <= WOLFSPDM_TCG_HEADER_SIZE + 138 ||
            txSz >= sizeof(frame) ||
            SPDM_Get16BE(txBuf) != WOLFSPDM_TCG_TAG_CLEAR ||
            txBuf[WOLFSPDM_TCG_HEADER_SIZE + 1] != SPDM_KEY_EXCHANGE) {
        return requester_to_responder_iocb(ctx, txBuf, txSz, rxBuf, rxSz,
            t->rctx);
    }

    XMEMCPY(frame, txBuf, txSz);
    if (t->resize == 1) {
        frameSz = WOLFSPDM_TCG_HEADER_SIZE + 136;
    }
    else if (t->resize == 2) {
        frame[txSz] = 0;
        frameSz = txSz + 1;
    }
    else {
        frameSz = txSz - 1;
    }
    wolfSPDM_WriteTcgHeader(frame, WOLFSPDM_TCG_TAG_CLEAR, frameSz,
        ctx->connectionHandle, ctx->fipsIndicator);
    rc = wolfSPDM_RespHandleMessage(t->rctx, frame, frameSz, rxBuf, rxSz);
    if (rc == WOLFSPDM_SUCCESS && *rxSz > WOLFSPDM_TCG_HEADER_SIZE + 1) {
        t->rspCode = rxBuf[WOLFSPDM_TCG_HEADER_SIZE + 1];
    }
    return rc;
}

/* KEY_EXCHANGE must end with OpaqueDataLength and exactly that much data */
static int test_responder_key_exchange_envelope(void)
{
    WOLFSPDM_CTX req;
    byte rctxBuf[WOLFSPDM_RESP_CTX_STATIC_SIZE];
    WOLFSPDM_RESP_CTX* rctx = (WOLFSPDM_RESP_CTX*)rctxBuf;
    TEST_KEX_ENVELOPE t;
    ecc_key idKey;
    byte idPriv[WOLFSPDM_ECC_KEY_SIZE];
    byte idPub[WOLFSPDM_ECC_POINT_SIZE];
    word32 idPrivSz = sizeof(idPriv);
    word32 idPubXSz = WOLFSPDM_ECC_KEY_SIZE;
    word32 idPubYSz = WOLFSPDM_ECC_KEY_SIZE;

    printf("test_responder_key_exchange_envelope...\n");
    ASSERT_SUCCESS(wolfSPDM_Init(&req));
    ASSERT_SUCCESS(wolfSPDM_RespInit(rctx));
    ASSERT_SUCCESS(wc_ecc_init(&idKey));
    ASSERT_SUCCESS(wc_ecc_make_key(&req.rng, WOLFSPDM_ECC_KEY_SIZE,
        &idKey));
    ASSERT_SUCCESS(test_ecc_export_private(&idKey, idPriv, &idPrivSz));
    ASSERT_SUCCESS(wc_ecc_export_public_raw(&idKey, idPub, &idPubXSz,
        idPub + WOLFSPDM_ECC_KEY_SIZE, &idPubYSz));
    wc_ecc_free(&idKey);
    ASSERT_EQ(idPrivSz + idPubXSz + idPubYSz, 3 * WOLFSPDM_ECC_KEY_SIZE,
        "identity key size mismatch");

    req.mode = WOLFSPDM_MODE_NUVOTON;
    ASSERT_SUCCESS(wolfSPDM_SetResponderPubKey(&req, idPub, sizeof(idPub)));
    ASSERT_SUCCESS(wolfSPDM_RespSetMode(rctx, 1, 0));
    ASSERT_SUCCESS(wolfSPDM_RespSetIdentityKey(rctx, idPriv, sizeof(idPriv),
        idPub, sizeof(idPub)));
    XMEMSET(&t, 0, sizeof(t));
    t.rctx = rctx;
    ASSERT_SUCCESS(wolfSPDM_SetIO(&req, test_kex_envelope_io, &t));

    for (t.resize = 1; t.resize <= 3; t.resize++) {
        t.rspCode = 0;
        TEST_ASSERT(wolfSPDM_ConnectTCG(&req) != WOLFSPDM_SUCCESS,
            "Resized KEY_EXCHANGE must not connect");
        TEST_ASSERT(t.rspCode != SPDM_KEY_EXCHANGE_RSP,
            "Responder rejects a resized KEY_EXCHANGE");
        ASSERT_EQ(wolfSPDM_RespIsSessionActive(rctx), 0,
            "Resized KEY_EXCHANGE leaves no session");
    }

    t.resize = 0;
    ASSERT_SUCCESS(wolfSPDM_ConnectTCG(&req));
    ASSERT_EQ(wolfSPDM_IsConnected(&req), 1, "Well-formed KEY_EXCHANGE");
    ASSERT_SUCCESS(wolfSPDM_Disconnect(&req));

    wc_ForceZero(idPriv, sizeof(idPriv));
    wolfSPDM_RespFree(rctx);
    wolfSPDM_Free(&req);
    TEST_PASS();
}

/* WOLFSPDM_CTX is the first member of the responder context */
#define TEST_RESP_SPDM_CTX(r) ((const WOLFSPDM_CTX*)(const void*)(r))

/* A failed responder handshake keeps no handshake secrets, ephemeral key or
 * session, and a later handshake still completes. */
static int test_responder_failed_handshake_cleanup(void)
{
    static const byte zero[WOLFSPDM_AEAD_KEY_SIZE];
    WOLFSPDM_CTX req;
    byte rctxBuf[WOLFSPDM_RESP_CTX_STATIC_SIZE];
    WOLFSPDM_RESP_CTX* rctx = (WOLFSPDM_RESP_CTX*)rctxBuf;
    const WOLFSPDM_CTX* inner = TEST_RESP_SPDM_CTX(rctxBuf);
    ecc_key idKey;
    byte idPriv[WOLFSPDM_ECC_KEY_SIZE];
    byte idPub[WOLFSPDM_ECC_POINT_SIZE];
    word32 idPrivSz = sizeof(idPriv);
    word32 idPubXSz = WOLFSPDM_ECC_KEY_SIZE;
    word32 idPubYSz = WOLFSPDM_ECC_KEY_SIZE;
    byte getVersion[4] = { SPDM_VERSION_10, SPDM_GET_VERSION, 0, 0 };
    byte keyEx[138];
    byte frame[WOLFSPDM_TCG_HEADER_SIZE + sizeof(keyEx)];
    byte wireKey[WOLFSPDM_PUBKEY_BUF_SZ];
    word32 wireKeySz = sizeof(wireKey);
    byte outBuf[512];
    word32 outSz;
    int rc;

    printf("test_responder_failed_handshake_cleanup...\n");
    ASSERT_SUCCESS(wolfSPDM_Init(&req));
    ASSERT_SUCCESS(wolfSPDM_RespInit(rctx));
    ASSERT_SUCCESS(wc_ecc_init(&idKey));
    ASSERT_SUCCESS(wc_ecc_make_key(&req.rng, WOLFSPDM_ECC_KEY_SIZE,
        &idKey));
    ASSERT_SUCCESS(test_ecc_export_private(&idKey, idPriv, &idPrivSz));
    ASSERT_SUCCESS(wc_ecc_export_public_raw(&idKey, idPub, &idPubXSz,
        idPub + WOLFSPDM_ECC_KEY_SIZE, &idPubYSz));
    wc_ecc_free(&idKey);
    ASSERT_EQ(idPrivSz + idPubXSz + idPubYSz, 3 * WOLFSPDM_ECC_KEY_SIZE,
        "identity key size mismatch");
    req.mode = WOLFSPDM_MODE_NUVOTON;
    ASSERT_SUCCESS(wolfSPDM_SetResponderPubKey(&req, idPub, sizeof(idPub)));
    ASSERT_SUCCESS(wolfSPDM_RespSetMode(rctx, 1, 0));
    ASSERT_SUCCESS(wolfSPDM_RespSetIdentityKey(rctx, idPriv, sizeof(idPriv),
        idPub, sizeof(idPub)));

    /* An off-curve ExchangeData fails after the ephemeral key exists */
    wolfSPDM_WriteTcgHeader(frame, WOLFSPDM_TCG_TAG_CLEAR,
        WOLFSPDM_TCG_HEADER_SIZE + sizeof(getVersion), 0, 0);
    XMEMCPY(frame + WOLFSPDM_TCG_HEADER_SIZE, getVersion, sizeof(getVersion));
    outSz = sizeof(outBuf);
    ASSERT_SUCCESS(wolfSPDM_RespHandleMessage(rctx, frame,
        WOLFSPDM_TCG_HEADER_SIZE + sizeof(getVersion), outBuf, &outSz));
    XMEMSET(keyEx, 0, sizeof(keyEx));
    keyEx[0] = SPDM_VERSION_13;
    keyEx[1] = SPDM_KEY_EXCHANGE;
    keyEx[4] = 0x01;
    keyEx[40 + WOLFSPDM_ECC_KEY_SIZE - 1] = 0x01;
    keyEx[88 + WOLFSPDM_ECC_KEY_SIZE - 1] = 0x01;
    wolfSPDM_WriteTcgHeader(frame, WOLFSPDM_TCG_TAG_CLEAR, sizeof(frame),
        0, 0);
    XMEMCPY(frame + WOLFSPDM_TCG_HEADER_SIZE, keyEx, sizeof(keyEx));
    outSz = sizeof(outBuf);
    rc = wolfSPDM_RespHandleMessage(rctx, frame, sizeof(frame), outBuf,
        &outSz);
    TEST_ASSERT(rc != WOLFSPDM_SUCCESS ||
        outBuf[WOLFSPDM_TCG_HEADER_SIZE + 1] == SPDM_ERROR,
        "Off-curve KEY_EXCHANGE must fail");
    TEST_ASSERT(test_handshake_secrets_cleared(inner),
        "Failed KEY_EXCHANGE must clear its handshake material");
    ASSERT_EQ(inner->sessionId, 0, "Failed KEY_EXCHANGE leaves no session");

    /* A RequesterVerifyData mismatch ends the handshake */
    ASSERT_SUCCESS(wolfSPDM_SetIO(&req, requester_to_responder_iocb, rctx));
    ASSERT_SUCCESS(wolfSPDM_GetVersion(&req));
    ASSERT_SUCCESS(wolfSPDM_TCG_GetPubKey(&req, wireKey, &wireKeySz));
    ASSERT_SUCCESS(wolfSPDM_Sha384Hash(req.certChainHash, wireKey,
        wireKeySz, NULL, 0, NULL, 0));
    ASSERT_SUCCESS(wolfSPDM_TranscriptAdd(&req, req.certChainHash,
        WOLFSPDM_HASH_SIZE));
    ASSERT_SUCCESS(wolfSPDM_KeyExchange(&req));
    ASSERT_EQ(inner->state, WOLFSPDM_STATE_KEY_EX, "Responder in handshake");
    req.reqFinishedKey[0] ^= 0x01;
    TEST_ASSERT(wolfSPDM_Finish(&req) != WOLFSPDM_SUCCESS,
        "Mismatched FINISH must fail");
    ASSERT_EQ(wolfSPDM_RespIsSessionActive(rctx), 0, "No responder session");
    ASSERT_EQ(inner->sessionId, 0, "Failed FINISH retires the session ID");
    TEST_ASSERT(inner->state != WOLFSPDM_STATE_KEY_EX,
        "Failed FINISH ends the handshake");
    TEST_ASSERT(test_handshake_secrets_cleared(inner),
        "Failed FINISH must clear its handshake material");
    ASSERT_EQ(XMEMCMP(inner->reqDataKey, zero, sizeof(zero)), 0,
        "Failed FINISH clears the request handshake key");
    ASSERT_EQ(XMEMCMP(inner->rspDataKey, zero, sizeof(zero)), 0,
        "Failed FINISH clears the response handshake key");

    ASSERT_SUCCESS(wolfSPDM_ConnectTCG(&req));
    ASSERT_EQ(wolfSPDM_IsConnected(&req), 1, "Later handshake completes");
    ASSERT_SUCCESS(wolfSPDM_Disconnect(&req));

    wc_ForceZero(idPriv, sizeof(idPriv));
    wolfSPDM_RespFree(rctx);
    wolfSPDM_Free(&req);
    TEST_PASS();
}

/* The same handshake reached through wolfSPDM_Connect in WOLFSPDM_MODE_TCG,
 * which is the mode a part with no vendor adapter uses. The roundtrip above
 * names the Nuvoton mode and calls wolfSPDM_ConnectTCG directly, so neither
 * the dispatch nor the adapter-less path is covered by it. */
static int test_tcg_mode_connect_roundtrip(void)
{
    WOLFSPDM_CTX req;
    byte rctxBuf[WOLFSPDM_RESP_CTX_STATIC_SIZE];
    WOLFSPDM_RESP_CTX* rctx = (WOLFSPDM_RESP_CTX*)rctxBuf;
    ecc_key idKey;
    byte idPriv[WOLFSPDM_ECC_KEY_SIZE];
    byte idPubX[WOLFSPDM_ECC_KEY_SIZE];
    byte idPubY[WOLFSPDM_ECC_KEY_SIZE];
    byte idPub[WOLFSPDM_ECC_POINT_SIZE];
    byte requesterTpmt[120] = { 0 };
    byte cmd[10];
    word32 idPrivSz = sizeof(idPriv);
    word32 idPubXSz = sizeof(idPubX);
    word32 idPubYSz = sizeof(idPubY);
    int rc;

    printf("test_tcg_mode_connect_roundtrip...\n");

    ASSERT_SUCCESS(wolfSPDM_Init(&req));
    ASSERT_SUCCESS(wolfSPDM_RespInit(rctx));
    ASSERT_SUCCESS(wc_ecc_init(&idKey));
    ASSERT_SUCCESS(wc_ecc_make_key(&req.rng, WOLFSPDM_ECC_KEY_SIZE, &idKey));
    ASSERT_SUCCESS(test_ecc_export_private(&idKey, idPriv, &idPrivSz));
    ASSERT_SUCCESS(wc_ecc_export_public_raw(&idKey, idPubX, &idPubXSz,
        idPubY, &idPubYSz));
    wc_ecc_free(&idKey);
    XMEMCPY(idPub, idPubX, sizeof(idPubX));
    XMEMCPY(idPub + sizeof(idPubX), idPubY, sizeof(idPubY));

    ASSERT_SUCCESS(wolfSPDM_SetMode(&req, WOLFSPDM_MODE_TCG));
    ASSERT_EQ(wolfSPDM_GetMode(&req), WOLFSPDM_MODE_TCG, "mode must be TCG");
    ASSERT_SUCCESS(wolfSPDM_SetResponderPubKey(&req, idPub, sizeof(idPub)));
    ASSERT_SUCCESS(wolfSPDM_RespSetMode(rctx, 1, 0));
    ASSERT_SUCCESS(wolfSPDM_RespSetIdentityKey(rctx, idPriv, sizeof(idPriv),
        idPub, sizeof(idPub)));
    g_tpmCbInvocations = 0;
    ASSERT_SUCCESS(wolfSPDM_RespSetTpmCallback(rctx, responder_tpm_stub,
        NULL));
    ASSERT_SUCCESS(wolfSPDM_SetIO(&req, requester_to_responder_iocb, rctx));

    /* Dispatch, not wolfSPDM_ConnectTCG: TCG mode must reach the TCG flow */
    rc = wolfSPDM_Connect(&req);
    TEST_ASSERT(rc == WOLFSPDM_SUCCESS, "TCG-mode Connect failed");
    ASSERT_EQ(wolfSPDM_IsConnected(&req), 1, "Requester not connected");

    /* One encrypted command over the session the handshake produced */
    XMEMSET(cmd, 0, sizeof(cmd));
    cmd[0] = 0x80; cmd[1] = 0x01;
    cmd[5] = 0x0A;
    cmd[8] = 0x01; cmd[9] = 0x44;
    rc = wolfSPDM_TCG_VendorCmdSecured(&req, WOLFSPDM_VDCODE_TPM2_CMD,
        cmd, sizeof(cmd));
    TEST_ASSERT(rc == WOLFSPDM_SUCCESS, "TPM2_CMD passthrough failed");
    ASSERT_EQ(g_tpmCbInvocations, 1, "TPM stub must have run once");

    ASSERT_SUCCESS(wolfSPDM_ConnectTCG(&req));
    ASSERT_EQ(wolfSPDM_IsConnected(&req), 1, "Requester must reconnect");
    ASSERT_EQ(req.reqSeqNum, 0, "New session must use a new request sequence");
    ASSERT_EQ(req.rspSeqNum, 0, "New session must use a new response sequence");

    ASSERT_SUCCESS(wolfSPDM_SetIO(&req, test_responder_reply_capacity_io,
        rctx));
    ASSERT_EQ(wolfSPDM_Disconnect(&req), WOLFSPDM_E_IO_FAIL,
        "END_SESSION acknowledgment did not fit");
    ASSERT_EQ(wolfSPDM_RespIsSessionActive(rctx), 0,
        "Accepted END_SESSION is final even without an acknowledgment");

    ASSERT_SUCCESS(wolfSPDM_SetIO(&req, test_tcg_handshake_io_failure, rctx));
    ASSERT_SUCCESS(test_tcg_connect_releases_session(&req));

    SPDM_Set16BE(requesterTpmt + 20, WOLFSPDM_ECC_KEY_SIZE);
    XMEMCPY(requesterTpmt + 22, idPubX, sizeof(idPubX));
    SPDM_Set16BE(requesterTpmt + 70, WOLFSPDM_ECC_KEY_SIZE);
    XMEMCPY(requesterTpmt + 72, idPubY, sizeof(idPubY));
    ASSERT_SUCCESS(wolfSPDM_SetRequesterKeyPair(&req, idPriv, sizeof(idPriv),
        idPub, sizeof(idPub)));
    ASSERT_SUCCESS(wolfSPDM_SetRequesterKeyTPMT(&req, requesterTpmt,
        sizeof(requesterTpmt)));
    ASSERT_SUCCESS(test_tcg_connect_releases_session(&req));

    wc_ForceZero(idPriv, sizeof(idPriv));
    wolfSPDM_RespFree(rctx);
    wolfSPDM_Free(&req);
    TEST_PASS();
}

#ifdef WOLFSPDM_PSK
#ifdef WOLFSPDM_NATIONS
static int test_responder_psk_clear_retires_session(void)
{
    WOLFSPDM_CTX req;
    byte rctxBuf[WOLFSPDM_RESP_CTX_STATIC_SIZE];
    WOLFSPDM_RESP_CTX* rctx = (WOLFSPDM_RESP_CTX*)rctxBuf;
    byte provision[WOLFSPDM_PSK_MAX_SIZE + WOLFSPDM_HASH_SIZE];
    byte clearAuth[32];
    WOLFSPDM_NATIONS_STATUS status;

    printf("test_responder_psk_clear_retires_session...\n");
    ASSERT_SUCCESS(wolfSPDM_Init(&req));
    ASSERT_SUCCESS(wolfSPDM_RespInit(rctx));
    ASSERT_SUCCESS(wolfSPDM_SetMode(&req, WOLFSPDM_MODE_NATIONS_PSK));
    ASSERT_SUCCESS(wolfSPDM_RespSetMode(rctx, 0, 1));
    ASSERT_SUCCESS(wolfSPDM_SetIO(&req, requester_to_responder_iocb, rctx));
    ASSERT_SUCCESS(wolfSPDM_GetRandom(&req, provision, WOLFSPDM_PSK_MAX_SIZE));
    ASSERT_SUCCESS(wolfSPDM_GetRandom(&req, clearAuth, sizeof(clearAuth)));
    ASSERT_SUCCESS(wolfSPDM_Sha384Hash(provision + WOLFSPDM_PSK_MAX_SIZE,
        clearAuth, sizeof(clearAuth), NULL, 0, NULL, 0));
    ASSERT_SUCCESS(wolfSPDM_Nations_PskSet(&req, provision, sizeof(provision)));
    ASSERT_SUCCESS(wolfSPDM_SetPSK(&req, provision, WOLFSPDM_PSK_MAX_SIZE,
        NULL, 0));
    ASSERT_SUCCESS(wolfSPDM_ConnectPsk(&req));
    ASSERT_EQ(wolfSPDM_RespIsSessionActive(rctx), 1, "PSK session active");

    ASSERT_SUCCESS(wolfSPDM_Nations_PskClear(&req, clearAuth,
        sizeof(clearAuth)));
    ASSERT_EQ(wolfSPDM_RespIsSessionActive(rctx), 0,
        "Clearing the PSK ends its session");
    ASSERT_SUCCESS(wolfSPDM_Nations_GetStatus(&req, &status));
    ASSERT_EQ(status.pskProvisioned, 0, "PSK was cleared");

    wc_ForceZero(provision, sizeof(provision));
    wc_ForceZero(clearAuth, sizeof(clearAuth));
    wolfSPDM_RespFree(rctx);
    wolfSPDM_Free(&req);
    TEST_PASS();
}
#endif /* WOLFSPDM_NATIONS */

static int test_psk_finish_clear_error_io(WOLFSPDM_CTX* ctx, const byte* txBuf,
    word32 txSz, byte* rxBuf, word32* rxSz, void* userCtx)
{
    if (txSz >= WOLFSPDM_TCG_HEADER_SIZE &&
            SPDM_Get16BE(txBuf) == WOLFSPDM_TCG_TAG_SECURED) {
        byte error[] = { ctx->spdmVersion, SPDM_ERROR,
            SPDM_ERROR_DECRYPT_ERROR, 0 };
        int size = wolfSPDM_BuildTcgClearMessage(ctx, error, sizeof(error),
            rxBuf, *rxSz);
        if (size < 0) {
            return size;
        }
        *rxSz = (word32)size;
        return 0;
    }
    return requester_to_responder_iocb(ctx, txBuf, txSz, rxBuf, rxSz, userCtx);
}

typedef struct {
    WOLFSPDM_CTX peer;
    WOLFSPDM_RESP_CTX* rctx;
    const byte* psk;
    word32 pskSz;
    int securedSent;
} TEST_PSK_NO_CONTEXT;

/* Answers PSK_EXCHANGE with no ResponderContext; peer tracks its keys. */
static int test_psk_no_context_io(WOLFSPDM_CTX* ctx, const byte* txBuf,
    word32 txSz, byte* rxBuf, word32* rxSz, void* userCtx)
{
    TEST_PSK_NO_CONTEXT* t = (TEST_PSK_NO_CONTEXT*)userCtx;
    byte rsp[12 + WOLFSPDM_HASH_SIZE];
    byte th1[WOLFSPDM_HASH_SIZE];
    int rc;

    if (txSz >= WOLFSPDM_TCG_HEADER_SIZE &&
            SPDM_Get16BE(txBuf) == WOLFSPDM_TCG_TAG_SECURED) {
        t->securedSent++;
        return WOLFSPDM_E_IO_FAIL;
    }
    if (txSz < WOLFSPDM_TCG_HEADER_SIZE + 2 ||
            txBuf[WOLFSPDM_TCG_HEADER_SIZE + 1] != SPDM_PSK_EXCHANGE) {
        return requester_to_responder_iocb(ctx, txBuf, txSz, rxBuf, rxSz,
            t->rctx);
    }

    XMEMSET(rsp, 0, sizeof(rsp));
    rsp[0] = ctx->spdmVersion;
    rsp[1] = SPDM_PSK_EXCHANGE_RSP;
    SPDM_Set16LE(&rsp[4], 0x0102);
    XMEMCPY(t->peer.transcript, ctx->transcript, ctx->transcriptLen);
    t->peer.transcriptLen = ctx->transcriptLen;
    t->peer.spdmVersion = ctx->spdmVersion;
    t->peer.mode = ctx->mode;
    rc = wolfSPDM_SetPSK(&t->peer, t->psk, t->pskSz, NULL, 0);
    if (rc == WOLFSPDM_SUCCESS) {
        rc = wolfSPDM_TranscriptAdd(&t->peer, rsp, 12);
    }
    if (rc == WOLFSPDM_SUCCESS) {
        rc = wolfSPDM_TranscriptHash(&t->peer, th1);
    }
    if (rc == WOLFSPDM_SUCCESS) {
        rc = wolfSPDM_DeriveHandshakeKeysPsk(&t->peer, th1);
    }
    if (rc == WOLFSPDM_SUCCESS) {
        rc = wolfSPDM_ComputeVerifyData(t->peer.rspFinishedKey, th1,
            rsp + 12);
    }
    if (rc == WOLFSPDM_SUCCESS) {
        rc = wolfSPDM_TranscriptAdd(&t->peer, rsp + 12, WOLFSPDM_HASH_SIZE);
    }
    if (rc == WOLFSPDM_SUCCESS) {
        rc = wolfSPDM_DeriveAppDataKeys(&t->peer);
    }
    if (rc == WOLFSPDM_SUCCESS) {
        rc = wolfSPDM_BuildTcgClearMessage(ctx, rsp, sizeof(rsp), rxBuf,
            *rxSz);
        if (rc >= 0) {
            *rxSz = (word32)rc;
            rc = WOLFSPDM_SUCCESS;
        }
    }
    wc_ForceZero(th1, sizeof(th1));
    return rc;
}

/* Without a ResponderContext the PSK session is established by
 * PSK_EXCHANGE_RSP alone, and the application keys cover that transcript. */
static int test_psk_exchange_without_responder_context(void)
{
    static const byte testPsk[48] = {
        0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,
        0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xf0,0x01,
        0x12,0x23,0x34,0x45,0x56,0x67,0x78,0x89,
        0x9a,0xab,0xbc,0xcd,0xde,0xef,0xf1,0x02,
        0x13,0x24,0x35,0x46,0x57,0x68,0x79,0x8a,
        0x9b,0xac,0xbd,0xce,0xdf,0xe0,0xf2,0x03
    };
    WOLFSPDM_CTX req;
    byte rctxBuf[WOLFSPDM_RESP_CTX_STATIC_SIZE];
    WOLFSPDM_RESP_CTX* rctx = (WOLFSPDM_RESP_CTX*)rctxBuf;
    TEST_PSK_NO_CONTEXT t;

    printf("test_psk_exchange_without_responder_context...\n");

    XMEMSET(&t, 0, sizeof(t));
    ASSERT_SUCCESS(wolfSPDM_Init(&req));
    ASSERT_SUCCESS(wolfSPDM_Init(&t.peer));
    ASSERT_SUCCESS(wolfSPDM_RespInit(rctx));
    req.mode = WOLFSPDM_MODE_NATIONS_PSK;
    ASSERT_SUCCESS(wolfSPDM_RespSetMode(rctx, 0, 1));
    ASSERT_SUCCESS(wolfSPDM_SetPSK(&req, testPsk, sizeof(testPsk), NULL, 0));
    t.rctx = rctx;
    t.psk = testPsk;
    t.pskSz = sizeof(testPsk);
    ASSERT_SUCCESS(wolfSPDM_SetIO(&req, test_psk_no_context_io, &t));

    ASSERT_SUCCESS(wolfSPDM_ConnectPsk(&req));
    ASSERT_EQ(t.securedSent, 0, "No PSK_FINISH without ResponderContext");
    ASSERT_EQ(wolfSPDM_IsConnected(&req), 1, "Requester connected");
    ASSERT_EQ(XMEMCMP(req.reqDataKey, t.peer.reqDataKey,
        sizeof(req.reqDataKey)), 0, "Request key matches the peer");
    ASSERT_EQ(XMEMCMP(req.rspDataKey, t.peer.rspDataKey,
        sizeof(req.rspDataKey)), 0, "Response key matches the peer");
    TEST_ASSERT(test_handshake_secrets_cleared(&req),
        "Established PSK session must retire handshake material");

    wolfSPDM_Free(&t.peer);
    wolfSPDM_RespFree(rctx);
    wolfSPDM_Free(&req);
    TEST_PASS();
}

/* PSK handshake + tunneled TPM2_CMD round-trip + END_SESSION, end-to-end. */
static int test_responder_psk_roundtrip(void)
{
    static const byte zero[WOLFSPDM_AEAD_KEY_SIZE];
    static const byte testPsk[64] = {
        0xdb,0xc2,0x19,0x22,0x91,0xd8,0x07,0x74,
        0x24,0x41,0xb9,0x63,0xf6,0x71,0x28,0x41,
        0xf7,0x69,0x7e,0x2e,0x39,0xc4,0x59,0x31,
        0xf3,0xab,0xc5,0x36,0x58,0xc8,0xb9,0x33,
        0x8b,0xd3,0x56,0x1c,0xab,0x5d,0x90,0xcf,
        0x9e,0x49,0x32,0x95,0xbb,0x5b,0xd6,0xb2,
        0xc4,0x55,0xe0,0xfd,0x19,0x39,0x2e,0x0c,
        0xe4,0xf3,0x43,0x3c,0xbc,0xfc,0x70,0x47
    };
    WOLFSPDM_CTX req;
    byte rctxBuf[WOLFSPDM_RESP_CTX_STATIC_SIZE];
    WOLFSPDM_RESP_CTX* rctx = (WOLFSPDM_RESP_CTX*)rctxBuf;
    byte cmd[10];
    byte frame[WOLFSPDM_TCG_HEADER_SIZE + 1];
    byte outBuf[64];
    word32 outSz;
    int rc;

    printf("test_responder_psk_roundtrip...\n");

    ASSERT_SUCCESS(wolfSPDM_Init(&req));
    ASSERT_SUCCESS(wolfSPDM_RespInit(rctx));

    /* Bypass wolfSPDM_SetMode (vendor-gated) - set field directly so the
     * test runs in a vendor-neutral build. */
    req.mode = WOLFSPDM_MODE_NATIONS_PSK;
    ASSERT_SUCCESS(wolfSPDM_SetPSK(&req, testPsk, sizeof(testPsk), NULL, 0));
    ASSERT_SUCCESS(wolfSPDM_RespSetMode(rctx, 0, 1));
    ASSERT_SUCCESS(wolfSPDM_RespSetPSK(rctx, testPsk, sizeof(testPsk),
        NULL, 0));

    g_tpmCbInvocations = 0;
    ASSERT_SUCCESS(wolfSPDM_RespSetTpmCallback(rctx, responder_tpm_stub,
        NULL));
    ASSERT_SUCCESS(wolfSPDM_SetIO(&req, test_responder_reply_capacity_io,
        rctx));
    ASSERT_EQ(wolfSPDM_ConnectPsk(&req), WOLFSPDM_E_IO_FAIL,
        "A PSK_FINISH reply must fit before the session is established");
    ASSERT_EQ(wolfSPDM_RespIsSessionActive(rctx), 0,
        "A failed PSK_FINISH reply leaves no active session");
    ASSERT_SUCCESS(wolfSPDM_SetPSK(&req, testPsk, sizeof(testPsk), NULL, 0));
    ASSERT_SUCCESS(wolfSPDM_SetIO(&req, requester_to_responder_iocb, rctx));

    rc = wolfSPDM_Connect(&req);
    TEST_ASSERT(rc == WOLFSPDM_SUCCESS, "PSK Connect failed");
    ASSERT_EQ(wolfSPDM_IsConnected(&req), 1, "Requester not connected");
    TEST_ASSERT(test_handshake_secrets_cleared(&req),
        "Established PSK session must retire handshake material");

    /* Tunnel a fake TPM2_Startup command via the VENDOR_DEFINED "TPM2_CMD"
     * vendor message - same wrapping the real Nuvoton/Nations requester uses. */
    XMEMSET(cmd, 0, sizeof(cmd));
    cmd[0] = 0x80; cmd[1] = 0x01;
    cmd[5] = 0x0A;
    cmd[8] = 0x01; cmd[9] = 0x44;
    rc = wolfSPDM_TCG_VendorCmdSecured(&req, WOLFSPDM_VDCODE_TPM2_CMD,
        cmd, sizeof(cmd));
    TEST_ASSERT(rc == WOLFSPDM_SUCCESS, "TPM2_CMD passthrough failed");
    ASSERT_EQ(g_tpmCbInvocations, 1, "TPM stub must have run once");

    ASSERT_SUCCESS(wolfSPDM_SetPSK(&req, testPsk, sizeof(testPsk), NULL, 0));
    ASSERT_SUCCESS(wolfSPDM_ConnectPsk(&req));
    ASSERT_EQ(wolfSPDM_IsConnected(&req), 1, "Requester must reconnect");
    ASSERT_EQ(req.reqSeqNum, 0, "New session must use a new request sequence");
    ASSERT_EQ(req.rspSeqNum, 0, "New session must use a new response sequence");

    ASSERT_SUCCESS(wolfSPDM_Disconnect(&req));

    /* Session teardown must reject any later secured record until a new
     * handshake establishes fresh traffic keys. */
    XMEMSET(frame, 0, sizeof(frame));
    wolfSPDM_WriteTcgHeader(frame, WOLFSPDM_TCG_TAG_SECURED,
        sizeof(frame), 0, 0);
    outSz = sizeof(outBuf);
    rc = wolfSPDM_RespHandleMessage(rctx, frame, sizeof(frame), outBuf,
        &outSz);
    ASSERT_EQ(rc, WOLFSPDM_E_BAD_STATE,
        "secured record after session teardown must return BAD_STATE");
    ASSERT_EQ(g_tpmCbInvocations, 1,
        "sessionless record must not reach the TPM callback");

    ASSERT_SUCCESS(wolfSPDM_SetIO(&req, test_psk_finish_clear_error_io, rctx));
    ASSERT_SUCCESS(wolfSPDM_SetPSK(&req, testPsk, sizeof(testPsk), NULL, 0));
    ASSERT_EQ(wolfSPDM_ConnectPsk(&req), WOLFSPDM_E_PEER_ERROR,
        "Clear PSK_FINISH rejection should be reported as a peer error");
    ASSERT_EQ(wolfSPDM_GetLastPeerError(&req), SPDM_ERROR_DECRYPT_ERROR,
        "PSK_FINISH should record the clear peer error code");
    ASSERT_EQ(req.state, WOLFSPDM_STATE_ERROR, "PSK handshake failed");
    ASSERT_EQ(req.sessionId, 0, "The provisional session must be retired");
    TEST_ASSERT(test_handshake_secrets_cleared(&req),
        "Failed PSK handshake must clear its secrets");
    ASSERT_EQ(XMEMCMP(req.reqDataKey, zero, sizeof(req.reqDataKey)), 0,
        "Failed PSK handshake must clear its request key");
    ASSERT_EQ(XMEMCMP(req.rspDataKey, zero, sizeof(req.rspDataKey)), 0,
        "Failed PSK handshake must clear its response key");
    ASSERT_EQ(XMEMCMP(req.reqDataIv, zero, sizeof(req.reqDataIv)), 0,
        "Failed PSK handshake must clear its request IV");
    ASSERT_EQ(XMEMCMP(req.rspDataIv, zero, sizeof(req.rspDataIv)), 0,
        "Failed PSK handshake must clear its response IV");

    wolfSPDM_RespFree(rctx);
    wolfSPDM_Free(&req);
    TEST_PASS();
}
#endif /* WOLFSPDM_PSK */

#endif /* WOLFSPDM_TCG */

#endif /* WOLFSPDM_RESPONDER */

/* ----- Main ----- */

#ifndef WOLFSPDM_NO_CERT
/* ----- Standard (certificate) requester ----- */

static int test_parse_capabilities(void)
{
    byte rsp[20];
    TEST_CTX_SETUP_V12();
    printf("test_parse_capabilities...\n");

    XMEMSET(rsp, 0, sizeof(rsp));
    rsp[0] = SPDM_VERSION_12;
    rsp[1] = SPDM_CAPABILITIES;
    SPDM_Set32LE(&rsp[8], SPDM_CAP_CERT_CAP | SPDM_CAP_ENCRYPT_CAP |
        SPDM_CAP_MAC_CAP | SPDM_CAP_KEY_EX_CAP);
    SPDM_Set32LE(&rsp[12], 1024);
    SPDM_Set32LE(&rsp[16], 4096);
    ASSERT_SUCCESS(wolfSPDM_ParseCapabilities(ctx, rsp, sizeof(rsp)));
    ASSERT_EQ(ctx->dataTransferSize, (word32)1024, "DataTransferSize");

    /* Responder without KEY_EX_CAP cannot open a session */
    SPDM_Set32LE(&rsp[8], SPDM_CAP_CERT_CAP | SPDM_CAP_ENCRYPT_CAP |
        SPDM_CAP_MAC_CAP);
    ASSERT_EQ(wolfSPDM_ParseCapabilities(ctx, rsp, sizeof(rsp)),
        WOLFSPDM_E_CAPS_MISMATCH, "missing KEY_EX_CAP must fail");

    /* DataTransferSize below the DSP0274 minimum of 42 */
    SPDM_Set32LE(&rsp[8], SPDM_CAP_CERT_CAP | SPDM_CAP_ENCRYPT_CAP |
        SPDM_CAP_MAC_CAP | SPDM_CAP_KEY_EX_CAP);
    SPDM_Set32LE(&rsp[12], 41);
    ASSERT_EQ(wolfSPDM_ParseCapabilities(ctx, rsp, sizeof(rsp)),
        WOLFSPDM_E_CAPS_MISMATCH, "DataTransferSize < 42 must fail");
    ASSERT_EQ(ctx->dataTransferSize, (word32)1024,
        "rejected CAPABILITIES leaves the limits alone");

    /* Version must echo the negotiated version */
    SPDM_Set32LE(&rsp[12], 1024);
    rsp[0] = SPDM_VERSION_13;
    ASSERT_EQ(wolfSPDM_ParseCapabilities(ctx, rsp, sizeof(rsp)),
        WOLFSPDM_E_CAPS_MISMATCH, "version mismatch must fail");

    TEST_CTX_FREE();
    TEST_PASS();
}

static int test_negotiate_algorithms_roundtrip(void)
{
    byte req[WOLFSPDM_NEG_ALGO_SZ];
    byte rsp[48];
    word32 reqSz = sizeof(req);
    TEST_CTX_SETUP_V12();
    printf("test_negotiate_algorithms_roundtrip...\n");

    ASSERT_SUCCESS(wolfSPDM_BuildNegotiateAlgorithms(ctx, req, &reqSz));
    ASSERT_EQ(req[2], 3, "Offer DHE, AEAD and key schedule");
    ASSERT_EQ(req[40], SPDM_ALG_TYPE_KEY_SCHEDULE,
        "No requester signature algorithm");
    ASSERT_EQ(reqSz, (word32)44, "NEGOTIATE_ALGORITHMS size");
    ASSERT_EQ(SPDM_Get16LE(&req[4]), reqSz, "Declared request length");

    /* Algorithm Set B selection with DHE, AEAD and KeySchedule */
    XMEMSET(rsp, 0, sizeof(rsp));
    rsp[0] = SPDM_VERSION_12;
    rsp[1] = SPDM_ALGORITHMS;
    rsp[2] = 3;
    SPDM_Set16LE(&rsp[4], sizeof(rsp));
    rsp[6] = 0x01;
    rsp[7] = 0x02;
    SPDM_Set32LE(&rsp[12], SPDM_ASYM_ALGO_ECDSA_P384);
    SPDM_Set32LE(&rsp[16], SPDM_HASH_ALGO_SHA_384);
    XMEMCPY(&rsp[36], &req[32], 12);
    ASSERT_SUCCESS(wolfSPDM_ParseAlgorithms(ctx, rsp, sizeof(rsp)));

    rsp[7] = 0xFE;
    ASSERT_SUCCESS(wolfSPDM_ParseAlgorithms(ctx, rsp, sizeof(rsp)));
    ctx->spdmVersion = SPDM_VERSION_13;
    rsp[0] = SPDM_VERSION_13;
    rsp[7] = 0xEE;
    ASSERT_SUCCESS(wolfSPDM_ParseAlgorithms(ctx, rsp, sizeof(rsp)));
    rsp[7] = 0xFE;
    ASSERT_EQ(wolfSPDM_ParseAlgorithms(ctx, rsp, sizeof(rsp)),
        WOLFSPDM_E_ALGO_MISMATCH, "Multi-key selection requires an offer");
    rsp[7] = 0x03;
    ASSERT_EQ(wolfSPDM_ParseAlgorithms(ctx, rsp, sizeof(rsp)),
        WOLFSPDM_E_ALGO_MISMATCH, "The peer must select one opaque format");
    ctx->spdmVersion = SPDM_VERSION_12;
    rsp[0] = SPDM_VERSION_12;
    rsp[7] = 0x02;

    /* Declared Length must equal the received size */
    SPDM_Set16LE(&rsp[4], sizeof(rsp) - 1);
    ASSERT_EQ(wolfSPDM_ParseAlgorithms(ctx, rsp, sizeof(rsp)),
        WOLFSPDM_E_ALGO_MISMATCH, "Length mismatch must fail");
    SPDM_Set16LE(&rsp[4], sizeof(rsp));

    /* A responder that selects a different AEAD is rejected */
    SPDM_Set16LE(&rsp[42], 0x0001);
    ASSERT_EQ(wolfSPDM_ParseAlgorithms(ctx, rsp, sizeof(rsp)),
        WOLFSPDM_E_ALGO_MISMATCH, "non Set B AEAD must fail");
    SPDM_Set16LE(&rsp[42], SPDM_AEAD_ALGO_AES_256_GCM);

    /* AlgStruct count past the end of the response */
    rsp[2] = 4;
    ASSERT_EQ(wolfSPDM_ParseAlgorithms(ctx, rsp, sizeof(rsp)),
        WOLFSPDM_E_ALGO_MISMATCH, "truncated AlgStructs must fail");

    TEST_CTX_FREE();
    TEST_PASS();
}

static int test_parse_certificate(void)
{
    byte rsp[8 + 16];
    word16 portion = 0;
    word16 remainder = 0;
    TEST_CTX_SETUP_V12();
    printf("test_parse_certificate...\n");

    XMEMSET(rsp, 0xA5, sizeof(rsp));
    rsp[0] = SPDM_VERSION_12;
    rsp[1] = SPDM_CERTIFICATE;
    rsp[2] = 0;
    rsp[3] = 0;
    SPDM_Set16LE(&rsp[4], 16);
    SPDM_Set16LE(&rsp[6], 100);
    ctx->currentSlotId = 0;
    ASSERT_SUCCESS(wolfSPDM_ParseCertificate(ctx, rsp, sizeof(rsp),
        &portion, &remainder));
    ASSERT_EQ(portion, 16, "portion length");
    ASSERT_EQ(remainder, 100, "remainder length");
    ASSERT_EQ(ctx->certChainLen, (word32)16, "chain grew by portion");

    /* Slot echo must match the requested slot */
    ctx->currentSlotId = 1;
    ASSERT_EQ(wolfSPDM_ParseCertificate(ctx, rsp, sizeof(rsp), &portion,
        &remainder), WOLFSPDM_E_CERT_FAIL, "slot echo mismatch must fail");

    /* Portion longer than the received data */
    ctx->currentSlotId = 0;
    SPDM_Set16LE(&rsp[4], 17);
    ASSERT_EQ(wolfSPDM_ParseCertificate(ctx, rsp, sizeof(rsp), &portion,
        &remainder), WOLFSPDM_E_BUFFER_SMALL, "truncated portion must fail");

    /* Chain buffer cannot overflow */
    SPDM_Set16LE(&rsp[4], 16);
    ctx->certChainLen = WOLFSPDM_MAX_CERT_CHAIN - 8;
    ASSERT_EQ(wolfSPDM_ParseCertificate(ctx, rsp, sizeof(rsp), &portion,
        &remainder), WOLFSPDM_E_BUFFER_SMALL, "chain overflow must fail");

    TEST_CTX_FREE();
    TEST_PASS();
}

static int test_mutual_auth_rejected_in_standard_mode(void)
{
    byte rsp[282];
    TEST_CTX_SETUP_V12();
    printf("test_mutual_auth_rejected_in_standard_mode...\n");

    XMEMSET(rsp, 0, sizeof(rsp));
    rsp[0] = SPDM_VERSION_12;
    rsp[1] = SPDM_KEY_EXCHANGE_RSP;
    rsp[6] = 0x01;  /* MutAuthRequested */
    ASSERT_EQ(wolfSPDM_ParseKeyExchangeRsp(ctx, rsp, sizeof(rsp)),
        WOLFSPDM_E_KEY_EXCHANGE, "standard mode must reject MutAuth");
    ASSERT_EQ(ctx->sessionId, (word32)0, "no session state committed");

    TEST_CTX_FREE();
    TEST_PASS();
}
/* SPDM cert chain from the sample: header, RootHash(root), certificates */
static int test_load_sample_chain(WOLFSPDM_CTX* ctx)
{
    word32 total = WOLFSPDM_CERT_CHAIN_HDR_SZ +
        (word32)sizeof(test_rsp_chain_der);

    if (total > WOLFSPDM_MAX_CERT_CHAIN) {
        return -1;
    }
    SPDM_Set16LE(ctx->certChain, (word16)total);
    ctx->certChain[2] = 0;
    ctx->certChain[3] = 0;
    if (wolfSPDM_Sha384Hash(ctx->certChain + 4, test_ca_cert_der,
            sizeof(test_ca_cert_der), NULL, 0, NULL, 0) != 0) {
        return -1;
    }
    XMEMCPY(ctx->certChain + WOLFSPDM_CERT_CHAIN_HDR_SZ, test_rsp_chain_der,
        sizeof(test_rsp_chain_der));
    ctx->certChainLen = total;
    return 0;
}

#ifdef WOLFSPDM_TCG
static int test_tcg_requires_explicit_responder_pin(void)
{
    int keyExchangeRc;
    int connectRc;
    TEST_CTX_SETUP_V12();

    printf("test_tcg_requires_explicit_responder_pin...\n");
    ASSERT_SUCCESS(test_load_sample_chain(ctx));
    ASSERT_SUCCESS(wolfSPDM_SetTrustedCAs(ctx, test_ca_cert_der,
        sizeof(test_ca_cert_der)));
    ASSERT_SUCCESS(wolfSPDM_ValidateCertChain(ctx));
    ASSERT_SUCCESS(wolfSPDM_SetMode(ctx, WOLFSPDM_MODE_TCG));
    ASSERT_SUCCESS(wolfSPDM_SetIO(ctx, dummy_io_cb, NULL));

    keyExchangeRc = wolfSPDM_KeyExchange(ctx);
    connectRc = wolfSPDM_ConnectTCG(ctx);
    ASSERT_EQ(keyExchangeRc, WOLFSPDM_E_BAD_STATE,
        "TCG key exchange must require a configured responder pin");
    ASSERT_EQ(connectRc, WOLFSPDM_E_BAD_STATE,
        "TCG connect must require a configured responder pin");

    ASSERT_SUCCESS(wolfSPDM_SetResponderPubKey(ctx, test_rsp_leaf_pub,
        sizeof(test_rsp_leaf_pub)));
    ASSERT_EQ(wolfSPDM_KeyExchange(ctx), WOLFSPDM_E_IO_FAIL,
        "Configured pin allows key exchange to reach the transport");
    ASSERT_EQ(wolfSPDM_ConnectTCG(ctx), WOLFSPDM_E_IO_FAIL,
        "Configured pin allows connect to reach the transport");
    TEST_CTX_FREE();
    TEST_PASS();
}
#endif /* WOLFSPDM_TCG */

static int test_validate_cert_chain(void)
{
    byte leafKey[WOLFSPDM_ECC_POINT_SIZE];
    byte anchor[sizeof(test_ca_cert_der)];
    TEST_CTX_SETUP_V12();
    printf("test_validate_cert_chain...\n");

    /* No trust anchor: refused */
    ASSERT_SUCCESS(test_load_sample_chain(ctx));
    ASSERT_EQ(wolfSPDM_ValidateCertChain(ctx), WOLFSPDM_E_CERT_FAIL,
        "chain without a trust anchor must fail");
    ASSERT_EQ(ctx->flags.hasRspPubKey, 0, "rejected chain installs no key");

    /* Root CA anchor: every signature verifies, leaf key installed */
    ASSERT_SUCCESS(wolfSPDM_SetTrustedCAs(ctx, test_ca_cert_der,
        sizeof(test_ca_cert_der)));
    ASSERT_SUCCESS(wolfSPDM_ValidateCertChain(ctx));
    ASSERT_EQ(ctx->flags.hasRspPubKey, 1, "leaf key installed");
    ASSERT_EQ(ctx->flags.rspKeyFromCert, 1, "key marked as cert derived");
    XMEMCPY(leafKey, ctx->rspPubKey, sizeof(leafKey));

    /* A root copy that differs from the anchor is still verified */
    ASSERT_EQ(XMEMCMP(test_rsp_chain_der, test_ca_cert_der,
        sizeof(test_ca_cert_der)), 0, "sample chain starts with the root");
    ctx->certChain[WOLFSPDM_CERT_CHAIN_HDR_SZ + sizeof(test_ca_cert_der) - 2]
        ^= 0x01;
    ASSERT_EQ(wolfSPDM_ValidateCertChain(ctx), WOLFSPDM_E_CERT_FAIL,
        "root differing from the anchor must be verified");

    /* The exact configured anchor is trusted without its self-signature */
    XMEMCPY(anchor, test_ca_cert_der, sizeof(anchor));
    anchor[sizeof(anchor) - 2] ^= 0x01;
    ASSERT_SUCCESS(wolfSPDM_SetTrustedCAs(ctx, anchor, sizeof(anchor)));
    ASSERT_SUCCESS(wolfSPDM_Sha384Hash(ctx->certChain + 4, anchor,
        sizeof(anchor), NULL, 0, NULL, 0));
    ASSERT_SUCCESS(wolfSPDM_ValidateCertChain(ctx));
    ASSERT_SUCCESS(wolfSPDM_SetTrustedCAs(ctx, test_ca_cert_der,
        sizeof(test_ca_cert_der)));
    ASSERT_SUCCESS(test_load_sample_chain(ctx));
    ASSERT_SUCCESS(wolfSPDM_ValidateCertChain(ctx));

    /* A forged leaf signature breaks the chain */
    ctx->certChain[ctx->certChainLen - 2] ^= 0x01;
    ASSERT_EQ(wolfSPDM_ValidateCertChain(ctx), WOLFSPDM_E_CERT_FAIL,
        "forged leaf signature must fail");
    ctx->certChain[ctx->certChainLen - 2] ^= 0x01;

    /* RootHash naming another root is refused */
    ctx->certChain[4] ^= 0x01;
    ASSERT_EQ(wolfSPDM_ValidateCertChain(ctx), WOLFSPDM_E_CERT_FAIL,
        "RootHash mismatch must fail");
    TEST_CTX_FREE();

    /* A pinned responder key anchors the chain without a root CA */
    wolfSPDM_Init(ctx);
    ctx->spdmVersion = SPDM_VERSION_12;
    ASSERT_SUCCESS(test_load_sample_chain(ctx));
    ASSERT_SUCCESS(wolfSPDM_SetResponderPubKey(ctx, leafKey,
        sizeof(leafKey)));
    ASSERT_SUCCESS(wolfSPDM_ValidateCertChain(ctx));
    ASSERT_EQ(ctx->flags.rspKeyFromCert, 0, "pinned key stays the anchor");
    ctx->rspPubKey[10] ^= 0x01;
    ASSERT_EQ(wolfSPDM_ValidateCertChain(ctx), WOLFSPDM_E_CERT_FAIL,
        "leaf not matching the pinned key must fail");
    TEST_CTX_FREE();

    /* Explicit opt-in accepts an unanchored chain */
    wolfSPDM_Init(ctx);
    ctx->spdmVersion = SPDM_VERSION_12;
    ASSERT_SUCCESS(test_load_sample_chain(ctx));
    ASSERT_SUCCESS(wolfSPDM_AllowUntrustedCerts(ctx, 1));
    ASSERT_SUCCESS(wolfSPDM_ValidateCertChain(ctx));

    wolfSPDM_SetIO(ctx, dummy_io_cb, NULL);
    ASSERT_SUCCESS(wolfSPDM_AllowUntrustedCerts(ctx, 0));

    /* Connect validates once, so its KEY_EXCHANGE does not revalidate */
    TEST_ASSERT(wolfSPDM_KeyExchangeValidated(ctx) != WOLFSPDM_E_CERT_FAIL,
        "validated key exchange must not recheck the chain");
    ASSERT_EQ(ctx->flags.hasRspPubKey, 1,
        "validated key exchange keeps the validated key");

    ASSERT_EQ(wolfSPDM_KeyExchange(ctx), WOLFSPDM_E_CERT_FAIL,
        "Certificate-derived key must pass the current trust policy");
    ASSERT_EQ(ctx->flags.hasRspPubKey, 0,
        "Rejected certificate key must not remain usable");
    ASSERT_SUCCESS(wolfSPDM_AllowUntrustedCerts(ctx, 1));
    ASSERT_SUCCESS(wolfSPDM_ValidateCertChain(ctx));
    ctx->certChain[ctx->certChainLen - 2] ^= 0x01;
    ASSERT_EQ(wolfSPDM_KeyExchange(ctx), WOLFSPDM_E_CERT_FAIL,
        "Certificate-derived key must pass the current chain policy");
    ctx->certChain[ctx->certChainLen - 2] ^= 0x01;
    ASSERT_SUCCESS(wolfSPDM_ValidateCertChain(ctx));
    TEST_ASSERT(wolfSPDM_GetCertificate(ctx, 0) != WOLFSPDM_SUCCESS,
        "Certificate retrieval without a response fails");
    ASSERT_EQ(ctx->flags.hasRspPubKey, 0,
        "Retrieving a chain invalidates its cached key");
    ASSERT_EQ(wolfSPDM_KeyExchange(ctx), WOLFSPDM_E_BAD_STATE,
        "Failed retrieval cannot reuse a cached certificate key");

    TEST_CTX_FREE();
    TEST_PASS();
}

#if !defined(NO_ASN_TIME) && !defined(NO_ASN_TIME_CHECK)
static int test_certificate_validity(void)
{
    const time_t original = g_certificateTime;
#ifdef WOLFSPDM_NO_CERT_DATE_CHECK
    const int dateRc = WOLFSPDM_SUCCESS;
#else
    const int dateRc = WOLFSPDM_E_CERT_FAIL;
#endif
    int rc;
    TEST_CTX_SETUP_V12();

    printf("test_certificate_validity...\n");
    ASSERT_SUCCESS(test_load_sample_chain(ctx));
    ASSERT_SUCCESS(wolfSPDM_SetTrustedCAs(ctx, test_ca_cert_der,
        sizeof(test_ca_cert_der)));
    ASSERT_SUCCESS(wolfSPDM_ValidateCertChain(ctx));

    g_certificateTime = 1767225600; /* 2026-01-01 UTC */
    rc = wolfSPDM_ValidateCertChain(ctx);
    g_certificateTime = original;
    ASSERT_EQ(rc, dateRc, "Certificate is not yet valid");
    ASSERT_EQ(ctx->flags.hasRspPubKey, dateRc == WOLFSPDM_SUCCESS,
        "Keep the leaf only when dates are not checked");

    ASSERT_SUCCESS(wolfSPDM_ValidateCertChain(ctx));
    g_certificateTime = 2114380800; /* 2037-01-01 UTC */
    rc = wolfSPDM_ValidateCertChain(ctx);
    g_certificateTime = original;
    ASSERT_EQ(rc, dateRc, "Certificate has expired");
    ASSERT_EQ(ctx->flags.hasRspPubKey, dateRc == WOLFSPDM_SUCCESS,
        "Keep the leaf only when dates are not checked");

    TEST_CTX_FREE();
    TEST_PASS();
}
#endif
/* Serves the sample chain in small CERTIFICATE portions and hashes the
 * exchanged bytes the way M1 must */
typedef struct {
    byte chain[WOLFSPDM_CERT_CHAIN_HDR_SZ + sizeof(test_rsp_chain_der)];
    word32 chainSz;
    word32 exchanges;
    wc_Sha384 m1;
} TEST_CERT_RSP;

static int cert_portion_io_cb(WOLFSPDM_CTX* ctx, const byte* txBuf,
    word32 txSz, byte* rxBuf, word32* rxSz, void* userCtx)
{
    TEST_CERT_RSP* r = (TEST_CERT_RSP*)userCtx;
    word32 offset;
    word32 portion;

    (void)ctx;
    if (txSz != 8 || txBuf[1] != SPDM_GET_CERTIFICATE) {
        return -1;
    }
    offset = SPDM_Get16LE(&txBuf[4]);
    portion = SPDM_Get16LE(&txBuf[6]);
    if (portion > 300) {
        portion = 300;
    }
    if (portion > r->chainSz - offset) {
        portion = r->chainSz - offset;
    }
    if (*rxSz < 8 + portion) {
        return -1;
    }
    rxBuf[0] = txBuf[0];
    rxBuf[1] = SPDM_CERTIFICATE;
    rxBuf[2] = txBuf[2];
    rxBuf[3] = 0;
    SPDM_Set16LE(&rxBuf[4], (word16)portion);
    SPDM_Set16LE(&rxBuf[6], (word16)(r->chainSz - offset - portion));
    XMEMCPY(&rxBuf[8], r->chain + offset, portion);
    *rxSz = 8 + portion;
    r->exchanges++;
    if (wc_Sha384Update(&r->m1, txBuf, txSz) != 0 ||
            wc_Sha384Update(&r->m1, rxBuf, *rxSz) != 0) {
        return -1;
    }
    return 0;
}

static int test_get_certificate_portions(void)
{
    static const byte vca[] = { SPDM_VERSION_12, SPDM_ALGORITHMS, 0, 0 };
    static const int sessionStates[] = {
        WOLFSPDM_STATE_KEY_EX, WOLFSPDM_STATE_FINISH, WOLFSPDM_STATE_CONNECTED
    };
    word32 i;
    word32 mark;
    word32 exchanges;
    static TEST_CERT_RSP r;
#ifndef WOLFSPDM_NO_CHALLENGE
    byte want[WOLFSPDM_HASH_SIZE];
    byte got[WOLFSPDM_HASH_SIZE];
#endif
    TEST_CTX_SETUP_V12();
    printf("test_get_certificate_portions...\n");

    XMEMSET(&r, 0, sizeof(r));
    r.chainSz = (word32)sizeof(r.chain);
    SPDM_Set16LE(r.chain, (word16)r.chainSz);
    ASSERT_SUCCESS(wolfSPDM_Sha384Hash(r.chain + 4, test_ca_cert_der,
        sizeof(test_ca_cert_der), NULL, 0, NULL, 0));
    XMEMCPY(r.chain + WOLFSPDM_CERT_CHAIN_HDR_SZ, test_rsp_chain_der,
        sizeof(test_rsp_chain_der));
    ASSERT_EQ(wc_InitSha384(&r.m1), 0, "init expected M1");
    ASSERT_SUCCESS(wolfSPDM_TranscriptAdd(ctx, vca, sizeof(vca)));
    ctx->vcaLen = ctx->transcriptLen;
#ifndef WOLFSPDM_NO_CHALLENGE
    ASSERT_EQ(wc_Sha384Update(&r.m1, vca, sizeof(vca)), 0, "VCA in M1");
    ASSERT_SUCCESS(wolfSPDM_M1Start(ctx));
#endif

    wolfSPDM_SetIO(ctx, cert_portion_io_cb, &r);
    ASSERT_SUCCESS(wolfSPDM_GetCertificate(ctx, 0));
    TEST_ASSERT(r.exchanges > 2, "chain arrives in several portions");
    ASSERT_EQ(ctx->certChainLen, r.chainSz, "whole chain assembled");
    ASSERT_EQ(XMEMCMP(ctx->certChain, r.chain, r.chainSz), 0,
        "assembled chain matches the responder's");

#ifndef WOLFSPDM_NO_CHALLENGE
    /* M1 holds each GET_CERTIFICATE and its full CERTIFICATE response */
    ASSERT_EQ(wc_Sha384GetHash(&r.m1, want), 0, "expected M1");
    ASSERT_EQ(wc_Sha384GetHash(&ctx->m1Hash, got), 0, "requester M1");
    ASSERT_EQ(XMEMCMP(want, got, sizeof(want)), 0,
        "M1 matches the exchanged bytes");
#endif

    mark = ctx->transcriptLen;
    exchanges = r.exchanges;
    for (i = 0; i < sizeof(sessionStates) / sizeof(sessionStates[0]); i++) {
        ctx->state = sessionStates[i];
        ASSERT_EQ(wolfSPDM_GetCertificate(ctx, 1), WOLFSPDM_E_BAD_STATE,
            "Certificate fetching must not interrupt a session");
        ASSERT_EQ(ctx->state, sessionStates[i], "Preserve session state");
    }
    ASSERT_EQ(ctx->transcriptLen, mark, "Preserve the session transcript");
    ASSERT_EQ(ctx->certChainLen, r.chainSz, "Preserve the current chain");
    ASSERT_EQ(ctx->currentSlotId, 0, "Preserve the current certificate slot");
    ASSERT_EQ(r.exchanges, exchanges, "Reject before contacting the peer");

    ctx->state = WOLFSPDM_STATE_CERT;
    ASSERT_SUCCESS(wolfSPDM_GetCertificate(ctx, 1));
    ASSERT_EQ(ctx->currentSlotId, 1, "Use the newly fetched certificate slot");
    ASSERT_EQ(ctx->transcriptLen, sizeof(vca) + WOLFSPDM_HASH_SIZE,
        "TH starts with VCA and one certificate hash");
    ASSERT_EQ(XMEMCMP(ctx->transcript, vca, sizeof(vca)), 0, "Preserve VCA");
    ASSERT_EQ(XMEMCMP(ctx->transcript + sizeof(vca), ctx->certChainHash,
        WOLFSPDM_HASH_SIZE), 0, "TH includes the current certificate hash");
#ifndef WOLFSPDM_NO_CHALLENGE
    ASSERT_EQ(wc_Sha384GetHash(&r.m1, want), 0, "expected M1 after refetch");
    ASSERT_EQ(wc_Sha384GetHash(&ctx->m1Hash, got), 0, "requester M1 after refetch");
    ASSERT_EQ(XMEMCMP(want, got, sizeof(want)), 0,
        "M1 covers certificate exchanges for both slots");
#endif
    wolfSPDM_SetIO(ctx, dummy_io_cb, NULL);
    ASSERT_EQ(wolfSPDM_GetCertificate(ctx, 0), WOLFSPDM_E_IO_FAIL,
        "Transport failure fetching another certificate");
    ASSERT_EQ(ctx->transcriptLen, sizeof(vca),
        "The failed fetch leaves only VCA in TH");

    wc_Sha384Free(&r.m1);
    TEST_CTX_FREE();
    TEST_PASS();
}

#ifndef WOLFSPDM_NO_MCTP
typedef struct {
    WOLFSPDM_CTX ctx;
    TEST_CERT_RSP certs;
    int finishIoCalls;
} TEST_STANDARD_PEER;

static int test_build_standard_key_exchange(WOLFSPDM_CTX* peer,
    const WOLFSPDM_CTX* ctx, const byte* txBuf, word32 txSz,
    byte* rxBuf, word32* rxSz)
{
    const word32 sigOffset = 40 + WOLFSPDM_ECC_POINT_SIZE + 2;
    const word32 hmacOffset = sigOffset + WOLFSPDM_ECC_SIG_SIZE;
    const word32 responseSz = hmacOffset + WOLFSPDM_HASH_SIZE;
    word32 xSz = WOLFSPDM_ECC_KEY_SIZE;
    word32 ySz = WOLFSPDM_ECC_KEY_SIZE;
    byte digest[WOLFSPDM_HASH_SIZE];
    byte signedDigest[WOLFSPDM_HASH_SIZE];

    if (txSz < 40 + WOLFSPDM_ECC_POINT_SIZE || *rxSz < responseSz) {
        return -1;
    }
    XMEMSET(rxBuf, 0, responseSz);
    peer->spdmVersion = txBuf[0];
    rxBuf[0] = txBuf[0];
    rxBuf[1] = SPDM_KEY_EXCHANGE_RSP;
    SPDM_Set16LE(&rxBuf[4], 2);
    ASSERT_SUCCESS(wolfSPDM_GetRandom(peer, &rxBuf[8], 32));
    ASSERT_SUCCESS(wolfSPDM_GenerateEphemeralKey(peer));
    ASSERT_SUCCESS(wolfSPDM_ExportEphemeralPubKey(peer, &rxBuf[40], &xSz,
        &rxBuf[40 + WOLFSPDM_ECC_KEY_SIZE], &ySz));
    ASSERT_SUCCESS(wolfSPDM_ComputeSharedSecret(peer, &txBuf[40],
        &txBuf[40 + WOLFSPDM_ECC_KEY_SIZE]));
    ASSERT_SUCCESS(wolfSPDM_TranscriptAdd(peer, ctx->transcript,
        ctx->transcriptLen));
    ASSERT_SUCCESS(wolfSPDM_TranscriptAdd(peer, rxBuf, sigOffset));
    ASSERT_SUCCESS(wolfSPDM_TranscriptHash(peer, digest));
    ASSERT_SUCCESS(wolfSPDM_BuildSignedHash(peer->spdmVersion,
        "responder-key_exchange_rsp signing", 34, digest, signedDigest));
    ASSERT_SUCCESS(test_ecc_sign(&peer->rng, test_rsp_leaf_priv,
        test_rsp_leaf_pub, signedDigest, &rxBuf[sigOffset]));
    ASSERT_SUCCESS(wolfSPDM_TranscriptAdd(peer, &rxBuf[sigOffset],
        WOLFSPDM_ECC_SIG_SIZE));
    ASSERT_SUCCESS(wolfSPDM_TranscriptHash(peer, digest));
    ASSERT_SUCCESS(wolfSPDM_DeriveHandshakeKeys(peer, digest));
    ASSERT_SUCCESS(wolfSPDM_ComputeVerifyData(peer->rspFinishedKey, digest,
        &rxBuf[hmacOffset]));
    *rxSz = responseSz;
    return 0;
}

static int standard_connect_io(WOLFSPDM_CTX* ctx, const byte* txBuf,
    word32 txSz, byte* rxBuf, word32* rxSz, void* userCtx)
{
    TEST_STANDARD_PEER* peer = (TEST_STANDARD_PEER*)userCtx;

    if (ctx->state == WOLFSPDM_STATE_KEY_EX) {
        peer->finishIoCalls++;
        return -1;
    }
    if (txSz < 4) {
        return -1;
    }
    switch (txBuf[1]) {
        case SPDM_GET_VERSION:
            return test_version_restart_io(ctx, txBuf, txSz, rxBuf, rxSz,
                NULL);
        case SPDM_GET_CAPABILITIES:
            if (*rxSz < 20) {
                return -1;
            }
            *rxSz = 20;
            XMEMSET(rxBuf, 0, *rxSz);
            rxBuf[0] = txBuf[0];
            rxBuf[1] = SPDM_CAPABILITIES;
            SPDM_Set32LE(&rxBuf[8], SPDM_CAP_CERT_CAP | SPDM_CAP_ENCRYPT_CAP |
                SPDM_CAP_MAC_CAP | SPDM_CAP_KEY_EX_CAP);
            SPDM_Set32LE(&rxBuf[12], 1024);
            SPDM_Set32LE(&rxBuf[16], 1024);
            return 0;
        case SPDM_NEGOTIATE_ALGORITHMS:
            if (*rxSz < 48 || txSz != 44) {
                return -1;
            }
            *rxSz = 48;
            XMEMSET(rxBuf, 0, *rxSz);
            rxBuf[0] = txBuf[0];
            rxBuf[1] = SPDM_ALGORITHMS;
            rxBuf[2] = 3;
            SPDM_Set16LE(&rxBuf[4], 48);
            rxBuf[6] = 1;
            rxBuf[7] = 2;
            SPDM_Set32LE(&rxBuf[12], SPDM_ASYM_ALGO_ECDSA_P384);
            SPDM_Set32LE(&rxBuf[16], SPDM_HASH_ALGO_SHA_384);
            XMEMCPY(&rxBuf[36], &txBuf[32], 12);
            return 0;
        case SPDM_GET_DIGESTS:
            if (*rxSz < 4 + WOLFSPDM_HASH_SIZE) {
                return -1;
            }
            rxBuf[0] = txBuf[0];
            rxBuf[1] = SPDM_DIGESTS;
            rxBuf[2] = 0;
            rxBuf[3] = 1;
            *rxSz = 4 + WOLFSPDM_HASH_SIZE;
            return wolfSPDM_Sha384Hash(&rxBuf[4], peer->certs.chain,
                peer->certs.chainSz, NULL, 0, NULL, 0);
        case SPDM_GET_CERTIFICATE:
            return cert_portion_io_cb(ctx, txBuf, txSz, rxBuf, rxSz,
                &peer->certs);
        case SPDM_KEY_EXCHANGE:
            return test_build_standard_key_exchange(&peer->ctx, ctx, txBuf,
                txSz, rxBuf, rxSz);
        default:
            return -1;
    }
}

static int test_standard_connect_releases_session(void)
{
    static const byte zero[WOLFSPDM_HASH_SIZE];
    static TEST_STANDARD_PEER peer;
    TEST_CTX_SETUP();

    puts("test_standard_connect_releases_session...");
    ASSERT_SUCCESS(wolfSPDM_Init(&peer.ctx));
    ASSERT_SUCCESS(test_load_sample_chain(&peer.ctx));
    peer.certs.chainSz = peer.ctx.certChainLen;
    XMEMCPY(peer.certs.chain, peer.ctx.certChain, peer.certs.chainSz);
    ASSERT_SUCCESS(wc_InitSha384(&peer.certs.m1));
    ASSERT_SUCCESS(wolfSPDM_SetTrustedCAs(ctx, test_ca_cert_der,
        sizeof(test_ca_cert_der)));
    ASSERT_SUCCESS(wolfSPDM_SetIO(ctx, standard_connect_io, &peer));
    ASSERT_EQ(wolfSPDM_Connect(ctx), WOLFSPDM_E_IO_FAIL, "FINISH I/O failure");
    ASSERT_EQ(peer.finishIoCalls, 1, "One I/O failure after key exchange");
    ASSERT_EQ(ctx->state, WOLFSPDM_STATE_ERROR, "Aborted standard session");
    TEST_ASSERT(test_handshake_secrets_cleared(ctx),
        "Aborted standard connection must retire handshake material");
    TEST_ASSERT(XMEMCMP(ctx->reqDataKey, zero, sizeof(ctx->reqDataKey)) == 0 &&
        XMEMCMP(ctx->rspDataKey, zero, sizeof(ctx->rspDataKey)) == 0 &&
        XMEMCMP(ctx->reqDataIv, zero, sizeof(ctx->reqDataIv)) == 0 &&
        XMEMCMP(ctx->rspDataIv, zero, sizeof(ctx->rspDataIv)) == 0,
        "Aborted standard connection must retire traffic material");
    ASSERT_EQ(ctx->sessionId, 0, "Aborted standard session ID");
    TEST_CTX_FREE();
    wc_Sha384Free(&peer.certs.m1);
    wolfSPDM_Free(&peer.ctx);
    TEST_PASS();
}
#endif /* !WOLFSPDM_NO_MCTP */

#endif /* !WOLFSPDM_NO_CERT */

#if defined(WOLFSPDM_HAVE_MLDSA) || defined(WOLFSPDM_HAVE_MLKEM)
/* ALGORITHMS response with DHE, AEAD, KeySchedule and KEMAlg structs */
static word32 test_algo_rsp(byte* rsp, byte ver, word32 baseAsym, word32 pqc,
    word16 dhe, word16 kem)
{
    XMEMSET(rsp, 0, 52);
    rsp[0] = ver;
    rsp[1] = SPDM_ALGORITHMS;
    rsp[2] = 4;
    SPDM_Set16LE(&rsp[4], 52);
    rsp[6] = 0x01;
    rsp[7] = 0x02;
    SPDM_Set32LE(&rsp[12], baseAsym);
    SPDM_Set32LE(&rsp[16], SPDM_HASH_ALGO_SHA_384);
    SPDM_Set32LE(&rsp[20], pqc);
    rsp[36] = SPDM_ALG_TYPE_DHE;
    rsp[37] = 0x20;
    SPDM_Set16LE(&rsp[38], dhe);
    rsp[40] = SPDM_ALG_TYPE_AEAD;
    rsp[41] = 0x20;
    SPDM_Set16LE(&rsp[42], SPDM_AEAD_ALGO_AES_256_GCM);
    rsp[44] = SPDM_ALG_TYPE_KEY_SCHEDULE;
    rsp[45] = 0x20;
    SPDM_Set16LE(&rsp[46], SPDM_KEY_SCHEDULE_SPDM);
    rsp[48] = SPDM_ALG_TYPE_KEM;
    rsp[49] = 0x20;
    SPDM_Set16LE(&rsp[50], kem);
    return 52;
}

static int test_negotiate_algorithms_pqc(void)
{
    byte req[WOLFSPDM_NEG_ALGO_SZ];
    byte rsp[52];
    word32 reqSz = sizeof(req);
    word32 rspSz;
#ifdef WOLFSPDM_HAVE_MLKEM
    /* One ML-KEM set this wolfSSL has */
    word16 kem = (word16)(WOLFSPDM_MLKEM_SETS & (~WOLFSPDM_MLKEM_SETS + 1));
#endif
#ifdef WOLFSPDM_HAVE_MLDSA
    word32 pqc = WOLFSPDM_MLDSA_SETS & (~WOLFSPDM_MLDSA_SETS + 1);
#endif
    TEST_CTX_SETUP();

    printf("test_negotiate_algorithms_pqc...\n");

    /* Before 1.4 the request carries neither PqcAsymAlgo nor KEMAlg */
    ctx->spdmVersion = SPDM_VERSION_13;
    ASSERT_SUCCESS(wolfSPDM_BuildNegotiateAlgorithms(ctx, req, &reqSz));
    ASSERT_EQ(reqSz, (word32)44, "classical request below 1.4");
    ASSERT_EQ(SPDM_Get32LE(&req[16]), 0, "PqcAsymAlgo reserved below 1.4");

    ctx->spdmVersion = SPDM_VERSION_14;
    reqSz = sizeof(req);
    ASSERT_SUCCESS(wolfSPDM_BuildNegotiateAlgorithms(ctx, req, &reqSz));
    ASSERT_EQ(SPDM_Get32LE(&req[8]), SPDM_ASYM_ALGO_ECDSA_P384,
        "ECDSA stays on offer");
#ifdef WOLFSPDM_HAVE_MLDSA
    ASSERT_EQ(SPDM_Get32LE(&req[16]), WOLFSPDM_MLDSA_SETS,
        "ML-DSA sets offered at 1.4");
#endif
#ifdef WOLFSPDM_HAVE_MLKEM
    ASSERT_EQ(reqSz, (word32)48, "KEMAlg appended at 1.4");
    ASSERT_EQ(req[2], 4, "four AlgStructs");
    ASSERT_EQ(req[32], SPDM_ALG_TYPE_DHE, "DHE on offer");
    ASSERT_EQ(req[44], SPDM_ALG_TYPE_KEM, "KEMAlg type");
    ASSERT_EQ(SPDM_Get16LE(&req[46]), WOLFSPDM_MLKEM_SETS,
        "every built ML-KEM set offered");
#endif

    ASSERT_EQ(wolfSPDM_SetKeyExchangePref(NULL, 1, 0), WOLFSPDM_E_INVALID_ARG,
        "NULL ctx");
    ASSERT_EQ(wolfSPDM_SetKeyExchangePref(ctx, 0, 0), WOLFSPDM_E_INVALID_ARG,
        "nothing to offer");
    ASSERT_EQ(wolfSPDM_SetKeyExchangePref(ctx, 1, 0x0008),
        WOLFSPDM_E_INVALID_ARG, "undefined ML-KEM bit");

    /* ECDSA and ECDHE at 1.4 */
    rspSz = test_algo_rsp(rsp, SPDM_VERSION_14, SPDM_ASYM_ALGO_ECDSA_P384, 0,
        SPDM_DHE_ALGO_SECP384R1, 0);
    ASSERT_SUCCESS(wolfSPDM_ParseAlgorithms(ctx, rsp, rspSz));
    ASSERT_EQ(wolfSPDM_SigSize(ctx), WOLFSPDM_ECC_SIG_SIZE, "ECDSA SigLen");

#ifdef WOLFSPDM_HAVE_MLDSA
    rspSz = test_algo_rsp(rsp, SPDM_VERSION_14, 0, pqc,
        SPDM_DHE_ALGO_SECP384R1, 0);
    ASSERT_SUCCESS(wolfSPDM_ParseAlgorithms(ctx, rsp, rspSz));
    ASSERT_EQ(ctx->pqcAsymSel, pqc, "ML-DSA selected");
    ASSERT_NE(wolfSPDM_SigSize(ctx), WOLFSPDM_ECC_SIG_SIZE, "ML-DSA SigLen");

    /* One signature algorithm across BaseAsymSel and PqcAsymSel */
    rspSz = test_algo_rsp(rsp, SPDM_VERSION_14, SPDM_ASYM_ALGO_ECDSA_P384,
        pqc, SPDM_DHE_ALGO_SECP384R1, 0);
    ASSERT_EQ(wolfSPDM_ParseAlgorithms(ctx, rsp, rspSz),
        WOLFSPDM_E_ALGO_MISMATCH, "both signature fields set");
    ASSERT_EQ(ctx->pqcAsymSel, 0, "failed negotiation clears the selection");
    rspSz = test_algo_rsp(rsp, SPDM_VERSION_14, 0,
        SPDM_PQC_ASYM_ALGO_ML_DSA_44 | SPDM_PQC_ASYM_ALGO_ML_DSA_65,
        SPDM_DHE_ALGO_SECP384R1, 0);
    ASSERT_EQ(wolfSPDM_ParseAlgorithms(ctx, rsp, rspSz),
        WOLFSPDM_E_ALGO_MISMATCH, "two ML-DSA sets");
    rspSz = test_algo_rsp(rsp, SPDM_VERSION_14, 0, 0x00000008,
        SPDM_DHE_ALGO_SECP384R1, 0);
    ASSERT_EQ(wolfSPDM_ParseAlgorithms(ctx, rsp, rspSz),
        WOLFSPDM_E_ALGO_MISMATCH, "unknown PQC algorithm");

    /* PqcAsymSel is reserved before 1.4 */
    ctx->spdmVersion = SPDM_VERSION_13;
    rspSz = test_algo_rsp(rsp, SPDM_VERSION_13, SPDM_ASYM_ALGO_ECDSA_P384,
        pqc, SPDM_DHE_ALGO_SECP384R1, 0);
    ASSERT_SUCCESS(wolfSPDM_ParseAlgorithms(ctx, rsp, rspSz));
    ASSERT_EQ(ctx->pqcAsymSel, 0, "PqcAsymSel ignored below 1.4");
    ctx->spdmVersion = SPDM_VERSION_14;

    ASSERT_SUCCESS(test_load_sample_chain(ctx));
    ASSERT_SUCCESS(wolfSPDM_SetTrustedCAs(ctx, test_ca_cert_der,
        sizeof(test_ca_cert_der)));
    ASSERT_SUCCESS(wolfSPDM_ValidateCertChain(ctx));
    ASSERT_EQ(ctx->flags.rspKeyFromCert, 1, "Certificate-derived leaf");
    reqSz = sizeof(req);
    ASSERT_SUCCESS(wolfSPDM_BuildNegotiateAlgorithms(ctx, req, &reqSz));
    ASSERT_EQ(SPDM_Get32LE(&req[16]), WOLFSPDM_MLDSA_SETS,
        "An earlier certificate leaf does not restrict the offer");

    ASSERT_SUCCESS(wolfSPDM_SetResponderPubKey(ctx, test_rsp_leaf_pub,
        sizeof(test_rsp_leaf_pub)));
    reqSz = sizeof(req);
    ASSERT_SUCCESS(wolfSPDM_BuildNegotiateAlgorithms(ctx, req, &reqSz));
    ASSERT_EQ(SPDM_Get32LE(&req[8]), SPDM_ASYM_ALGO_ECDSA_P384,
        "Offer the pinned signature algorithm");
    ASSERT_EQ(SPDM_Get32LE(&req[16]), 0, "A P-384 pin limits the offer");
    rspSz = test_algo_rsp(rsp, SPDM_VERSION_14, 0, pqc,
        SPDM_DHE_ALGO_SECP384R1, 0);
    ASSERT_EQ(wolfSPDM_ParseAlgorithms(ctx, rsp, rspSz),
        WOLFSPDM_E_ALGO_MISMATCH, "Reject an incompatible selection");
#endif

#ifdef WOLFSPDM_HAVE_MLKEM
    rspSz = test_algo_rsp(rsp, SPDM_VERSION_14, SPDM_ASYM_ALGO_ECDSA_P384, 0,
        0, kem);
    ASSERT_SUCCESS(wolfSPDM_ParseAlgorithms(ctx, rsp, rspSz));
    ASSERT_EQ(ctx->kemAlgSel, kem, "ML-KEM selected");

    /* Exactly one key exchange, from what was offered */
    rspSz = test_algo_rsp(rsp, SPDM_VERSION_14, SPDM_ASYM_ALGO_ECDSA_P384, 0,
        SPDM_DHE_ALGO_SECP384R1, kem);
    ASSERT_EQ(wolfSPDM_ParseAlgorithms(ctx, rsp, rspSz),
        WOLFSPDM_E_ALGO_MISMATCH, "hybrid DHE and KEM");
    ASSERT_EQ(ctx->kemAlgSel, 0, "failed negotiation clears the KEM");
    rspSz = test_algo_rsp(rsp, SPDM_VERSION_14, SPDM_ASYM_ALGO_ECDSA_P384, 0,
        0, 0);
    ASSERT_EQ(wolfSPDM_ParseAlgorithms(ctx, rsp, rspSz),
        WOLFSPDM_E_ALGO_MISMATCH, "no key exchange");
    rspSz = test_algo_rsp(rsp, SPDM_VERSION_14, SPDM_ASYM_ALGO_ECDSA_P384, 0,
        0, SPDM_KEM_ALGO_ML_KEM_512 | SPDM_KEM_ALGO_ML_KEM_768);
    ASSERT_EQ(wolfSPDM_ParseAlgorithms(ctx, rsp, rspSz),
        WOLFSPDM_E_ALGO_MISMATCH, "two ML-KEM sets");

    ASSERT_SUCCESS(wolfSPDM_SetKeyExchangePref(ctx, 1, 0));
    rspSz = test_algo_rsp(rsp, SPDM_VERSION_14, SPDM_ASYM_ALGO_ECDSA_P384, 0,
        0, kem);
    ASSERT_EQ(wolfSPDM_ParseAlgorithms(ctx, rsp, rspSz),
        WOLFSPDM_E_ALGO_MISMATCH, "ML-KEM not offered");

    /* KEM only: no DHE struct, and no silent fallback below 1.4 */
    ASSERT_SUCCESS(wolfSPDM_SetKeyExchangePref(ctx, 0, kem));
    reqSz = sizeof(req);
    ASSERT_SUCCESS(wolfSPDM_BuildNegotiateAlgorithms(ctx, req, &reqSz));
    ASSERT_EQ(reqSz, (word32)44, "three AlgStructs");
    ASSERT_EQ(req[32], SPDM_ALG_TYPE_AEAD, "no DHE struct");
    rspSz = test_algo_rsp(rsp, SPDM_VERSION_14, SPDM_ASYM_ALGO_ECDSA_P384, 0,
        SPDM_DHE_ALGO_SECP384R1, 0);
    ASSERT_EQ(wolfSPDM_ParseAlgorithms(ctx, rsp, rspSz),
        WOLFSPDM_E_ALGO_MISMATCH, "DHE not offered");
    ctx->spdmVersion = SPDM_VERSION_13;
    reqSz = sizeof(req);
    ASSERT_EQ(wolfSPDM_BuildNegotiateAlgorithms(ctx, req, &reqSz),
        WOLFSPDM_E_ALGO_MISMATCH, "KEM only below 1.4");
#else
    ASSERT_EQ(wolfSPDM_SetKeyExchangePref(ctx, 1, SPDM_KEM_ALGO_ML_KEM_768),
        WOLFSPDM_E_INVALID_ARG, "ML-KEM not built in");
#endif

    TEST_CTX_FREE();
    TEST_PASS();
}
#endif /* WOLFSPDM_HAVE_MLDSA || WOLFSPDM_HAVE_MLKEM */

#ifdef WOLFSPDM_HAVE_MLDSA
#ifndef WOLFSSL_MLDSA_VERIFY_ONLY
/* Sign M = combined_spdm_prefix || message_hash with an ML-DSA key of the
 * given set, context = spdm_context, and verify it through the dispatcher */
static int test_mldsa_verify_one(word32 set, byte level, word32 sigSz)
{
    static const char label[] = "responder-key_exchange_rsp signing";
    static MlDsaKey key;
    static byte sig[WOLFSPDM_MLDSA87_SIG_SIZE];
    byte hash[WOLFSPDM_HASH_SIZE];
    byte m[148];
    word32 labelSz = (word32)sizeof(label) - 1;
    word32 pubSz = WOLFSPDM_RSP_PUBKEY_SZ;
    word32 outSz = sizeof(sig);
    word32 i;
    WC_RNG rng;
    TEST_CTX_SETUP();

    ctx->spdmVersion = SPDM_VERSION_14;
    ctx->pqcAsymSel = set;
    ASSERT_SUCCESS(wc_InitRng(&rng));
    ASSERT_SUCCESS(wc_MlDsaKey_Init(&key, NULL, INVALID_DEVID));
    ASSERT_SUCCESS(wc_MlDsaKey_SetParams(&key, level));
    ASSERT_SUCCESS(wc_MlDsaKey_MakeKey(&key, &rng));
    ASSERT_SUCCESS(wc_MlDsaKey_ExportPubRaw(&key, ctx->rspPubKey, &pubSz));
    ctx->rspPubKeyLen = pubSz;
    ctx->flags.hasRspPubKey = 1;

    XMEMSET(hash, 0x5A, sizeof(hash));
    for (i = 0; i < 4; i++) {
        XMEMCPY(&m[i * 16], "dmtf-spdm-v1.4.*", 16);
    }
    XMEMSET(&m[64], 0, 36 - labelSz);
    XMEMCPY(&m[100 - labelSz], label, labelSz);
    XMEMCPY(&m[100], hash, sizeof(hash));
    ASSERT_SUCCESS(wc_MlDsaKey_SignCtx(&key, (const byte*)label,
        (byte)labelSz, sig, &outSz, m, sizeof(m), &rng));
    ASSERT_EQ(outSz, sigSz, "SigLen of the set");
    ASSERT_EQ(wolfSPDM_SigSize(ctx), sigSz, "negotiated SigLen");

    ASSERT_SUCCESS(wolfSPDM_VerifyRspSig(ctx, label, labelSz, hash, sig,
        outSz));
    sig[10] ^= 0x01;
    ASSERT_EQ(wolfSPDM_VerifyRspSig(ctx, label, labelSz, hash, sig, outSz),
        WOLFSPDM_E_BAD_SIGNATURE, "tampered signature");
    sig[10] ^= 0x01;
    hash[0] ^= 0x01;
    ASSERT_EQ(wolfSPDM_VerifyRspSig(ctx, label, labelSz, hash, sig, outSz),
        WOLFSPDM_E_BAD_SIGNATURE, "other transcript");
    hash[0] ^= 0x01;
    ASSERT_EQ(wolfSPDM_VerifyRspSig(ctx, "responder-challenge_auth signing",
        32, hash, sig, outSz), WOLFSPDM_E_BAD_SIGNATURE,
        "spdm_context binds the signature");
    ASSERT_EQ(wolfSPDM_VerifyRspSig(ctx, label, labelSz, hash, sig,
        outSz - 1), WOLFSPDM_E_BAD_SIGNATURE, "short signature");
#ifdef WOLFSPDM_TCG
    ctx->mode = WOLFSPDM_MODE_NUVOTON;
    ASSERT_EQ(wolfSPDM_SigSize(ctx), WOLFSPDM_ECC_SIG_SIZE,
        "TCG binding is ECDSA only");
    ctx->mode = WOLFSPDM_MODE_AUTO;
#endif

    wc_MlDsaKey_Free(&key);
    wc_FreeRng(&rng);
    TEST_CTX_FREE();
    return 0;
}

static int test_mldsa_verify(void)
{
    printf("test_mldsa_verify...\n");
#ifndef WOLFSSL_NO_ML_DSA_44
    if (test_mldsa_verify_one(SPDM_PQC_ASYM_ALGO_ML_DSA_44, WC_ML_DSA_44,
            WOLFSPDM_MLDSA44_SIG_SIZE) != 0) {
        return -1;
    }
#endif
#ifndef WOLFSSL_NO_ML_DSA_65
    if (test_mldsa_verify_one(SPDM_PQC_ASYM_ALGO_ML_DSA_65, WC_ML_DSA_65,
            WOLFSPDM_MLDSA65_SIG_SIZE) != 0) {
        return -1;
    }
#endif
#ifndef WOLFSSL_NO_ML_DSA_87
    if (test_mldsa_verify_one(SPDM_PQC_ASYM_ALGO_ML_DSA_87, WC_ML_DSA_87,
            WOLFSPDM_MLDSA87_SIG_SIZE) != 0) {
        return -1;
    }
#endif
    TEST_PASS();
}
#endif /* !WOLFSSL_MLDSA_VERIFY_ONLY */

/* The KEY_EXCHANGE_RSP bounds come from the negotiated SigLen */
static int test_key_exchange_rsp_mldsa_sigsize(void)
{
    byte buf[300];
    TEST_CTX_SETUP();

    printf("test_key_exchange_rsp_mldsa_sigsize...\n");
    ctx->spdmVersion = SPDM_VERSION_14;
    ctx->pqcAsymSel = WOLFSPDM_MLDSA_SETS & (~WOLFSPDM_MLDSA_SETS + 1);
    ctx->flags.hasRspPubKey = 1;
    XMEMSET(buf, 0, sizeof(buf));
    buf[0] = SPDM_VERSION_14;
    buf[1] = SPDM_KEY_EXCHANGE_RSP;
    /* OpaqueLength 0: room for an ECDSA signature and HMAC, not ML-DSA */
    ASSERT_EQ(wolfSPDM_ParseKeyExchangeRsp(ctx, buf, 138 +
        WOLFSPDM_ECC_SIG_SIZE + WOLFSPDM_HASH_SIZE), WOLFSPDM_E_BUFFER_SMALL,
        "ML-DSA SigLen bounds KEY_EXCHANGE_RSP");

    TEST_CTX_FREE();
    TEST_PASS();
}

#ifndef WOLFSSL_NO_ML_DSA_44
static int test_load_mldsa_chain(WOLFSPDM_CTX* ctx)
{
    word32 total = WOLFSPDM_CERT_CHAIN_HDR_SZ +
        (word32)sizeof(test_mldsa44_chain_der);

    if (total > WOLFSPDM_MAX_CERT_CHAIN) {
        return -1;
    }
    SPDM_Set16LE(ctx->certChain, (word16)total);
    ctx->certChain[2] = 0;
    ctx->certChain[3] = 0;
    if (wolfSPDM_Sha384Hash(ctx->certChain + 4, test_mldsa44_chain_der,
            TEST_MLDSA44_CA_SZ, NULL, 0, NULL, 0) != 0) {
        return -1;
    }
    XMEMCPY(ctx->certChain + WOLFSPDM_CERT_CHAIN_HDR_SZ,
        test_mldsa44_chain_der, sizeof(test_mldsa44_chain_der));
    ctx->certChainLen = total;
    return 0;
}

/* Every link of an ML-DSA-44 chain verifies up to the root */
static int test_validate_cert_chain_mldsa(void)
{
    TEST_CTX_SETUP();

    printf("test_validate_cert_chain_mldsa...\n");
    ctx->spdmVersion = SPDM_VERSION_14;
    ctx->pqcAsymSel = SPDM_PQC_ASYM_ALGO_ML_DSA_44;
    ASSERT_SUCCESS(test_load_mldsa_chain(ctx));
    ASSERT_SUCCESS(wolfSPDM_SetTrustedCAs(ctx, test_mldsa44_chain_der,
        TEST_MLDSA44_CA_SZ));
    ASSERT_SUCCESS(wolfSPDM_ValidateCertChain(ctx));
    ASSERT_EQ(ctx->rspPubKeyLen, (word32)sizeof(test_mldsa44_leaf_pub),
        "ML-DSA-44 leaf key size");
    ASSERT_EQ(memcmp(ctx->rspPubKey, test_mldsa44_leaf_pub,
        sizeof(test_mldsa44_leaf_pub)), 0, "leaf key installed");

    /* A forged leaf signature breaks the chain */
    ctx->certChain[ctx->certChainLen - 2] ^= 0x01;
    ASSERT_EQ(wolfSPDM_ValidateCertChain(ctx), WOLFSPDM_E_CERT_FAIL,
        "forged ML-DSA signature");
    ctx->certChain[ctx->certChainLen - 2] ^= 0x01;

    /* The leaf must carry the negotiated algorithm */
    ctx->pqcAsymSel = 0;
    ASSERT_EQ(wolfSPDM_ValidateCertChain(ctx), WOLFSPDM_E_CERT_PARSE,
        "ML-DSA leaf with ECDSA negotiated");
#ifndef WOLFSSL_NO_ML_DSA_65
    ctx->pqcAsymSel = SPDM_PQC_ASYM_ALGO_ML_DSA_65;
    ASSERT_EQ(wolfSPDM_ValidateCertChain(ctx), WOLFSPDM_E_CERT_PARSE,
        "ML-DSA-44 leaf with ML-DSA-65 negotiated");
#endif

    TEST_CTX_FREE();
    TEST_PASS();
}
#endif /* !WOLFSSL_NO_ML_DSA_44 */
#endif /* WOLFSPDM_HAVE_MLDSA */

#if defined(WOLFSPDM_HAVE_MLKEM) && !defined(WOLFSSL_MLKEM_NO_ENCAPSULATE) && \
    defined(WOLFSSL_WC_ML_KEM_768)
/* ML-KEM-768: the request carries ek, the responder encapsulates to it and
 * decapsulation recovers the same secret */
static int test_mlkem_key_exchange(void)
{
    static MlKemKey peer;
    byte req[WOLFSPDM_KEY_EX_TX_SZ];
    byte rsp[300];
    byte ct[1568];
    byte ss[32];
    byte x[WOLFSPDM_ECC_KEY_SIZE];
    byte y[WOLFSPDM_ECC_KEY_SIZE];
    word32 xSz = sizeof(x);
    word32 ySz = sizeof(y);
    word32 reqSz = sizeof(req);
    word32 ctSz = 0;
    WC_RNG rng;
    TEST_CTX_SETUP();

    printf("test_mlkem_key_exchange...\n");
    ctx->spdmVersion = SPDM_VERSION_14;
    ctx->kemAlgSel = SPDM_KEM_ALGO_ML_KEM_768;
    ASSERT_SUCCESS(wolfSPDM_BuildKeyExchange(ctx, req, &reqSz));
    ASSERT_EQ(reqSz, (word32)(40 + 1184 + 22), "ek replaces the ECDHE point");
    ASSERT_EQ(ctx->flags.ephemeralIsKem, 1, "ML-KEM key live");
    ASSERT_EQ(wolfSPDM_ExportEphemeralPubKey(ctx, x, &xSz, y, &ySz),
        WOLFSPDM_E_BAD_STATE, "no ECDH point from an ML-KEM key");

    ASSERT_SUCCESS(wc_InitRng(&rng));
    ASSERT_SUCCESS(wc_MlKemKey_Init(&peer, WC_ML_KEM_768, NULL,
        INVALID_DEVID));
    ASSERT_SUCCESS(wc_MlKemKey_DecodePublicKey(&peer, &req[40], 1184));
    ASSERT_SUCCESS(wc_MlKemKey_CipherTextSize(&peer, &ctSz));
    ASSERT_SUCCESS(wc_MlKemKey_Encapsulate(&peer, ct, ss, &rng));
    ASSERT_EQ(wolfSPDM_MlKemDecapsulate(ctx, ct, ctSz - 1),
        WOLFSPDM_E_KEY_EXCHANGE, "ciphertext size of the set");
    ASSERT_SUCCESS(wolfSPDM_MlKemDecapsulate(ctx, ct, ctSz));
    ASSERT_EQ(ctx->sharedSecretSz, (word32)sizeof(ss), "32-byte secret");
    ASSERT_EQ(memcmp(ctx->sharedSecret, ss, sizeof(ss)), 0, "shared secret");

    /* KEY_EXCHANGE_RSP bounds use the ciphertext size */
    XMEMSET(rsp, 0, sizeof(rsp));
    rsp[0] = SPDM_VERSION_14;
    rsp[1] = SPDM_KEY_EXCHANGE_RSP;
    ASSERT_EQ(wolfSPDM_ParseKeyExchangeRsp(ctx, rsp, sizeof(rsp)),
        WOLFSPDM_E_BUFFER_SMALL, "ciphertext past the response");
    TEST_ASSERT(test_handshake_secrets_cleared(ctx),
        "Rejected ML-KEM response releases the key and shared secret");

    /* A fresh ECDHE exchange can follow the rejected response */
    ctx->kemAlgSel = 0;
    reqSz = sizeof(req);
    ASSERT_SUCCESS(wolfSPDM_BuildKeyExchange(ctx, req, &reqSz));
    ASSERT_EQ(reqSz, (word32)(40 + WOLFSPDM_ECC_POINT_SIZE + 22),
        "ECDHE request");
    ASSERT_EQ(ctx->flags.ephemeralIsKem, 0, "ECDHE key live");
    ASSERT_EQ(wolfSPDM_MlKemDecapsulate(ctx, ct, ctSz), WOLFSPDM_E_BAD_STATE,
        "no decapsulation with an ECDHE key");

    /* And back: an ML-KEM exchange replaces the ECDHE key */
    ctx->kemAlgSel = SPDM_KEM_ALGO_ML_KEM_768;
    reqSz = sizeof(req);
    ASSERT_SUCCESS(wolfSPDM_BuildKeyExchange(ctx, req, &reqSz));
    ASSERT_EQ(ctx->flags.ephemeralIsKem, 1, "ML-KEM key live again");

    /* Key generation arguments */
    ASSERT_EQ(wolfSPDM_GenerateMlKemKey(NULL, req, &reqSz),
        WOLFSPDM_E_INVALID_ARG, "NULL ctx");
    ctx->kemAlgSel = 0x0008;
    reqSz = sizeof(req);
    ASSERT_EQ(wolfSPDM_GenerateMlKemKey(ctx, req, &reqSz),
        WOLFSPDM_E_ALGO_MISMATCH, "unknown ML-KEM set");

    /* A request buffer too small for ek */
    ctx->kemAlgSel = SPDM_KEM_ALGO_ML_KEM_768;
    reqSz = 40 + 22 + 512;
    ASSERT_EQ(wolfSPDM_BuildKeyExchange(ctx, req, &reqSz),
        WOLFSPDM_E_BUFFER_SMALL, "ek does not fit");
    ASSERT_EQ(ctx->flags.ephemeralKeyInit, 0, "failed key freed");

    wc_MlKemKey_Free(&peer);
    wc_FreeRng(&rng);
    TEST_CTX_FREE();
    TEST_PASS();
}
#endif /* WOLFSPDM_HAVE_MLKEM */

#ifndef WOLFSPDM_NO_CERT
/* Unchunked, a request larger than the responder's DataTransferSize is
 * refused before it reaches the transport */
static int test_clear_exchange_dts(void)
{
    byte req[64];
    byte rsp[16];
    word32 rspSz = sizeof(rsp);
    TEST_CTX_SETUP_V12();

    printf("test_clear_exchange_dts...\n");
    XMEMSET(req, 0, sizeof(req));
    wolfSPDM_SetIO(ctx, dummy_io_cb, NULL);
    ctx->dataTransferSize = 42;
    ctx->rspCaps = 0;
    ASSERT_EQ(wolfSPDM_ClearExchange(ctx, req, sizeof(req), rsp, &rspSz),
        WOLFSPDM_E_BUFFER_SMALL, "request over the responder DTS");

    TEST_CTX_FREE();
    TEST_PASS();
}
#endif

#ifndef WOLFSPDM_NO_MCTP
/* Secured record edges: IV layout, sequence limits, session binding and an
 * empty payload */
static int test_secured_record_edges(void)
{
    byte base[WOLFSPDM_AEAD_IV_SIZE];
    byte iv[WOLFSPDM_AEAD_IV_SIZE];
    byte plain[1] = { 0 };
    byte enc[64];
    byte dec[16];
    word32 encSz = sizeof(enc);
    word32 decSz = sizeof(dec);
    word32 i;
    TEST_CTX_SETUP_V12();

    printf("test_secured_record_edges...\n");

    /* DSP0277: the little-endian sequence number XORs the leading IV bytes */
    XMEMSET(base, 0, sizeof(base));
    wolfSPDM_BuildIV(iv, base, 0x0102030405060708ULL);
    for (i = 0; i < 8; i++) {
        ASSERT_EQ(iv[i], (byte)(8 - i), "sequence byte position");
    }
    for (i = 8; i < WOLFSPDM_AEAD_IV_SIZE; i++) {
        ASSERT_EQ(iv[i], 0, "trailing IV bytes untouched");
    }

    ctx->sessionId = 0x00020001;
    XMEMSET(ctx->reqDataKey, 0x11, WOLFSPDM_AEAD_KEY_SIZE);
    XMEMSET(ctx->rspDataKey, 0x11, WOLFSPDM_AEAD_KEY_SIZE);
    XMEMSET(ctx->reqDataIv, 0x22, WOLFSPDM_AEAD_IV_SIZE);
    XMEMSET(ctx->rspDataIv, 0x22, WOLFSPDM_AEAD_IV_SIZE);

    /* An empty message still round trips */
    ASSERT_SUCCESS(wolfSPDM_EncryptInternal(ctx, plain, 0, enc, &encSz));
    ASSERT_SUCCESS(wolfSPDM_DecryptInternal(ctx, enc, encSz, dec, &decSz));
    ASSERT_EQ(decSz, 0, "empty message");

    /* A record for another session is refused */
    encSz = sizeof(enc);
    ASSERT_SUCCESS(wolfSPDM_EncryptInternal(ctx, plain, 1, enc, &encSz));
    ctx->sessionId = 0x00030001;
    decSz = sizeof(dec);
    ASSERT_EQ(wolfSPDM_DecryptInternal(ctx, enc, encSz, dec, &decSz),
        WOLFSPDM_E_SESSION_INVALID, "session ID mismatch");
    ctx->sessionId = 0x00020001;

    /* DSP0276 1.3 4.1: MCTP sends the low 16 bits; peers track all 64 */
    ctx->reqSeqNum = 0xFFFF;
    ctx->rspSeqNum = 0xFFFF;
    for (i = 0; i < 3; i++) {
        encSz = sizeof(enc);
        ASSERT_SUCCESS(wolfSPDM_EncryptInternal(ctx, plain, 1, enc, &encSz));
        ASSERT_EQ(SPDM_Get16LE(&enc[4]), (word16)(0xFFFF + i),
            "wire sequence is the low 16 bits");
        decSz = sizeof(dec);
        ASSERT_SUCCESS(wolfSPDM_DecryptInternal(ctx, enc, encSz, dec,
            &decSz));
    }
    ASSERT_EQ(ctx->rspSeqNum, 0x10002, "full receive counter");

    /* The upper bits stay in the nonce, so an old record does not verify */
    ctx->reqSeqNum = 0;
    encSz = sizeof(enc);
    ASSERT_SUCCESS(wolfSPDM_EncryptInternal(ctx, plain, 1, enc, &encSz));
    ctx->rspSeqNum = 0x10000;
    decSz = sizeof(dec);
    ASSERT_EQ(wolfSPDM_DecryptInternal(ctx, enc, encSz, dec, &decSz),
        WOLFSPDM_E_DECRYPT_FAIL, "record from an earlier 16-bit epoch");
    ctx->rspSeqNum = 1;
    decSz = sizeof(dec);
    ASSERT_EQ(wolfSPDM_DecryptInternal(ctx, enc, encSz, dec, &decSz),
        WOLFSPDM_E_SEQUENCE, "wire sequence mismatch");

    TEST_CTX_FREE();
    TEST_PASS();
}
#endif /* !WOLFSPDM_NO_MCTP */

static int test_version_and_finish_14(void)
{
    byte rsp[16];
    byte fin[WOLFSPDM_FINISH_BUF_SZ];
    word32 finSz = sizeof(fin);
    TEST_CTX_SETUP();

    printf("test_version_and_finish_14...\n");

    /* SetMaxVersion takes 1.2 to 1.4, or 0 for the build default */
    ASSERT_EQ(wolfSPDM_SetMaxVersion(NULL, SPDM_VERSION_12),
        WOLFSPDM_E_INVALID_ARG, "NULL ctx");
    ASSERT_EQ(wolfSPDM_SetMaxVersion(ctx, 0x11), WOLFSPDM_E_INVALID_ARG,
        "below 1.2");
    ASSERT_EQ(wolfSPDM_SetMaxVersion(ctx, 0x15), WOLFSPDM_E_INVALID_ARG,
        "above 1.4");
    ASSERT_SUCCESS(wolfSPDM_SetMaxVersion(ctx, SPDM_VERSION_13));

    /* VERSION: the highest common entry, capped by SetMaxVersion */
    XMEMSET(rsp, 0, sizeof(rsp));
    rsp[0] = SPDM_VERSION_10;
    rsp[1] = SPDM_VERSION;
    rsp[5] = 3;
    rsp[7] = SPDM_VERSION_12;
    rsp[9] = SPDM_VERSION_13;
    rsp[11] = SPDM_VERSION_14;
    ASSERT_SUCCESS(wolfSPDM_ParseVersion(ctx, rsp, 12));
    ASSERT_EQ(ctx->spdmVersion, SPDM_VERSION_13, "capped at 1.3");
    ASSERT_SUCCESS(wolfSPDM_SetMaxVersion(ctx, 0));
    ASSERT_SUCCESS(wolfSPDM_ParseVersion(ctx, rsp, 12));
    ASSERT_EQ(ctx->spdmVersion, SPDM_VERSION_14, "highest common version");
    ASSERT_EQ(wolfSPDM_ParseVersion(ctx, rsp, 11), WOLFSPDM_E_VERSION_MISMATCH,
        "truncated entry list");
    rsp[7] = 0x10;
    rsp[9] = 0x11;
    rsp[11] = 0x11;
    ASSERT_EQ(wolfSPDM_ParseVersion(ctx, rsp, 12), WOLFSPDM_E_VERSION_MISMATCH,
        "nothing at 1.2 or above");
    rsp[5] = 0;
    ASSERT_EQ(wolfSPDM_ParseVersion(ctx, rsp, 6), WOLFSPDM_E_VERSION_MISMATCH,
        "no entries");

    /* SPDM 1.4 FINISH and FINISH_RSP carry OpaqueLength */
    ctx->spdmVersion = SPDM_VERSION_14;
    ASSERT_SUCCESS(wolfSPDM_BuildFinish(ctx, fin, &finSz));
    ASSERT_EQ(finSz, (word32)(4 + 2 + WOLFSPDM_HASH_SIZE), "1.4 FINISH size");
    ASSERT_EQ(fin[0], SPDM_VERSION_14, "FINISH version");
    ASSERT_EQ(SPDM_Get16LE(&fin[4]), 0, "empty OpaqueData");
    XMEMSET(rsp, 0, sizeof(rsp));
    rsp[0] = SPDM_VERSION_14;
    rsp[1] = SPDM_FINISH_RSP;
    ASSERT_EQ(wolfSPDM_ParseFinishRsp(ctx, rsp, 4), WOLFSPDM_E_BUFFER_SMALL,
        "OpaqueLength missing");
    SPDM_Set16LE(&rsp[4], 4);
    ASSERT_EQ(wolfSPDM_ParseFinishRsp(ctx, rsp, 8), WOLFSPDM_E_BUFFER_SMALL,
        "OpaqueData truncated");
    ASSERT_SUCCESS(wolfSPDM_ParseFinishRsp(ctx, rsp, 10));
    SPDM_Set16LE(&rsp[4], WOLFSPDM_FINISH_OPAQUE_MAX + 1);
    ASSERT_EQ(wolfSPDM_ParseFinishRsp(ctx, rsp, 10), WOLFSPDM_E_INVALID_ARG,
        "OpaqueLength over the cap");

    TEST_CTX_FREE();
    TEST_PASS();
}

#ifndef WOLFSPDM_NO_CERT
static int test_standard_request_fields(void)
{
    byte buf[WOLFSPDM_KEY_EX_TX_SZ];
    byte rsp[WOLFSPDM_KEY_EX_RX_SZ];
    byte dig[4 + WOLFSPDM_HASH_SIZE];
    word32 bufSz = sizeof(buf);
    TEST_CTX_SETUP_V12();

    printf("test_standard_request_fields...\n");

    /* KEY_EXCHANGE names the slot whose chain was fetched */
    ctx->currentSlotId = 2;
    ASSERT_SUCCESS(wolfSPDM_BuildKeyExchange(ctx, buf, &bufSz));
    ASSERT_EQ(buf[3], 2, "KEY_EXCHANGE SlotID");
#ifndef WOLFSPDM_NO_MEAS
    ctx->currentSlotId = 3;
    bufSz = sizeof(buf);
    ASSERT_SUCCESS(wolfSPDM_BuildGetMeasurements(ctx, buf, &bufSz,
        SPDM_MEAS_OPERATION_ALL, 1));
    ASSERT_EQ(buf[4 + 32], 3, "GET_MEASUREMENTS SlotIDParam");
#endif

    /* No responder key: the signature cannot be checked */
    XMEMSET(rsp, 0, sizeof(rsp));
    rsp[0] = SPDM_VERSION_12;
    rsp[1] = SPDM_KEY_EXCHANGE_RSP;
    ctx->flags.hasRspPubKey = 0;
    ASSERT_EQ(wolfSPDM_ParseKeyExchangeRsp(ctx, rsp, 138 +
        WOLFSPDM_ECC_SIG_SIZE + WOLFSPDM_HASH_SIZE), WOLFSPDM_E_BAD_STATE,
        "KEY_EXCHANGE_RSP without a responder key");

    /* DIGESTS: the slot mask, and an ERROR recorded */
    XMEMSET(dig, 0, sizeof(dig));
    dig[0] = SPDM_VERSION_12;
    dig[1] = SPDM_DIGESTS;
    dig[3] = 0x05;
    ASSERT_SUCCESS(wolfSPDM_ParseDigests(ctx, dig, sizeof(dig)));
    ASSERT_EQ(ctx->slotMask, 0x05, "slot mask");
    dig[1] = SPDM_ERROR;
    dig[2] = SPDM_ERROR_UNSUPPORTED_REQUEST;
    ASSERT_EQ(wolfSPDM_ParseDigests(ctx, dig, sizeof(dig)),
        WOLFSPDM_E_PEER_ERROR, "DIGESTS error");
    ASSERT_EQ(wolfSPDM_GetLastPeerError(ctx), SPDM_ERROR_UNSUPPORTED_REQUEST,
        "peer error recorded");

    /* Trust anchor arguments */
    ASSERT_EQ(wolfSPDM_SetTrustedCAs(NULL, test_ca_cert_der,
        sizeof(test_ca_cert_der)), WOLFSPDM_E_INVALID_ARG, "NULL ctx");
    ASSERT_EQ(wolfSPDM_SetTrustedCAs(ctx, NULL, 16), WOLFSPDM_E_INVALID_ARG,
        "NULL certificate");
    ASSERT_EQ(wolfSPDM_SetTrustedCAs(ctx, test_ca_cert_der, 0),
        WOLFSPDM_E_INVALID_ARG, "empty certificate");
    ASSERT_EQ(wolfSPDM_SetTrustedCAs(ctx, test_ca_cert_der,
        WOLFSPDM_MAX_TRUSTED_CA + 1), WOLFSPDM_E_BUFFER_SMALL,
        "certificate too large");


    TEST_CTX_FREE();
    TEST_PASS();
}
#endif /* !WOLFSPDM_NO_CERT */

#if defined(WOLFSPDM_HAVE_MLDSA) && !defined(WOLFSPDM_NO_CHALLENGE)
/* CHALLENGE_AUTH bounds use the negotiated SigLen */
static int test_challenge_auth_mldsa_sigsize(void)
{
    byte req[4 + 32];
    byte auth[4 + WOLFSPDM_HASH_SIZE + 32 + 2 + WOLFSPDM_ECC_SIG_SIZE];
    word32 sigOff = 0;
    TEST_CTX_SETUP_V12();

    printf("test_challenge_auth_mldsa_sigsize...\n");
    XMEMSET(req, 0, sizeof(req));
    req[0] = SPDM_VERSION_12;
    req[1] = SPDM_CHALLENGE;
    XMEMSET(auth, 0, sizeof(auth));
    auth[0] = SPDM_VERSION_12;
    auth[1] = SPDM_CHALLENGE_AUTH;
    XMEMSET(&auth[4], 0xCC, WOLFSPDM_HASH_SIZE);
    XMEMSET(ctx->certChainHash, 0xCC, WOLFSPDM_HASH_SIZE);
    ASSERT_SUCCESS(wolfSPDM_ParseChallengeAuth(ctx, req, sizeof(req), auth,
        sizeof(auth), &sigOff));
    ctx->pqcAsymSel = WOLFSPDM_MLDSA_SETS & (~WOLFSPDM_MLDSA_SETS + 1);
    ASSERT_EQ(wolfSPDM_ParseChallengeAuth(ctx, req, sizeof(req), auth,
        sizeof(auth), &sigOff), WOLFSPDM_E_CHALLENGE,
        "ML-DSA SigLen bounds CHALLENGE_AUTH");

    TEST_CTX_FREE();
    TEST_PASS();
}
#endif

#ifndef WOLFSPDM_NO_HEARTBEAT
static int test_heartbeat_msgs(void)
{
    byte buf[16];
    byte ack[] = {0x12, SPDM_HEARTBEAT_ACK, 0x00, 0x00};
    byte err[] = {0x12, SPDM_ERROR, SPDM_ERROR_BUSY, 0x00};
    word32 bufSz = sizeof(buf);
    TEST_CTX_SETUP_V12();

    printf("test_heartbeat_msgs...\n");
    ASSERT_SUCCESS(wolfSPDM_BuildHeartbeat(ctx, buf, &bufSz));
    ASSERT_EQ(bufSz, 4, "HEARTBEAT should be 4 bytes");
    ASSERT_EQ(buf[1], SPDM_HEARTBEAT, "Code should be 0xE8");
    bufSz = 2;
    ASSERT_EQ(wolfSPDM_BuildHeartbeat(ctx, buf, &bufSz),
        WOLFSPDM_E_BUFFER_SMALL, "Small buffer should fail");

    ASSERT_SUCCESS(wolfSPDM_ParseHeartbeatAck(ctx, ack, sizeof(ack)));
    ASSERT_EQ(wolfSPDM_ParseHeartbeatAck(ctx, err, sizeof(err)),
        WOLFSPDM_E_PEER_ERROR, "ERROR should return PEER_ERROR");
    ASSERT_EQ(wolfSPDM_GetLastPeerError(ctx), SPDM_ERROR_BUSY,
        "Peer error code should be recorded");
    ack[0] = 0x13;
    ASSERT_EQ(wolfSPDM_ParseHeartbeatAck(ctx, ack, sizeof(ack)),
        WOLFSPDM_E_PEER_ERROR, "Version mismatch should fail");
    ASSERT_EQ(wolfSPDM_Heartbeat(ctx), WOLFSPDM_E_NOT_CONNECTED,
        "Heartbeat needs a session");

    TEST_CTX_FREE();
    TEST_PASS();
}
#endif /* !WOLFSPDM_NO_HEARTBEAT */

#ifndef WOLFSPDM_NO_KEY_UPDATE
static int test_key_update_msgs(void)
{
    byte buf[16];
    byte ack[] = {0x12, SPDM_KEY_UPDATE_ACK,
        SPDM_KEY_UPDATE_OP_UPDATE_ALL_KEYS, 0x42};
    word32 bufSz = sizeof(buf);
    byte tag = 0;
    TEST_CTX_SETUP_V12();

    printf("test_key_update_msgs...\n");
    ASSERT_SUCCESS(wolfSPDM_BuildKeyUpdate(ctx, buf, &bufSz,
        SPDM_KEY_UPDATE_OP_UPDATE_ALL_KEYS, &tag));
    ASSERT_EQ(bufSz, 4, "KEY_UPDATE should be 4 bytes");
    ASSERT_EQ(buf[1], SPDM_KEY_UPDATE, "Code should be 0xE9");
    ASSERT_EQ(buf[2], SPDM_KEY_UPDATE_OP_UPDATE_ALL_KEYS, "Operation");
    ASSERT_EQ(buf[3], tag, "Tag should match returned value");
    bufSz = 2;
    ASSERT_EQ(wolfSPDM_BuildKeyUpdate(ctx, buf, &bufSz,
        SPDM_KEY_UPDATE_OP_UPDATE_KEY, &tag), WOLFSPDM_E_BUFFER_SMALL,
        "Small buffer should fail");

    ASSERT_SUCCESS(wolfSPDM_ParseKeyUpdateAck(ctx, ack, sizeof(ack),
        SPDM_KEY_UPDATE_OP_UPDATE_ALL_KEYS, 0x42));
    ASSERT_EQ(wolfSPDM_ParseKeyUpdateAck(ctx, ack, sizeof(ack),
        SPDM_KEY_UPDATE_OP_UPDATE_ALL_KEYS, 0xFF), WOLFSPDM_E_KEY_UPDATE,
        "Mismatched tag should fail");
    ASSERT_EQ(wolfSPDM_ParseKeyUpdateAck(ctx, ack, sizeof(ack),
        SPDM_KEY_UPDATE_OP_UPDATE_KEY, 0x42), WOLFSPDM_E_KEY_UPDATE,
        "Mismatched operation should fail");
    ASSERT_EQ(wolfSPDM_KeyUpdate(ctx, 1), WOLFSPDM_E_NOT_CONNECTED,
        "KeyUpdate needs a session");

    TEST_CTX_FREE();
    TEST_PASS();
}

static int test_derive_updated_keys(void)
{
    byte origReqKey[WOLFSPDM_AEAD_KEY_SIZE];
    byte origRspKey[WOLFSPDM_AEAD_KEY_SIZE];
    TEST_CTX_SETUP_V12();

    printf("test_derive_updated_keys...\n");
    XMEMSET(ctx->reqAppSecret, 0x5A, WOLFSPDM_HASH_SIZE);
    XMEMSET(ctx->rspAppSecret, 0xA5, WOLFSPDM_HASH_SIZE);
    XMEMSET(ctx->reqDataKey, 0x11, WOLFSPDM_AEAD_KEY_SIZE);
    XMEMSET(ctx->rspDataKey, 0x22, WOLFSPDM_AEAD_KEY_SIZE);
    XMEMCPY(origReqKey, ctx->reqDataKey, WOLFSPDM_AEAD_KEY_SIZE);
    XMEMCPY(origRspKey, ctx->rspDataKey, WOLFSPDM_AEAD_KEY_SIZE);

    ASSERT_SUCCESS(wolfSPDM_DeriveUpdatedKeys(ctx, 1));
    ASSERT_NE(memcmp(ctx->reqDataKey, origReqKey, WOLFSPDM_AEAD_KEY_SIZE), 0,
        "Req key should change");
    ASSERT_NE(memcmp(ctx->rspDataKey, origRspKey, WOLFSPDM_AEAD_KEY_SIZE), 0,
        "Rsp key should change");

    XMEMCPY(origReqKey, ctx->reqDataKey, WOLFSPDM_AEAD_KEY_SIZE);
    XMEMCPY(origRspKey, ctx->rspDataKey, WOLFSPDM_AEAD_KEY_SIZE);
    ASSERT_SUCCESS(wolfSPDM_DeriveUpdatedKeys(ctx, 0));
    ASSERT_NE(memcmp(ctx->reqDataKey, origReqKey, WOLFSPDM_AEAD_KEY_SIZE), 0,
        "Req key should change");
    ASSERT_EQ(memcmp(ctx->rspDataKey, origRspKey, WOLFSPDM_AEAD_KEY_SIZE), 0,
        "Rsp key should not change");

    TEST_CTX_FREE();
    TEST_PASS();
}

#endif /* !WOLFSPDM_NO_KEY_UPDATE */

#if (!defined(WOLFSPDM_NO_KEY_UPDATE) || !defined(WOLFSPDM_NO_MEAS) || \
    !defined(WOLFSPDM_NO_CHALLENGE) || !defined(WOLFSPDM_NO_CHUNK)) && \
    !defined(WOLFSPDM_NO_MCTP)
/* Loopback responder: a mirrored context that answers requests over MCTP */
static WOLFSPDM_CTX g_peer;
static int g_peerRejects;
static int g_peerGarble;     /* corrupt the next secured response */
static byte g_peerRejectCode; /* ErrorCode when rejecting, else Busy */
static int g_peerClearReply; /* answer the next secured request in clear */

#ifndef WOLFSPDM_NO_KEY_UPDATE
static int g_peerRejectVerify; /* refuse KEY_UPDATE VerifyNewKey */

static void test_swap(byte* a, byte* b, word32 sz)
{
    word32 i;
    for (i = 0; i < sz; i++) {
        byte t = a[i];
        a[i] = b[i];
        b[i] = t;
    }
}

/* Swap the peer's directions so DeriveUpdatedKeys(peer, 0) rotates the
 * requester-to-responder key */
static void test_peer_swap_dirs(WOLFSPDM_CTX* p)
{
    test_swap(p->reqDataKey, p->rspDataKey, WOLFSPDM_AEAD_KEY_SIZE);
    test_swap(p->reqDataIv, p->rspDataIv, WOLFSPDM_AEAD_IV_SIZE);
    test_swap(p->reqAppSecret, p->rspAppSecret, WOLFSPDM_HASH_SIZE);
}

static void test_peer_key_update(WOLFSPDM_CTX* p, byte op)
{
    if (op == SPDM_KEY_UPDATE_OP_UPDATE_KEY) {
        test_peer_swap_dirs(p);
        wolfSPDM_DeriveUpdatedKeys(p, 0);
        test_peer_swap_dirs(p);
        p->rspSeqNum = 0;
    }
    else if (op == SPDM_KEY_UPDATE_OP_UPDATE_ALL_KEYS) {
        wolfSPDM_DeriveUpdatedKeys(p, 1);
        p->reqSeqNum = 0;
        p->rspSeqNum = 0;
    }
}
#endif /* !WOLFSPDM_NO_KEY_UPDATE */

#if !defined(WOLFSPDM_NO_MEAS) || !defined(WOLFSPDM_NO_CHALLENGE)
static const byte test_vca[] = {
    0x10, 0x84, 0x00, 0x00, 0x10, 0x04, 0x00, 0x00
};
static wc_Sha384 g_peerRun;
static int g_peerRunOpen;
static int g_peerTamper;

static void test_peer_run_reset(void)
{
    if (g_peerRunOpen) {
        wc_Sha384Free(&g_peerRun);
        g_peerRunOpen = 0;
    }
}

/* Extend the peer's running L1/L2 or M1, started at the VCA */
static int test_peer_run_add(const byte* req, word32 reqSz, const byte* rsp,
    word32 rspSz)
{
    int rc = 0;

    if (!g_peerRunOpen) {
        rc = wc_InitSha384(&g_peerRun);
        if (rc == 0) {
            g_peerRunOpen = 1;
            rc = wc_Sha384Update(&g_peerRun, test_vca, sizeof(test_vca));
        }
    }
    if (rc == 0) {
        rc = wc_Sha384Update(&g_peerRun, req, reqSz);
    }
    if (rc == 0) {
        rc = wc_Sha384Update(&g_peerRun, rsp, rspSz);
    }
    return rc;
}

/* Close the run with this exchange and append the leaf-key signature */
static int test_peer_sign(const char* label, word32 labelSz, const byte* req,
    word32 reqSz, byte* rsp, word32* rspSz)
{
    byte digest[WOLFSPDM_HASH_SIZE];
    int rc;

    rc = test_peer_run_add(req, reqSz, rsp, *rspSz);
    if (rc == 0) {
        rc = wc_Sha384Final(&g_peerRun, digest);
    }
    test_peer_run_reset();
    if (rc == 0) {
        rc = wolfSPDM_BuildSignedHash(g_peer.spdmVersion, label, labelSz,
            digest, digest);
    }
    if (rc == 0) {
        rc = test_ecc_sign(&g_peer.rng, test_rsp_leaf_priv,
            test_rsp_leaf_pub, digest, rsp + *rspSz);
    }
    if (rc == 0) {
        if (g_peerTamper) {
            rsp[*rspSz] ^= 0x01;
        }
        *rspSz += WOLFSPDM_ECC_SIG_SIZE;
    }
    return rc;
}

/* Nonce(32) of 0x5A, optional zero summary hash, empty OpaqueData and the
 * 1.3+ RequesterContext echo */
static word32 test_rsp_tail(const byte* req, word32 reqSz, byte* rsp,
    word32 n, word32 summarySz)
{
    XMEMSET(rsp + n, 0x5A, 32);
    n += 32;
    XMEMSET(rsp + n, 0, summarySz + 2);
    n += summarySz + 2;
    if (req[0] >= SPDM_VERSION_13) {
        XMEMCPY(rsp + n, req + reqSz - 8, 8);
        n += 8;
    }
    return n;
}
#endif

#ifndef WOLFSPDM_NO_MEAS
/* One DMTF block: index 1, type 1, value DE AD BE EF */
static const byte test_meas_block[] = {
    0x01, SPDM_MEAS_SPEC_DMTF, 0x07, 0x00, 0x01, 0x04, 0x00,
    0xDE, 0xAD, 0xBE, 0xEF
};

/* Unsigned MEASUREMENTS for req; TOTAL_NUMBER carries no blocks */
static word32 test_meas_rsp(const byte* req, word32 reqSz, byte* rsp)
{
    int all = (req[3] != SPDM_MEAS_OPERATION_TOTAL_NUMBER);
    word32 n = 8;

    rsp[0] = req[0];
    rsp[1] = SPDM_MEASUREMENTS;
    rsp[2] = all ? 0 : 1;
    rsp[3] = 0;
    rsp[4] = all ? 1 : 0;
    rsp[5] = all ? (byte)sizeof(test_meas_block) : 0;
    rsp[6] = 0;
    rsp[7] = 0;
    if (all) {
        XMEMCPY(rsp + n, test_meas_block, sizeof(test_meas_block));
        n += (word32)sizeof(test_meas_block);
    }
    return test_rsp_tail(req, reqSz, rsp, n, 0);
}
#endif

#ifndef WOLFSPDM_NO_CHALLENGE
/* CHALLENGE_AUTH for req up to its signature */
static word32 test_chal_rsp(const WOLFSPDM_CTX* ctx, const byte* req,
    word32 reqSz, byte* rsp)
{
    rsp[0] = req[0];
    rsp[1] = SPDM_CHALLENGE_AUTH;
    rsp[2] = req[2];
    rsp[3] = 0x01;
    XMEMCPY(rsp + 4, ctx->certChainHash, WOLFSPDM_HASH_SIZE);
    return test_rsp_tail(req, reqSz, rsp, 4 + WOLFSPDM_HASH_SIZE,
        (req[3] != SPDM_MEAS_SUMMARY_HASH_NONE) ? WOLFSPDM_HASH_SIZE : 0);
}
#endif

/* The peer's answer to one complete request */
static int test_peer_dispatch(WOLFSPDM_CTX* ctx, WOLFSPDM_CTX* p,
    const byte* req, word32 reqSz, byte* rsp, word32* rspSz)
{
    int rc = 0;

    (void)ctx;
    (void)p;
#ifndef WOLFSPDM_NO_MEAS
    if (req[1] != SPDM_GET_MEASUREMENTS) {
        test_peer_run_reset();
    }
#endif

    rsp[0] = req[0];
    rsp[1] = SPDM_ERROR;
    rsp[2] = SPDM_ERROR_UNSUPPORTED_REQUEST;
    rsp[3] = 0;
    *rspSz = 4;
    if (g_peerRejects) {
        rsp[2] = (g_peerRejectCode != 0) ? g_peerRejectCode :
            SPDM_ERROR_BUSY;
    }
    else if (req[1] == SPDM_END_SESSION) {
        rsp[1] = SPDM_END_SESSION_ACK;
        rsp[2] = 0xA5;
        rsp[3] = 0x5A;
    }
    else if (req[1] == SPDM_VENDOR_DEFINED_REQUEST) {
        /* Echo sized by the request, to drive chunking */
        rsp[1] = 0x7E;
        XMEMCPY(rsp + 2, req + 2, reqSz - 2);
        *rspSz = reqSz;
    }
#ifndef WOLFSPDM_NO_KEY_UPDATE
    else if (req[1] == SPDM_KEY_UPDATE && g_peerRejectVerify &&
            req[2] == SPDM_KEY_UPDATE_OP_VERIFY_NEW_KEY) {
        rsp[2] = SPDM_ERROR_BUSY;
    }
    else if (req[1] == SPDM_KEY_UPDATE) {
        rsp[1] = SPDM_KEY_UPDATE_ACK;
        rsp[2] = req[2];
        rsp[3] = req[3];
        test_peer_key_update(p, req[2]);
    }
#endif
#ifndef WOLFSPDM_NO_HEARTBEAT
    else if (req[1] == SPDM_HEARTBEAT) {
        rsp[1] = SPDM_HEARTBEAT_ACK;
        rsp[2] = 0;
    }
#endif
#ifndef WOLFSPDM_NO_MEAS
    else if (req[1] == SPDM_GET_MEASUREMENTS) {
        *rspSz = test_meas_rsp(req, reqSz, rsp);
        if (req[2] & SPDM_MEAS_REQUEST_SIG_BIT) {
            rc = test_peer_sign("responder-measurements signing", 30,
                req, reqSz, rsp, rspSz);
        }
        else {
            rc = test_peer_run_add(req, reqSz, rsp, *rspSz);
        }
    }
#endif
#ifndef WOLFSPDM_NO_CHALLENGE
    else if (req[1] == SPDM_CHALLENGE) {
        /* No DIGESTS/CERTIFICATE crossed the loopback, so M1 is VCA + C */
        test_peer_run_reset();
        *rspSz = test_chal_rsp(ctx, req, reqSz, rsp);
        rc = test_peer_sign("responder-challenge_auth signing", 32,
            req, reqSz, rsp, rspSz);
    }
#endif
    return rc;
}

#ifndef WOLFSPDM_NO_CHUNK
/* Responder side of CHUNK_SEND and CHUNK_GET, with injectable faults */
enum {
    PEER_FAULT_NONE = 0,
    PEER_FAULT_GET_HANDLE,
    PEER_FAULT_GET_SEQ,
    PEER_FAULT_GET_SIZE,
    PEER_FAULT_GET_NO_LAST,
    PEER_FAULT_GET_EARLY_LAST,
    PEER_FAULT_GET_ERROR,
    PEER_FAULT_GET_TOO_BIG,
    PEER_FAULT_ACK_SEQ,
    PEER_FAULT_ACK_EARLY_ERROR,
    PEER_FAULT_ACK_EXTRA
};
static byte g_peerLarge[1024];      /* response served by CHUNK_GET */
static word32 g_peerLargeSz;
static word32 g_peerLargeOff;
static word32 g_peerGetSeq;
static byte g_peerGetHandle;
static byte g_peerReq[1024];        /* request reassembled from CHUNK_SEND */
static word32 g_peerReqSz;
static word32 g_peerSendSeq;
static word32 g_peerDts;            /* the peer's DataTransferSize */
static word32 g_peerChunkMax;       /* nonzero: always CHUNK_GET, this big */
static int g_peerFault;

static void test_peer_chunk_reset(void)
{
    g_peerLargeSz = 0;
    g_peerLargeOff = 0;
    g_peerGetSeq = 0;
    g_peerReqSz = 0;
    g_peerSendSeq = 0;
    g_peerDts = sizeof(g_peerReq);
    g_peerChunkMax = 0;
    g_peerFault = PEER_FAULT_NONE;
}

static word32 test_seq_sz(const byte* msg)
{
    return (msg[0] >= SPDM_VERSION_14) ? 4 : 2;
}

static word32 test_get_seq(const byte* msg)
{
    return (test_seq_sz(msg) == 4) ? SPDM_Get32LE(msg + 4) :
        SPDM_Get16LE(msg + 4);
}

static void test_set_seq(byte* msg, word32 seq)
{
    if (test_seq_sz(msg) == 4) {
        SPDM_Set32LE(msg + 4, seq);
    }
    else {
        SPDM_Set16LE(msg + 4, (word16)seq);
    }
}

static int test_peer_chunk_get(const byte* req, byte* rsp, word32* rspSz)
{
    word32 seq = test_get_seq(req);
    word32 hdr = (seq == 0) ? 16 : 12;
    word32 room = WOLFSPDM_DATA_TRANSFER_SIZE - hdr;
    word32 size = g_peerLargeSz - g_peerLargeOff;

    if (req[3] != g_peerGetHandle || seq != g_peerGetSeq ||
            g_peerLargeOff >= g_peerLargeSz) {
        return -1;
    }
    if (g_peerFault == PEER_FAULT_GET_ERROR && seq == 1) {
        rsp[0] = req[0];
        rsp[1] = SPDM_ERROR;
        rsp[2] = SPDM_ERROR_UNSPECIFIED;
        rsp[3] = 0;
        *rspSz = 4;
        return 0;
    }
    /* Never past the requester's DataTransferSize */
    if (g_peerChunkMax != 0 && g_peerChunkMax < room) {
        room = g_peerChunkMax;
    }
    if (size > room) {
        size = room;
    }
    XMEMSET(rsp, 0, hdr);
    rsp[0] = req[0];
    rsp[1] = SPDM_CHUNK_RESPONSE;
    rsp[3] = g_peerGetHandle;
    test_set_seq(rsp, seq);
    SPDM_Set32LE(rsp + 8, size);
    if (seq == 0) {
        SPDM_Set32LE(rsp + 12, g_peerLargeSz);
    }
    XMEMCPY(rsp + hdr, g_peerLarge + g_peerLargeOff, size);
    g_peerLargeOff += size;
    g_peerGetSeq++;
    if (g_peerLargeOff == g_peerLargeSz) {
        rsp[2] = SPDM_CHUNK_LAST_CHUNK;
    }
    *rspSz = hdr + size;

    if (g_peerFault == PEER_FAULT_GET_HANDLE) {
        rsp[3] ^= 0x01;
    }
    else if (g_peerFault == PEER_FAULT_GET_SEQ) {
        test_set_seq(rsp, seq + 1);
    }
    else if (g_peerFault == PEER_FAULT_GET_SIZE) {
        SPDM_Set32LE(rsp + 8, size + 1);
    }
    else if (g_peerFault == PEER_FAULT_GET_NO_LAST) {
        rsp[2] = 0;
    }
    else if (g_peerFault == PEER_FAULT_GET_EARLY_LAST) {
        rsp[2] = SPDM_CHUNK_LAST_CHUNK;
    }
    else if (g_peerFault == PEER_FAULT_GET_TOO_BIG && seq == 0) {
        SPDM_Set32LE(rsp + 12, WOLFSPDM_MAX_MSG_SIZE + 1);
    }
    return 0;
}

/* Take one request message: collect CHUNK_SEND pieces, serve CHUNK_GET, and
 * park responses too large for the requester behind ERROR(LargeResponse) */
static int test_peer_chunk(WOLFSPDM_CTX* ctx, WOLFSPDM_CTX* p,
    const byte* req, word32 reqSz, byte* rsp, word32* rspSz)
{
    byte out[1024];
    word32 outSz = 0;
    word32 prefix = 0;
    int rc;

    if (req[1] == SPDM_CHUNK_GET) {
        return test_peer_chunk_get(req, rsp, rspSz);
    }
    if (req[1] == SPDM_CHUNK_SEND) {
        word32 seq = test_get_seq(req);
        word32 hdr = (seq == 0) ? 16 : 12;
        word32 size = SPDM_Get32LE(req + 8);

        if (reqSz > g_peerDts || seq != g_peerSendSeq || hdr + size != reqSz ||
                g_peerReqSz + size > sizeof(g_peerReq)) {
            return -1;
        }
        XMEMCPY(g_peerReq + g_peerReqSz, req + hdr, size);
        g_peerReqSz += size;
        g_peerSendSeq++;

        rsp[0] = req[0];
        rsp[1] = SPDM_CHUNK_SEND_ACK;
        rsp[2] = 0;
        rsp[3] = req[3];
        test_set_seq(rsp, (g_peerFault == PEER_FAULT_ACK_SEQ) ? seq + 1 : seq);
        prefix = 4 + test_seq_sz(req);
        if (g_peerFault == PEER_FAULT_ACK_EARLY_ERROR) {
            rsp[2] = SPDM_CHUNK_EARLY_ERROR;
            rsp[prefix] = req[0];
            rsp[prefix + 1] = SPDM_ERROR;
            rsp[prefix + 2] = SPDM_ERROR_INVALID_REQUEST;
            rsp[prefix + 3] = 0;
            *rspSz = prefix + 4;
            return 0;
        }
        if ((req[2] & SPDM_CHUNK_LAST_CHUNK) == 0) {
            *rspSz = prefix;
            if (g_peerFault == PEER_FAULT_ACK_EXTRA) {
                rsp[prefix] = 0;
                (*rspSz)++;
            }
            return 0;
        }
        /* Last piece: answer the reassembled request */
        req = g_peerReq;
        reqSz = g_peerReqSz;
        g_peerReqSz = 0;
        g_peerSendSeq = 0;
    }

    rc = test_peer_dispatch(ctx, p, req, reqSz, out, &outSz);
    if (rc != 0) {
        return rc;
    }
    if (g_peerChunkMax == 0 && prefix + outSz <= WOLFSPDM_DATA_TRANSFER_SIZE) {
        XMEMCPY(rsp + prefix, out, outSz);
        *rspSz = prefix + outSz;
        return 0;
    }
    rsp[0] = out[0];
    rsp[1] = SPDM_ERROR;
    rsp[3] = 0;
    if ((ctx->rspCaps & SPDM_CAP_CHUNK_CAP) == 0) {
        rsp[2] = SPDM_ERROR_RESPONSE_TOO_LARGE;
        *rspSz = 4;
        return 0;
    }
    XMEMCPY(g_peerLarge, out, outSz);
    g_peerLargeSz = outSz;
    g_peerLargeOff = 0;
    g_peerGetSeq = 0;
    g_peerGetHandle++;
    rsp[2] = SPDM_ERROR_LARGE_RESPONSE;
    rsp[4] = g_peerGetHandle;
    *rspSz = 5;
    return 0;
}
#endif /* !WOLFSPDM_NO_CHUNK */

static int test_peer_io_cb(WOLFSPDM_CTX* ctx, const byte* txBuf, word32 txSz,
    byte* rxBuf, word32* rxSz, void* userCtx)
{
    WOLFSPDM_CTX* p = (WOLFSPDM_CTX*)userCtx;
    byte req[1024];
    byte rsp[1100];
    word32 reqSz = sizeof(req);
    word32 rspSz = 0;
    int clear = (txSz > 0 && txBuf[0] >= 0x10 && txBuf[0] <= 0x1F);
    int rc;

    if (clear && txSz <= sizeof(req)) {
        XMEMCPY(req, txBuf, txSz);
        reqSz = txSz;
    }
    else if (clear ||
            wolfSPDM_DecryptInternal(p, txBuf, txSz, req, &reqSz) != 0) {
        return -1;
    }
    if (reqSz < 4) {
        return -1;
    }
#ifndef WOLFSPDM_NO_CHUNK
    rc = test_peer_chunk(ctx, p, req, reqSz, rsp, &rspSz);
#else
    rc = test_peer_dispatch(ctx, p, req, reqSz, rsp, &rspSz);
#endif
    if (rc != 0) {
        return -1;
    }
    if (clear || g_peerClearReply) {
        g_peerClearReply = 0;
        if (rspSz > *rxSz) {
            return -1;
        }
        XMEMCPY(rxBuf, rsp, rspSz);
        *rxSz = rspSz;
        return 0;
    }
    rc = wolfSPDM_EncryptInternal(p, rsp, rspSz, rxBuf, rxSz);
    if (rc == 0 && g_peerGarble) {
        g_peerGarble = 0;
        rxBuf[*rxSz - 1] ^= 0x01;
    }
    return rc;
}

static void test_session_loopback(WOLFSPDM_CTX* ctx)
{
    WOLFSPDM_CTX* p = &g_peer;

    ctx->spdmVersion = SPDM_VERSION_12;
    ctx->sessionId = 0x00020001;
    ctx->state = WOLFSPDM_STATE_CONNECTED;
    XMEMSET(ctx->reqDataKey, 0x11, WOLFSPDM_AEAD_KEY_SIZE);
    XMEMSET(ctx->rspDataKey, 0x22, WOLFSPDM_AEAD_KEY_SIZE);
    XMEMSET(ctx->reqDataIv, 0x33, WOLFSPDM_AEAD_IV_SIZE);
    XMEMSET(ctx->rspDataIv, 0x44, WOLFSPDM_AEAD_IV_SIZE);
#ifndef WOLFSPDM_NO_KEY_UPDATE
    XMEMSET(ctx->reqAppSecret, 0x55, WOLFSPDM_HASH_SIZE);
    XMEMSET(ctx->rspAppSecret, 0x66, WOLFSPDM_HASH_SIZE);
#endif
#ifndef WOLFSPDM_NO_CERT
    ctx->rspCaps = SPDM_CAP_HBEAT_CAP | SPDM_CAP_KEY_UPD_CAP;
#endif

    wolfSPDM_Init(p);
    p->spdmVersion = ctx->spdmVersion;
    p->sessionId = ctx->sessionId;
    XMEMCPY(p->reqDataKey, ctx->rspDataKey, WOLFSPDM_AEAD_KEY_SIZE);
    XMEMCPY(p->rspDataKey, ctx->reqDataKey, WOLFSPDM_AEAD_KEY_SIZE);
    XMEMCPY(p->reqDataIv, ctx->rspDataIv, WOLFSPDM_AEAD_IV_SIZE);
    XMEMCPY(p->rspDataIv, ctx->reqDataIv, WOLFSPDM_AEAD_IV_SIZE);
#ifndef WOLFSPDM_NO_KEY_UPDATE
    XMEMCPY(p->reqAppSecret, ctx->rspAppSecret, WOLFSPDM_HASH_SIZE);
    XMEMCPY(p->rspAppSecret, ctx->reqAppSecret, WOLFSPDM_HASH_SIZE);
#endif
#if !defined(WOLFSPDM_NO_MEAS) || !defined(WOLFSPDM_NO_CHALLENGE)
    /* The peer signs with the sample leaf key over the shared VCA */
    XMEMCPY(ctx->transcript, test_vca, sizeof(test_vca));
    ctx->transcriptLen = (word32)sizeof(test_vca);
    ctx->vcaLen = ctx->transcriptLen;
    wolfSPDM_SetResponderPubKey(ctx, test_rsp_leaf_pub,
        sizeof(test_rsp_leaf_pub));
    g_peerRunOpen = 0;
    g_peerTamper = 0;
#endif
#ifndef WOLFSPDM_NO_MEAS
    ctx->rspCaps |= SPDM_CAP_MEAS_CAP_SIG;
#endif
#ifndef WOLFSPDM_NO_CHALLENGE
    ctx->rspCaps |= SPDM_CAP_CHAL_CAP;
#endif
#ifndef WOLFSPDM_NO_CHUNK
    /* Chunk whenever a response outgrows our DataTransferSize */
    ctx->rspCaps |= SPDM_CAP_CHUNK_CAP;
    ctx->dataTransferSize = 0;
    ctx->maxSpdmMsgSize = 0;
    test_peer_chunk_reset();
#endif
    g_peerRejects = 0;
    wolfSPDM_SetIO(ctx, test_peer_io_cb, p);
}
static int test_disconnect_reports_peer_error(void)
{
    int rc;
    TEST_CTX_SETUP();

    printf("test_disconnect_reports_peer_error...\n");
    test_session_loopback(ctx);
    g_peerRejects = 1;
    rc = wolfSPDM_Disconnect(ctx);
    g_peerRejects = 0;

    ASSERT_EQ(rc, WOLFSPDM_E_PEER_ERROR, "END_SESSION should report rejection");
    ASSERT_EQ(wolfSPDM_IsConnected(ctx), 0, "Local session should be retired");
    ASSERT_EQ(wolfSPDM_GetLastPeerError(ctx), SPDM_ERROR_BUSY,
        "END_SESSION peer error should survive local teardown");

    wolfSPDM_Free(&g_peer);
    TEST_CTX_FREE();
    TEST_PASS();
}

static int test_disconnect_ignores_reserved_parameters(void)
{
    TEST_CTX_SETUP();

    printf("test_disconnect_ignores_reserved_parameters...\n");
    test_session_loopback(ctx);
    ASSERT_SUCCESS(wolfSPDM_Disconnect(ctx));
    ASSERT_EQ(wolfSPDM_IsConnected(ctx), 0, "Local session should be retired");

    wolfSPDM_Free(&g_peer);
    TEST_CTX_FREE();
    TEST_PASS();
}

#ifndef WOLFSPDM_NO_APP_DATA
static int test_unsolicited_decrypt_error_io(WOLFSPDM_CTX* ctx,
    const byte* txBuf, word32 txSz, byte* rxBuf, word32* rxSz, void* userCtx)
{
    static const byte err[4] = {
        SPDM_VERSION_12, SPDM_ERROR, SPDM_ERROR_DECRYPT_ERROR, 0
    };

    (void)ctx;
    (void)txBuf;
    (void)txSz;
    (void)userCtx;
    return wolfSPDM_EncryptInternal(&g_peer, err, sizeof(err), rxBuf, rxSz);
}
#endif

static int test_session_retired(const WOLFSPDM_CTX* ctx)
{
    static const byte zero[WOLFSPDM_AEAD_KEY_SIZE];

    return ctx->state == WOLFSPDM_STATE_ERROR && ctx->sessionId == 0 &&
        XMEMCMP(ctx->reqDataKey, zero, sizeof(zero)) == 0 &&
        XMEMCMP(ctx->rspDataKey, zero, sizeof(zero)) == 0;
}

/* An authenticated DecryptError ends the session and destroys its keys */
static int test_peer_decrypt_error_ends_session(void)
{
    byte req[8] = { SPDM_VERSION_12, SPDM_VENDOR_DEFINED_REQUEST, 0, 0,
        0, 0, 0, 0 };
    byte rsp[64];
    word32 rspSz;
#ifndef WOLFSPDM_NO_APP_DATA
    byte data[64];
    word32 dataSz = sizeof(data);
#endif
    TEST_CTX_SETUP();

    printf("test_peer_decrypt_error_ends_session...\n");
    test_session_loopback(ctx);
    g_peerRejects = 1;
    rspSz = sizeof(rsp);
    ASSERT_SUCCESS(wolfSPDM_SecuredExchange(ctx, req, sizeof(req), rsp,
        &rspSz));
    ASSERT_EQ(wolfSPDM_IsConnected(ctx), 1, "Busy keeps the session");

    g_peerRejects = 1;
    g_peerRejectCode = SPDM_ERROR_DECRYPT_ERROR;
    rspSz = sizeof(rsp);
    (void)wolfSPDM_SecuredExchange(ctx, req, sizeof(req), rsp, &rspSz);
    g_peerRejects = 0;
    g_peerRejectCode = 0;
    ASSERT_EQ(wolfSPDM_IsConnected(ctx), 0, "DecryptError ends the session");
    TEST_ASSERT(test_session_retired(ctx), "Session keys must be destroyed");
    rspSz = sizeof(rsp);
    ASSERT_EQ(wolfSPDM_SecuredExchange(ctx, req, sizeof(req), rsp, &rspSz),
        WOLFSPDM_E_NOT_CONNECTED, "No exchange after DecryptError");
    wolfSPDM_Free(&g_peer);
    TEST_CTX_FREE();

#ifndef WOLFSPDM_NO_APP_DATA
    ASSERT_SUCCESS(wolfSPDM_Init(ctx));
    test_session_loopback(ctx);
    rspSz = sizeof(rsp);
    ASSERT_SUCCESS(test_unsolicited_decrypt_error_io(ctx, NULL, 0, rsp,
        &rspSz, NULL));
    ASSERT_SUCCESS(wolfSPDM_DecryptMessage(ctx, rsp, rspSz, data, &dataSz));
    TEST_ASSERT(test_session_retired(ctx),
        "DecryptMessage retires the session on authenticated DecryptError");
    wolfSPDM_Free(&g_peer);
    TEST_CTX_FREE();

    ASSERT_SUCCESS(wolfSPDM_Init(ctx));
    test_session_loopback(ctx);
    dataSz = sizeof(data);
    ASSERT_SUCCESS(wolfSPDM_SetIO(ctx, test_unsolicited_decrypt_error_io,
        NULL));
    ASSERT_EQ(wolfSPDM_ReceiveData(ctx, data, &dataSz), WOLFSPDM_E_PEER_ERROR,
        "Unsolicited ERROR");
    ASSERT_EQ(wolfSPDM_IsConnected(ctx), 0,
        "Unsolicited DecryptError ends the session");
    TEST_ASSERT(test_session_retired(ctx), "Session keys must be destroyed");
    wolfSPDM_Free(&g_peer);
    TEST_CTX_FREE();
#endif
    TEST_PASS();
}

/* A cleartext ERROR to a secured request is the responder's rejection */
static int test_secured_clear_error_reply(void)
{
    byte req[8] = { SPDM_VERSION_12, SPDM_VENDOR_DEFINED_REQUEST, 0, 0,
        0, 0, 0, 0 };
    byte rsp[64];
    word32 rspSz = sizeof(rsp);
    int rc;
    TEST_CTX_SETUP();

    printf("test_secured_clear_error_reply...\n");
    test_session_loopback(ctx);
    g_peerRejects = 1;
    g_peerClearReply = 1;
    rc = wolfSPDM_SecuredExchange(ctx, req, sizeof(req), rsp, &rspSz);
    ASSERT_EQ(rc, WOLFSPDM_E_PEER_ERROR, "Secured exchange rejection");
    ASSERT_EQ(wolfSPDM_GetLastPeerError(ctx), SPDM_ERROR_BUSY,
        "Secured exchange rejection code");

    ctx->lastPeerErrorCode = 0;
    ctx->state = WOLFSPDM_STATE_KEY_EX;
    g_peerRejects = 1;
    g_peerClearReply = 1;
    rc = wolfSPDM_Finish(ctx);
    g_peerRejects = 0;
    g_peerClearReply = 0;
    ASSERT_EQ(rc, WOLFSPDM_E_PEER_ERROR, "FINISH rejection");
    ASSERT_EQ(wolfSPDM_GetLastPeerError(ctx), SPDM_ERROR_BUSY,
        "FINISH rejection code");

    wolfSPDM_Free(&g_peer);
    TEST_CTX_FREE();
    TEST_PASS();
}
#endif /* loopback */

#ifndef WOLFSPDM_NO_KEY_UPDATE

#ifndef WOLFSPDM_NO_MCTP
static int test_key_update_loopback(void)
{
    byte reqKey[WOLFSPDM_AEAD_KEY_SIZE];
    byte reqIv[WOLFSPDM_AEAD_IV_SIZE];
    byte rspKey[WOLFSPDM_AEAD_KEY_SIZE];
    word64 reqSeq;
    TEST_CTX_SETUP();

    printf("test_key_update_loopback...\n");
    test_session_loopback(ctx);
#ifndef WOLFSPDM_NO_HEARTBEAT
    ASSERT_SUCCESS(wolfSPDM_Heartbeat(ctx));
#endif

    XMEMCPY(reqKey, ctx->reqDataKey, sizeof(reqKey));
    XMEMCPY(reqIv, ctx->reqDataIv, sizeof(reqIv));
    XMEMCPY(rspKey, ctx->rspDataKey, sizeof(rspKey));
    ASSERT_SUCCESS(wolfSPDM_KeyUpdate(ctx, 0));
    ASSERT_NE(memcmp(reqKey, ctx->reqDataKey, sizeof(reqKey)), 0,
        "UpdateKey should rotate the request key");
    ASSERT_NE(XMEMCMP(reqIv, ctx->reqDataIv, sizeof(reqIv)), 0,
        "UpdateKey should install the new request IV");
    ASSERT_EQ(ctx->reqSeqNum, 1, "VerifyNewKey consumes the first sequence");
    ASSERT_EQ(memcmp(rspKey, ctx->rspDataKey, sizeof(rspKey)), 0,
        "UpdateKey should keep the response key");

    XMEMCPY(reqKey, ctx->reqDataKey, sizeof(reqKey));
    ASSERT_SUCCESS(wolfSPDM_KeyUpdate(ctx, 1));
    ASSERT_NE(memcmp(reqKey, ctx->reqDataKey, sizeof(reqKey)), 0,
        "UpdateAllKeys should rotate the request key");
    ASSERT_NE(memcmp(rspKey, ctx->rspDataKey, sizeof(rspKey)), 0,
        "UpdateAllKeys should rotate the response key");

    /* A rejected update keeps the keys and never reuses a sequence number */
    g_peerRejects = 1;
    XMEMCPY(reqKey, ctx->reqDataKey, sizeof(reqKey));
    XMEMCPY(rspKey, ctx->rspDataKey, sizeof(rspKey));
    reqSeq = ctx->reqSeqNum;
    ASSERT_EQ(wolfSPDM_KeyUpdate(ctx, 1), WOLFSPDM_E_PEER_ERROR,
        "Rejected UpdateAllKeys should fail");
    ASSERT_EQ(ctx->reqSeqNum, reqSeq + 1, "Sequence must advance");
    ASSERT_EQ(wolfSPDM_KeyUpdate(ctx, 0), WOLFSPDM_E_PEER_ERROR,
        "Rejected UpdateKey should fail");
    ctx->lastPeerErrorCode = 0;
    g_peerClearReply = 1;
    reqSeq = ctx->reqSeqNum;
    ASSERT_EQ(wolfSPDM_KeyUpdate(ctx, 1), WOLFSPDM_E_PEER_ERROR,
        "Cleartext rejection of UpdateAllKeys");
    ASSERT_EQ(wolfSPDM_GetLastPeerError(ctx), SPDM_ERROR_BUSY,
        "Cleartext KEY_UPDATE rejection code");
    ASSERT_EQ(ctx->reqSeqNum, reqSeq + 1, "Request sequence must advance");
    ASSERT_EQ(memcmp(reqKey, ctx->reqDataKey, sizeof(reqKey)), 0,
        "Rejected update should keep the request key");
    ASSERT_EQ(memcmp(rspKey, ctx->rspDataKey, sizeof(rspKey)), 0,
        "Rejected update should keep the response key");
    g_peerRejects = 0;
    ASSERT_SUCCESS(wolfSPDM_KeyUpdate(ctx, 1));

    /* An ACK that authenticates under neither key set rotates nothing */
    XMEMCPY(reqKey, ctx->reqDataKey, sizeof(reqKey));
    XMEMCPY(rspKey, ctx->rspDataKey, sizeof(rspKey));
    reqSeq = ctx->reqSeqNum;
    g_peerGarble = 1;
    TEST_ASSERT(wolfSPDM_KeyUpdate(ctx, 1) != WOLFSPDM_SUCCESS,
        "Corrupt UpdateAllKeys ACK should fail");
    ASSERT_EQ(memcmp(reqKey, ctx->reqDataKey, sizeof(reqKey)), 0,
        "Corrupt ACK keeps the request key");
    ASSERT_EQ(memcmp(rspKey, ctx->rspDataKey, sizeof(rspKey)), 0,
        "Corrupt ACK keeps the response key");
    ASSERT_EQ(ctx->reqSeqNum, reqSeq + 1, "Sequence kept past the request");

#ifndef WOLFSPDM_NO_CERT
    ctx->rspCaps = 0;
    ASSERT_EQ(wolfSPDM_KeyUpdate(ctx, 1), WOLFSPDM_E_CAPS_MISMATCH,
        "Responder without KEY_UPD_CAP should be refused");
#endif

    wolfSPDM_Free(&g_peer);
    TEST_CTX_FREE();
    TEST_PASS();
}

/* A failed VerifyNewKey ends the session rather than leaving it half-updated */
static int test_key_update_verify_failure(void)
{
    int rc;
    TEST_CTX_SETUP();

    printf("test_key_update_verify_failure...\n");
    test_session_loopback(ctx);
    g_peerRejectVerify = 1;
    rc = wolfSPDM_KeyUpdate(ctx, 0);
    g_peerRejectVerify = 0;
    ASSERT_EQ(rc, WOLFSPDM_E_PEER_ERROR, "VerifyNewKey rejection");
    ASSERT_EQ(wolfSPDM_IsConnected(ctx), 0, "Unverified key ends the session");
    TEST_ASSERT(test_session_retired(ctx), "Session keys must be destroyed");
    TEST_ASSERT(wolfSPDM_KeyUpdate(ctx, 0) != WOLFSPDM_SUCCESS,
        "No fresh update on a session with an unverified key");

    wolfSPDM_Free(&g_peer);
    TEST_CTX_FREE();
    TEST_PASS();
}
#endif
#endif /* !WOLFSPDM_NO_KEY_UPDATE */

#ifndef WOLFSPDM_NO_MEAS
static int test_measurements_msgs(void)
{
    static const byte zeroContext[8];
    byte req[64];
    byte rsp[256];
    byte err[] = {0x12, SPDM_ERROR, SPDM_ERROR_BUSY, 0, 0, 0, 0, 0};
    word32 reqSz = sizeof(req);
    word32 n;
    word32 sigOff = 0;
    TEST_CTX_SETUP_V12();

    printf("test_measurements_msgs...\n");
    ASSERT_SUCCESS(wolfSPDM_BuildGetMeasurements(ctx, req, &reqSz,
        SPDM_MEAS_OPERATION_ALL, 1));
    ASSERT_EQ(reqSz, 37, "1.2 signed request is 37 bytes");
    ASSERT_EQ(req[2], SPDM_MEAS_REQUEST_SIG_BIT, "Signature bit");
    ctx->spdmVersion = SPDM_VERSION_13;
    reqSz = sizeof(req);
    ASSERT_SUCCESS(wolfSPDM_BuildGetMeasurements(ctx, req, &reqSz,
        SPDM_MEAS_OPERATION_ALL, 0));
    ASSERT_EQ(reqSz, 12, "1.3 unsigned request carries RequesterContext");
    ASSERT_EQ(XMEMCMP(&req[4], zeroContext, sizeof(zeroContext)), 0,
        "Unsigned request has no application context");
    reqSz = 44;
    ASSERT_EQ(wolfSPDM_BuildGetMeasurements(ctx, req, &reqSz,
        SPDM_MEAS_OPERATION_ALL, 1), WOLFSPDM_E_BUFFER_SMALL,
        "1.3 signed request needs 45 bytes");

    ctx->spdmVersion = SPDM_VERSION_14;
    reqSz = sizeof(req);
    ASSERT_SUCCESS(wolfSPDM_BuildGetMeasurements(ctx, req, &reqSz,
        SPDM_MEAS_OPERATION_ALL, 1));
    ASSERT_EQ(reqSz, 45, "1.4 signed request carries RequesterContext");
    ASSERT_EQ(XMEMCMP(&req[37], zeroContext, sizeof(zeroContext)), 0,
        "Signed request has no application context");

    /* 1.3 unsigned response echoing the RequesterContext */
    ctx->spdmVersion = SPDM_VERSION_13;
    reqSz = sizeof(req);
    ASSERT_SUCCESS(wolfSPDM_BuildGetMeasurements(ctx, req, &reqSz,
        SPDM_MEAS_OPERATION_ALL, 0));
    n = test_meas_rsp(req, reqSz, rsp);
    ASSERT_SUCCESS(wolfSPDM_ParseMeasurements(ctx, req, reqSz, rsp, n,
        &sigOff));
    ASSERT_EQ(sigOff, n, "Unsigned response has no signature");
    rsp[n] = 0;
    ASSERT_EQ(wolfSPDM_ParseMeasurements(ctx, req, reqSz, rsp, n + 1,
        &sigOff), WOLFSPDM_E_MEASUREMENT, "Trailing byte");
    rsp[n - 1] ^= 0xFF;
    ASSERT_EQ(wolfSPDM_ParseMeasurements(ctx, req, reqSz, rsp, n, &sigOff),
        WOLFSPDM_E_MEASUREMENT, "RequesterContext echo mismatch");
    rsp[n - 1] ^= 0xFF;
    rsp[4] = 2;
    ASSERT_EQ(wolfSPDM_ParseMeasurements(ctx, req, reqSz, rsp, n, &sigOff),
        WOLFSPDM_E_MEASUREMENT, "Block count must fill the record");
    rsp[4] = 1;
    rsp[6] = 0x10;
    ASSERT_EQ(wolfSPDM_ParseMeasurements(ctx, req, reqSz, rsp, n, &sigOff),
        WOLFSPDM_E_MEASUREMENT, "Record longer than the response");
    rsp[6] = 0;
    ASSERT_EQ(wolfSPDM_ParseMeasurements(ctx, req, reqSz, rsp, n - 1,
        &sigOff), WOLFSPDM_E_MEASUREMENT, "Truncated tail");
    ASSERT_EQ(wolfSPDM_ParseMeasurements(ctx, req, reqSz, err, sizeof(err),
        &sigOff), WOLFSPDM_E_PEER_ERROR, "ERROR response");
    ASSERT_EQ(wolfSPDM_GetMeasurements(ctx, SPDM_MEAS_OPERATION_ALL, 0),
        WOLFSPDM_E_NOT_CONNECTED, "Measurements need a session");

    TEST_CTX_FREE();
    TEST_PASS();
}

static int test_measurements_loopback(void)
{
    static const byte expect[] = {0xDE, 0xAD, 0xBE, 0xEF};
    byte idx = 0;
    byte type = 0;
    byte val[16];
    word32 valSz = sizeof(val);
#ifndef WOLFSPDM_NO_APP_DATA
    byte vdReq[8] = { SPDM_VERSION_12, SPDM_VENDOR_DEFINED_REQUEST, 0, 0,
        0, 0, 0, 0 };
    byte enc[256];
    byte rx[256];
    byte plain[64];
    word32 encSz;
    word32 rxSz;
    word32 plainSz;
#endif
    TEST_CTX_SETUP();

    printf("test_measurements_loopback...\n");
    test_session_loopback(ctx);

    ASSERT_SUCCESS(wolfSPDM_GetMeasurements(ctx, SPDM_MEAS_OPERATION_ALL, 1));
    ASSERT_EQ(wolfSPDM_GetMeasurementCount(ctx), 1, "One block");
    ASSERT_SUCCESS(wolfSPDM_GetMeasurementBlock(ctx, 0, &idx, &type, val,
        &valSz));
    ASSERT_EQ(idx, 1, "Block index");
    ASSERT_EQ(type, 1, "DMTF value type");
    ASSERT_EQ(valSz, 4, "Value size");
    ASSERT_EQ(memcmp(val, expect, sizeof(expect)), 0, "Value");
    valSz = 2;
    ASSERT_EQ(wolfSPDM_GetMeasurementBlock(ctx, 0, &idx, &type, val, &valSz),
        WOLFSPDM_E_BUFFER_SMALL, "Small value buffer");
    ASSERT_EQ(valSz, 4, "Needed size reported");
    valSz = 0;
    ASSERT_EQ(wolfSPDM_GetMeasurementBlock(ctx, 0, NULL, NULL, NULL, &valSz),
        WOLFSPDM_E_BUFFER_SMALL, "Size query");
    ASSERT_EQ(valSz, 4, "Size query result");
    valSz = sizeof(val);
    ASSERT_EQ(wolfSPDM_GetMeasurementBlock(ctx, 1, &idx, &type, val, &valSz),
        WOLFSPDM_E_INVALID_ARG, "Block out of range");

    /* Unsigned exchanges before a signed one are part of its L1/L2 */
    ASSERT_SUCCESS(wolfSPDM_GetMeasurements(ctx,
        SPDM_MEAS_OPERATION_TOTAL_NUMBER, 0));
    ASSERT_EQ(wolfSPDM_GetMeasurementCount(ctx), 0, "TOTAL_NUMBER has none");
    ASSERT_SUCCESS(wolfSPDM_GetMeasurements(ctx, SPDM_MEAS_OPERATION_ALL, 0));
    ASSERT_SUCCESS(wolfSPDM_GetMeasurements(ctx, SPDM_MEAS_OPERATION_ALL, 1));
#ifndef WOLFSPDM_NO_HEARTBEAT
    /* Any other request restarts L1/L2 on both sides */
    ASSERT_SUCCESS(wolfSPDM_GetMeasurements(ctx, SPDM_MEAS_OPERATION_ALL, 0));
    ASSERT_SUCCESS(wolfSPDM_Heartbeat(ctx));
    ASSERT_SUCCESS(wolfSPDM_GetMeasurements(ctx, SPDM_MEAS_OPERATION_ALL, 1));
#endif
#ifndef WOLFSPDM_NO_KEY_UPDATE
    /* A rejected KEY_UPDATE still reached the responder */
    ASSERT_SUCCESS(wolfSPDM_GetMeasurements(ctx, SPDM_MEAS_OPERATION_ALL, 0));
    g_peerRejects = 1;
    TEST_ASSERT(wolfSPDM_KeyUpdate(ctx, 0) != WOLFSPDM_SUCCESS,
        "Rejected KEY_UPDATE");
    g_peerRejects = 0;
    ASSERT_SUCCESS(wolfSPDM_GetMeasurements(ctx, SPDM_MEAS_OPERATION_ALL, 1));
#endif
#ifndef WOLFSPDM_NO_APP_DATA
    /* So does a request the caller seals and carries itself */
    ASSERT_SUCCESS(wolfSPDM_GetMeasurements(ctx, SPDM_MEAS_OPERATION_ALL, 0));
    encSz = sizeof(enc);
    ASSERT_SUCCESS(wolfSPDM_EncryptMessage(ctx, vdReq, sizeof(vdReq), enc,
        &encSz));
    rxSz = sizeof(rx);
    ASSERT_SUCCESS(test_peer_io_cb(ctx, enc, encSz, rx, &rxSz, &g_peer));
    plainSz = sizeof(plain);
    ASSERT_SUCCESS(wolfSPDM_DecryptMessage(ctx, rx, rxSz, plain, &plainSz));
    ASSERT_SUCCESS(wolfSPDM_GetMeasurements(ctx, SPDM_MEAS_OPERATION_ALL, 1));
#endif

    g_peerTamper = 1;
    ASSERT_EQ(wolfSPDM_GetMeasurements(ctx, SPDM_MEAS_OPERATION_ALL, 1),
        WOLFSPDM_E_BAD_SIGNATURE, "Tampered signature");
    ASSERT_EQ(wolfSPDM_GetMeasurementCount(ctx), 0,
        "A failed fetch exposes no blocks");
    g_peerTamper = 0;
    ASSERT_SUCCESS(wolfSPDM_GetMeasurements(ctx, SPDM_MEAS_OPERATION_ALL, 1));

    ctx->rspCaps &= ~(word32)SPDM_CAP_MEAS_CAP_SIG;
    ASSERT_EQ(wolfSPDM_GetMeasurements(ctx, SPDM_MEAS_OPERATION_ALL, 1),
        WOLFSPDM_E_CAPS_MISMATCH, "Responder without MEAS_CAP");

    wolfSPDM_Free(&g_peer);
    TEST_CTX_FREE();
    TEST_PASS();
}
#endif /* !WOLFSPDM_NO_MEAS */

#ifndef WOLFSPDM_NO_CHALLENGE
static int test_challenge_msgs(void)
{
    static const byte zeroContext[8];
    byte req[64];
    byte rsp[256];
    word32 reqSz = sizeof(req);
    word32 n;
    word32 sigOff = 0;
    TEST_CTX_SETUP_V12();

    printf("test_challenge_msgs...\n");
    ASSERT_SUCCESS(wolfSPDM_BuildChallenge(ctx, req, &reqSz, 0,
        SPDM_MEAS_SUMMARY_HASH_NONE));
    ASSERT_EQ(reqSz, 36, "1.2 CHALLENGE is 36 bytes");
    reqSz = sizeof(req);
    ASSERT_EQ(wolfSPDM_BuildChallenge(ctx, req, &reqSz, 8,
        SPDM_MEAS_SUMMARY_HASH_NONE), WOLFSPDM_E_INVALID_ARG, "Slot 8");
    ctx->spdmVersion = SPDM_VERSION_13;
    reqSz = 43;
    ASSERT_EQ(wolfSPDM_BuildChallenge(ctx, req, &reqSz, 0,
        SPDM_MEAS_SUMMARY_HASH_NONE), WOLFSPDM_E_BUFFER_SMALL,
        "1.3 CHALLENGE needs 44 bytes");

    reqSz = sizeof(req);
    ASSERT_SUCCESS(wolfSPDM_BuildChallenge(ctx, req, &reqSz, 0,
        SPDM_MEAS_SUMMARY_HASH_TCB));
    ASSERT_EQ(XMEMCMP(&req[36], zeroContext, sizeof(zeroContext)), 0,
        "Challenge has no application context");
    XMEMSET(ctx->certChainHash, 0xC7, WOLFSPDM_HASH_SIZE);
    n = test_chal_rsp(ctx, req, reqSz, rsp);
    XMEMSET(rsp + n, 0, WOLFSPDM_ECC_SIG_SIZE);
    ASSERT_SUCCESS(wolfSPDM_ParseChallengeAuth(ctx, req, reqSz, rsp,
        n + WOLFSPDM_ECC_SIG_SIZE, &sigOff));
    ASSERT_EQ(sigOff, n, "Signature follows the RequesterContext");
    ASSERT_EQ(wolfSPDM_ParseChallengeAuth(ctx, req, reqSz, rsp, n, &sigOff),
        WOLFSPDM_E_CHALLENGE, "Missing signature");
    rsp[n - 1] ^= 0xFF;
    ASSERT_EQ(wolfSPDM_ParseChallengeAuth(ctx, req, reqSz, rsp,
        n + WOLFSPDM_ECC_SIG_SIZE, &sigOff), WOLFSPDM_E_CHALLENGE,
        "RequesterContext echo mismatch");
    rsp[n - 1] ^= 0xFF;
    rsp[2] = 1;
    ASSERT_EQ(wolfSPDM_ParseChallengeAuth(ctx, req, reqSz, rsp,
        n + WOLFSPDM_ECC_SIG_SIZE, &sigOff), WOLFSPDM_E_CHALLENGE,
        "Slot echo mismatch");
    rsp[2] = 0;
    rsp[4] ^= 0x01;
    ASSERT_EQ(wolfSPDM_ParseChallengeAuth(ctx, req, reqSz, rsp,
        n + WOLFSPDM_ECC_SIG_SIZE, &sigOff), WOLFSPDM_E_CHALLENGE,
        "CertChainHash mismatch");
    rsp[4] ^= 0x01;
    req[3] = SPDM_MEAS_SUMMARY_HASH_NONE;
    ASSERT_EQ(wolfSPDM_ParseChallengeAuth(ctx, req, reqSz, rsp,
        n + WOLFSPDM_ECC_SIG_SIZE, &sigOff), WOLFSPDM_E_CHALLENGE,
        "Summary hash present without being requested");

    TEST_CTX_FREE();
    TEST_PASS();
}

static int test_challenge_loopback(void)
{
    TEST_CTX_SETUP();

    printf("test_challenge_loopback...\n");
    test_session_loopback(ctx);
    ASSERT_SUCCESS(test_load_sample_chain(ctx));
    ASSERT_SUCCESS(wolfSPDM_Sha384Hash(ctx->certChainHash, ctx->certChain,
        ctx->certChainLen, NULL, 0, NULL, 0));
    ASSERT_SUCCESS(wolfSPDM_SetTrustedCAs(ctx, test_ca_cert_der,
        sizeof(test_ca_cert_der)));
    ASSERT_EQ(wolfSPDM_Challenge(ctx, 0, SPDM_MEAS_SUMMARY_HASH_NONE),
        WOLFSPDM_E_BAD_STATE, "M1 starts at NEGOTIATE_ALGORITHMS");
    ASSERT_SUCCESS(wolfSPDM_M1Start(ctx));

    ctx->rspCaps &= ~(word32)(SPDM_CAP_MEAS_CAP_NO_SIG |
        SPDM_CAP_MEAS_CAP_SIG);
    ASSERT_EQ(wolfSPDM_Challenge(ctx, 0, SPDM_MEAS_SUMMARY_HASH_ALL),
        WOLFSPDM_E_CAPS_MISMATCH, "Summary requires measurement capability");
    ASSERT_SUCCESS(wolfSPDM_Challenge(ctx, 0, SPDM_MEAS_SUMMARY_HASH_NONE));
    ctx->rspCaps |= SPDM_CAP_MEAS_CAP_NO_SIG;
    ASSERT_EQ(wolfSPDM_Challenge(ctx, 0, 0x02), WOLFSPDM_E_INVALID_ARG,
        "Reserved measurement summary type");
    ASSERT_SUCCESS(wolfSPDM_Challenge(ctx, 0, SPDM_MEAS_SUMMARY_HASH_ALL));
    ASSERT_EQ(wolfSPDM_Challenge(ctx, 1, SPDM_MEAS_SUMMARY_HASH_NONE),
        WOLFSPDM_E_BAD_STATE, "No chain held for slot 1");

    g_peerTamper = 1;
    ASSERT_EQ(wolfSPDM_Challenge(ctx, 0, SPDM_MEAS_SUMMARY_HASH_NONE),
        WOLFSPDM_E_BAD_SIGNATURE, "Tampered signature");
    g_peerTamper = 0;

    ASSERT_SUCCESS(wolfSPDM_M1Start(ctx));
    ctx->rspCaps &= ~(word32)SPDM_CAP_CHAL_CAP;
    ASSERT_EQ(wolfSPDM_Challenge(ctx, 0, SPDM_MEAS_SUMMARY_HASH_NONE),
        WOLFSPDM_E_CAPS_MISMATCH, "Responder without CHAL_CAP");

    wolfSPDM_Free(&g_peer);
    TEST_CTX_FREE();
    TEST_PASS();
}
#endif /* !WOLFSPDM_NO_CHALLENGE */

#ifndef WOLFSPDM_NO_CHUNK
/* Send a len-byte VENDOR_DEFINED request the peer echoes; -100 on a bad echo */
static int test_chunk_echo(WOLFSPDM_CTX* ctx, int secured, word32 len)
{
    byte req[600];
    byte rsp[700];
    word32 rspSz = sizeof(rsp);
    word32 i;
    int rc;

    req[0] = ctx->spdmVersion;
    req[1] = SPDM_VENDOR_DEFINED_REQUEST;
    for (i = 2; i < len; i++) {
        req[i] = (byte)(i * 7);
    }
    if (secured) {
        rc = wolfSPDM_SecuredExchange(ctx, req, len, rsp, &rspSz);
    }
    else {
        rc = wolfSPDM_ClearExchange(ctx, req, len, rsp, &rspSz);
    }
    if (rc == 0 && (rspSz != len || rsp[1] != 0x7E ||
            memcmp(rsp + 2, req + 2, len - 2) != 0)) {
        rc = -100;
    }
    return rc;
}

static int test_chunk_fault(WOLFSPDM_CTX* ctx, int fault)
{
    int rc;

    test_peer_chunk_reset();
    g_peerDts = 48;
    g_peerChunkMax = 40;
    g_peerFault = fault;
    rc = test_chunk_echo(ctx, 0, 300);
    test_peer_chunk_reset();
    g_peerDts = 48;
    return rc;
}

static int test_chunk_transfers(void)
{
    byte req[300];
    byte rsp[64];
    word32 rspSz = sizeof(rsp);
    TEST_CTX_SETUP();

    printf("test_chunk_transfers...\n");
    test_session_loopback(ctx);
    ctx->dataTransferSize = 48;
    ctx->maxSpdmMsgSize = 4096;
    g_peerDts = 48;

    /* CHUNK_SEND, response in the last CHUNK_SEND_ACK when it fits */
    ASSERT_SUCCESS(test_chunk_echo(ctx, 0, 300));
    ASSERT_SUCCESS(test_chunk_echo(ctx, 1, 300));
    ASSERT_SUCCESS(test_chunk_echo(ctx, 1, 48));

    /* Responses fetched with CHUNK_GET, after CHUNK_SEND or on their own */
    g_peerChunkMax = 40;
    ASSERT_SUCCESS(test_chunk_echo(ctx, 0, 300));
    ASSERT_SUCCESS(test_chunk_echo(ctx, 1, 300));
    ASSERT_SUCCESS(test_chunk_echo(ctx, 0, 20));
    ASSERT_SUCCESS(test_chunk_echo(ctx, 1, 20));

    /* 1.4 carries 32-bit chunk sequence numbers */
    ctx->spdmVersion = SPDM_VERSION_14;
    g_peer.spdmVersion = SPDM_VERSION_14;
    ASSERT_SUCCESS(test_chunk_echo(ctx, 0, 300));
    ASSERT_SUCCESS(test_chunk_echo(ctx, 1, 300));
    ctx->spdmVersion = SPDM_VERSION_12;
    g_peer.spdmVersion = SPDM_VERSION_12;

    ASSERT_EQ(test_chunk_fault(ctx, PEER_FAULT_GET_HANDLE), WOLFSPDM_E_CHUNK,
        "CHUNK_RESPONSE with another handle");
    ASSERT_EQ(test_chunk_fault(ctx, PEER_FAULT_GET_SEQ), WOLFSPDM_E_CHUNK,
        "CHUNK_RESPONSE out of sequence");
    ASSERT_EQ(test_chunk_fault(ctx, PEER_FAULT_GET_SIZE), WOLFSPDM_E_CHUNK,
        "ChunkSize past the message");
    ASSERT_EQ(test_chunk_fault(ctx, PEER_FAULT_GET_NO_LAST), WOLFSPDM_E_CHUNK,
        "Complete message without LastChunk");
    ASSERT_EQ(test_chunk_fault(ctx, PEER_FAULT_GET_EARLY_LAST),
        WOLFSPDM_E_CHUNK, "LastChunk before the message is complete");
    ASSERT_EQ(test_chunk_fault(ctx, PEER_FAULT_GET_ERROR),
        WOLFSPDM_E_PEER_ERROR, "ERROR during CHUNK_GET");
    ASSERT_EQ(wolfSPDM_GetLastPeerError(ctx), SPDM_ERROR_UNSPECIFIED,
        "ERROR code recorded");
    ASSERT_EQ(test_chunk_fault(ctx, PEER_FAULT_GET_TOO_BIG),
        WOLFSPDM_E_BUFFER_SMALL, "LargeMessageSize above MaxSPDMmsgSize");
    ASSERT_EQ(test_chunk_fault(ctx, PEER_FAULT_ACK_SEQ), WOLFSPDM_E_CHUNK,
        "CHUNK_SEND_ACK out of sequence");
    ASSERT_EQ(test_chunk_fault(ctx, PEER_FAULT_ACK_EARLY_ERROR),
        WOLFSPDM_E_PEER_ERROR, "Early error in CHUNK_SEND_ACK");
    ASSERT_EQ(wolfSPDM_GetLastPeerError(ctx), SPDM_ERROR_INVALID_REQUEST,
        "Early error code recorded");
    ASSERT_EQ(test_chunk_fault(ctx, PEER_FAULT_ACK_EXTRA), WOLFSPDM_E_CHUNK,
        "Response data in a non-final CHUNK_SEND_ACK");

    /* The reassembled response must fit the caller */
    g_peerChunkMax = 40;
    XMEMSET(req, 0x33, sizeof(req));
    req[0] = ctx->spdmVersion;
    req[1] = SPDM_VENDOR_DEFINED_REQUEST;
    ASSERT_EQ(wolfSPDM_ChunkExchange(ctx, 0, req, sizeof(req), rsp, &rspSz),
        WOLFSPDM_E_BUFFER_SMALL, "Response larger than the caller buffer");
    test_peer_chunk_reset();
    g_peerDts = 48;

    /* Requests above the responder's MaxSPDMmsgSize are not sent */
    ctx->maxSpdmMsgSize = 100;
    ASSERT_EQ(test_chunk_echo(ctx, 0, 300), WOLFSPDM_E_BUFFER_SMALL,
        "Request above MaxSPDMmsgSize");
    ctx->maxSpdmMsgSize = 4096;

#if WOLFSPDM_DATA_TRANSFER_SIZE >= 300
    /* Without CHUNK_CAP every message goes whole, within the responder DTS */
    ctx->rspCaps &= ~(word32)SPDM_CAP_CHUNK_CAP;
    ctx->dataTransferSize = 200;
    ASSERT_EQ(test_chunk_echo(ctx, 0, 300), WOLFSPDM_E_BUFFER_SMALL,
        "Unchunked request above the responder DTS");
    g_peerDts = sizeof(g_peerReq);
    ctx->dataTransferSize = g_peerDts;
    ASSERT_SUCCESS(test_chunk_echo(ctx, 0, 300));
    ASSERT_SUCCESS(test_chunk_echo(ctx, 1, 300));
#endif

    wolfSPDM_Free(&g_peer);
    TEST_CTX_FREE();
    TEST_PASS();
}
#endif /* !WOLFSPDM_NO_CHUNK */

int main(void)
{
#if !defined(WOLFSPDM_NO_CERT) && !defined(NO_ASN_TIME) && \
    !defined(NO_ASN_TIME_CHECK)
    ASSERT_SUCCESS(wc_SetTimeCb(test_certificate_clock));
#endif
#if defined(WC_RNG_SEED_CB) && defined(HAVE_HASHDRBG)
    ASSERT_SUCCESS(wc_SetSeed_Cb(wc_GenerateSeed));
#endif
    printf("===========================================\n");
    printf("wolfSPDM Unit Tests\n");
    printf("===========================================\n\n");

    /* Context tests */
#ifdef WOLFSPDM_DYNAMIC_MEMORY
    test_context_new_free();
#endif
    test_context_init();
    test_context_static_alloc();
    test_context_set_io();

    /* Transcript tests */
    test_transcript_add_reset();
    test_transcript_hash();

    /* Crypto tests */
    test_random_generation();
    test_ephemeral_key_generation();
#if FIPS_VERSION_GE(5,1) && !defined(WOLFSSL_FIPS_DEV_NO_POST)
    test_private_key_lock_balance();
#endif

    /* KDF tests */
    test_hkdf_expand_label();
    test_compute_verify_data();

    /* Message builder tests */
    test_build_get_version();
    test_build_end_session();

    /* Error tests */
    test_check_error();
    test_response_version_matches();
    test_error_strings();

    /* Multi-version tests */
    test_kdf_version_prefix();
    test_hmac_mismatch_negative();
    test_transcript_overflow();
    test_version_fallback();

    /* Session state tests */
    test_session_state();

    /* Security tests */
    test_mitm_signature_rejected();
    test_key_exchange_rsp_hmac_check();
    test_invalid_curve_point();
    test_extract_ecc_point();
#ifdef WOLFSPDM_TCG
    test_tcg_fips_indicator_tracks_response();
    test_tcg_get_pub_key_preserves_pin();
    test_tcg_get_pub_key_discovery_is_not_trusted();
    test_tcg_get_pub_key_negotiates_version();
    test_tcg_get_pub_key_version_failure();
    test_tcg_vca_reports_peer_error();
    test_tcg_secured_vendor_reports_peer_error();
    test_tcg_clear_vendor_ack();
    test_tcg_secured_vendor_ack();
    test_tcg_record_padding();
    test_tcg_connect_requires_responder_key();
    test_tcg_underflow();
#endif
#ifdef WOLFSPDM_NATIONS
    test_nations_mode();
    test_nations_psk_set();
    test_nations_psk_kdf();
    test_nations_psk_message_format();
#endif
#ifdef WOLFSPDM_INFINEON
    test_infineon_get_status();
    test_infineon_set_only_mode();
#endif
#ifndef WOLFSPDM_NO_MCTP
    test_decrypt_overflow();
#endif
    test_oob_read_error();
    test_constant_time_hmac();
    test_setdebug_truncation();
    test_key_zeroing();

    /* ----- NEW COVERAGE TESTS ----- */

    /* Public API coverage */
#ifdef WOLFSPDM_MUTUAL_AUTH
    test_set_requester_key_pair();
#endif
    test_connect_null_args();
    test_get_version_no_io();
#ifndef WOLFSPDM_NO_MCTP
    test_get_version_restarts_connection();
    test_get_version_accepts_minimum_transfer();
#endif
    test_key_exchange_no_io();
    test_key_exchange_preserves_transcript_on_io_failure();
    test_finish_no_io();
    test_finish_preserves_transcript_on_io_failure();
    test_secured_exchange_null_args();
    test_disconnect_states();

#ifdef WOLFSPDM_TCG
    /* TCG message framing */
    test_build_tcg_clear_message();
    test_parse_tcg_clear_message();
    test_build_vendor_defined();
    test_parse_vendor_defined();
    test_vendor_defined_roundtrip();
    test_tcg_get_pub_key_null_args();
    test_tcg_give_pub_key_null_args();
    test_set_requester_key_tpmt();
    test_connect_tcg_null_args();
#endif
#ifdef WOLFSPDM_NUVOTON
    test_nuvoton_get_status_null_args();
    test_nuvoton_set_only_mode_null_args();
#endif
#ifdef WOLFSPDM_NATIONS
    test_nations_get_status_null_args();
    test_nations_get_status_pending_disable();
    test_nations_set_only_mode_null_args();
    test_nations_psk_set_null_args();
    test_nations_psk_clear_null_args();
    test_nations_psk_clear_vca_null_args();
#endif
#ifdef WOLFSPDM_PSK
    test_parse_psk_exchange_rsp_null_args();
    test_parse_psk_exchange_rsp_hmac_check();
    test_build_psk_finish_null_args();
    test_build_psk_finish_format();
    test_parse_psk_finish_rsp();
    test_psk_finish_v14_opaque();
    test_connect_psk_null_args();
#endif

    /* Internal crypto */
    test_sha384_hash();
    test_export_ephemeral_pub_key();
#ifdef WOLFSPDM_MUTUAL_AUTH
    test_sign_hash_null_args();
#endif
    test_verify_signature_null_args();
#if defined(WOLFSPDM_MUTUAL_AUTH) && defined(ECC_TIMING_RESISTANT)
    test_sign_verify_roundtrip();
#endif

    /* Internal KDF */
    test_derive_handshake_keys();
    test_derive_from_handshake_secret();
    test_derive_app_data_keys();

    /* Internal message building */
    test_build_key_exchange_null_args();
#ifndef WOLFSPDM_NO_MCTP
    test_build_key_exchange_format();
#ifndef WOLFSPDM_NO_CERT
    test_build_key_exchange_pinned_slot();
#endif
#endif
    test_build_key_exchange_mode_opaque();
    test_build_finish_null_args();
    test_build_finish_format();

    /* Internal encrypt/decrypt */
    test_encrypt_internal_null_args();
#ifndef WOLFSPDM_NO_MCTP
    test_encrypt_decrypt_roundtrip();
#endif
#ifndef WOLFSPDM_NO_MCTP
    test_decrypt_rejects_wrong_mctp_type();
#endif
#ifndef WOLFSPDM_NO_MCTP
    test_decrypt_mctp_random_padding();
#endif
#ifndef WOLFSPDM_NO_CERT
    test_parse_capabilities();
    test_negotiate_algorithms_roundtrip();
    test_parse_certificate();
    test_mutual_auth_rejected_in_standard_mode();
    test_validate_cert_chain();
#if !defined(NO_ASN_TIME) && !defined(NO_ASN_TIME_CHECK)
    test_certificate_validity();
#endif
    test_get_certificate_portions();
#ifdef WOLFSPDM_TCG
    test_tcg_requires_explicit_responder_pin();
#endif
#ifndef WOLFSPDM_NO_MCTP
    test_standard_connect_releases_session();
#endif
    test_clear_exchange_dts();
#endif
#if defined(WOLFSPDM_HAVE_MLDSA) || defined(WOLFSPDM_HAVE_MLKEM)
    test_negotiate_algorithms_pqc();
#endif
#ifdef WOLFSPDM_HAVE_MLDSA
#ifndef WOLFSSL_MLDSA_VERIFY_ONLY
    test_mldsa_verify();
#endif
    test_key_exchange_rsp_mldsa_sigsize();
#ifndef WOLFSSL_NO_ML_DSA_44
    test_validate_cert_chain_mldsa();
#endif
#endif
#if defined(WOLFSPDM_HAVE_MLKEM) && !defined(WOLFSSL_MLKEM_NO_ENCAPSULATE) && \
    defined(WOLFSSL_WC_ML_KEM_768)
    test_mlkem_key_exchange();
#endif
#ifndef WOLFSPDM_NO_CERT
    test_standard_request_fields();
#endif
#if defined(WOLFSPDM_HAVE_MLDSA) && !defined(WOLFSPDM_NO_CHALLENGE)
    test_challenge_auth_mldsa_sigsize();
#endif
#ifndef WOLFSPDM_NO_MCTP
    test_secured_record_edges();
#endif
    test_version_and_finish_14();
#ifdef WOLFSPDM_TCG
    test_encrypt_decrypt_roundtrip_tcg();
#endif
#if WOLFSPDM_XFER_MSG_SIZE + 3 + WOLFSPDM_AEAD_TAG_SIZE > 0xFFFF
    test_secured_record_length_limit();
#endif
#ifndef WOLFSPDM_NO_APP_DATA
    test_app_data();
    test_app_data_secured_type();
#endif
#ifndef WOLFSPDM_NO_HEARTBEAT
    test_heartbeat_msgs();
#endif
#if (!defined(WOLFSPDM_NO_KEY_UPDATE) || !defined(WOLFSPDM_NO_MEAS) || \
    !defined(WOLFSPDM_NO_CHALLENGE) || !defined(WOLFSPDM_NO_CHUNK)) && \
    !defined(WOLFSPDM_NO_MCTP)
    test_disconnect_reports_peer_error();
    test_disconnect_ignores_reserved_parameters();
    test_peer_decrypt_error_ends_session();
    test_secured_clear_error_reply();
#endif
#ifndef WOLFSPDM_NO_KEY_UPDATE
    test_key_update_msgs();
    test_derive_updated_keys();
#ifndef WOLFSPDM_NO_MCTP
    test_key_update_loopback();
    test_key_update_verify_failure();
#endif
#endif
#ifndef WOLFSPDM_NO_MEAS
    test_measurements_msgs();
    test_measurements_loopback();
#endif
#ifndef WOLFSPDM_NO_CHALLENGE
    test_challenge_msgs();
    test_challenge_loopback();
#endif
#ifndef WOLFSPDM_NO_CHUNK
    test_chunk_transfers();
#endif

#ifdef WOLFSPDM_RESPONDER
    test_responder_init_free();
    test_responder_setmode_rejects_both_off();
    test_responder_no_plaintext_bypass();
#ifdef WOLFSPDM_TCG
    test_responder_no_clear_tpm2_cmd();
    test_responder_secured_requires_session();
    test_responder_get_version_reserved();
    test_responder_reset_clears_version();
#ifdef WOLFSPDM_NATIONS
    test_responder_pre_negotiation_status_version();
    test_responder_psk_replace_guard();
    test_responder_configured_psk();
#endif
    test_responder_identity_roundtrip(0);
    test_responder_identity_roundtrip(1);
    test_responder_key_exchange_envelope();
    test_responder_failed_handshake_cleanup();
    test_tcg_mode_connect_roundtrip();
#endif
#if defined(WOLFSPDM_PSK) && defined(WOLFSPDM_TCG)
#ifdef WOLFSPDM_NATIONS
    test_responder_psk_clear_retires_session();
#endif
    test_responder_psk_roundtrip();
    test_psk_exchange_without_responder_context();
#endif
#endif

    printf("\n===========================================\n");
    printf("Results: %d passed, %d failed\n", g_testsPassed, g_testsFailed);
    printf("===========================================\n");

    return (g_testsFailed == 0) ? 0 : 1;
}
