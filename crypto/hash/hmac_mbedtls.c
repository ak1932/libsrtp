/*
 * hmac_mbedtls.c
 *
 * Implementation of hmac srtp_auth_type_t that leverages Mbedtls
 *
 * YongCheng Yang
 */
/*
 *
 * Copyright(c) 2013-2017, Cisco Systems, Inc.
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *
 *   Redistributions of source code must retain the above copyright
 *   notice, this list of conditions and the following disclaimer.
 *
 *   Redistributions in binary form must reproduce the above
 *   copyright notice, this list of conditions and the following
 *   disclaimer in the documentation and/or other materials provided
 *   with the distribution.
 *
 *   Neither the name of the Cisco Systems, Inc. nor the names of its
 *   contributors may be used to endorse or promote products derived
 *   from this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
 * "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
 * LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS
 * FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
 * COPYRIGHT HOLDERS OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT,
 * INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
 * (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
 * SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT,
 * STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED
 * OF THE POSSIBILITY OF SUCH DAMAGE.
 *
 */

#ifdef HAVE_CONFIG_H
#include <config.h>
#endif

#include "auth.h"
#include "alloc.h"
#include "err.h" /* for srtp_debug */
#include "auth_test_cases.h"
#include <psa/crypto.h>
#include <string.h>

/*
 * HMAC-SHA1 (RFC 2104): the SHA-1 states after K ^ ipad and K ^ opad are
 * hashed once per key and cloned per packet. Each auth context keeps both
 * for its life, which assumes the PSA driver can hold many hash operations.
 */
#define SRTP_HMAC_SHA1_BLOCK_SIZE 64 /* SHA-1 input block, bytes */
#define SRTP_HMAC_IPAD 0x36          /* RFC 2104 inner pad byte */
#define SRTP_HMAC_OPAD 0x5c          /* RFC 2104 outer pad byte */

typedef struct {
    psa_hash_operation_t inner_base;
    psa_hash_operation_t outer_base;
    psa_hash_operation_t work; /* per packet: inner hash, then outer */
    int work_started;          /* work holds this packet's inner hash */
} psa_hmac_ctx_t;

static void srtp_hmac_psa_abort_all(psa_hmac_ctx_t *state)
{
    psa_hash_abort(&state->inner_base);
    psa_hash_abort(&state->outer_base);
    psa_hash_abort(&state->work);
    state->work_started = 0;
}

/* Start this packet's inner hash from inner_base */
static srtp_err_status_t srtp_hmac_psa_begin(psa_hmac_ctx_t *state)
{
    psa_hash_abort(&state->work); /* idempotent, safe on first use */
    state->work = psa_hash_operation_init();
    state->work_started = 0;
    if (psa_hash_clone(&state->inner_base, &state->work) != PSA_SUCCESS) {
        psa_hash_abort(&state->work);
        return srtp_err_status_auth_fail;
    }
    state->work_started = 1;
    return srtp_err_status_ok;
}

/* Start `op` as SHA-1 over one block of (key_block ^ pad_byte) */
static psa_status_t srtp_hmac_psa_hash_pad(
    psa_hash_operation_t *op,
    const uint8_t key_block[SRTP_HMAC_SHA1_BLOCK_SIZE],
    uint8_t pad_byte)
{
    uint8_t padded[SRTP_HMAC_SHA1_BLOCK_SIZE];
    psa_status_t status;
    size_t i;

    for (i = 0; i < SRTP_HMAC_SHA1_BLOCK_SIZE; i++) {
        padded[i] = key_block[i] ^ pad_byte;
    }
    status = psa_hash_setup(op, PSA_ALG_SHA_1);
    if (status == PSA_SUCCESS) {
        status = psa_hash_update(op, padded, sizeof(padded));
    }
    octet_string_set_to_zero(padded, sizeof(padded));
    return status;
}

#define SHA1_DIGEST_SIZE 20

/* the debug module for authentiation */

srtp_debug_module_t srtp_mod_hmac = {
    false,               /* debugging is off by default */
    "hmac sha-1 mbedtls" /* printable name for module   */
};

static srtp_err_status_t srtp_hmac_mbedtls_alloc(srtp_auth_t **a,
                                                 size_t key_len,
                                                 size_t out_len)
{
    extern const srtp_auth_type_t srtp_hmac;

    debug_print(srtp_mod_hmac, "allocating auth func with key length %zu",
                key_len);
    debug_print(srtp_mod_hmac, "                          tag length %zu",
                out_len);

    /* check output length - should be less than 20 bytes */
    if (out_len > SHA1_DIGEST_SIZE) {
        return srtp_err_status_bad_param;
    }

    *a = (srtp_auth_t *)srtp_crypto_alloc(sizeof(srtp_auth_t));
    if (*a == NULL) {
        return srtp_err_status_alloc_fail;
    }
    // allocate the buffer of mbedtls context.
    (*a)->state = srtp_crypto_alloc(sizeof(psa_hmac_ctx_t));

    if ((*a)->state == NULL) {
        srtp_crypto_free(*a);
        *a = NULL;
        return srtp_err_status_alloc_fail;
    }

    ((psa_hmac_ctx_t *)((*a)->state))->inner_base = psa_hash_operation_init();
    ((psa_hmac_ctx_t *)((*a)->state))->outer_base = psa_hash_operation_init();
    ((psa_hmac_ctx_t *)((*a)->state))->work = psa_hash_operation_init();

    /* set pointers */
    (*a)->type = &srtp_hmac;
    (*a)->out_len = out_len;
    (*a)->key_len = key_len;
    (*a)->prefix_len = 0;

    return srtp_err_status_ok;
}

static srtp_err_status_t srtp_hmac_mbedtls_dealloc(srtp_auth_t *a)
{
    psa_hmac_ctx_t *hmac_ctx;
    hmac_ctx = (psa_hmac_ctx_t *)a->state;

    srtp_hmac_psa_abort_all(hmac_ctx);
    /* the base states are derived from the key */
    octet_string_set_to_zero(hmac_ctx, sizeof(psa_hmac_ctx_t));
    srtp_crypto_free(hmac_ctx);
    /* zeroize entire state*/
    octet_string_set_to_zero(a, sizeof(srtp_auth_t));

    /* free memory */
    srtp_crypto_free(a);

    return srtp_err_status_ok;
}

static srtp_err_status_t srtp_hmac_mbedtls_start(void *statev)
{
    return srtp_hmac_psa_begin((psa_hmac_ctx_t *)statev);
}

static srtp_err_status_t srtp_hmac_mbedtls_init(void *statev,
                                                const uint8_t *key,
                                                size_t key_len)
{
    psa_hmac_ctx_t *state = (psa_hmac_ctx_t *)statev;
    uint8_t key_block[SRTP_HMAC_SHA1_BLOCK_SIZE];
    size_t key_size = 0;
    psa_status_t status = PSA_SUCCESS;

    if (key_len == 0) {
        return srtp_err_status_auth_fail; /* as the PSA HMAC key import did */
    }

    srtp_hmac_psa_abort_all(state);
    state->inner_base = psa_hash_operation_init();
    state->outer_base = psa_hash_operation_init();
    state->work = psa_hash_operation_init();

    /* K: hashed if longer than a block, then zero-padded. The digest has
     * its own buffer, as PSA may write all of the output buffer. */
    memset(key_block, 0, sizeof(key_block));
    if (key_len > SRTP_HMAC_SHA1_BLOCK_SIZE) {
        uint8_t digest[SHA1_DIGEST_SIZE];

        status = psa_hash_compute(PSA_ALG_SHA_1, key, key_len, digest,
                                  sizeof(digest), &key_size);
        if (status != PSA_SUCCESS || key_size != sizeof(digest)) {
            octet_string_set_to_zero(digest, sizeof(digest));
            goto fail;
        }
        memcpy(key_block, digest, sizeof(digest));
        octet_string_set_to_zero(digest, sizeof(digest));
    } else if (key_len > 0) {
        memcpy(key_block, key, key_len);
    }

    status =
        srtp_hmac_psa_hash_pad(&state->inner_base, key_block, SRTP_HMAC_IPAD);
    if (status != PSA_SUCCESS) {
        goto fail;
    }
    status =
        srtp_hmac_psa_hash_pad(&state->outer_base, key_block, SRTP_HMAC_OPAD);
    if (status != PSA_SUCCESS) {
        goto fail;
    }
    octet_string_set_to_zero(key_block, sizeof(key_block));

    /* this packet's hash starts in start() or the first update()/compute() */
    return srtp_err_status_ok;

fail:
    octet_string_set_to_zero(key_block, sizeof(key_block));
    srtp_hmac_psa_abort_all(state);
    debug_print(srtp_mod_hmac, "SHA-1 setup for the HMAC key failed: %d",
                (int)status);
    return srtp_err_status_auth_fail;
}

static srtp_err_status_t srtp_hmac_mbedtls_update(void *statev,
                                                  const uint8_t *message,
                                                  size_t msg_octets)
{
    psa_hmac_ctx_t *state = (psa_hmac_ctx_t *)statev;

    debug_print(srtp_mod_hmac, "input: %s",
                srtp_octet_string_hex_string(message, msg_octets));

    if (!state->work_started &&
        srtp_hmac_psa_begin(state) != srtp_err_status_ok) {
        return srtp_err_status_auth_fail;
    }
    if (psa_hash_update(&state->work, message, msg_octets) != PSA_SUCCESS) {
        psa_hash_abort(&state->work);
        state->work_started = 0;
        return srtp_err_status_auth_fail;
    }

    return srtp_err_status_ok;
}

static srtp_err_status_t srtp_hmac_mbedtls_compute(void *statev,
                                                   const uint8_t *message,
                                                   size_t msg_octets,
                                                   size_t tag_len,
                                                   uint8_t *result)
{
    psa_hmac_ctx_t *state = (psa_hmac_ctx_t *)statev;

    uint8_t hash_value[SHA1_DIGEST_SIZE];
    size_t i;

    /* check tag length, return error if we can't provide the value expected */
    if (tag_len > SHA1_DIGEST_SIZE) {
        return srtp_err_status_bad_param;
    }

    {
        uint8_t inner[SHA1_DIGEST_SIZE];
        size_t out_len = 0;
        psa_status_t status;

        if (!state->work_started &&
            srtp_hmac_psa_begin(state) != srtp_err_status_ok) {
            return srtp_err_status_auth_fail;
        }
        state->work_started = 0; /* consumed below */

        /* inner = SHA-1((K ^ ipad) || message) */
        status = psa_hash_update(&state->work, message, msg_octets);
        if (status == PSA_SUCCESS) {
            status =
                psa_hash_finish(&state->work, inner, sizeof(inner), &out_len);
        }
        if (status != PSA_SUCCESS || out_len != sizeof(inner)) {
            psa_hash_abort(&state->work);
            return srtp_err_status_auth_fail;
        }

        /* tag = SHA-1((K ^ opad) || inner), in work: finish left it free */
        status = psa_hash_clone(&state->outer_base, &state->work);
        if (status == PSA_SUCCESS) {
            status = psa_hash_update(&state->work, inner, sizeof(inner));
        }
        if (status == PSA_SUCCESS) {
            status = psa_hash_finish(&state->work, hash_value,
                                     sizeof(hash_value), &out_len);
        }
        octet_string_set_to_zero(inner, sizeof(inner));
        if (status != PSA_SUCCESS || out_len != sizeof(hash_value)) {
            psa_hash_abort(&state->work);
            return srtp_err_status_auth_fail;
        }
    }

    /* copy hash_value to *result */
    for (i = 0; i < tag_len; i++) {
        result[i] = hash_value[i];
    }

    debug_print(srtp_mod_hmac, "output: %s",
                srtp_octet_string_hex_string(hash_value, tag_len));

    return srtp_err_status_ok;
}

/* end test case 0 */

static const char srtp_hmac_mbedtls_description[] =
    "hmac sha-1 authentication function using mbedtls";

/* RFC 2202 test case 6: a key longer than a block (hmac.c takes at most 20) */
#define SRTP_HMAC_RFC2202_LONG_KEY_LEN 80
/* clang-format off */
static const uint8_t srtp_hmac_long_key_case_key[SRTP_HMAC_RFC2202_LONG_KEY_LEN] = {
    0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
    0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
    0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
    0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
    0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
    0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
    0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
    0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa
};
static const uint8_t srtp_hmac_long_key_case_data[] =
    "Test Using Larger Than Block-Size Key - Hash Key First";
static const uint8_t srtp_hmac_long_key_case_tag[SHA1_DIGEST_SIZE] = {
    0xaa, 0x4a, 0xe5, 0xe1, 0x52, 0x72, 0xd0, 0x0e, 0x95, 0x70,
    0x56, 0x37, 0xce, 0x8a, 0x3b, 0x55, 0xed, 0x40, 0x21, 0x12
};
/* clang-format on */

static const srtp_auth_test_case_t srtp_hmac_long_key_test_case = {
    sizeof(srtp_hmac_long_key_case_key),      /* octets in key */
    srtp_hmac_long_key_case_key,              /* key */
    sizeof(srtp_hmac_long_key_case_data) - 1, /* octets in data (no NUL) */
    srtp_hmac_long_key_case_data,             /* data */
    sizeof(srtp_hmac_long_key_case_tag),      /* octets in tag */
    srtp_hmac_long_key_case_tag,              /* tag */
    &srtp_hmac_test_case_0                    /* next test case */
};

/*
 * srtp_auth_type_t hmac is the hmac metaobject
 */

const srtp_auth_type_t srtp_hmac = {
    srtp_hmac_mbedtls_alloc,       /* */
    srtp_hmac_mbedtls_dealloc,     /* */
    srtp_hmac_mbedtls_init,        /* */
    srtp_hmac_mbedtls_compute,     /* */
    srtp_hmac_mbedtls_update,      /* */
    srtp_hmac_mbedtls_start,       /* */
    srtp_hmac_mbedtls_description, /* */
    &srtp_hmac_long_key_test_case, /* */
    SRTP_HMAC_SHA1                 /* */
};
