#define MBEDTLS_ALLOW_PRIVATE_ACCESS

#include "myvu_crypto.h"

#include "mbedtls/ecdh.h"
#include "mbedtls/pk.h"
#include "mbedtls/aes.h"
#include "mbedtls/gcm.h"
#include "mbedtls/entropy.h"
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/error.h"
#include "esp_random.h"
#include "esp_log.h"
#include <cstring>

static const char* TAG = "myvu_crypto";

namespace myvu {

static size_t pkcs7_pad(const uint8_t* data, size_t len, uint8_t* out, size_t out_max) {
    size_t pad_len = 16 - (len % 16);
    size_t total = len + pad_len;
    if (total > out_max) return 0;
    memcpy(out, data, len);
    memset(out + len, pad_len, pad_len);
    return total;
}

static size_t pkcs7_unpad(const uint8_t* data, size_t len) {
    if (len == 0) return 0;
    uint8_t pad = data[len - 1];
    if (pad < 1 || pad > 16) return len;
    for (size_t i = len - pad; i < len; i++) {
        if (data[i] != pad) return len;
    }
    return len - pad;
}

bool crypto_generate_keypair(ECDHKeyPair* kp) {
    mbedtls_ecp_group grp;
    mbedtls_ecp_point Q;
    mbedtls_mpi d;
    mbedtls_entropy_context entropy;
    mbedtls_ctr_drbg_context ctr_drbg;
    int ret;

    mbedtls_ecp_group_init(&grp);
    mbedtls_ecp_point_init(&Q);
    mbedtls_mpi_init(&d);
    mbedtls_entropy_init(&entropy);
    mbedtls_ctr_drbg_init(&ctr_drbg);

    ret = mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256R1);
    if (ret != 0) {
        ESP_LOGE(TAG, "ECP group load failed: -0x%04x", -ret);
        goto cleanup;
    }

    ret = mbedtls_ctr_drbg_seed(&ctr_drbg, mbedtls_entropy_func, &entropy,
                                (const uint8_t*)"myvu", 4);
    if (ret != 0) {
        ESP_LOGE(TAG, "DRBG seed failed: -0x%04x", -ret);
        goto cleanup;
    }

    ret = mbedtls_ecp_gen_keypair(&grp, &d, &Q,
                                   mbedtls_ctr_drbg_random, &ctr_drbg);
    if (ret != 0) {
        ESP_LOGE(TAG, "ECP gen keypair failed: -0x%04x", -ret);
        goto cleanup;
    }

    ret = mbedtls_mpi_write_binary(&d, kp->priv_key, 32);
    if (ret != 0) {
        ESP_LOGE(TAG, "Private key export failed: -0x%04x", -ret);
        goto cleanup;
    }

    {
        mbedtls_pk_context pk;
        mbedtls_pk_init(&pk);

        ret = mbedtls_pk_setup(&pk, mbedtls_pk_info_from_type(MBEDTLS_PK_ECKEY));
        if (ret != 0) {
            ESP_LOGE(TAG, "PK setup failed: -0x%04x", -ret);
            mbedtls_pk_free(&pk);
            goto cleanup;
        }

        mbedtls_ecp_keypair* ecp = mbedtls_pk_ec(pk);

        mbedtls_ecp_group_copy(&ecp->grp, &grp);
        mbedtls_mpi_copy(&ecp->d, &d);
        mbedtls_ecp_copy(&ecp->Q, &Q);

        uint8_t tmp_buf[256];
        ret = mbedtls_pk_write_pubkey_der(&pk, tmp_buf, sizeof(tmp_buf));
        mbedtls_pk_free(&pk);

        if (ret < 0) {
            ESP_LOGE(TAG, "PK write pubkey der failed: -0x%04x", -ret);
            goto cleanup;
        }

        size_t der_len = ret;
        if (der_len > SPKI_DER_SIZE) {
            ESP_LOGE(TAG, "SPKI DER too large: %d", (int)der_len);
            goto cleanup;
        }
        memcpy(kp->pub_spki_der, tmp_buf + sizeof(tmp_buf) - der_len, der_len);
        kp->pub_spki_len = der_len;
    }

    ESP_LOGI(TAG, "Keypair generated (SPKI DER %d bytes)", (int)kp->pub_spki_len);
    mbedtls_ecp_group_free(&grp);
    mbedtls_ecp_point_free(&Q);
    mbedtls_mpi_free(&d);
    mbedtls_ctr_drbg_free(&ctr_drbg);
    mbedtls_entropy_free(&entropy);
    return true;

cleanup:
    mbedtls_ecp_group_free(&grp);
    mbedtls_ecp_point_free(&Q);
    mbedtls_mpi_free(&d);
    mbedtls_ctr_drbg_free(&ctr_drbg);
    mbedtls_entropy_free(&entropy);
    return false;
}

bool crypto_ecdh_shared_secret(const uint8_t* peer_spki_der, size_t peer_spki_len,
                               const uint8_t* priv_key,
                               uint8_t* shared_secret) {
    mbedtls_pk_context peer_pk;
    mbedtls_pk_context our_pk;
    mbedtls_ecdh_context ecdh_ctx;
    mbedtls_entropy_context entropy;
    mbedtls_ctr_drbg_context ctr_drbg;
    int ret;
    size_t olen = 0;

    mbedtls_pk_init(&peer_pk);
    mbedtls_pk_init(&our_pk);
    mbedtls_ecdh_init(&ecdh_ctx);
    mbedtls_entropy_init(&entropy);
    mbedtls_ctr_drbg_init(&ctr_drbg);

    ret = mbedtls_ctr_drbg_seed(&ctr_drbg, mbedtls_entropy_func, &entropy,
                                (const uint8_t*)"myvu", 4);
    if (ret != 0) {
        ESP_LOGE(TAG, "DRBG seed failed: -0x%04x", -ret);
        goto cleanup;
    }

    // Parse peer's public key from SPKI DER
    ret = mbedtls_pk_parse_public_key(&peer_pk, peer_spki_der, peer_spki_len);
    if (ret != 0) {
        ESP_LOGE(TAG, "Parse peer pubkey failed: -0x%04x", -ret);
        goto cleanup;
    }

    // Build our keypair from raw private key bytes
    ret = mbedtls_pk_setup(&our_pk, mbedtls_pk_info_from_type(MBEDTLS_PK_ECKEY));
    if (ret != 0) {
        ESP_LOGE(TAG, "PK setup our key failed: -0x%04x", -ret);
        goto cleanup;
    }

    {
        mbedtls_ecp_keypair* our_ecp = mbedtls_pk_ec(our_pk);

        ret = mbedtls_ecp_group_load(&our_ecp->grp, MBEDTLS_ECP_DP_SECP256R1);
        if (ret != 0) {
            ESP_LOGE(TAG, "Group load failed: -0x%04x", -ret);
            goto cleanup;
        }

        ret = mbedtls_mpi_read_binary(&our_ecp->d, priv_key, 32);
        if (ret != 0) {
            ESP_LOGE(TAG, "Read privkey failed: -0x%04x", -ret);
            goto cleanup;
        }

        // Compute our public key: Q = d * G
        ret = mbedtls_ecp_mul(&our_ecp->grp, &our_ecp->Q,
                               &our_ecp->d, &our_ecp->grp.G,
                               mbedtls_ctr_drbg_random, &ctr_drbg);
        if (ret != 0) {
            ESP_LOGE(TAG, "ECP mul (pubkey compute) failed: -0x%04x", -ret);
            goto cleanup;
        }
    }

    // Set up ECDH using get_params (public API, no struct internals)
    ret = mbedtls_ecdh_setup(&ecdh_ctx, MBEDTLS_ECP_DP_SECP256R1);
    if (ret != 0) {
        ESP_LOGE(TAG, "ECDH setup failed: -0x%04x", -ret);
        goto cleanup;
    }

    {
        mbedtls_ecp_keypair* our_ecp = mbedtls_pk_ec(our_pk);
        ret = mbedtls_ecdh_get_params(&ecdh_ctx, our_ecp, MBEDTLS_ECDH_OURS);
        if (ret != 0) {
            ESP_LOGE(TAG, "ECDH get_params OURS failed: -0x%04x", -ret);
            goto cleanup;
        }
    }

    {
        mbedtls_ecp_keypair* peer_ecp = mbedtls_pk_ec(peer_pk);
        ret = mbedtls_ecdh_get_params(&ecdh_ctx, peer_ecp, MBEDTLS_ECDH_THEIRS);
        if (ret != 0) {
            ESP_LOGE(TAG, "ECDH get_params THEIRS failed: -0x%04x", -ret);
            goto cleanup;
        }
    }

    ret = mbedtls_ecdh_calc_secret(&ecdh_ctx, &olen, shared_secret, SHARED_SECRET_SIZE,
                                    mbedtls_ctr_drbg_random, &ctr_drbg);
    if (ret != 0) {
        ESP_LOGE(TAG, "ECDH calc secret failed: -0x%04x", -ret);
        goto cleanup;
    }

    ESP_LOGI(TAG, "Shared secret derived (%d bytes)", (int)olen);

    mbedtls_ecdh_free(&ecdh_ctx);
    mbedtls_pk_free(&our_pk);
    mbedtls_pk_free(&peer_pk);
    mbedtls_ctr_drbg_free(&ctr_drbg);
    mbedtls_entropy_free(&entropy);
    return true;

cleanup:
    mbedtls_ecdh_free(&ecdh_ctx);
    mbedtls_pk_free(&our_pk);
    mbedtls_pk_free(&peer_pk);
    mbedtls_ctr_drbg_free(&ctr_drbg);
    mbedtls_entropy_free(&entropy);
    return false;
}

void crypto_generate_iv(uint8_t* iv_out) {
    uint8_t rand_bytes[8];
    esp_fill_random(rand_bytes, sizeof(rand_bytes));
    static const char hex[] = "0123456789abcdef";
    for (int i = 0; i < 8; i++) {
        iv_out[i * 2]     = hex[(rand_bytes[i] >> 4) & 0x0F];
        iv_out[i * 2 + 1] = hex[rand_bytes[i] & 0x0F];
    }
}

size_t crypto_aes_encrypt(const uint8_t* input, size_t input_len,
                          uint8_t* out, size_t out_max,
                          const uint8_t* key, const uint8_t* iv, int mode) {
    if (mode == AES_MODE_CBC) {
        uint8_t padded[1024];
        size_t padded_len = pkcs7_pad(input, input_len, padded, sizeof(padded));
        if (padded_len == 0) return 0;
        if (padded_len > out_max) return 0;

        mbedtls_aes_context aes_ctx;
        mbedtls_aes_init(&aes_ctx);
        int ret = mbedtls_aes_setkey_enc(&aes_ctx, key, 256);
        if (ret != 0) { mbedtls_aes_free(&aes_ctx); return 0; }
        uint8_t iv_copy[16];
        memcpy(iv_copy, iv, 16);
        ret = mbedtls_aes_crypt_cbc(&aes_ctx, MBEDTLS_AES_ENCRYPT, padded_len,
                                     iv_copy, padded, out);
        mbedtls_aes_free(&aes_ctx);
        return (ret == 0) ? padded_len : 0;
    }

    if (mode == AES_MODE_CTR) {
        if (input_len > out_max) return 0;
        mbedtls_aes_context aes_ctx;
        mbedtls_aes_init(&aes_ctx);
        int ret = mbedtls_aes_setkey_enc(&aes_ctx, key, 256);
        if (ret != 0) { mbedtls_aes_free(&aes_ctx); return 0; }
        size_t nc_off = 0;
        uint8_t nonce_counter[16];
        uint8_t stream_block[16];
        memcpy(nonce_counter, iv, 16);
        ret = mbedtls_aes_crypt_ctr(&aes_ctx, input_len, &nc_off, nonce_counter,
                                     stream_block, input, out);
        mbedtls_aes_free(&aes_ctx);
        return (ret == 0) ? input_len : 0;
    }

    if (mode == AES_MODE_GCM) {
        if (input_len + 16 > out_max) return 0;
        mbedtls_gcm_context gcm_ctx;
        mbedtls_gcm_init(&gcm_ctx);
        int ret = mbedtls_gcm_setkey(&gcm_ctx, MBEDTLS_CIPHER_ID_AES, key, 256);
        if (ret != 0) { mbedtls_gcm_free(&gcm_ctx); return 0; }
        uint8_t tag[16];
        ret = mbedtls_gcm_crypt_and_tag(&gcm_ctx, MBEDTLS_GCM_ENCRYPT, input_len,
                                         iv, 16, NULL, 0, input, out, 16, tag);
        mbedtls_gcm_free(&gcm_ctx);
        if (ret != 0) return 0;
        memcpy(out + input_len, tag, 16);
        return input_len + 16;
    }

    return 0;
}

size_t crypto_aes_decrypt(const uint8_t* input, size_t input_len,
                          uint8_t* out, size_t out_max,
                          const uint8_t* key, const uint8_t* iv, int mode) {
    if (mode == AES_MODE_CBC) {
        if (input_len > out_max || input_len == 0 || input_len % 16 != 0) return 0;

        mbedtls_aes_context aes_ctx;
        mbedtls_aes_init(&aes_ctx);
        int ret = mbedtls_aes_setkey_dec(&aes_ctx, key, 256);
        if (ret != 0) { mbedtls_aes_free(&aes_ctx); return 0; }
        uint8_t iv_copy[16];
        memcpy(iv_copy, iv, 16);
        uint8_t tmp[1024];
        if (input_len > sizeof(tmp)) { mbedtls_aes_free(&aes_ctx); return 0; }
        ret = mbedtls_aes_crypt_cbc(&aes_ctx, MBEDTLS_AES_DECRYPT, input_len,
                                     iv_copy, input, tmp);
        mbedtls_aes_free(&aes_ctx);
        if (ret != 0) return 0;
        size_t unpadded = pkcs7_unpad(tmp, input_len);
        memcpy(out, tmp, unpadded);
        return unpadded;
    }

    if (mode == AES_MODE_CTR) {
        if (input_len > out_max) return 0;
        mbedtls_aes_context aes_ctx;
        mbedtls_aes_init(&aes_ctx);
        int ret = mbedtls_aes_setkey_enc(&aes_ctx, key, 256);
        if (ret != 0) { mbedtls_aes_free(&aes_ctx); return 0; }
        size_t nc_off = 0;
        uint8_t nonce_counter[16];
        uint8_t stream_block[16];
        memcpy(nonce_counter, iv, 16);
        ret = mbedtls_aes_crypt_ctr(&aes_ctx, input_len, &nc_off, nonce_counter,
                                     stream_block, input, out);
        mbedtls_aes_free(&aes_ctx);
        return (ret == 0) ? input_len : 0;
    }

    if (mode == AES_MODE_GCM) {
        if (input_len < 16) return 0;
        size_t ct_len = input_len - 16;
        if (ct_len > out_max) return 0;

        const uint8_t* gcm_tag = input + ct_len;
        mbedtls_gcm_context gcm_ctx;
        mbedtls_gcm_init(&gcm_ctx);
        int ret = mbedtls_gcm_setkey(&gcm_ctx, MBEDTLS_CIPHER_ID_AES, key, 256);
        if (ret != 0) { mbedtls_gcm_free(&gcm_ctx); return 0; }
        ret = mbedtls_gcm_auth_decrypt(&gcm_ctx, ct_len, iv, 16, NULL, 0,
                                        gcm_tag, 16, input, out);
        mbedtls_gcm_free(&gcm_ctx);
        return (ret == 0) ? ct_len : 0;
    }

    return 0;
}

}  // namespace myvu
