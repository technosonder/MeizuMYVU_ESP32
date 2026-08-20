#pragma once

#include <cstdint>
#include <cstddef>

namespace myvu {

// AES symmetric modes (negotiated from version JSON "e" field)
static const int AES_MODE_CBC = 1;
static const int AES_MODE_CTR = 2;
static const int AES_MODE_GCM = 3;  // default / fallback

// Key sizes
static const size_t ECDH_PRIV_KEY_SIZE = 32;
static const size_t ECDH_PUB_KEY_SIZE = 64;   // raw X||Y
static const size_t SPKI_DER_SIZE = 91;        // X.509 SPKI DER for P-256
static const size_t SHARED_SECRET_SIZE = 32;
static const size_t AES_IV_SIZE = 16;
static const size_t AES_KEY_SIZE = 32;

struct ECDHKeyPair {
    uint8_t priv_key[32];
    uint8_t pub_spki_der[SPKI_DER_SIZE];
    size_t pub_spki_len;
};

// Generate an EC P-256 keypair. Public key exported as X.509 SPKI DER (91 bytes).
bool crypto_generate_keypair(ECDHKeyPair* kp);

// Compute ECDH shared secret from peer's SPKI DER public key.
// peer_spki_der: peer's X.509 SPKI DER public key (91 bytes)
// shared_secret: output 32 bytes (raw ECDH, no KDF — matches the app)
bool crypto_ecdh_shared_secret(const uint8_t* peer_spki_der, size_t peer_spki_len,
                               const uint8_t* priv_key,
                               uint8_t* shared_secret);

// Generate a 16-byte random IV (ASCII hex chars, matching the app's UUID4 approach)
void crypto_generate_iv(uint8_t* iv_out);

// AES encrypt/decrypt. Mode: AES_MODE_CBC, AES_MODE_CTR, or AES_MODE_GCM.
// For CBC: handles PKCS7 padding internally.
// iv must be 16 bytes. Key must be 32 bytes (AES-256).
// out buffer must be large enough (input_len + 16 for CBC, same for CTR, input_len + 16 for GCM tag)
size_t crypto_aes_encrypt(const uint8_t* input, size_t input_len,
                          uint8_t* out, size_t out_max,
                          const uint8_t* key, const uint8_t* iv, int mode);

size_t crypto_aes_decrypt(const uint8_t* input, size_t input_len,
                          uint8_t* out, size_t out_max,
                          const uint8_t* key, const uint8_t* iv, int mode);

}  // namespace myvu
