const sodium = require('sodium-native')
const b4a = require('b4a')
const ALGORITHMS = require('./algorithms')

const ed25519 = {
  algorithm: ALGORITHMS.ed25519,
  name: 'ed25519',
  seedBytes: sodium.crypto_sign_SEEDBYTES,
  publicKeyBytes: sodium.crypto_sign_PUBLICKEYBYTES,
  secretKeyBytes: sodium.crypto_sign_SECRETKEYBYTES,
  signatureBytes: sodium.crypto_sign_BYTES,
  keyPair(seed) {
    const publicKey = b4a.alloc(sodium.crypto_sign_PUBLICKEYBYTES)
    const secretKey = b4a.alloc(sodium.crypto_sign_SECRETKEYBYTES)
    if (seed) sodium.crypto_sign_seed_keypair(publicKey, secretKey, seed)
    else sodium.crypto_sign_keypair(publicKey, secretKey)
    return { algorithm: ALGORITHMS.ed25519, publicKey, secretKey }
  },
  sign(message, secretKey) {
    const signature = b4a.allocUnsafe(sodium.crypto_sign_BYTES)
    sodium.crypto_sign_detached(signature, message, secretKey)
    return signature
  },
  verify(message, signature, publicKey) {
    if (signature.byteLength !== sodium.crypto_sign_BYTES) return false
    if (publicKey.byteLength !== sodium.crypto_sign_PUBLICKEYBYTES) return false
    return sodium.crypto_sign_verify_detached(signature, message, publicKey)
  }
}

// Post quantum signatures (ML-DSA-44, FIPS 204). Signing is randomized, so
// signing the same message twice gives two different signatures.
const mldsa44 = {
  algorithm: ALGORITHMS.mldsa44,
  name: 'mldsa44',
  seedBytes: sodium.crypto_pqsign_mldsa44_SEEDBYTES,
  publicKeyBytes: sodium.crypto_pqsign_mldsa44_PUBLICKEYBYTES,
  secretKeyBytes: sodium.crypto_pqsign_mldsa44_SECRETKEYBYTES,
  signatureBytes: sodium.crypto_pqsign_mldsa44_BYTES,
  keyPair(seed) {
    const publicKey = b4a.alloc(sodium.crypto_pqsign_mldsa44_PUBLICKEYBYTES)
    const secretKey = b4a.alloc(sodium.crypto_pqsign_mldsa44_SECRETKEYBYTES)
    if (seed) sodium.crypto_pqsign_mldsa44_seed_keypair(publicKey, secretKey, seed)
    else sodium.crypto_pqsign_mldsa44_keypair(publicKey, secretKey)
    return { algorithm: ALGORITHMS.mldsa44, publicKey, secretKey }
  },
  sign(message, secretKey) {
    const signature = b4a.allocUnsafe(sodium.crypto_pqsign_mldsa44_BYTES)
    sodium.crypto_pqsign_mldsa44_detached(signature, message, secretKey)
    return signature
  },
  verify(message, signature, publicKey) {
    if (signature.byteLength !== sodium.crypto_pqsign_mldsa44_BYTES) return false
    if (publicKey.byteLength !== sodium.crypto_pqsign_mldsa44_PUBLICKEYBYTES) return false
    return sodium.crypto_pqsign_mldsa44_verify_detached(signature, message, publicKey)
  }
}

// Anonymous public key encryption using libsodium sealed boxes
const x25519 = {
  algorithm: ALGORITHMS.x25519,
  name: 'x25519',
  seedBytes: sodium.crypto_box_SEEDBYTES,
  publicKeyBytes: sodium.crypto_box_PUBLICKEYBYTES,
  secretKeyBytes: sodium.crypto_box_SECRETKEYBYTES,
  overheadBytes: sodium.crypto_box_SEALBYTES,
  keyPair(seed) {
    const publicKey = b4a.alloc(sodium.crypto_box_PUBLICKEYBYTES)
    const secretKey = b4a.alloc(sodium.crypto_box_SECRETKEYBYTES)
    if (seed) sodium.crypto_box_seed_keypair(publicKey, secretKey, seed)
    else sodium.crypto_box_keypair(publicKey, secretKey)
    return { algorithm: ALGORITHMS.x25519, publicKey, secretKey }
  },
  encrypt(message, publicKey) {
    const ciphertext = b4a.allocUnsafe(message.byteLength + sodium.crypto_box_SEALBYTES)
    sodium.crypto_box_seal(ciphertext, message, publicKey)
    return ciphertext
  },
  // returns null if the ciphertext was not encrypted to the key pair
  decrypt(ciphertext, keyPair) {
    if (ciphertext.byteLength < sodium.crypto_box_SEALBYTES) return null
    const message = b4a.allocUnsafe(ciphertext.byteLength - sodium.crypto_box_SEALBYTES)
    const ok = sodium.crypto_box_seal_open(
      message,
      ciphertext,
      keyPair.publicKey,
      keyPair.secretKey
    )
    return ok ? message : null
  }
}

// Post quantum hybrid KEM (X25519 + ML-KEM-768). To encrypt, the message is
// sealed with xchacha20poly1305 under a key and nonce derived from the
// encapsulated secret and a namespace, so the secret is never used directly.
const XWING_KEYBYTES = sodium.crypto_aead_xchacha20poly1305_ietf_KEYBYTES
const XWING_NONCEBYTES = sodium.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES

// crypto_generichash of the string 'crypto_kem_xwing_aead_xchacha20poly1305_ietf'
const XWING_NS = b4a.from('6a0ea6acad79432d75407e56872c34b4591f2f3391fa4b3b16a39a702b6704dd', 'hex')

// returns the key followed by the nonce
function xwingDerive(sharedSecret) {
  const derived = b4a.alloc(XWING_KEYBYTES + XWING_NONCEBYTES)
  sodium.crypto_generichash(derived, XWING_NS, sharedSecret)
  sodium.sodium_memzero(sharedSecret)
  return derived
}

const xwing = {
  algorithm: ALGORITHMS.xwing,
  name: 'xwing',
  seedBytes: sodium.crypto_kem_xwing_SEEDBYTES,
  publicKeyBytes: sodium.crypto_kem_xwing_PUBLICKEYBYTES,
  secretKeyBytes: sodium.crypto_kem_xwing_SECRETKEYBYTES,
  overheadBytes:
    sodium.crypto_kem_xwing_CIPHERTEXTBYTES + sodium.crypto_aead_xchacha20poly1305_ietf_ABYTES,
  keyPair(seed) {
    const publicKey = b4a.alloc(sodium.crypto_kem_xwing_PUBLICKEYBYTES)
    const secretKey = b4a.alloc(sodium.crypto_kem_xwing_SECRETKEYBYTES)
    if (seed) sodium.crypto_kem_xwing_seed_keypair(publicKey, secretKey, seed)
    else sodium.crypto_kem_xwing_keypair(publicKey, secretKey)
    return { algorithm: ALGORITHMS.xwing, publicKey, secretKey }
  },
  encrypt(message, publicKey) {
    const kemBytes = sodium.crypto_kem_xwing_CIPHERTEXTBYTES
    const ciphertext = b4a.allocUnsafe(message.byteLength + xwing.overheadBytes)
    const kem = ciphertext.subarray(0, kemBytes)
    const sharedSecret = b4a.alloc(sodium.crypto_kem_xwing_SHAREDSECRETBYTES)

    sodium.crypto_kem_xwing_enc(kem, sharedSecret, publicKey)

    const derived = xwingDerive(sharedSecret)

    sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(
      ciphertext.subarray(kemBytes),
      message,
      kem,
      null,
      derived.subarray(XWING_KEYBYTES),
      derived.subarray(0, XWING_KEYBYTES)
    )
    sodium.sodium_memzero(derived)

    return ciphertext
  },
  // returns null if the ciphertext was not encrypted to the key pair
  decrypt(ciphertext, keyPair) {
    if (ciphertext.byteLength < xwing.overheadBytes) return null

    const kemBytes = sodium.crypto_kem_xwing_CIPHERTEXTBYTES
    const kem = ciphertext.subarray(0, kemBytes)
    const sharedSecret = b4a.alloc(sodium.crypto_kem_xwing_SHAREDSECRETBYTES)
    const message = b4a.allocUnsafe(ciphertext.byteLength - xwing.overheadBytes)

    try {
      sodium.crypto_kem_xwing_dec(sharedSecret, kem, keyPair.secretKey)
    } catch {
      return null
    }

    const derived = xwingDerive(sharedSecret)

    try {
      sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(
        message,
        null,
        ciphertext.subarray(kemBytes),
        kem,
        derived.subarray(XWING_KEYBYTES),
        derived.subarray(0, XWING_KEYBYTES)
      )
    } catch {
      return null
    } finally {
      sodium.sodium_memzero(derived)
    }

    return message
  }
}

// Unkeyed BLAKE2b with a 32 byte digest. The size is part of the algorithm, a
// different digest size would be a new algorithm.
const BLAKE2B_BYTES = 32

const blake2b = {
  algorithm: ALGORITHMS.blake2b,
  name: 'blake2b',
  hashBytes: BLAKE2B_BYTES,
  hash(message) {
    const digest = b4a.allocUnsafe(BLAKE2B_BYTES)
    sodium.crypto_generichash(digest, message)
    return digest
  }
}

exports.ALGORITHMS = ALGORITHMS

exports.signing = signing
exports.encryption = encryption
exports.hashing = hashing

// The functions below take tagged keys, so the algorithm always comes from the
// key it is used with

exports.keyPair = function keyPair(algorithm, seed) {
  switch (algorithm) {
    case ALGORITHMS.ed25519:
      return ed25519.keyPair(seed)
    case ALGORITHMS.x25519:
      return x25519.keyPair(seed)
    case ALGORITHMS.xwing:
      return xwing.keyPair(seed)
    case ALGORITHMS.mldsa44:
      return mldsa44.keyPair(seed)
  }
  throw new Error('Unsupported algorithm: ' + algorithm)
}

exports.sign = function sign(message, keyPair) {
  return signing(keyPair.algorithm).sign(message, keyPair.secretKey)
}

exports.verify = function verify(message, signature, key) {
  return signing(key.algorithm).verify(message, signature, key.publicKey)
}

exports.encrypt = function encrypt(message, key) {
  return encryption(key.algorithm).encrypt(message, key.publicKey)
}

exports.decrypt = function decrypt(ciphertext, keyPair) {
  return encryption(keyPair.algorithm).decrypt(ciphertext, keyPair)
}

exports.hash = function hash(algorithm, message) {
  return hashing(algorithm).hash(message)
}

function signing(algorithm) {
  switch (algorithm) {
    case ALGORITHMS.ed25519:
      return ed25519
    case ALGORITHMS.mldsa44:
      return mldsa44
  }
  throw new Error('Unsupported signing algorithm: ' + algorithm)
}

function encryption(algorithm) {
  switch (algorithm) {
    case ALGORITHMS.x25519:
      return x25519
    case ALGORITHMS.xwing:
      return xwing
  }
  throw new Error('Unsupported encryption algorithm: ' + algorithm)
}

function hashing(algorithm) {
  switch (algorithm) {
    case ALGORITHMS.blake2b:
      return blake2b
  }
  throw new Error('Unsupported hashing algorithm: ' + algorithm)
}
