const test = require('brittle')
const b4a = require('b4a')
const c = require('compact-encoding')
const Hyperschema = require('hyperschema')
const build = require('../build')
const cryptotag = require('../')
const { ALGORITHMS, signing, encryption, hashing } = cryptotag
const vectors = require('./fixtures/vectors.json')

// The module ships no spec of its own, so build one like an app would
const schema = Hyperschema.from(__dirname + '/spec')
build.schema(schema)

schema.namespace('app').register({
  name: 'key-pair',
  fields: [{ name: 'name', type: 'string', required: true }]
})

schema.namespace('other').register({
  name: 'user',
  fields: [{ name: 'identity', type: '@cryptotag/signing-key', required: true }]
})

Hyperschema.toDisk(schema)

const { getEnum, getEncoding } = require('./spec')

const PublicKey = getEncoding('@cryptotag/public-key')
const SigningKey = getEncoding('@cryptotag/signing-key')
const EncryptionKey = getEncoding('@cryptotag/encryption-key')
const KeyPair = getEncoding('@cryptotag/key-pair')
const User = getEncoding('@other/user')

test('enum values are stable', function (t) {
  t.alike(ALGORITHMS, { ed25519: 1, x25519: 2, xwing: 3, mldsa44: 4, blake2b: 5 })
  t.alike(getEnum('@cryptotag/algorithm'), ALGORITHMS, 'matches the generated enum')
})

test('sign and verify', function (t) {
  const seed = b4a.alloc(32, 1)
  const alg = signing(ALGORITHMS.ed25519)

  const keyPair = alg.keyPair(seed)
  const key = { algorithm: alg.algorithm, publicKey: keyPair.publicKey }

  t.alike(alg.keyPair(seed), keyPair, 'deterministic')
  t.unlike(alg.keyPair().publicKey, keyPair.publicKey, 'random without a seed')

  const message = b4a.from('hello')
  const signature = alg.sign(message, keyPair.secretKey)

  t.is(signature.byteLength, alg.signatureBytes)
  t.ok(signing(key.algorithm).verify(message, signature, key.publicKey))
  t.absent(alg.verify(b4a.from('nope'), signature, key.publicKey))
  t.absent(alg.verify(message, signature.subarray(1), key.publicKey))
  t.absent(alg.verify(message, signature, key.publicKey.subarray(1)))
})

test('mldsa44 sign and verify', function (t) {
  const seed = b4a.alloc(32, 1)
  const alg = signing(ALGORITHMS.mldsa44)

  t.is(alg.publicKeyBytes, 1312)
  t.is(alg.secretKeyBytes, 2560)
  t.is(alg.signatureBytes, 2420)

  const keyPair = alg.keyPair(seed)
  const key = { algorithm: alg.algorithm, publicKey: keyPair.publicKey }

  t.is(keyPair.publicKey.byteLength, alg.publicKeyBytes)
  t.is(keyPair.secretKey.byteLength, alg.secretKeyBytes)
  t.alike(alg.keyPair(seed), keyPair, 'deterministic')
  t.unlike(alg.keyPair().publicKey, keyPair.publicKey, 'random without a seed')

  const message = b4a.from('hello')
  const signature = alg.sign(message, keyPair.secretKey)

  t.is(signature.byteLength, alg.signatureBytes)
  t.unlike(alg.sign(message, keyPair.secretKey), signature, 'signing is randomized')
  t.ok(signing(key.algorithm).verify(message, signature, key.publicKey))
  t.absent(alg.verify(b4a.from('nope'), signature, key.publicKey))
  t.absent(alg.verify(message, signature, alg.keyPair().publicKey))
  t.absent(alg.verify(message, signature.subarray(1), key.publicKey))
  t.absent(alg.verify(message, signature, key.publicKey.subarray(1)))

  t.alike(c.decode(SigningKey, c.encode(SigningKey, key)), key)
  t.alike(c.decode(KeyPair, c.encode(KeyPair, keyPair)), keyPair)
})

// Signing is randomized, but a signature made today must keep verifying
test('known signatures verify', function (t) {
  const seed = b4a.from(vectors.seed, 'hex')
  const message = b4a.from(vectors.message, 'hex')

  for (const name of ['ed25519', 'mldsa44']) {
    const alg = signing(ALGORITHMS[name])
    const keyPair = alg.keyPair(seed)

    t.alike(keyPair.publicKey, b4a.from(vectors[name].publicKey, 'hex'), name + ' key')
    t.ok(alg.verify(message, b4a.from(vectors[name].signature, 'hex'), keyPair.publicKey), name)
  }
})

// The digest is frozen, blake2b must keep hashing to this forever
test('hash', function (t) {
  const message = b4a.from(vectors.message, 'hex')
  const alg = hashing(ALGORITHMS.blake2b)
  const digest = alg.hash(message)

  t.is(alg.name, 'blake2b')
  t.is(alg.algorithm, ALGORITHMS.blake2b)
  t.is(alg.hashBytes, 32)
  t.is(digest.byteLength, 32)
  t.alike(digest, b4a.from(vectors.blake2b.digest, 'hex'), 'known digest')
  t.alike(cryptotag.hash(ALGORITHMS.blake2b, message), digest)
  t.unlike(alg.hash(b4a.from('nope')), digest)
  t.is(alg.hash(b4a.alloc(0)).byteLength, 32, 'empty message')
})

test('encrypt and decrypt', function (t) {
  const seed = b4a.alloc(32, 1)
  const alg = encryption(ALGORITHMS.x25519)

  const keyPair = alg.keyPair(seed)
  const key = { algorithm: alg.algorithm, publicKey: keyPair.publicKey }

  t.alike(alg.keyPair(seed), keyPair, 'deterministic')

  const message = b4a.from('hello')
  const ciphertext = encryption(key.algorithm).encrypt(message, key.publicKey)

  t.is(ciphertext.byteLength, message.byteLength + alg.overheadBytes)
  t.alike(alg.decrypt(ciphertext, keyPair), message)
  t.is(alg.decrypt(ciphertext, alg.keyPair()), null)
  t.is(alg.decrypt(ciphertext.subarray(0, 4), keyPair), null)
})

test('xwing encrypt and decrypt', function (t) {
  const seed = b4a.alloc(32, 1)
  const alg = encryption(ALGORITHMS.xwing)

  const keyPair = alg.keyPair(seed)
  const key = { algorithm: alg.algorithm, publicKey: keyPair.publicKey }

  t.alike(alg.keyPair(seed), keyPair, 'deterministic')
  t.is(key.publicKey.byteLength, alg.publicKeyBytes)

  const message = b4a.from('hello')
  const ciphertext = encryption(key.algorithm).encrypt(message, key.publicKey)

  t.is(ciphertext.byteLength, message.byteLength + alg.overheadBytes)
  t.alike(alg.decrypt(ciphertext, keyPair), message)
  t.unlike(alg.encrypt(message, key.publicKey), ciphertext, 'randomised')
  t.is(alg.decrypt(ciphertext, alg.keyPair()), null)
  t.is(alg.decrypt(ciphertext.subarray(0, 4), keyPair), null)

  const tampered = b4a.from(ciphertext)
  tampered[0] ^= 1
  t.is(alg.decrypt(tampered, keyPair), null, 'kem ciphertext is authenticated')

  tampered[0] ^= 1
  tampered[tampered.byteLength - 1] ^= 1
  t.is(alg.decrypt(tampered, keyPair), null)

  const empty = alg.encrypt(b4a.alloc(0), key.publicKey)
  t.alike(alg.decrypt(empty, keyPair), b4a.alloc(0))

  t.alike(c.decode(EncryptionKey, c.encode(EncryptionKey, key)), key)
})

test('key pairs are tagged and can be stored', function (t) {
  const message = b4a.from('hello')

  const signer = signing(ALGORITHMS.ed25519).keyPair()
  const stored = c.decode(KeyPair, c.encode(KeyPair, signer))

  t.is(signer.algorithm, ALGORITHMS.ed25519)
  t.alike(stored, signer)

  const alg = signing(stored.algorithm)
  t.ok(alg.verify(message, alg.sign(message, stored.secretKey), stored.publicKey))

  for (const algorithm of [ALGORITHMS.x25519, ALGORITHMS.xwing]) {
    const enc = encryption(algorithm)
    const keyPair = enc.keyPair()
    const decoded = c.decode(KeyPair, c.encode(KeyPair, keyPair))

    t.is(decoded.algorithm, algorithm, enc.name)
    t.alike(enc.decrypt(enc.encrypt(message, keyPair.publicKey), decoded), message, enc.name)
  }
})

// The ciphertext formats are frozen, these must keep decrypting forever
test('known ciphertexts decrypt', function (t) {
  const seed = b4a.from(vectors.seed, 'hex')
  const message = b4a.from(vectors.message, 'hex')

  for (const name of ['x25519', 'xwing']) {
    const alg = encryption(ALGORITHMS[name])
    const keyPair = alg.keyPair(seed)

    t.alike(keyPair.publicKey, b4a.from(vectors[name].publicKey, 'hex'), name + ' key')
    t.alike(alg.decrypt(b4a.from(vectors[name].ciphertext, 'hex'), keyPair), message, name)
  }
})

test('seeds must be the size the algorithm expects', function (t) {
  for (const alg of [
    signing(ALGORITHMS.ed25519),
    signing(ALGORITHMS.mldsa44),
    encryption(ALGORITHMS.x25519),
    encryption(ALGORITHMS.xwing)
  ]) {
    t.is(alg.seedBytes, 32, alg.name)
    t.exception(() => alg.keyPair(b4a.alloc(alg.seedBytes + 16)), alg.name)
  }
})

test('algorithms only resolve for their use', function (t) {
  t.exception(() => signing(ALGORITHMS.x25519), /Unsupported signing algorithm/)
  t.exception(() => encryption(ALGORITHMS.ed25519), /Unsupported encryption algorithm/)
  t.exception(() => signing(ALGORITHMS.xwing), /Unsupported signing algorithm/)
  t.exception(() => encryption(ALGORITHMS.mldsa44), /Unsupported encryption algorithm/)
  t.exception(() => signing(ALGORITHMS.blake2b), /Unsupported signing algorithm/)
  t.exception(() => encryption(ALGORITHMS.blake2b), /Unsupported encryption algorithm/)
  t.exception(() => hashing(ALGORITHMS.ed25519), /Unsupported hashing algorithm/)
  t.exception(() => hashing(ALGORITHMS.xwing), /Unsupported hashing algorithm/)
  t.exception(() => hashing(0), /Unsupported hashing algorithm/)
  t.exception(() => signing(0), /Unsupported signing algorithm/)
  t.exception(() => encryption(99), /Unsupported encryption algorithm/)
})

test('top level api takes tagged keys', function (t) {
  const seed = b4a.alloc(32, 1)
  const message = b4a.from('hello')

  const keyed = Object.values(ALGORITHMS).filter((algorithm) => algorithm !== ALGORITHMS.blake2b)

  for (const algorithm of keyed) {
    const keyPair = cryptotag.keyPair(algorithm, seed)

    t.is(keyPair.algorithm, algorithm)
    t.alike(cryptotag.keyPair(algorithm, seed), keyPair, 'deterministic')
    t.unlike(cryptotag.keyPair(algorithm).publicKey, keyPair.publicKey, 'random without a seed')
  }

  const signer = cryptotag.keyPair(ALGORITHMS.ed25519, seed)
  const identity = { algorithm: signer.algorithm, publicKey: signer.publicKey }
  const signature = cryptotag.sign(message, signer)

  t.alike(signature, signing(ALGORITHMS.ed25519).sign(message, signer.secretKey))
  t.ok(cryptotag.verify(message, signature, identity))
  t.ok(cryptotag.verify(message, signature, signer), 'a key pair is also a tagged key')
  t.absent(cryptotag.verify(b4a.from('nope'), signature, identity))

  const pqSigner = cryptotag.keyPair(ALGORITHMS.mldsa44, seed)
  const pqIdentity = { algorithm: pqSigner.algorithm, publicKey: pqSigner.publicKey }
  const pqSignature = cryptotag.sign(message, pqSigner)

  t.is(pqSignature.byteLength, signing(ALGORITHMS.mldsa44).signatureBytes)
  t.ok(cryptotag.verify(message, pqSignature, pqIdentity))
  t.absent(cryptotag.verify(b4a.from('nope'), pqSignature, pqIdentity))
  t.absent(cryptotag.verify(message, signature, pqIdentity), 'signature from another algorithm')
  t.absent(cryptotag.verify(message, pqSignature, identity), 'signature from another algorithm')
  t.exception(() => cryptotag.encrypt(message, pqIdentity), /Unsupported encryption algorithm/)

  for (const algorithm of [ALGORITHMS.x25519, ALGORITHMS.xwing]) {
    const keyPair = cryptotag.keyPair(algorithm, seed)
    const inbox = { algorithm, publicKey: keyPair.publicKey }
    const ciphertext = cryptotag.encrypt(message, inbox)

    t.alike(cryptotag.decrypt(ciphertext, keyPair), message)
    t.alike(encryption(algorithm).decrypt(ciphertext, keyPair), message)
    t.is(cryptotag.decrypt(ciphertext, cryptotag.keyPair(algorithm)), null, 'wrong key pair')

    t.exception(() => cryptotag.sign(message, keyPair), /Unsupported signing algorithm/)
    t.exception(() => cryptotag.verify(message, signature, inbox), /Unsupported signing algorithm/)
  }

  t.exception(() => cryptotag.encrypt(message, identity), /Unsupported encryption algorithm/)
  t.exception(() => cryptotag.decrypt(message, signer), /Unsupported encryption algorithm/)
  t.exception(() => cryptotag.keyPair(0), /Unsupported algorithm/)
  t.exception(() => cryptotag.keyPair(ALGORITHMS.blake2b), /Unsupported algorithm/, 'no keys')
  t.exception(() => cryptotag.hash(ALGORITHMS.ed25519, message), /Unsupported hashing algorithm/)
  t.exception(() => cryptotag.keyPair(6), /Unsupported algorithm/)
})

test('encodings', function (t) {
  const key = { algorithm: ALGORITHMS.ed25519, publicKey: b4a.alloc(32, 2) }

  const buf = c.encode(PublicKey, key)

  t.is(buf.byteLength, 34, 'one byte algorithm, one byte length')
  t.alike(c.decode(PublicKey, buf), key)
  t.alike(c.encode(SigningKey, key), buf, 'same wire format')
  t.alike(c.encode(EncryptionKey, key), buf, 'same wire format')
  t.exception(
    () => c.encode(PublicKey, { algorithm: 99, publicKey: key.publicKey }),
    /Unknown enum/
  )
})

test('builder registers the cryptotag namespace', function (t) {
  t.is(schema.version, 1, 'rebuilding does not bump the version')
  t.exception(() => build.schema(schema), /Namespace already exists/)

  const user = { identity: { algorithm: ALGORITHMS.ed25519, publicKey: b4a.alloc(32, 4) } }

  t.alike(c.decode(User, c.encode(User, user)), user, 'usable from an app struct')
  t.ok(getEncoding('@app/key-pair'), 'does not clash with the app types')
})
