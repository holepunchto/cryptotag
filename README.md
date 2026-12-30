# cryptotag

Public keys and key pairs tagged with their algorithm, as [hyperschema](https://github.com/holepunchto/hyperschema) types, and a way to get from the tag to the algorithm.

```
npm install cryptotag
```

## Usage

Register the types when you build your schema

```js
const Hyperschema = require('hyperschema')
const cryptotag = require('cryptotag/build')

const schema = Hyperschema.from('./spec/hyperschema')

cryptotag.schema(schema)

schema.namespace('app').register({
  name: 'user',
  fields: [
    { name: 'identity', type: '@cryptotag/signing-key', required: true },
    { name: 'inbox', type: '@cryptotag/encryption-key', required: true }
  ]
})

Hyperschema.toDisk(schema)
```

Then use the tag to pick the algorithm

```js
const { ALGORITHMS, signing, encryption } = require('cryptotag')

const alg = signing(ALGORITHMS.ed25519)
const keyPair = alg.keyPair()
const identity = { algorithm: keyPair.algorithm, publicKey: keyPair.publicKey }

const signature = alg.sign(message, keyPair.secretKey)

// later, knowing only the tagged key
signing(identity.algorithm).verify(message, signature, identity.publicKey)
```

## Schema

#### `cryptotag.schema(hyperschema)`

Registers the `cryptotag` namespace on a hyperschema, with the following types

- `@cryptotag/algorithm` - the algorithm enum
- `@cryptotag/public-key` - `{ algorithm, publicKey }`
- `@cryptotag/signing-key` - same as `public-key`, for keys meant for signing
- `@cryptotag/encryption-key` - same as `public-key`, for keys meant for encryption
- `@cryptotag/key-pair` - `{ algorithm, publicKey, secretKey }`

The three key types encode the same way. A type does not restrict which algorithms it can hold, that is checked when you resolve the algorithm. A decoded `key-pair` is what `alg.keyPair()` returns, so it can be stored and passed straight back in.

Seeds are not tagged. A seed is just bytes that an algorithm can turn into a key pair, store it as a plain `buffer` if you need to.

## Algorithms

#### `ALGORITHMS`

| Name      | Value | Use        | Public key | Secret key |
| --------- | ----- | ---------- | ---------- | ---------- |
| `ed25519` | 1     | signing    | 32         | 64         |
| `x25519`  | 2     | encryption | 32         | 32         |
| `xwing`   | 3     | encryption | 1216       | 32         |

The values are the wire values and never change.

#### `const alg = signing(algorithm)`

Get a signing algorithm. Throws if the algorithm is unknown or not for signing.

- `alg.keyPair([seed])` - returns `{ algorithm, publicKey, secretKey }`, random if no seed is passed. The seed must be `alg.seedBytes` long
- `alg.sign(message, secretKey)` - returns the signature
- `alg.verify(message, signature, publicKey)` - returns `true` or `false`
- `alg.algorithm`, `alg.name`, `alg.seedBytes`, `alg.publicKeyBytes`, `alg.secretKeyBytes`, `alg.signatureBytes`

#### `const alg = encryption(algorithm)`

Get an encryption algorithm. Throws if the algorithm is unknown or not for encryption. Encryption is anonymous, anyone can encrypt to a public key and nothing identifies the sender.

- `alg.keyPair([seed])` - returns `{ algorithm, publicKey, secretKey }`, random if no seed is passed. The seed must be `alg.seedBytes` long
- `alg.encrypt(message, publicKey)` - returns the ciphertext, `alg.overheadBytes` longer than the message
- `alg.decrypt(ciphertext, keyPair)` - returns the message, or `null` if it was not encrypted to the key pair
- `alg.algorithm`, `alg.name`, `alg.seedBytes`, `alg.publicKeyBytes`, `alg.secretKeyBytes`, `alg.overheadBytes`

## Ciphertext formats

The formats are frozen. A different way of encrypting to the same kind of key would be a new algorithm.

#### `x25519`

A libsodium sealed box, `crypto_box_seal`. The overhead is 48 bytes.

#### `xwing`

libsodium has no sealed box for X-Wing, so this one is specific to cryptotag. The overhead is 1136 bytes.

```
ciphertext = kem || box
```

- `kem` is the 1120 byte ciphertext from `crypto_kem_xwing_enc`, which also gives a 32 byte shared secret
- `ns` is the 32 byte `crypto_generichash` of the string `crypto_kem_xwing_aead_xchacha20poly1305_ietf`
- `derived` is the 56 byte `crypto_generichash` of `ns`, keyed with the shared secret
- `key` is the first 32 bytes of `derived` and `nonce` is the last 24 bytes
- `box` is `crypto_aead_xchacha20poly1305_ietf_encrypt` of the message with `key` and `nonce`, and `kem` as the additional data

## License

Apache-2.0
