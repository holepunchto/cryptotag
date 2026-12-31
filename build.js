const ALGORITHMS = require('./algorithms')

// Registers the cryptotag namespace on a hyperschema, with the algorithm enum
// and the self described public key / key pair structs.
exports.schema = function schema(hyperschema) {
  const names = Object.keys(ALGORITHMS)

  for (let i = 0; i < names.length; i++) {
    if (ALGORITHMS[names[i]] !== i + 1) throw new Error('Algorithms must be contiguous')
  }

  const ns = hyperschema.namespace('cryptotag')

  ns.register({
    name: 'algorithm',
    offset: 1,
    strict: true,
    enum: names
  })

  // signing-key and encryption-key encode exactly like public-key, they only
  // document the intended use. The algorithm is checked when it is resolved.
  for (const name of ['public-key', 'signing-key', 'encryption-key']) {
    ns.register({
      name,
      compact: true,
      fields: [
        { name: 'algorithm', type: '@cryptotag/algorithm', required: true },
        { name: 'publicKey', type: 'buffer', required: true }
      ]
    })
  }

  // Decodes to what the algorithms return from keyPair() and take as a key pair
  ns.register({
    name: 'key-pair',
    compact: true,
    fields: [
      { name: 'algorithm', type: '@cryptotag/algorithm', required: true },
      { name: 'publicKey', type: 'buffer', required: true },
      { name: 'secretKey', type: 'buffer', required: true }
    ]
  })
}
