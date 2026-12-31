// The algorithm enum. The values are the wire values, so never change or
// remove one. They must be contiguous, starting at 1 and in order, as the
// hyperschema enum is registered from the keys and numbers them by position.
module.exports = {
  ed25519: 1,
  x25519: 2,
  xwing: 3,
  mldsa44: 4,
  blake2b: 5
}
