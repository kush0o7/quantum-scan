// Checkout web server helpers.
const crypto = require('node:crypto');

// Session signing key pair for the checkout page.
// expected: js.node-crypto.rsa-keygen
const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });

function etag(body) {
  // not-a-finding
  return crypto.createHash('sha256').update(body).digest('hex');
}

// not-a-finding
// const old = crypto.generateKeyPairSync('rsa', { modulusLength: 1024 });

module.exports = { publicKey, privateKey, etag };
