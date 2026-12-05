// Key setup for the new partner channel (already migrated).
const crypto = require('node:crypto');

// not-a-finding
const { publicKey, privateKey } = crypto.generateKeyPairSync('ml-kem-768');

module.exports = { publicKey, privateKey };
