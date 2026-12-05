const crypto = require('node:crypto');

const digest = crypto.createHash('sha256').update('x').digest('hex');
const pair = crypto.generateKeyPairSync('ml-kem-768');
