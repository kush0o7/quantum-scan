const crypto = require('node:crypto');

const pair = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
