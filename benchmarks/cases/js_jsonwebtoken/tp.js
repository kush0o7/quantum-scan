const jwt = require('jsonwebtoken');

const token = jwt.sign({ sub: '42' }, privateKey, { algorithm: 'RS256' });
