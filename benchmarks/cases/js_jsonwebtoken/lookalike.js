const jwt = require('jsonwebtoken');

const a = jwt.sign({ sub: '42' }, secret, { algorithm: 'HS256' });
const b = jwt.sign({ sub: '42' }, secret);
