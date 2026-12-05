import { randomBytes, generateKeyPairSync } from 'node:crypto';

const nonce = randomBytes(32);
const pq = generateKeyPairSync('ml-dsa-65');
