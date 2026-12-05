import { generateKeyPairSync, createECDH } from 'node:crypto';

const pair = generateKeyPairSync('ec', { namedCurve: 'P-256' });
const dh = createECDH('prime256v1');
