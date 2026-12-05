import { generateKeyPair } from 'node:crypto';

// Key pair for signing receipts.
// expected: js.node-crypto.rsa-keygen
generateKeyPair('rsa-pss', { modulusLength: 3072 }, (err, publicKey, privateKey) => {
  if (err) throw err;
  console.log('receipt key ready', typeof publicKey, typeof privateKey);
});
