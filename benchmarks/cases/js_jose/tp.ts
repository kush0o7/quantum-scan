import { SignJWT } from 'jose';

const jwt = await new SignJWT({ sub: '42' })
  .setProtectedHeader({ alg: 'ES256' })
  .sign(privateKey);
