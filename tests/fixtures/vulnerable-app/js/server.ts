import crypto from 'node:crypto';
import jwt from 'jsonwebtoken';

export function keys() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const ecdh = crypto.createECDH('prime256v1');
  const signer = crypto.createSign('SHA256');
  return { publicKey, privateKey, ecdh, signer };
}

export const tlsOptions = { minVersion: 'TLSv1.1', ecdhCurve: 'X25519:P-256' };
export const token = (payload: object, key: string) => jwt.sign(payload, key, { algorithm: 'RS256' });
export const digest = crypto.createHash('sha1').update('x').digest('hex');
