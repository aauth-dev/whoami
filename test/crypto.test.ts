import { describe, expect, it } from 'vitest'
import { base64urlEncode, verifyJWT } from '../src/crypto'

const enc = new TextEncoder()

// eslint-disable-next-line @typescript-eslint/no-explicit-any
async function signed(alg: string, algo: any, signAlgo: any) {
  const kp = (await crypto.subtle.generateKey(algo, true, ['sign', 'verify'])) as CryptoKeyPair
  const jwk = { ...((await crypto.subtle.exportKey('jwk', kp.publicKey)) as JsonWebKey), alg, kid: 'k1' }
  const header = base64urlEncode(enc.encode(JSON.stringify({ alg, typ: 'aa-agent+jwt', kid: 'k1' })))
  const payload = base64urlEncode(enc.encode(JSON.stringify({ iss: 'https://ap.example', sub: 'x' })))
  const sig = await crypto.subtle.sign(signAlgo, kp.privateKey, enc.encode(`${header}.${payload}`))
  return { jwt: `${header}.${payload}.${base64urlEncode(new Uint8Array(sig))}`, jwk }
}

describe('verifyJWT', () => {
  it('verifies an ML-DSA-65 JWT against an AKP JWK that keeps alg', async () => {
    const { jwt, jwk } = await signed('ML-DSA-65', { name: 'ML-DSA-65' }, { name: 'ML-DSA-65' })
    expect(jwk.kty).toBe('AKP')
    const { header } = await verifyJWT(jwt, { keys: [jwk] })
    expect(header.alg).toBe('ML-DSA-65')
  })

  it('rejects an ML-DSA-65 JWT signed by another key', async () => {
    const { jwt } = await signed('ML-DSA-65', { name: 'ML-DSA-65' }, { name: 'ML-DSA-65' })
    const other = await signed('ML-DSA-65', { name: 'ML-DSA-65' }, { name: 'ML-DSA-65' })
    await expect(verifyJWT(jwt, { keys: [other.jwk] })).rejects.toThrow('signature verification failed')
  })

  it('verifies an RS256 JWT', async () => {
    const { jwt, jwk } = await signed(
      'RS256',
      { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
      { name: 'RSASSA-PKCS1-v1_5' },
    )
    const { header } = await verifyJWT(jwt, { keys: [jwk] })
    expect(header.alg).toBe('RS256')
  })

  it('still verifies an Ed25519 JWT whose JWK carries alg "Ed25519"', async () => {
    const { jwt, jwk } = await signed('Ed25519', { name: 'Ed25519' }, { name: 'Ed25519' })
    const { header } = await verifyJWT(jwt, { keys: [jwk] })
    expect(header.alg).toBe('Ed25519')
  })
})
