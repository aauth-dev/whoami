// JWT signing (Ed25519, ML-DSA-65) & verification — shared with other AAuth servers

const textEncoder = new TextEncoder()

function base64urlEncode(data: Uint8Array): string {
  let binary = ''
  for (const byte of data) {
    binary += String.fromCharCode(byte)
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

function base64urlDecode(str: string): Uint8Array {
  const padded = str + '='.repeat((4 - (str.length % 4)) % 4)
  const binary = atob(padded.replace(/-/g, '+').replace(/_/g, '/'))
  const bytes = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i)
  }
  return bytes
}

export async function importSigningKey(jwkJson: string): Promise<CryptoKey> {
  const { alg: _alg, ...jwk } = JSON.parse(jwkJson)
  // `alg` is stripped for the same reason it is stripped in verifyJWT: an OKP
  // JWK carrying the RFC 9864 fully-specified "Ed25519" is rejected by
  // workerd's importKey, which only accepts "EdDSA" or no alg. The algorithm
  // is supplied explicitly below, so the member is redundant either way. This
  // is what lets the SIGNING_KEY secret carry alg: "Ed25519" without the
  // Worker failing to sign.
  return crypto.subtle.importKey('jwk', jwk, { name: 'Ed25519' }, false, ['sign'])
}

import { calculateThumbprint } from '@hellocoop/httpsig'
export { calculateThumbprint as computeJwkThumbprint }

export async function getPublicJWK(jwkJson: string): Promise<JsonWebKey & { kid: string }> {
  const jwk = JSON.parse(jwkJson)
  const { d: _d, key_ops: _ops, ext: _ext, ...rest } = jwk
  // Published JWKs must carry a fully-specified alg (RFC 9864 / signature-key
  // -08). The SIGNING_KEY secret came from WebCrypto exportKey, which omits
  // alg, so stamp it here. The key is always Ed25519 (see Env.SIGNING_KEY).
  const publicJwk = { ...rest, key_ops: ['verify'], alg: rest.alg ?? 'Ed25519' }
  const kid = await calculateThumbprint(publicJwk)
  return { ...publicJwk, kid }
}

// ── ML-DSA-65 signing key (RFC 9964) ──
//
// The SIGNING_KEY_ML_DSA_65 secret is a private AKP JWK:
// {"kty":"AKP","alg":"ML-DSA-65","kid":…,"pub":…,"priv":…}, where `priv` is
// the 32-byte seed. Unlike the Ed25519 key, `alg` is NOT stripped before
// import: workerd requires it on an AKP key, public or private.
export const ML_DSA_65 = 'ML-DSA-65' as const

function parseMlDsa65Jwk(jwkJson: string): { kty: 'AKP'; alg: typeof ML_DSA_65; pub: string; priv?: string } {
  const jwk = JSON.parse(jwkJson)
  if (jwk.kty !== 'AKP' || jwk.alg !== ML_DSA_65 || typeof jwk.pub !== 'string') {
    throw new Error('SIGNING_KEY_ML_DSA_65 is not an ML-DSA-65 AKP JWK')
  }
  return jwk
}

export async function importMlDsa65SigningKey(jwkJson: string): Promise<CryptoKey> {
  return crypto.subtle.importKey('jwk', parseMlDsa65Jwk(jwkJson), { name: ML_DSA_65 }, false, ['sign'])
}

/** The published form: kty, alg, kid, pub. kid is the RFC 9964 thumbprint over {alg, kty, pub}. */
export async function getMlDsa65PublicJWK(
  jwkJson: string
): Promise<{ kty: 'AKP'; alg: typeof ML_DSA_65; kid: string; pub: string }> {
  const { kty, alg, pub } = parseMlDsa65Jwk(jwkJson)
  const kid = await calculateThumbprint({ kty, alg, pub } as JsonWebKey)
  return { kty, alg, kid, pub }
}

// JWT header alg → WebCrypto sign parameters, for the algorithms this server
// signs with.
const SIGN_ALGO: Record<string, string | { name: string }> = {
  Ed25519: 'Ed25519',
  [ML_DSA_65]: { name: ML_DSA_65 },
}

/** Signs with the algorithm the header names; the key must be of that algorithm. */
export async function signJWT(
  header: Record<string, string>,
  payload: Record<string, unknown>,
  privateKey: CryptoKey
): Promise<string> {
  const algo = SIGN_ALGO[header.alg]
  if (!algo) throw new Error(`cannot sign alg: ${header.alg}`)
  const headerB64 = base64urlEncode(textEncoder.encode(JSON.stringify(header)))
  const payloadB64 = base64urlEncode(textEncoder.encode(JSON.stringify(payload)))
  const signingInput = `${headerB64}.${payloadB64}`
  const signature = await crypto.subtle.sign(algo, privateKey, textEncoder.encode(signingInput))
  return `${signingInput}.${base64urlEncode(new Uint8Array(signature))}`
}

export function generateJTI(): string {
  return base64urlEncode(crypto.getRandomValues(new Uint8Array(16)))
}

export function decodeJWTPayload(jwt: string): Record<string, unknown> {
  return JSON.parse(new TextDecoder().decode(base64urlDecode(jwt.split('.')[1])))
}

// JWT alg → WebCrypto parameters.
//
// Every entry is a fully-specified identifier. AAuth §Signature Algorithms
// says implementations MUST NOT accept `none`, the polymorphic `EdDSA`
// identifier, or any symmetric algorithm, and states no transition
// allowance — so `EdDSA` is deliberately absent, and a JWT presenting it
// fails with "unsupported alg" before any key is imported.
//
// This is a flag day with the issuers, not a one-sided tightening: Wallet's
// svr/issuer/sign.js signs AAuth token types with `EdDSA` today, and must
// ship `Ed25519` in the same window or whoami rejects the auth tokens
// person.hello.coop issues.
const JWT_ALG_PARAMS: Record<string, { importAlgo: any; verifyAlgo: any }> = {
  // RFC 9864 fully-specified identifier for Ed25519.
  Ed25519: { importAlgo: { name: 'Ed25519' }, verifyAlgo: 'Ed25519' },
  RS256: {
    importAlgo: { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
    verifyAlgo: 'RSASSA-PKCS1-v1_5',
  },
  ES256: {
    importAlgo: { name: 'ECDSA', namedCurve: 'P-256' },
    verifyAlgo: { name: 'ECDSA', hash: 'SHA-256' },
  },
  // RFC 9964. AKP JWK. Needs the webcrypto_modern_algorithms compatibility flag.
  'ML-DSA-65': { importAlgo: { name: 'ML-DSA-65' }, verifyAlgo: { name: 'ML-DSA-65' } },
  'ML-DSA-44': { importAlgo: { name: 'ML-DSA-44' }, verifyAlgo: { name: 'ML-DSA-44' } },
  'ML-DSA-87': { importAlgo: { name: 'ML-DSA-87' }, verifyAlgo: { name: 'ML-DSA-87' } },
}

export async function verifyJWT(
  jwt: string,
  jwks: { keys: JsonWebKey[] }
): Promise<{ header: Record<string, unknown>; payload: Record<string, unknown> }> {
  const parts = jwt.split('.')
  if (parts.length !== 3) throw new Error('invalid JWT format')
  const [headerB64, payloadB64, signatureB64] = parts

  const header = JSON.parse(new TextDecoder().decode(base64urlDecode(headerB64)))
  const algParams = JWT_ALG_PARAMS[header.alg]
  if (!algParams) throw new Error(`unsupported alg: ${header.alg}`)

  const candidates = jwks.keys.filter((k) =>
    header.kid ? (k as { kid?: string }).kid === header.kid : true
  )
  if (candidates.length === 0) throw new Error('no matching key in JWKS')

  const signingInput = textEncoder.encode(`${headerB64}.${payloadB64}`)
  const signature = base64urlDecode(signatureB64)

  for (const jwk of candidates) {
    try {
      // Strip alg from OKP keys only: signature-key -08 JWKS keys carry the
      // fully-specified alg "Ed25519" (RFC 9864), which workerd's importKey
      // rejects for OKP keys (it only accepts "EdDSA" or no alg). The
      // algorithm is passed explicitly via importAlgo, so alg is redundant
      // there. An AKP (ML-DSA) key must keep alg: workerd requires it on
      // import.
      const { alg: _alg, ...stripped } = jwk as JsonWebKey & { alg?: string }
      const importJwk = jwk.kty === 'OKP' ? stripped : jwk
      const key = await crypto.subtle.importKey(
        'jwk',
        { ...importJwk, key_ops: ['verify'] },
        algParams.importAlgo,
        false,
        ['verify']
      )
      const ok = await crypto.subtle.verify(
        algParams.verifyAlgo,
        key,
        signature as unknown as ArrayBuffer,
        signingInput as unknown as ArrayBuffer
      )
      if (ok) {
        const payload = JSON.parse(new TextDecoder().decode(base64urlDecode(payloadB64)))
        return { header, payload }
      }
    } catch {
      // try next key
    }
  }
  throw new Error('signature verification failed')
}

export { base64urlEncode, base64urlDecode }
