// The SIGNING_KEY_ML_DSA_65 secret: published alongside the Ed25519 key, and
// used for a resource token only when the PS it is audienced to lists
// ML-DSA-65 in accept_signature_algs. Without the secret, nothing changes.

import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
import { calculateThumbprint } from '@hellocoop/httpsig'
import {
  PS,
  callWhoami,
  decodeJwt,
  makeEnv,
  makeKeyPair,
  makeMlDsa65Secret,
  personToken,
  type KeyPair,
} from './helpers'
import { importMlDsa65SigningKey, verifyJWT } from '../src/crypto'
import type { Env } from '../src/types'

let resourceKey: KeyPair
let psKey: KeyPair
let agent: KeyPair
let mlDsa: { secret: string; kid: string; pub: string }
// What the PS's aauth-person.json says it accepts; undefined = says nothing.
let psAlgs: string[] | undefined

beforeAll(async () => {
  ;[resourceKey, psKey, agent] = await Promise.all([makeKeyPair(), makeKeyPair(), makeKeyPair()])
  mlDsa = await makeMlDsa65Secret()
})

beforeEach(() => {
  psAlgs = undefined
  vi.stubGlobal('fetch', async (input: RequestInfo | URL) => {
    const url = String(input)
    if (url === `${PS}/.well-known/aauth-person.json`) {
      return Response.json({
        issuer: PS,
        jwks_uri: `${PS}/.well-known/jwks.json`,
        ...(psAlgs ? { accept_signature_algs: psAlgs } : {}),
      })
    }
    if (url === `${PS}/.well-known/jwks.json`) return Response.json({ keys: [psKey.publicJwk] })
    return new Response('not found', { status: 404 })
  })
})

afterEach(() => {
  vi.unstubAllGlobals()
})

const withoutSecret = (): Env => makeEnv(JSON.stringify(resourceKey.privateJwk)).env
const withSecret = (): Env => makeEnv(JSON.stringify(resourceKey.privateJwk), mlDsa.secret).env

type Jwk = JsonWebKey & Record<string, unknown>

async function jwks(env: Env): Promise<{ keys: Jwk[] }> {
  const res = await callWhoami('/.well-known/jwks.json', env)
  expect(res.status).toBe(200)
  return (await res.json()) as { keys: Jwk[] }
}

async function resourceToken(env: Env): Promise<string> {
  const jwt = await personToken(psKey, agent)
  const res = await callWhoami('/?scope=email', env, agent, jwt)
  expect(res.status).toBe(401)
  const requirement = res.headers.get('aauth-requirement') as string
  return /resource-token="([^"]+)"/.exec(requirement)?.[1] as string
}

describe('jwks.json', () => {
  it('publishes only the Ed25519 key without the secret', async () => {
    const { keys } = await jwks(withoutSecret())
    expect(keys).toHaveLength(1)
    expect(keys[0]).toMatchObject({ kty: 'OKP', alg: 'Ed25519', kid: resourceKey.publicJwk.kid })
  })

  it('publishes the ML-DSA-65 key alongside the unchanged Ed25519 key with the secret', async () => {
    const before = await jwks(withoutSecret())
    const { keys } = await jwks(withSecret())
    expect(keys).toHaveLength(2)
    expect(keys[0]).toEqual(before.keys[0])
    expect(keys[1]).toEqual({ kty: 'AKP', alg: 'ML-DSA-65', kid: mlDsa.kid, pub: mlDsa.pub })
  })

  it('names the ML-DSA-65 key by its RFC 9964 thumbprint, with no private member', async () => {
    const { keys } = await jwks(withSecret())
    const { kty, alg, pub } = keys[1] as Jwk & Record<string, string>
    expect(keys[1].kid).toBe(await calculateThumbprint({ kty, alg, pub } as JsonWebKey))
    expect(keys[1].priv).toBeUndefined()
  })
})

describe('resource token', () => {
  it('is signed with ML-DSA-65 when the PS lists it, and verifies with the published key', async () => {
    psAlgs = ['ML-DSA-65', 'RS256', 'Ed25519', 'ES256']
    const env = withSecret()
    const rt = await resourceToken(env)
    expect(decodeJwt(rt).header).toEqual({ alg: 'ML-DSA-65', typ: 'aa-resource+jwt', kid: mlDsa.kid })

    const published = await jwks(env)
    const { payload } = await verifyJWT(rt, published)
    expect(payload.aud).toBe(PS)
    // and by that key alone, not the Ed25519 one
    await expect(verifyJWT(rt, { keys: [published.keys[0]] })).rejects.toThrow()
  })

  it('stays Ed25519 when the PS publishes no accept_signature_algs', async () => {
    const env = withSecret()
    const rt = await resourceToken(env)
    expect(decodeJwt(rt).header.alg).toBe('Ed25519')
    expect(decodeJwt(rt).header.kid).toBe(resourceKey.publicJwk.kid)
    const published = await jwks(env)
    await verifyJWT(rt, { keys: [published.keys[0]] })
  })

  it('stays Ed25519 when the PS does not list ML-DSA-65', async () => {
    psAlgs = ['RS256', 'Ed25519']
    const rt = await resourceToken(withSecret())
    expect(decodeJwt(rt).header.alg).toBe('Ed25519')
  })

  it('stays Ed25519 without the secret, whatever the PS lists', async () => {
    psAlgs = ['ML-DSA-65', 'Ed25519']
    const env = withoutSecret()
    const rt = await resourceToken(env)
    expect(decodeJwt(rt).header).toEqual({
      alg: 'Ed25519',
      typ: 'aa-resource+jwt',
      kid: resourceKey.publicJwk.kid,
    })
    await verifyJWT(rt, await jwks(env))
  })
})

describe('importMlDsa65SigningKey', () => {
  it('keeps alg on import, as an AKP key requires', async () => {
    const key = await importMlDsa65SigningKey(mlDsa.secret)
    expect(key.algorithm.name).toBe('ML-DSA-65')
    expect(key.type).toBe('private')
  })

  it('refuses a key that is not ML-DSA-65', async () => {
    await expect(importMlDsa65SigningKey(JSON.stringify(resourceKey.privateJwk))).rejects.toThrow(
      'not an ML-DSA-65 AKP JWK',
    )
  })
})
