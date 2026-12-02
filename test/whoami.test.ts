import { beforeAll, beforeEach, afterEach, describe, expect, it, vi } from 'vitest'
import {
  AGENT_PROVIDER,
  AGENT_SUB,
  AS,
  OTHER_PS,
  PS,
  RESOURCE,
  agentToken,
  authToken,
  callWhoami,
  decodeJwt,
  makeEnv,
  makeKeyPair,
  now,
  personToken,
  type KeyPair,
} from './helpers'
import type { Env } from '../src/types'
import { clearKeyCache } from '../src/keys'

// A mission the agent is operating under. The hash is all a resource ever
// sees — the AAuth-Mission header was removed in -11.
const MISSION_S256 = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk'

let resourceKey: KeyPair
let psKey: KeyPair
let otherPsKey: KeyPair
let asKey: KeyPair
let agentServerKey: KeyPair
let agent: KeyPair
let env: Env
let sent: unknown[]
let outbound: string[]
// What each issuer serves, by URL. A test replaces an entry to change one document.
let served: Record<string, () => Response>

function json(body: unknown) {
  return new Response(JSON.stringify(body), {
    headers: { 'content-type': 'application/json' },
  })
}

function jwksResponse(key: KeyPair) {
  return json({ keys: [key.publicJwk] })
}

function metadataResponse(issuer: string) {
  return json({ issuer, jwks_uri: `${issuer}/.well-known/jwks.json` })
}

beforeAll(async () => {
  ;[resourceKey, psKey, otherPsKey, asKey, agentServerKey, agent] = await Promise.all([
    makeKeyPair(),
    makeKeyPair(),
    makeKeyPair(),
    makeKeyPair(),
    makeKeyPair(),
    makeKeyPair(),
  ])
})

beforeEach(() => {
  // Every test starts with nothing cached, so `outbound` shows what it fetched.
  clearKeyCache()
  const made = makeEnv(JSON.stringify(resourceKey.privateJwk))
  env = made.env
  sent = made.sent
  outbound = []
  served = {
    [`${PS}/.well-known/aauth-person.json`]: () => metadataResponse(PS),
    [`${PS}/.well-known/jwks.json`]: () => jwksResponse(psKey),
    [`${OTHER_PS}/.well-known/aauth-person.json`]: () => metadataResponse(OTHER_PS),
    [`${OTHER_PS}/.well-known/jwks.json`]: () => jwksResponse(otherPsKey),
    [`${AS}/.well-known/aauth-access.json`]: () => metadataResponse(AS),
    [`${AS}/.well-known/jwks.json`]: () => jwksResponse(asKey),
    [`${AGENT_PROVIDER}/.well-known/aauth-agent.json`]: () => metadataResponse(AGENT_PROVIDER),
    [`${AGENT_PROVIDER}/.well-known/jwks.json`]: () => jwksResponse(agentServerKey),
  }

  vi.stubGlobal('fetch', async (input: RequestInfo | URL) => {
    const url = String(input)
    outbound.push(url)
    return served[url]?.() ?? new Response('not found', { status: 404 })
  })
})

afterEach(() => {
  vi.unstubAllGlobals()
})

describe('metadata', () => {
  it('declares the lowest access mode that gets an answer', async () => {
    const res = await callWhoami('/.well-known/aauth-resource.json', env)
    const body = (await res.json()) as Record<string, unknown>
    expect(res.status).toBe(200)
    expect(body.issuer).toBe(RESOURCE)
    expect(body.access_mode).toBe('agent-token')
  })

  it('publishes a public key with a fully-specified alg', async () => {
    const res = await callWhoami('/.well-known/jwks.json', env)
    const body = (await res.json()) as { keys: Record<string, unknown>[] }
    expect(body.keys[0].alg).toBe('Ed25519')
    expect(body.keys[0].d).toBeUndefined()
    expect(body.keys[0].kid).toBeTruthy()
  })
})

describe('no signature', () => {
  it('challenges with Accept-Signature', async () => {
    const res = await callWhoami('/', env)
    expect(res.status).toBe(401)
    expect(res.headers.get('accept-signature')).toBeTruthy()
    expect(res.headers.get('accept-signature-scheme')).toContain('jwt')
  })
})

describe('agent token — agent identity access', () => {
  it('returns the agent identity with no PS involved', async () => {
    const jwt = await agentToken(agentServerKey, agent)
    const res = await callWhoami('/', env, agent, jwt)
    expect(res.status).toBe(200)
    expect(await res.json()).toEqual({
      iss: AGENT_PROVIDER,
      sub: AGENT_SUB,
      ps: PS,
    })
    expect(outbound).not.toContain(`${PS}/.well-known/aauth-person.json`)
  })

  it('omits ps when the agent token names none', async () => {
    const jwt = await agentToken(agentServerKey, agent, { drop: ['ps'] })
    const res = await callWhoami('/', env, agent, jwt)
    expect(await res.json()).toEqual({ iss: AGENT_PROVIDER, sub: AGENT_SUB })
  })

  it('surfaces parent_agent on a sub-agent token', async () => {
    const jwt = await agentToken(agentServerKey, agent, {
      payload: {
        sub: 'aauth:planner.7f3c+search1@agent.example',
        parent_agent: 'aauth:planner.7f3c@agent.example',
      },
    })
    const body = (await (await callWhoami('/', env, agent, jwt)).json()) as Record<string, unknown>
    expect(body.sub).toBe('aauth:planner.7f3c+search1@agent.example')
    expect(body.parent_agent).toBe('aauth:planner.7f3c@agent.example')
  })

  it('accepts a mixed-case agent identifier', async () => {
    // The local part is case-sensitive A-Za-z (dickhardt/AAuth#164); a Wallet
    // agt such as agt_3GU5EyHlGl13HPr0MxRYhATl_PQc is used exactly as minted.
    const sub = 'aauth:agt_3GU5EyHlGl13HPr0MxRYhATl_PQc@agent.example'
    const jwt = await agentToken(agentServerKey, agent, { payload: { sub } })
    const res = await callWhoami('/', env, agent, jwt)
    expect(res.status).toBe(200)
    expect(((await res.json()) as Record<string, unknown>).sub).toBe(sub)
  })

  it('rejects a sub that is not an agent identifier', async () => {
    const jwt = await agentToken(agentServerKey, agent, {
      payload: { sub: 'https://agent.example/agents/1' },
    })
    const res = await callWhoami('/', env, agent, jwt)
    expect(res.status).toBe(401)
    expect(outbound).toEqual([])
  })

  it('rejects a wrong dwk', async () => {
    const jwt = await agentToken(agentServerKey, agent, { payload: { dwk: 'aauth-person.json' } })
    expect((await callWhoami('/', env, agent, jwt)).status).toBe(401)
  })

  it('rejects a signature from a key the agent provider does not publish', async () => {
    const jwt = await agentToken(psKey, agent, { header: { kid: agentServerKey.publicJwk.kid } })
    expect((await callWhoami('/', env, agent, jwt)).status).toBe(401)
  })

  it('rejects an expired token', async () => {
    const t = now()
    const jwt = await agentToken(agentServerKey, agent, { payload: { iat: t - 7200, exp: t - 60 } })
    expect((await callWhoami('/', env, agent, jwt)).status).toBe(401)
  })
})

describe('agent token — asking about a person', () => {
  it('is challenged with requirement=person-token', async () => {
    const jwt = await agentToken(agentServerKey, agent)
    const res = await callWhoami('/?scope=email', env, agent, jwt)
    expect(res.status).toBe(401)
    expect(res.headers.get('aauth-requirement')).toBe('requirement=person-token')
    expect(await res.json()).toEqual({ error: 'person_token_required' })
  })

  it('gets no resource token', async () => {
    const jwt = await agentToken(agentServerKey, agent)
    const res = await callWhoami('/?scope=email', env, agent, jwt)
    expect(res.headers.get('aauth-requirement')).not.toContain('resource-token')
  })

  it('makes no outbound request — nothing in the agent token changes the answer', async () => {
    const jwt = await agentToken(agentServerKey, agent, {
      payload: { iss: 'https://attacker.example' },
    })
    await callWhoami('/?scope=email', env, agent, jwt)
    expect(outbound).toEqual([])
  })
})

describe('person token — identity access', () => {
  it('returns the directed identity as (iss, sub)', async () => {
    const jwt = await personToken(psKey, agent)
    const res = await callWhoami('/', env, agent, jwt)
    expect(res.status).toBe(200)
    expect(await res.json()).toEqual({
      iss: PS,
      sub: 'directed-sub-for-whoami',
    })
  })

  it('releases tenant alongside, but not as part of, the identifier', async () => {
    const jwt = await personToken(psKey, agent, { payload: { tenant: 'acme' } })
    const res = await callWhoami('/', env, agent, jwt)
    const body = (await res.json()) as Record<string, unknown>
    expect(body).toEqual({ iss: PS, sub: 'directed-sub-for-whoami', tenant: 'acme' })
    const event = sent.find(
      (e) => (e as { event: string }).event === 'aauth.whoami.person_identity_returned',
    ) as Record<string, unknown>
    expect(event.identity_key).not.toContain('acme')
  })

  it('keys the identity record on the issuer as well as the sub', async () => {
    const same = 'directed-sub-for-whoami'
    await callWhoami('/', env, agent, await personToken(psKey, agent))
    const first = sent.find(
      (e) => (e as { event: string }).event === 'aauth.whoami.person_identity_returned',
    ) as Record<string, unknown>

    const made = makeEnv(JSON.stringify(resourceKey.privateJwk))
    const other = await personToken(otherPsKey, agent, {
      header: { kid: otherPsKey.publicJwk.kid },
      payload: { iss: OTHER_PS, sub: same },
    })
    await callWhoami('/', made.env, agent, other)
    const second = made.sent.find(
      (e) => (e as { event: string }).event === 'aauth.whoami.person_identity_returned',
    ) as Record<string, unknown>

    // Identical `sub` strings, different issuers: two records, never one.
    expect(first.person_sub).toBe(second.person_sub)
    expect(first.identity_key).not.toBe(second.identity_key)
  })

  it('rejects a token audienced at another resource', async () => {
    const jwt = await personToken(psKey, agent, {
      payload: { aud: 'https://elsewhere.example' },
    })
    const res = await callWhoami('/', env, agent, jwt)
    expect(res.status).toBe(401)
    expect((await res.json()) as Record<string, unknown>).toMatchObject({
      error: 'person_token aud mismatch',
    })
  })

  it('rejects a wrong dwk', async () => {
    const jwt = await personToken(psKey, agent, { payload: { dwk: 'aauth-access.json' } })
    const res = await callWhoami('/', env, agent, jwt)
    expect(res.status).toBe(401)
  })

  it('rejects an iss that is not a server identifier', async () => {
    const jwt = await personToken(psKey, agent, {
      payload: { iss: 'https://ps.example/tenant/1' },
    })
    const res = await callWhoami('/', env, agent, jwt)
    expect(res.status).toBe(401)
    expect(outbound).toEqual([])
  })

  it('rejects a token carrying scope', async () => {
    const jwt = await personToken(psKey, agent, { payload: { scope: 'whoami email' } })
    const res = await callWhoami('/', env, agent, jwt)
    expect(res.status).toBe(401)
    expect((await res.json()) as Record<string, unknown>).toMatchObject({
      error: 'person_token MUST NOT carry scope or account',
    })
  })

  it('rejects an expired token', async () => {
    const t = now()
    const jwt = await personToken(psKey, agent, {
      payload: { iat: t - 7200, exp: t - 60 },
    })
    const res = await callWhoami('/', env, agent, jwt)
    expect(res.status).toBe(401)
  })

  it('rejects a signature from a key the PS does not publish', async () => {
    const jwt = await personToken(otherPsKey, agent, {
      header: { kid: psKey.publicJwk.kid },
    })
    const res = await callWhoami('/', env, agent, jwt)
    expect(res.status).toBe(401)
  })

  it('rejects a polymorphic EdDSA header alg', async () => {
    const jwt = await personToken(psKey, agent, { header: { alg: 'EdDSA' } })
    const res = await callWhoami('/', env, agent, jwt)
    expect(res.status).toBe(401)
  })
})

describe('person token — resource token', () => {
  async function mintResourceToken(overrides = {}) {
    const jwt = await personToken(psKey, agent, overrides)
    const res = await callWhoami('/?scope=email%20picture', env, agent, jwt)
    expect(res.status).toBe(401)
    const requirement = res.headers.get('aauth-requirement') as string
    expect(requirement).toContain('requirement=auth-token')
    const rt = /resource-token="([^"]+)"/.exec(requirement)?.[1] as string
    return decodeJwt(rt)
  }

  it('signs with the fully-specified Ed25519 identifier', async () => {
    const { header } = await mintResourceToken()
    expect(header.alg).toBe('Ed25519')
    expect(header.typ).toBe('aa-resource+jwt')
    expect(header.kid).toBeTruthy()
  })

  it('copies ps, sub and presented_jti from the person token', async () => {
    const { payload } = await mintResourceToken()
    expect(payload.ps).toBe(PS)
    expect(payload.sub).toBe('directed-sub-for-whoami')
    expect(payload.presented_jti).toBe('pt-1')
    expect(payload.person_token_jti).toBe('pt-1')
    expect(payload.aud).toBe(PS)
    expect(payload.iss).toBe(RESOURCE)
    expect(payload.dwk).toBe('aauth-resource.json')
    expect(payload.scope).toBe('whoami email picture')
  })

  it('carries no agent claim', async () => {
    const { payload } = await mintResourceToken()
    expect(payload.agent).toBeUndefined()
    expect(payload.approver).toBeUndefined()
    expect(payload.mission).toBeUndefined()
    expect(payload.agent_jkt).toBeTruthy()
  })

  it('binds agent_jkt to the request-signing key', async () => {
    const { payload } = await mintResourceToken()
    const { calculateThumbprint } = await import('@hellocoop/httpsig')
    expect(payload.agent_jkt).toBe(await calculateThumbprint(agent.publicJwk))
  })

  it('copies mission_s256 when the person token carried one', async () => {
    const { payload } = await mintResourceToken({
      payload: { mission_s256: MISSION_S256 },
    })
    expect(payload.mission_s256).toBe(MISSION_S256)
  })

  it('omits mission_s256 when the person token had none', async () => {
    const { payload } = await mintResourceToken()
    expect(payload.mission_s256).toBeUndefined()
  })

  it('copies tenant when the person token carried one', async () => {
    const { payload } = await mintResourceToken({ payload: { tenant: 'acme' } })
    expect(payload.tenant).toBe('acme')
  })

  it('does not outlive the person token it came from', async () => {
    const t = now()
    const { payload } = await mintResourceToken({ payload: { iat: t, exp: t + 30 } })
    expect(payload.exp).toBeLessThanOrEqual(t + 30)
  })

  it('lives no longer than 5 minutes', async () => {
    const { payload } = await mintResourceToken()
    expect((payload.exp as number) - (payload.iat as number)).toBeLessThanOrEqual(300)
  })

  it('rejects an unknown scope before minting', async () => {
    const jwt = await personToken(psKey, agent)
    const res = await callWhoami('/?scope=nonsense', env, agent, jwt)
    expect(res.status).toBe(400)
    expect((await res.json()) as Record<string, unknown>).toMatchObject({
      error: 'invalid_scope',
    })
  })
})

describe('auth token', () => {
  it('releases iss and sub together with the claims', async () => {
    const jwt = await authToken(psKey, agent)
    const res = await callWhoami('/', env, agent, jwt)
    expect(res.status).toBe(200)
    expect(await res.json()).toEqual({
      iss: PS,
      sub: 'directed-sub-for-whoami',
      email: 'alice@example.com',
      name: 'Alice Example',
    })
  })

  it('strips ps and mission_s256 from the released claims', async () => {
    const jwt = await authToken(psKey, agent, {
      payload: { mission_s256: MISSION_S256 },
    })
    const res = await callWhoami('/', env, agent, jwt)
    const body = (await res.json()) as Record<string, unknown>
    expect(body.ps).toBeUndefined()
    expect(body.mission_s256).toBeUndefined()
    expect(body.cnf).toBeUndefined()
  })

  it('accepts an AS-issued token discovered through aauth-access.json', async () => {
    const jwt = await authToken(asKey, agent, {
      header: { kid: asKey.publicJwk.kid },
      payload: { iss: AS, dwk: 'aauth-access.json', ps: PS },
    })
    const res = await callWhoami('/', env, agent, jwt)
    expect(res.status).toBe(200)
    expect(((await res.json()) as Record<string, unknown>).iss).toBe(AS)
  })

  it('rejects a dwk that names no AAuth issuer document', async () => {
    const jwt = await authToken(psKey, agent, { payload: { dwk: 'aauth-agent.json' } })
    const res = await callWhoami('/', env, agent, jwt)
    expect(res.status).toBe(401)
    expect(outbound).toEqual([])
  })

  it('rejects a polymorphic EdDSA header alg', async () => {
    const jwt = await authToken(psKey, agent, { header: { alg: 'EdDSA' } })
    const res = await callWhoami('/', env, agent, jwt)
    expect(res.status).toBe(401)
  })

  it('rejects an aud for another resource', async () => {
    const jwt = await authToken(psKey, agent, { payload: { aud: AS } })
    const res = await callWhoami('/', env, agent, jwt)
    expect(res.status).toBe(401)
  })

  it('rejects a token with no sub', async () => {
    const jwt = await authToken(psKey, agent, { drop: ['sub'] })
    const res = await callWhoami('/', env, agent, jwt)
    expect(res.status).toBe(401)
  })

  it('refuses without the whoami scope', async () => {
    const jwt = await authToken(psKey, agent, { payload: { scope: 'email' } })
    const res = await callWhoami('/', env, agent, jwt)
    expect(res.status).toBe(403)
  })

  it('rejects a person token presented where an auth token is required', async () => {
    // Only typ distinguishes the two: an aa-person+jwt with auth-token claims
    // must never take the auth-token path.
    const jwt = await personToken(psKey, agent, {
      payload: { scope: 'whoami', email: 'alice@example.com' },
    })
    const res = await callWhoami('/', env, agent, jwt)
    expect(res.status).toBe(401)
    const body = (await res.json()) as Record<string, unknown>
    expect(body.email).toBeUndefined()
  })
})

describe('unknown token type', () => {
  it('is rejected', async () => {
    const jwt = await personToken(psKey, agent, { header: { typ: 'aa-resource+jwt' } })
    const res = await callWhoami('/', env, agent, jwt)
    expect(res.status).toBe(400)
  })
})

describe('key discovery (@hellocoop/httpsig key resolver)', () => {
  const keyFetches = () =>
    sent.filter((e) => (e as { event?: string }).event === 'aauth.whoami.key_fetch') as Array<
      Record<string, unknown>
    >
  const metadataUrl = `${PS}/.well-known/aauth-person.json`
  const jwksUrl = `${PS}/.well-known/jwks.json`

  it('fetches metadata and JWKS once, and emits one key_fetch per fetch', async () => {
    const jwt = await personToken(psKey, agent)
    expect((await callWhoami('/', env, agent, jwt)).status).toBe(200)
    expect(outbound).toEqual([metadataUrl, jwksUrl])
    expect(keyFetches()).toMatchObject([
      {
        service: 'whoami',
        level: 30,
        msg: `metadata fetch ok (cold): ${metadataUrl}`,
        url: metadataUrl,
        doc: 'metadata',
        id: PS,
        dwk: 'aauth-person.json',
        kid: psKey.publicJwk.kid,
        reason: 'cold',
        ok: true,
        status: 200,
      },
      { url: jwksUrl, doc: 'jwks', reason: 'cold', ok: true, status: 200 },
    ])

    // The next request is answered from the cache: nothing fetched, nothing emitted.
    expect((await callWhoami('/', env, agent, jwt)).status).toBe(200)
    expect(outbound).toHaveLength(2)
    expect(keyFetches()).toHaveLength(2)
  })

  it('fetches again for a kid the cached JWKS lacks, once the refetch floor has passed', async () => {
    vi.useFakeTimers({ toFake: ['Date'] })
    try {
      await callWhoami('/', env, agent, await personToken(psKey, agent))
      // The PS rotates to a new key.
      const rotated = await makeKeyPair()
      served[jwksUrl] = () => jwksResponse(rotated)
      const jwt = await personToken(rotated, agent)

      // Inside the one-minute floor the cached JWKS stands.
      expect((await callWhoami('/', env, agent, jwt)).status).toBe(401)
      expect(outbound).toHaveLength(2)

      vi.setSystemTime(Date.now() + 61_000)
      expect((await callWhoami('/', env, agent, jwt)).status).toBe(200)
      expect(keyFetches().map((e) => [e.doc, e.reason])).toEqual([
        ['metadata', 'cold'],
        ['jwks', 'cold'],
        ['metadata', 'unknown_kid'],
        ['jwks', 'unknown_kid'],
      ])
    } finally {
      vi.useRealTimers()
    }
  })

  it('refuses metadata that names another issuer with 401', async () => {
    served[metadataUrl] = () => metadataResponse(OTHER_PS)
    const res = await callWhoami('/', env, agent, await personToken(psKey, agent))
    expect(res.status).toBe(401)
    expect(await res.json()).toEqual({ error: 'issuer metadata does not match iss' })
    expect(outbound).toEqual([metadataUrl])
    expect(keyFetches()).toMatchObject([{ level: 40, doc: 'metadata', ok: false }])
  })

  it('answers 502 for metadata with no jwks_uri', async () => {
    served[metadataUrl] = () => json({ issuer: PS })
    const res = await callWhoami('/', env, agent, await personToken(psKey, agent))
    expect(res.status).toBe(502)
    expect(await res.json()).toEqual({ error: 'Issuer metadata missing jwks_uri' })
  })

  it('answers 502 when the issuer fails, and does not ask again inside the floor', async () => {
    served[metadataUrl] = () => new Response('unavailable', { status: 503 })
    const jwt = await personToken(psKey, agent)
    const res = await callWhoami('/', env, agent, jwt)
    expect(res.status).toBe(502)
    expect(((await res.json()) as { error: string }).error).toMatch(/^Failed to fetch issuer metadata: /)
    expect(keyFetches()).toMatchObject([
      { level: 40, msg: `metadata fetch failed (cold): ${metadataUrl}`, ok: false, status: 503 },
    ])

    expect((await callWhoami('/', env, agent, jwt)).status).toBe(502)
    expect(outbound).toEqual([metadataUrl])
    expect(keyFetches()).toHaveLength(1)
  })
})

describe('the call log (@aauth/call-log)', () => {
  const records = () => sent.filter((e) => (e as { event?: string }).event === 'aauth.call') as Array<Record<string, any>>
  // Records are written off the request path; give them a moment.
  const settled = async (n: number) => {
    for (let i = 0; i < 100 && records().length < n; i++) await new Promise((r) => setTimeout(r, 10))
    return records()
  }

  it('writes one callee record per call: the agent-token answer and the person-token challenge with its resource token as payload; nothing for the unsigned refusal', async () => {
    const bare = await callWhoami('/', env)
    expect(bare.status).toBe(401)
    await bare.text()
    const agentJwt = await agentToken(agentServerKey, agent)
    const served = await callWhoami('/', env, agent, agentJwt)
    expect(served.status).toBe(200)
    await served.json()
    const personJwt = await personToken(psKey, agent)
    const challenged = await callWhoami('/?scope=email', env, agent, personJwt)
    expect(challenged.status).toBe(401)
    await challenged.text()
    await (await callWhoami('/.well-known/aauth-resource.json', env)).text()

    const all = await settled(2)
    expect(all).toHaveLength(2) // not the metadata, not the unsigned refusal
    // Nothing in any record is a JWT — not in a body, not in the parsed challenge.
    expect(JSON.stringify(all)).not.toMatch(/eyJ[A-Za-z0-9_-]{20,}\.eyJ/)
    for (const r of all) expect(r).toMatchObject({ event: 'aauth.call', service: 'whoami', side: 'callee', to: RESOURCE, to_role: 'resource', method: 'GET', path: '/' })
    const [answered, challenge] = all as [Record<string, any>, Record<string, any>]

    // The unsigned request got 401 signature_required with no AAuth-Requirement:
    // a browser or a scanner, not a call, so call-log 0.1.2 writes nothing for it.

    // An agent token: the agent is named from its sub; the body is the identity answered.
    expect(answered).toMatchObject({
      status: 200,
      level: 30,
      from: AGENT_SUB,
      from_role: 'agent',
      agent: AGENT_SUB,
      signed: { scheme: 'jwt', token: { type: 'aa-agent+jwt', payload: { iss: AGENT_PROVIDER, sub: AGENT_SUB } }, jkt: agent.publicJwk.kid },
      response: { body: { iss: AGENT_PROVIDER, sub: AGENT_SUB, ps: PS } },
    })
    expect(answered.call_id).toMatch(/^[A-Za-z0-9_-]{43}$/)

    // A person token asking for a claim: the auth-token challenge, its resource
    // token logged as {type, payload}. A person token names no agent; its key does.
    expect(challenge).toMatchObject({
      status: 401,
      level: 30,
      query: 'scope=email',
      signed: { scheme: 'jwt', token: { type: 'aa-person+jwt', payload: { iss: PS } }, jkt: agent.publicJwk.kid },
      response: { params: { 'AAuth-Requirement': { requirement: 'auth-token', 'resource-token': { type: 'aa-resource+jwt', payload: { iss: RESOURCE, scope: 'whoami email' } } } } },
    })
    expect(challenge.from).toBeUndefined()
  })
})
