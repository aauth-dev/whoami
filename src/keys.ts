// Key discovery. Every metadata and JWKS document this Worker fetches -- an
// agent provider's, a PS's or an AS's through a token's iss and dwk, and a
// signer's through the jwks_uri scheme inside httpsig verify() -- goes through
// one @hellocoop/httpsig key resolver on one store. The resolver holds the
// policy of draft-hardt-httpbis-signature-key §Caching and Performance: a
// 5 s fetch timeout, a one-minute refetch floor that also holds after a failed
// fetch, max-age honored down to the floor and capped at one hour.
import {
  BoundedTtlCache,
  createKeyResolver,
  type KeyFetchEvent,
  type KeyResolver,
  type KeyStoreEntry,
} from '@hellocoop/httpsig'
import type { Context } from 'hono'
import { emit } from './events'
import type { Env } from './types'

type HonoEnv = { Bindings: Env }

// Per isolate and bounded: its keys are URLs taken from requests that have
// not been verified yet.
const keyStore = new BoundedTtlCache<KeyStoreEntry>(500)

/** Forget every cached document. For tests. */
export function clearKeyCache(): void {
  keyStore.clear()
}

/**
 * The key resolver for one request. Every fetch it makes is emitted as
 * `aauth.whoami.key_fetch` with the reason for the fetch. Resolvers share the
 * store, so the cache and the refetch floor hold across requests.
 */
export function keyResolverFor(c: Context<HonoEnv>): KeyResolver {
  return createKeyResolver({
    store: keyStore,
    onFetch: (event: KeyFetchEvent) =>
      emit(c, {
        event: 'aauth.whoami.key_fetch',
        level: event.ok ? 30 : 40,
        msg: `${event.doc} fetch ${event.ok ? 'ok' : 'failed'} (${event.reason}): ${event.url}`,
        ...event,
      }),
  })
}
