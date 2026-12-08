export interface Env {
  ORIGIN: string
  SIGNING_KEY: string // Ed25519 private key (JWK JSON), set as a secret
  SIGNING_KEY_ML_DSA_65?: string // ML-DSA-65 private AKP JWK (JSON), set as a secret; optional
  EVENTS_QUEUE: Queue // bound to aauth-events queue; consumed by aauth-shipper
}
