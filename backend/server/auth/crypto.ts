import crypto from 'node:crypto'

/** Password hashing: Argon2id where this Node has it (>= 24.7), scrypt otherwise. Hashes are self-describing so both verify. */
const ARGON = { memory: 19456, passes: 2, parallelism: 1, tagLength: 32 } // OWASP minimum profile for Argon2id
const SCRYPT = { N: 2 ** 15, r: 8, p: 1, keylen: 32, maxmem: 128 * 1024 * 1024 }
const b64 = (b: Buffer) => b.toString('base64url')
type Argon2Sync = (alg: string, p: { message: Buffer; nonce: Buffer; parallelism: number; tagLength: number; memory: number; passes: number }) => Buffer
const argon2Sync = (crypto as unknown as { argon2Sync?: Argon2Sync }).argon2Sync

export function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16)
  if (argon2Sync) {
    const tag = argon2Sync('argon2id', { message: Buffer.from(password), nonce: salt, ...ARGON })
    return `$argon2id$m=${ARGON.memory},t=${ARGON.passes},p=${ARGON.parallelism}$${b64(salt)}$${b64(tag)}`
  }
  const key = crypto.scryptSync(password, salt, SCRYPT.keylen, { N: SCRYPT.N, r: SCRYPT.r, p: SCRYPT.p, maxmem: SCRYPT.maxmem })
  return `$scrypt$N=${SCRYPT.N},r=${SCRYPT.r},p=${SCRYPT.p}$${b64(salt)}$${b64(key)}`
}

export function verifyPassword(password: string, stored: string): boolean {
  try {
    const [, alg, params, saltB, hashB] = stored.split('$')
    const salt = Buffer.from(saltB, 'base64url'), want = Buffer.from(hashB, 'base64url')
    const kv = Object.fromEntries(params.split(',').map((x) => x.split('=')))
    let got: Buffer
    if (alg === 'argon2id') {
      if (!argon2Sync) return false
      got = argon2Sync('argon2id', { message: Buffer.from(password), nonce: salt, memory: +kv.m, passes: +kv.t, parallelism: +kv.p, tagLength: want.length })
    } else if (alg === 'scrypt') {
      got = crypto.scryptSync(password, salt, want.length, { N: +kv.N, r: +kv.r, p: +kv.p, maxmem: SCRYPT.maxmem })
    } else return false
    return got.length === want.length && crypto.timingSafeEqual(got, want)
  } catch {
    return false
  }
}

/** Burn the same CPU as a real verification so unknown usernames are not distinguishable by timing. */
const DUMMY = hashPassword('timing-equaliser-not-a-real-password')
export const dummyVerify = (password: string) => void verifyPassword(password, DUMMY)

export const newToken = () => crypto.randomBytes(32).toString('base64url')
/** Tokens are 256-bit random values, so a plain SHA-256 is sufficient for storage. The raw token is never persisted. */
export const tokenHash = (t: string) => crypto.createHash('sha256').update(t).digest('hex')
export const newId = () => crypto.randomUUID()


export const algorithmInUse = () => (argon2Sync ? 'argon2id' : 'scrypt')
