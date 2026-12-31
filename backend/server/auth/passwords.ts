import { all } from './db.ts'
import { verifyPassword } from './crypto.ts'
import type { SecuritySettings } from './settings.ts'

export const MAX_PASSWORD = 128

/** Whole-password matches (lower-cased) taken from the most frequently breached passwords. */
const COMMON = new Set(`123456789012 1234567890123 12345678901234 123456789012345 qwertyuiopasdf qwertyuiop1234 1q2w3e4r5t6y7u 1qaz2wsx3edc4rfv
passwordpassword password1234567 password12345678 password123456789 p@ssw0rd123456 p@ssword123456 welcome1234567 welcome12345678 changeme1234567
changemechangeme letmein12345678 iloveyou1234567 administrator1 administrator123 administrator1234 adminadminadmin admin12345678 admin123456789
abcdefghijklmn abcd1234abcd1234 qwerty123456789 qwertyqwertyqwerty trustno1trustno1 monkey12345678 dragon12345678 football1234567 baseball1234567
sunshine1234567 princess1234567 superman1234567 master12345678 shadow12345678 000000000000000 111111111111111 aaaaaaaaaaaaaaa 0123456789abcd`.split(/\s+/))

/** Words that make a password weak when they are most of it (e.g. "Password!2026", "Welcome-NDR-1"). */
const WEAK_WORDS = ['password', 'passw0rd', 'passwd', 'qwerty', 'welcome', 'letmein', 'changeme', 'administrator', 'admin', 'secops', 'secret', 'iloveyou', 'monkey', 'dragon', 'football', 'baseball', 'sunshine', 'princess', 'abc', 'login', 'ndr', 'soc', 'summer', 'winter', 'spring', 'autumn', 'company', 'example']

export interface PolicyContext { loginId?: string; email?: string; fullName?: string }

/** Pure checks (no database): length, shape, common-password list and personal data. Returns human-readable problems, empty when acceptable. */
export function checkPolicy(password: unknown, s: Pick<SecuritySettings, 'password_min_length' | 'block_common_passwords'>, who: PolicyContext = {}): string[] {
  if (typeof password !== 'string') return ['Password is required.']
  const problems: string[] = []
  if (password.length < s.password_min_length) problems.push(`Password must be at least ${s.password_min_length} characters.`)
  if (password.length > MAX_PASSWORD) problems.push(`Password must be at most ${MAX_PASSWORD} characters.`)
  if (/[\u0000-\u001f\u007f]/.test(password)) problems.push('Password contains control characters.')
  if (/^\s|\s$/.test(password)) problems.push('Password must not start or end with a space.')
  if (new Set(password).size < 5) problems.push('Password needs more variety of characters.')
  const lower = password.toLowerCase()
  if (s.block_common_passwords) {
    // The person's own Login ID / e-mail name is allowed inside a password, so it is not counted when looking for weak words
    // (otherwise user "admin" could never use "admin-Xk29..."). Whole-password matches still use the full text.
    let rest = lower
    for (const piece of [who.loginId, who.email?.split('@')[0]]) if (piece && piece.length >= 3) rest = rest.split(piece.toLowerCase()).join('')
    const letters = rest.replace(/[^a-z]/g, ''); const alnum = lower.replace(/[^a-z0-9]/g, '')
    const leet = rest.replace(/0/g, 'o').replace(/[1!|]/g, 'i').replace(/3/g, 'e').replace(/[4@]/g, 'a').replace(/[5$]/g, 's').replace(/7/g, 't').replace(/[^a-z]/g, '')
    const weak = COMMON.has(lower) || COMMON.has(alnum) || WEAK_WORDS.some((w) => [letters, leet].some((x) => x === w || (x.includes(w) && x.length - w.length <= 5)))
    if (weak) problems.push('Password is too common or easy to guess.')
  }
  return problems
}

/** True when `password` matches the user's current hash or any of their last `keep` hashes. */
export async function reusesRecent(userId: string, currentHash: string, password: string, keep: number): Promise<boolean> {
  if (keep <= 0) return false
  if (verifyPassword(password, currentHash)) return true
  const rows = await all<{ password_hash: string }>('SELECT password_hash FROM password_history WHERE user_id = ? ORDER BY id DESC LIMIT ?', userId, keep)
  return rows.some((r) => verifyPassword(password, r.password_hash))
}
