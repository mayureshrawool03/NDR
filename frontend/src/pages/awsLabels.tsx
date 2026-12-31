/** Short, single-line result labels for AWS lookups; the full wording stays in the hover title and the CSV. */
export const SHORT: Record<string, string> = { aws: 'AWS address', not_in_aws: 'Not in AWS ranges', private: 'Private', reserved: 'Reserved', invalid: 'Invalid IP', feed_unavailable: 'Not checked' }
export const shortLabel = (l: { status: string; label: string }) => SHORT[l.status] ?? l.label
export function Tag({ l }: { l: { status: string; label: string } }) { return <span className="tag" style={{ whiteSpace: 'nowrap' }} title={l.label}>{shortLabel(l)}</span> }
