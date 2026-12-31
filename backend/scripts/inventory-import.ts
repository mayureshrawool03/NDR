// Command-line server-inventory import: the same parser, validation and transactional store as the console (Servers page). Preview is the default; nothing is stored without --apply.
//
//   node scripts/inventory-import.ts inventory.csv                       validate and print the report (nothing stored)
//   node scripts/inventory-import.ts inventory.csv --apply               store it (merge by name)
//   node scripts/inventory-import.ts inventory.json --apply --replace --confirm-replace
//   kubectl -n ndr exec -i deploy/ndr-backend -- node scripts/inventory-import.ts - --format=csv --apply < inventory.csv     ("-" reads standard input)
//
// Connection settings come from the same PG* environment variables as the server; no credential is accepted on the command line. Exit code 0 = valid (and stored with --apply), 1 = refused.
import { readFileSync } from 'node:fs'
import { pool } from '../server/auth/db.ts'
import { initNotify } from '../server/notify/store.ts'
import { importInventory } from '../server/inventory/store.ts'

const args = process.argv.slice(2)
const file = args.find((a) => !a.startsWith('--'))
if (!file) { console.error('usage: node scripts/inventory-import.ts <file|-> [--format=csv|json] [--apply] [--replace --confirm-replace]'); process.exit(2) }
const flag = (k: string) => args.includes(`--${k}`)
const val = (k: string) => args.find((a) => a.startsWith(`--${k}=`))?.split('=')[1]
const format = (val('format') ?? (/\.json$/i.test(file) ? 'json' : 'csv')) as 'csv' | 'json'
if (format !== 'csv' && format !== 'json') { console.error('--format must be csv or json'); process.exit(2) }
const content = file === '-' ? readFileSync(0, 'utf8') : readFileSync(file, 'utf8')
await initNotify()
const r = await importInventory({ format, content, mode: flag('replace') ? 'replace' : 'merge', dryRun: !flag('apply'), confirmReplace: flag('confirm-replace'), actor: `cli:${process.env.USER ?? 'operator'}` })
const line = (x: { row: number; field: string; message: string }) => `  row ${x.row || '-'} ${x.field}: ${x.message}`
console.log(`${r.applied ? 'APPLIED' : r.ok ? 'VALID (nothing stored; add --apply)' : 'REFUSED (nothing stored)'}: ${r.total_rows} row(s); add ${r.added.length}, update ${r.updated.length}, unchanged ${r.unchanged.length}, remove ${r.removed.length}; ${r.errors.length} error(s), ${r.warnings.length} warning(s)`)
if (r.errors.length) console.log(`Errors:\n${r.errors.map(line).join('\n')}`)
if (r.warnings.length) console.log(`Warnings:\n${r.warnings.slice(0, 50).map(line).join('\n')}`)
await pool.end()
process.exit(r.ok ? 0 : 1)
