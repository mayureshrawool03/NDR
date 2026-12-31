// Minimal SMTP client (no dependency): implicit TLS (465) or STARTTLS (587) with AUTH PLAIN/LOGIN. Used only for password set-up / reset links.
// Credentials come from the environment (a Kubernetes Secret): SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASSWORD, SMTP_FROM, SMTP_SECURE=tls|starttls|none.
import net from 'node:net'
import tls from 'node:tls'

export const mailConfigured = () => !!(process.env.SMTP_HOST && process.env.SMTP_FROM)

type Sock = net.Socket | tls.TLSSocket

function reader(sock: Sock) {
  let buf = ''; const waiters: Array<(l: string) => void> = []; let err: Error | null = null; const failers: Array<(e: Error) => void> = []
  sock.on('data', (d) => {
    buf += d.toString('utf8')
    for (;;) {
      const lines = buf.split('\r\n'); if (lines.length < 2) break
      // a reply ends at a line shaped "250 text"; "250-text" continues it
      const end = lines.findIndex((l, i) => i < lines.length - 1 && /^\d{3} /.test(l))
      if (end < 0) break
      const reply = lines.slice(0, end + 1).join('\n'); buf = lines.slice(end + 1).join('\r\n'); waiters.shift()?.(reply)
    }
  })
  sock.on('error', (e) => { err = e; failers.splice(0).forEach((f) => f(e)) })
  sock.on('close', () => { err ??= new Error('SMTP connection closed'); failers.splice(0).forEach((f) => f(err!)) })
  return () => new Promise<string>((res, rej) => { if (err) return rej(err); waiters.push(res); failers.push(rej) })
}

export async function sendMail(to: string, subject: string, text: string): Promise<void> {
  const host = process.env.SMTP_HOST!; const port = Number(process.env.SMTP_PORT ?? 587); const mode = process.env.SMTP_SECURE ?? (port === 465 ? 'tls' : 'starttls')
  const from = process.env.SMTP_FROM!
  if (/[\r\n]/.test(to + subject + from)) throw new Error('invalid header')
  let sock: Sock = mode === 'tls' ? tls.connect({ host, port, servername: host }) : net.connect({ host, port })
  sock.setTimeout(15_000, () => sock.destroy(new Error('SMTP timeout')))
  let next = reader(sock)
  const expect = async (code: string) => { const r = await next(); if (!r.startsWith(code) && !r.split('\n').pop()!.startsWith(code)) throw new Error(`SMTP ${r.slice(0, 3)}`); return r }
  const cmd = async (c: string, code: string) => { sock.write(c + '\r\n'); return expect(code) }
  try {
    await expect('220')
    let caps = await cmd(`EHLO ${process.env.SMTP_EHLO_NAME ?? 'ndr.local'}`, '250')
    if (mode === 'starttls') {
      await cmd('STARTTLS', '220')
      sock = tls.connect({ socket: sock as net.Socket, servername: host }); sock.setTimeout(15_000, () => sock.destroy(new Error('SMTP timeout'))); next = reader(sock)
      await new Promise<void>((r, j) => { (sock as tls.TLSSocket).once('secureConnect', r); sock.once('error', j) })
      caps = await cmd(`EHLO ${process.env.SMTP_EHLO_NAME ?? 'ndr.local'}`, '250')
    }
    if (process.env.SMTP_USER) {
      if (mode === 'none') throw new Error('refusing to send SMTP credentials without TLS')
      const plain = Buffer.from(`\0${process.env.SMTP_USER}\0${process.env.SMTP_PASSWORD ?? ''}`).toString('base64')
      if (/AUTH[^\n]*PLAIN/i.test(caps)) await cmd(`AUTH PLAIN ${plain}`, '235')
      else { await cmd('AUTH LOGIN', '334'); await cmd(Buffer.from(process.env.SMTP_USER).toString('base64'), '334'); await cmd(Buffer.from(process.env.SMTP_PASSWORD ?? '').toString('base64'), '235') }
    }
    await cmd(`MAIL FROM:<${from.replace(/^.*<|>.*$/g, '')}>`, '250')
    await cmd(`RCPT TO:<${to}>`, '250')
    await cmd('DATA', '354')
    const body = text.replace(/\r?\n/g, '\r\n').replace(/^\./gm, '..')
    sock.write(`From: ${from}\r\nTo: ${to}\r\nSubject: ${subject}\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n${body}\r\n.\r\n`)
    await expect('250')
    sock.write('QUIT\r\n')
  } finally { sock.destroy() }
}
