import { createServer } from 'node:tls'

// Synthetic LDAP over TLS that answers searches with entries, for comparing what a pinned client prints.
const length = n => n < 128 ? Buffer.from([n]) : (b => Buffer.concat([Buffer.from([0x80 | b.length]), b]))(Buffer.from(n.toString(16).padStart(Math.ceil(n.toString(16).length / 2) * 2, '0'), 'hex'))
const tlv = (tag, ...parts) => { const body = Buffer.concat(parts.map(p => typeof p === 'string' ? Buffer.from(p) : p)); return Buffer.concat([Buffer.from([tag]), length(body.length), body]) }
const integer = n => tlv(0x02, Buffer.from(n === 0 ? [0] : n.toString(16).padStart(Math.ceil(n.toString(16).length / 2) * 2, '0').match(/../g).map(h => parseInt(h, 16)).reduce((a, b, i) => i === 0 && b & 0x80 ? [0, b] : [...a, b], [])))
const octets = value => tlv(0x04, value)

function read(buffer, at = 0) {
  if (buffer.length < at + 2) return undefined
  const tag = buffer[at], first = buffer[at + 1], extra = first & 0x80 ? first & 0x7f : 0
  if (buffer.length < at + 2 + extra) return undefined
  const size = extra ? buffer.readUIntBE(at + 2, extra) : first, start = at + 2 + extra
  if (buffer.length < start + size) return undefined
  return { tag, value: buffer.subarray(start, start + size), end: start + size }
}
const children = buffer => { const out = []; for (let at = 0; at < buffer.length;) { const item = read(buffer, at); out.push(item); at = item.end } return out }
const number = buffer => buffer.reduce((n, b) => n * 256 + b, 0)

/** Whether an entry matches a BER search filter. Substring, ordering and extensible filters match any entry that has the attribute. */
export function matches(entry, tag, value) {
  const has = name => Object.entries(entry.attributes).find(([key]) => key.toLowerCase() === name.toLowerCase())?.[1]
  if (tag === 0xa0) return children(value).every(c => matches(entry, c.tag, c.value))
  if (tag === 0xa1) return children(value).some(c => matches(entry, c.tag, c.value))
  if (tag === 0xa2) { const [c] = children(value); return !matches(entry, c.tag, c.value) }
  if (tag === 0x87) return value.toString().toLowerCase() === 'objectclass' || Boolean(has(value.toString()))
  if (tag === 0xa3) { const [name, wanted] = children(value).map(c => c.value.toString()); return (has(name) ?? []).some(v => v.toLowerCase() === wanted.toLowerCase()) }
  if (tag === 0xa9) return true
  const [name] = children(value); return Boolean(has(name.value.toString()))
}

/** `answer(search)` returns the entries for one search: `{ dn, attributes: { name: values[] } }[]`. Each operation is recorded without bind secrets. */
export function createLdapDirectory({ key, cert }, answer, record) {
  return createServer({ key, cert }, socket => {
    let pending = Buffer.alloc(0)
    socket.on('error', () => {})
    socket.on('data', chunk => {
      pending = Buffer.concat([pending, chunk])
      for (let message = read(pending); message; message = read(pending)) {
        pending = pending.subarray(message.end)
        const [id, op, controls] = children(message.value), reply = (...parts) => socket.write(tlv(0x30, integer(number(id.value)), ...parts))
        const requested = controls?.tag === 0xa0 ? children(controls.value).map(c => children(c.value)[0].value.toString()) : []
        if (op.tag === 0x42) { record({ method: 'unbind', path: '', body: '' }); socket.end(); return }
        if (op.tag === 0x60) {
          const [, name] = children(op.value)
          record({ method: 'bind', path: name.value.toString(), body: requested.join(',') })
          reply(tlv(0x61, tlv(0x0a, Buffer.from([0])), octets(''), octets(''))); continue
        }
        if (op.tag === 0x77) { record({ method: 'extended', path: children(op.value)[0].value.toString(), body: '' }); reply(tlv(0x78, tlv(0x0a, Buffer.from([2])), octets(''), octets(''))); continue }
        if (op.tag !== 0x63) { record({ method: `op-${op.tag}`, path: '', body: '' }); socket.destroy(); return }
        const [base, scope, , size, , , filter, attributes] = children(op.value)
        const search = { base: base.value.toString(), scope: number(scope.value), sizeLimit: number(size.value), filter: filter.value.toString('hex'), filterTag: filter.tag, matches: entry => matches(entry, filter.tag, filter.value),
          attributes: children(attributes.value).map(a => a.value.toString()), controls: requested }
        record({ method: 'search', path: `${search.base}?${search.scope}?${search.filterTag.toString(16)}:${search.filter}`, body: JSON.stringify({ attributes: search.attributes, sizeLimit: search.sizeLimit, controls: search.controls }) })
        for (const entry of answer(search))
          reply(tlv(0x64, octets(entry.dn), tlv(0x30, ...Object.entries(entry.attributes).map(([name, values]) => tlv(0x30, octets(name), tlv(0x31, ...values.map(octets)))))))
        const paged = requested.includes('1.2.840.113556.1.4.319') ? [tlv(0xa0, tlv(0x30, octets('1.2.840.113556.1.4.319'), octets(tlv(0x30, integer(0), octets('')))))] : []
        reply(tlv(0x65, tlv(0x0a, Buffer.from([0])), octets(''), octets('')), ...paged)
      }
    })
  })
}
