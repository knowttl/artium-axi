import https from 'node:https'
import { syncBuiltinESMExports } from 'node:module'

// Reuse loopback TLS connections during parity runs so 300 concurrent state reads
// do not spend ha-axi's 2-second readback window on 300 parallel TLS handshakes.
const target = new URL(process.env.ARTIUM_TEST_HA_ORIGIN)
if (target.protocol !== 'https:' || target.hostname !== 'localhost') throw new Error('Expected local fake Home Assistant')
const agent = new https.Agent({ keepAlive: true, maxSockets: 16 })
const request = https.request
https.request = (url, options, listener) => {
  if ((url instanceof URL || typeof url === 'string') && options && typeof options === 'object') {
    const asked = url instanceof URL ? url : new URL(url)
    if (asked.origin === target.origin) {
      const outgoing = request(url, { ...options, agent }, listener)
      outgoing.once('socket', socket => { socket.setMaxListeners(0) })
      return outgoing
    }
  }
  return request(url, options, listener)
}
syncBuiltinESMExports()
