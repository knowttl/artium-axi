// Preload for a worker run inside scripts/egress-isolation.py. That user namespace maps only the caller's own id, so a directory the real root owns, such as /tmp, reports the kernel overflow id.
// Report the overflow id as root again, so ownership checks in the worker see the host's real owner.
import fs, { readFileSync } from 'node:fs'
import { syncBuiltinESMExports } from 'node:module'

const overflow = Number(readFileSync('/proc/sys/kernel/overflowuid', 'utf8')), lstatSync = fs.lstatSync
fs.lstatSync = (...args) => { const info = lstatSync(...args); if (info?.uid === overflow) info.uid = 0; return info }
syncBuiltinESMExports()
