// Sends every request of the tool to the loopback fake. The path keeps the host it was meant for, and the If-Match header when it has one.
const send = globalThis.fetch
globalThis.fetch = (input, options) => {
  const url = new URL(input), match = new Headers(options?.headers).get('if-match')
  return send(`${process.env.ARTIUM_TEST_AZ_ORIGIN}/${match === null ? '' : `if-match:${encodeURIComponent(match)}/`}${url.protocol === 'https:' ? '' : 'plain:'}${url.host}${url.pathname}${url.search}`, options)
}
