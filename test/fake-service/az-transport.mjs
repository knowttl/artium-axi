// Sends every request of the tool to the loopback fake. The path keeps the host it was meant for, and the If-Match header when it has one.
const send = globalThis.fetch
globalThis.fetch = (input, options) => {
  // The real fetch refuses some URLs, such as one with a user name, and rebuilding the URL must not hide that.
  const url = new URL(new Request(input).url), match = new Headers(options?.headers).get('if-match')
  return send(`${process.env.ARTIUM_TEST_AZ_ORIGIN}/${match === null ? '' : `if-match:${encodeURIComponent(match)}/`}${url.protocol === 'https:' ? '' : 'plain:'}${url.host}${url.pathname}${url.search}`, options)
}
