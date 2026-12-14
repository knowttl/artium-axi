export const reauthEvent = 'artium-reauth'
export const reauthRequestEvent = 'artium-reauth-request'
export const reauthCompleteMessage = 'artium-reauth-complete'
export interface ReauthState { remainingMs: number }
export const requestReauth = (csrf: unknown) =>
  new Promise<boolean>(resolve => document.dispatchEvent(new CustomEvent(reauthRequestEvent, { cancelable: true, detail: { csrf, resolve } })))
export const announceReauth = (remainingMs: number) => {
  document.dispatchEvent(new CustomEvent(reauthEvent, { detail: { remainingMs, wallTime: Date.now(), monotonicTime: performance.now() } }))
}
