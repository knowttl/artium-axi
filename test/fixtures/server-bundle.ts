import { inject } from 'vitest'

declare module 'vitest' {
  export interface ProvidedContext {
    serverBundle: string
  }
}

export function serverBundlePath() {
  return inject('serverBundle')
}
