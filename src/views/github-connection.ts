import { renderGithubConnection, type GithubConnectionProps } from './credentials.js'
export type { GithubConnectionProps }; export function GithubConnection(props: GithubConnectionProps & { csrf: string }): string { return renderGithubConnection(props).value }
