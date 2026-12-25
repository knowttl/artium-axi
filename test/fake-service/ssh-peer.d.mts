export interface SshPeer { port: number, hostKey: string, privateKey: string, received: { commands: string[], logins: string[] }, close(): Promise<void> }
export function sshPeer(toolPackage: string, secrets: { password: string, passphrase: string }): Promise<SshPeer>
