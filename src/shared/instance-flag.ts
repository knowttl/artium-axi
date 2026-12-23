export const instanceFlagRefused = ['ssh-axi', 'rest-axi'] as const
export const takesInstanceFlag = (tool: string): boolean => !(instanceFlagRefused as readonly string[]).includes(tool)
