import { renderTool, type ToolProps } from './pages-tools.js'
export type { ToolProps }; export function Tool(props: ToolProps): string { return renderTool(props).value }
