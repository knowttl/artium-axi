import { renderTools, type ToolsProps } from './pages-tools.js'
export type { ToolsProps }; export function Tools(props: ToolsProps): string { return renderTools(props).value }
