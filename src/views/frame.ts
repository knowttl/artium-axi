import { renderFrame, type AccountMenuProps, type FrameAction, type FrameProps, type HelpPanelProps, type NavigationLink, type NavigationSection } from './shell.js'
import type { ThemeMode } from './ui.js'
export type { AccountMenuProps, FrameAction, FrameProps, HelpPanelProps, NavigationLink, NavigationSection }; export function Frame(props: FrameProps & { mode: ThemeMode, children?: unknown }): string { return renderFrame({ ...props, children: String(props.children ?? '') }).value }
