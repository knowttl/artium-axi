import { renderOverview, type OverviewProps } from './pages-core.js'
export type { OverviewProps }; export function Overview(props: OverviewProps): string { return renderOverview(props).value }
