import { renderInstance, type InstanceProps } from './pages-tools.js'
export type { InstanceProps }; export function Instance(props: InstanceProps): string { return renderInstance(props).value }
