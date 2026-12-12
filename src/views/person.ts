import { renderPerson, type PersonProps } from './pages-core.js'
export type { PersonProps }; export function Person(props: PersonProps): string { return renderPerson(props).value }
