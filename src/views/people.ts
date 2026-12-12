import { renderPeople, type PeopleProps } from './pages-core.js'
export type { PeopleProps }; export function People(props: PeopleProps): string { return renderPeople(props).value }
