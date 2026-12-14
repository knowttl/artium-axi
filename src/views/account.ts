import { renderAccount, type AccountGuideProps, type AccountProps } from './pages-access.js'
export type { AccountGuideProps, AccountProps }; export function Account(props: AccountProps): string { return renderAccount(props).value }
