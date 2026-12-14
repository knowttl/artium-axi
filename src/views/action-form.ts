import { actionForm, revisionInput, withConfirmations, type ActionFormProps as BaseActionFormProps, type Confirmation, type ConfirmationTokens } from './ui.js'
export type { Confirmation, ConfirmationTokens }
export type ActionFormProps = Omit<BaseActionFormProps, 'children'> & { children?: unknown }
export const ConfirmationTokenContext = ({ value, children }: { value: ConfirmationTokens, children?: unknown }) => withConfirmations(value, () => String(children ?? ''))
export const ActionForm = (props: ActionFormProps) => actionForm({ ...props, children: typeof props.children === 'string' ? props.children : '' }).value
export const Revision = ({ value }: { value: number }) => revisionInput(value).value
