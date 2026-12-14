/**
 * A failure raised by a dialog's own action, shown inside the dialog. Toasts sit
 * outside the dialog, so an error that needs the operator's attention before
 * the next action belongs here, announced as an alert, next to the draft.
 * The optional title says what failed; the message is the server's own text.
 */
export function DialogAlert({ message, title }: { message: string; title?: string }) {
  if (!title) return <p role="alert" className="break-words rounded-control border border-danger-line bg-danger-subtle px-3 py-2 text-sm text-danger">{message}</p>;
  return <div role="alert" className="break-words rounded-control border border-danger-line bg-danger-subtle px-3 py-2 text-sm text-danger"><p className="font-semibold">{title}</p><p className="mt-1" data-alert-message>{message}</p></div>;
}
