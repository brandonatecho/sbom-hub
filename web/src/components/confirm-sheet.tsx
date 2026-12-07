import { Button } from "@/components/ui/button"
import { Sheet, SheetContent, SheetDescription, SheetFooter, SheetHeader, SheetTitle } from "@/components/ui/sheet"

/** A side sheet that asks before something is removed. Replaces the browser's confirm() dialog. */
export function ConfirmSheet({
  open, title, description, children, confirmLabel, busy, onConfirm, onClose,
}: {
  open: boolean
  title: string
  description?: string
  children?: React.ReactNode
  confirmLabel: string
  busy?: boolean
  onConfirm: () => void
  onClose: () => void
}) {
  return (
    <Sheet open={open} onOpenChange={(o) => !o && onClose()}>
      <SheetContent className="data-[side=right]:w-full data-[side=right]:sm:max-w-md">
        <SheetHeader>
          <SheetTitle>{title}</SheetTitle>
          {description && <SheetDescription>{description}</SheetDescription>}
        </SheetHeader>
        {children && <div className="grid gap-3 px-4 text-sm">{children}</div>}
        <SheetFooter className="flex-row justify-end gap-2">
          <Button variant="outline" onClick={onClose} disabled={busy}>Cancel</Button>
          <Button variant="destructive" onClick={onConfirm} disabled={busy}>{busy ? "Working…" : confirmLabel}</Button>
        </SheetFooter>
      </SheetContent>
    </Sheet>
  )
}
