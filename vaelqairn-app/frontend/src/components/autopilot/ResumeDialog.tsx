import { Play } from 'lucide-react'
import { useState } from 'react'
import { Button, Dialog, Field, Input, useGuardedClose } from '../ui'

/** The passwords of a session that was interrupted: Vaelqairn never stored them. */
export function ResumeDialog({ labels, busy, onResume, onClose }: { labels: string[]; busy: boolean; onResume: (passwords: Record<string, string>) => void; onClose: () => void }) {
  const [passwords, setPasswords] = useState<Record<string, string>>({})
  const complete = labels.every((x) => passwords[x])
  const requestClose = useGuardedClose((open) => !open && onClose(), Object.values(passwords).some(Boolean))
  return (
    <Dialog
      open
      onOpenChange={(open) => !open && onClose()}
      title="Resume the Session"
      description="Vaelqairn does not store passwords. Enter them again to go on."
      dirty={Object.values(passwords).some(Boolean)}
      footer={
        <>
          <Button onClick={() => void requestClose(false)}>Cancel</Button>
          <Button type="submit" form="resume-session" variant="primary" icon={<Play className="size-3.5" />} loading={busy} disabled={!complete}>
            Resume
          </Button>
        </>
      }
    >
      <form
        id="resume-session"
        className="flex flex-col gap-3"
        onSubmit={(e) => {
          e.preventDefault()
          if (complete && !busy) onResume(passwords)
        }}
      >
        {labels.map((label) => (
          <Field key={label} label={`Password of ${label}`}>
            <Input type="password" autoComplete="off" maxLength={1000} value={passwords[label] ?? ''} onChange={(e) => setPasswords({ ...passwords, [label]: e.target.value })} />
          </Field>
        ))}
      </form>
    </Dialog>
  )
}
