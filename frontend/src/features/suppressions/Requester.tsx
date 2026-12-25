import { cn } from '@/lib/utils'

interface Request {
  requestedBy: string
  requestedFromBranch?: string | null
}

/** Who asked for a suppression. A name from a repository rule file is only a claim, so it is marked and its branch shown. */
export function Requester({ request, className }: { request: Request; className?: string }) {
  const branch = request.requestedFromBranch
  return (
    <>
      <strong className={cn('break-all text-foreground', className)}>{request.requestedBy}</strong>
      {branch != null && (
        <>
          {' '}(unverified) from{' '}
          {branch ? <>branch <span className="break-all font-mono">{branch}</span></> : 'a rule file'}
        </>
      )}
    </>
  )
}

export const UNVERIFIED_NOTE =
  'This request comes from a rule file in the repository, so nobody has verified the name. ' +
  'An approval applies to every branch of the project.'
