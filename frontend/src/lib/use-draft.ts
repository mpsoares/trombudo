import { useState } from 'react'

/** Text being typed for a value that applies on submit. Starts over when the applied value changes, for example on Back. */
export function useDraft(applied: string): [string, (draft: string) => void] {
  const [state, setState] = useState({ applied, draft: applied })
  if (state.applied !== applied) {
    setState({ applied, draft: applied })
  }
  return [state.applied === applied ? state.draft : applied, (draft) => setState({ applied, draft })]
}
