import { useState } from 'react'

// Keep the original typed failure for coverage, while existing UI components
// continue to receive a display string.
export function useAnalysisError(initial = null) {
  const [failure, setFailure] = useState(initial)
  return [typeof failure === 'string' ? failure : failure?.message || null, setFailure, failure]
}
