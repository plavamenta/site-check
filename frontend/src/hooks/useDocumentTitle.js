import { useEffect } from 'react'

const DEFAULT_TITLE = 'Site/Check.'

export function useDocumentTitle(title) {
  useEffect(() => {
    document.title = title ? title + ' · Site/Check' : DEFAULT_TITLE
    return () => { document.title = DEFAULT_TITLE }
  }, [title])
}
