import AnalysisState from './AnalysisState'

export default function ErrorNotice({ message }) {
  if (typeof message !== 'string' || !message.trim()) {
    return null
  }

  return (
    <AnalysisState kind="error">{message}</AnalysisState>
  )
}
