import { useState } from 'react'
import { ReportRunContext } from '../hooks/useReportRun'
export default function ReportRunProvider({ children }) {
  const [report, setReport] = useState(null)
  const [transfer, setTransfer] = useState(null)
  return <ReportRunContext.Provider value={{ report, setReport, transfer, setTransfer }}>{children}</ReportRunContext.Provider>
}
