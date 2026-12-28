import { createContext, useContext } from 'react'
export const ReportRunContext = createContext(null)
export function useReportRun() { return useContext(ReportRunContext) }
