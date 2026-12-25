import { useEffect, useRef, useState } from 'react'
import { getDiscoveryPage } from '../api/subdomains'

export function useSubdomainDiscovery(scope, discovery, setDiscovery, {
  enabled, page, search, provider, hideDynamic, interesting, refreshVersion
}) {
  const snapshotRef = useRef(discovery?.domain === scope ? discovery.data?.snapshot_id : null)
  const finishedRefresh = useRef(0)
  const [result, setResult] = useState(null)
  const key = JSON.stringify([scope, page, search, provider, hideDynamic, interesting, refreshVersion])

  useEffect(() => {
    if (!enabled) return
    const controller = new AbortController()
    const refresh = refreshVersion > finishedRefresh.current
    const timer = setTimeout(async () => {
      try {
        const data = await getDiscoveryPage(scope, {
          page, search, provider, hideDynamic, interesting,
          refresh, snapshotId: refresh ? null : snapshotRef.current,
          signal: controller.signal
        })
        if (controller.signal.aborted) return
        snapshotRef.current = data.snapshot_id
        finishedRefresh.current = refreshVersion
        setDiscovery({ domain: scope, data })
        setResult({ key, data, refreshVersion })
      } catch (error) {
        if (controller.signal.aborted) return
        finishedRefresh.current = refreshVersion
        setResult({ key, refreshVersion, error: error.message || 'Subdomain lookup failed' })
      }
    }, refresh || !search ? 0 : 200)
    return () => {
      clearTimeout(timer)
      controller.abort()
    }
  }, [enabled, scope, page, search, provider, hideDynamic, interesting, refreshVersion, key, setDiscovery])

  const current = result?.key === key ? result : null
  return {
    data: current?.data,
    error: current?.error,
    loading: enabled && !current,
    refreshing: enabled && refreshVersion > 0 && result?.refreshVersion !== refreshVersion,
    report: discovery?.domain === scope ? discovery.data : null
  }
}
