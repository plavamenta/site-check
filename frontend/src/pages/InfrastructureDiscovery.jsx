
import { useState, useEffect } from 'react'
import { useParams } from 'react-router'

import Subdomains from '../components/discovery/Subdomains'
import ReverseIP from '../components/discovery/ReverseIP'


function InfrastructureDiscovery() {

  const { domain } = useParams()

  const [result, setResult] = useState(null)


  useEffect(() => {

    const controller = new AbortController()

    async function fetchAddresses() {

      try {

        const response = await fetch(
          `/api/discovery/${encodeURIComponent(domain)}`,
          {
            signal: controller.signal
          }
        )

        if (!response.ok) {

          throw new Error(
            `IP discovery failed: HTTP ${response.status}`
          )

        }

        const data = await response.json()

        if (!controller.signal.aborted) {

          setResult({
            domain,
            data
          })

        }

      } catch (err) {

        if (
          err.name !== 'AbortError' &&
          !controller.signal.aborted
        ) {

          setResult({
            domain,
            error: err.message
          })

        }

      }

    }

    fetchAddresses()

    return () => controller.abort()

  }, [domain])


  const current =
    result?.domain === domain
      ? result
      : null

  const loading = !current

  const addresses =
    current?.data?.public_addresses || []


  return (

    <div className="infrastructure-discovery">

      <h2>Infrastructure Discovery</h2>

      <p className="panel-description">
        Discover subdomains, associated hosts
        and related network infrastructure.
      </p>

      {/* SUBDOMAIN DISCOVERY */}

      <Subdomains
        key={`subdomains-${domain}`}
        domain={domain}
      />

      {/* REVERSE IP LOOKUP */}

      {loading ? (

        <section className="panel">

          <h3>Reverse IP Lookup</h3>

          <p className="pending">
            Resolving IP addresses...
          </p>

        </section>

      ) : current?.error ? (

        <section className="panel">

          <h3>Reverse IP Lookup</h3>

          <p className="error">
            {current.error}
          </p>

        </section>

      ) : (

        <ReverseIP
          key={`reverse-ip-${domain}`}
          addresses={addresses}
        />

      )}

    </div>

  )

}

export default InfrastructureDiscovery
