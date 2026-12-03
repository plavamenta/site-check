import { useState } from 'react'
import { useNavigate } from 'react-router'

function Home() {
  const [url, setUrl] = useState('')
  const [error, setError] = useState('')
  const navigate = useNavigate()

  function handleCheck(e) {
    e.preventDefault()
    setError('')

    try {
      const input = url.trim()

      const parsed = new URL(
        /^[a-z][a-z0-9+.-]*:\/\//i.test(input)
          ? input
          : `https://${input}`
      )

      if (
        !['http:', 'https:'].includes(parsed.protocol) ||
        !parsed.hostname.includes('.') ||
        parsed.username ||
        parsed.password
      ) {
        throw new Error('Invalid URL')
      }

      navigate(`/scan/${encodeURIComponent(parsed.hostname)}`)
    } catch {
      setError('Please enter a valid website URL.')
    }
  }

  return (
    <main className="home">
      <h1>SiteCheck</h1>

      <p>Website intelligence and security analysis</p>

      <form onSubmit={handleCheck} className="search-form">
        <input
          type="text"
          placeholder="https://example.com"
          value={url}
          onChange={(e) => setUrl(e.target.value)}
          aria-label="Website URL"
          required
        />

        <button type="submit">Check</button>
      </form>

      {error && <p className="error">{error}</p>}
    </main>
  )
}

export default Home