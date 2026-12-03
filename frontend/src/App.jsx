import { useState, useEffect } from 'react'

function App() {
  const [message, setMessage] = useState('Connecting...')

  useEffect(() => {
    fetch('/api/status')
      .then(response => response.json())
      .then(data => setMessage(data.message))
      .catch(() => setMessage('Connection failed'))
  }, [])

  return (
    <div>
      <h1>Site Check</h1>
      <p>{message}</p>
    </div>
  )
}

export default App