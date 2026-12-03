function Reputation() {
  return (
    <div className="reputation">

      <h2>Security Reputation</h2>

      <section className="panel">
        <h3>Security Providers</h3>

        {[
          'VirusTotal',
          'Google Safe Browsing',
          'URLhaus',
          'AbuseIPDB',
        ].map((provider) => (
          <div className="result-row" key={provider}>
            <span>{provider}</span>
            <span className="pending">Not checked</span>
          </div>
        ))}
      </section>

    </div>
  )
}

export default Reputation