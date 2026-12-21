function InfoGrid({ fields }) {
  return (
    <div className="info-grid">
      {fields.map(field => (
        <div className="info-card" key={field.label}>
          <span>{field.label}</span>
          <strong>{field.value}</strong>
        </div>
      ))}
    </div>
  )
}

export default InfoGrid
