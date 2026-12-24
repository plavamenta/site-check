import { toCSV } from '../../utils/resultExport'
import '../../styles/editorial-table-exports.css'

function saveFile(name, contents, type) {
  const blob = new Blob([contents], { type })
  const url = URL.createObjectURL(blob)

  const anchor = document.createElement('a')
  anchor.href = url
  anchor.download = name.replace(/[^a-zA-Z0-9._-]/g, '_')

  document.body.appendChild(anchor)
  anchor.click()
  anchor.remove()

  setTimeout(() => URL.revokeObjectURL(url), 1000)
}

export function ExportButtons({ name, data, rows, disabled }) {
  return (
    <div className="sitecheck-export sitecheck-export-controls">
      <button
        type="button"
        disabled={disabled}
        className="sitecheck-export-button sitecheck-export-json"
        onClick={() => saveFile(
          name + '.json',
          JSON.stringify(data, null, 2),
          'application/json'
        )}
      >
        Export JSON
      </button>

      <button
        type="button"
        disabled={disabled}
        className="sitecheck-export-button sitecheck-export-csv"
        onClick={() => saveFile(
          name + '.csv',
          '\uFEFF' + toCSV(rows),
          'text/csv;charset=utf-8'
        )}
      >
        Export CSV
      </button>
    </div>
  )
}
