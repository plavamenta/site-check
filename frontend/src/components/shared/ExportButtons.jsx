import { toCSV } from '../../utils/resultExport'

import { saveFile } from '../../utils/saveFile'

export function ExportButtons({ name, data, rows, disabled, action }) {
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
      {action}
    </div>
  )
}
