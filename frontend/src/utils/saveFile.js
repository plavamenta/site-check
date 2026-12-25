export function saveFile(name, contents, type) {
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
