// One in-flight request per owner. A retired owner cannot start new work,
// and a cancelled request cannot finish a later request's loading state.
export function createRequestOwner() {
  let active = false
  let current = null

  function cancel() {
    const controller = current
    current = null
    controller?.abort()
    return Boolean(controller)
  }

  return {
    activate() {
      active = true
    },
    deactivate() {
      active = false
      cancel()
    },
    cancel,
    async run(work, onFinish) {
      if (!active || current) return
      const controller = new AbortController()
      current = controller
      try {
        await work(controller.signal)
      } finally {
        if (current === controller) {
          current = null
          onFinish()
        }
      }
    }
  }
}
