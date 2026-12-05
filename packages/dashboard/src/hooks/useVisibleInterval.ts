import { useEffect, useRef } from 'react'

/**
 * Calls `callback` now and then every `ms` while the tab is visible. Polling stops while the
 * tab is hidden and resumes with an immediate call when it becomes visible again, so a
 * background tab does not keep hitting the API.
 */
export function useVisibleInterval(callback: () => void, ms: number) {
  const saved = useRef(callback)
  useEffect(() => {
    saved.current = callback
  }, [callback])

  useEffect(() => {
    let id: ReturnType<typeof setInterval> | undefined
    const start = () => {
      if (id !== undefined) return
      saved.current()
      id = setInterval(() => saved.current(), ms)
    }
    const stop = () => {
      if (id === undefined) return
      clearInterval(id)
      id = undefined
    }
    const onVisibility = () => (document.hidden ? stop() : start())

    if (!document.hidden) start()
    document.addEventListener('visibilitychange', onVisibility)
    return () => {
      document.removeEventListener('visibilitychange', onVisibility)
      stop()
    }
  }, [ms])
}
