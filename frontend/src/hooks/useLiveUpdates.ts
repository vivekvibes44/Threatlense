import { useQueryClient } from '@tanstack/react-query'
import { useEffect } from 'react'

import { useLiveStore } from '../store/live'
import type { LiveMessage } from '../types/api'

/** Which cached queries a live message makes stale. */
function keysFor(type: string): string[] {
  if (type.startsWith('events')) return ['dashboard', 'events']
  if (type.startsWith('alert')) return ['alerts', 'dashboard', 'incidents']
  if (type.startsWith('incident')) return ['incidents', 'alerts', 'dashboard', 'investigation']
  if (type.startsWith('simulation')) return ['simulations', 'dashboard']
  if (type.startsWith('response')) return ['response-actions', 'incidents', 'dashboard']
  return []
}

/** Keeps one WebSocket open (with reconnects) and refreshes data when something happens. */
export function useLiveUpdates() {
  const queryClient = useQueryClient()

  useEffect(() => {
    const { setConnected, push } = useLiveStore.getState()
    let socket: WebSocket | null = null
    let stopped = false
    let attempt = 0
    let retryTimer: number | undefined
    let flushTimer: number | undefined
    const pending = new Set<string>()

    function flush() {
      flushTimer = undefined
      pending.forEach((key) => queryClient.invalidateQueries({ queryKey: [key] }))
      pending.clear()
    }

    function connect() {
      const scheme = window.location.protocol === 'https:' ? 'wss' : 'ws'
      const ws = new WebSocket(`${scheme}://${window.location.host}/api/ws`)
      socket = ws
      ws.onmessage = (event) => {
        let message: LiveMessage
        try {
          message = JSON.parse(event.data)
        } catch {
          return
        }
        if (message.type === 'connected') {
          attempt = 0
          setConnected(true)
          return
        }
        if (message.type === 'pong') return
        if (!message.type.startsWith('events')) push(message)
        keysFor(message.type).forEach((key) => pending.add(key))
        if (flushTimer === undefined) flushTimer = window.setTimeout(flush, 400)
      }
      ws.onclose = () => {
        if (stopped) return
        setConnected(false)
        retryTimer = window.setTimeout(connect, Math.min(15_000, 1000 * 2 ** attempt++))
      }
    }

    connect()
    const pingTimer = window.setInterval(() => {
      if (socket?.readyState === WebSocket.OPEN) socket.send('ping')
    }, 25_000)

    return () => {
      stopped = true
      setConnected(false)
      window.clearTimeout(retryTimer)
      window.clearTimeout(flushTimer)
      window.clearInterval(pingTimer)
      socket?.close()
    }
  }, [queryClient])
}