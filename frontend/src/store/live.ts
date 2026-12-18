import { create } from 'zustand'

import type { LiveMessage } from '../types/api'

interface LiveState {
  connected: boolean
  recent: LiveMessage[]
  setConnected: (connected: boolean) => void
  push: (message: LiveMessage) => void
}

/** Connection state and the newest live notifications (bounded, so memory stays small). */
export const useLiveStore = create<LiveState>((set) => ({
  connected: false,
  recent: [],
  setConnected: (connected) => set({ connected }),
  push: (message) => set((state) => ({ recent: [message, ...state.recent].slice(0, 30) })),
}))