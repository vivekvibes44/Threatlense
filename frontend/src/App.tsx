import { ApiStatus } from './components/common/ApiStatus'

function App() {
  return (
    <main className="flex min-h-screen flex-col items-center justify-center gap-4 bg-slate-950 text-slate-100">
      <h1 className="text-3xl font-bold tracking-tight">ThreatLens AI</h1>
      <ApiStatus />
    </main>
  )
}

export default App