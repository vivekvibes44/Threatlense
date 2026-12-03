import { useHealth } from '../../hooks/useHealth'

export function ApiStatus() {
  const { data, isPending, isError } = useHealth()

  if (isPending) {
    return <p className="text-slate-400">Checking API…</p>
  }

  if (isError) {
    return (
      <p className="text-red-400">
        Backend unreachable. Is uvicorn running on port 8000?
      </p>
    )
  }

  return (
    <p className="text-emerald-400">
      API status: {data.status} ({data.service})
    </p>
  )
}