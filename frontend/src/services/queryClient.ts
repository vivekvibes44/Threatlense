import { MutationCache, QueryCache, QueryClient } from '@tanstack/react-query'
import { isAxiosError } from 'axios'

import { CURRENT_USER_QUERY_KEY } from './auth'

function resetSessionOnUnauthorized(error: unknown) {
  // Any request answered with 401 means the session ended (for example it
  // expired). Marking nobody as signed in sends the user to the login page.
  if (isAxiosError(error) && error.response?.status === 401) {
    queryClient.setQueryData(CURRENT_USER_QUERY_KEY, null)
  }
}

export const queryClient: QueryClient = new QueryClient({
  queryCache: new QueryCache({ onError: resetSessionOnUnauthorized }),
  mutationCache: new MutationCache({ onError: resetSessionOnUnauthorized }),
  defaultOptions: { queries: { staleTime: 30_000, retry: 1 } },
})